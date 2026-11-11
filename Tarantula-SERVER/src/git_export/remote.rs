//! What the Git export accepts from an administrator, and the paths it writes (03-T17). Pure
//! functions: every value that reaches a `git` argument, an environment variable, a file name or a
//! `known_hosts` line passes one of them first. The rule is an allow-list (what is accepted is
//! listed), never "strip what looks dangerous".
//!
//! The arguments of a `git` process are also built so that none of these values can be read as an
//! option (they follow `--` or are part of a refspec that starts with `refs/`), but that is the
//! second barrier: a URL that starts with `-`, names `--upload-pack=` or an `ext::` transport never
//! gets that far.

use ring::digest::{SHA256, digest};

/// Longest URL the table accepts (the database repeats it).
const MAX_URL: usize = 300;
const MAX_PATH: usize = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scheme {
    Https,
    Ssh,
    /// A path on this machine. Only when the exporter is built for tests.
    File,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Remote {
    pub scheme: Scheme,
    /// The URL exactly as accepted (it is what `git` receives).
    pub url: String,
    pub host: String,
    pub port: Option<u16>,
}

impl Remote {
    /// The name `known_hosts` knows the server by: `host`, or `[host]:port` off the default port.
    pub fn known_hosts_name(&self) -> String {
        let bare = self.host.trim_matches(['[', ']']);
        match self.port {
            Some(port) if port != 22 => format!("[{bare}]:{port}"),
            _ => bare.to_owned(),
        }
    }
}

pub(crate) fn host_ok(host: &str) -> bool {
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return !inner.is_empty()
            && inner.len() <= 45
            && inner.contains(':')
            && inner
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b':' || byte == b'.');
    }
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['-', '.'])
        && !host.ends_with(['-', '.'])
        && !host.contains("..")
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

fn path_ok(path: &str) -> bool {
    path.len() >= 2
        && path.len() <= MAX_PATH
        && path.starts_with('/')
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'~' | b'+' | b'%')
        })
        && !path.split('/').any(|segment| segment == "..")
}

/// A `file://` URL names a local path: absolute, `/` separated, a drive letter allowed.
fn file_path_ok(path: &str) -> bool {
    path.len() >= 2
        && path.len() <= MAX_PATH
        && path.starts_with('/')
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'~' | b'+' | b':')
        })
        && !path.split('/').any(|segment| segment == "..")
}

fn split_host_port(authority: &str) -> Option<(String, Option<u16>)> {
    // `[v6]:port`, `[v6]`, `host:port` or `host`.
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, rest) = authority.split_at(end + 1);
        match rest {
            "" => (host, None),
            _ => (host, Some(rest.strip_prefix(':')?)),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        None => None,
        Some(text) => {
            if text.is_empty() || text.len() > 5 || !text.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let value: u32 = text.parse().ok()?;
            Some(u16::try_from(value).ok().filter(|port| *port > 0)?)
        }
    };
    host_ok(host).then(|| (host.to_ascii_lowercase(), port))
}

/// Validates the URL of a destination. `Err` is a stable code for the API.
///
/// Accepted: `https://host[:port]/path` (no user information: the credential is a profile),
/// `ssh://user@host[:port]/path` (the user is required, never the local one) and, only when
/// `allow_file` (tests), `file:///path`. Everything else is refused: `http://` (clear text), `git://`,
/// scp-like `host:path`, `ext::`, `fd::`, a host that starts with `-`, a query, a fragment, spaces,
/// control characters or any character outside the lists below.
pub fn parse_remote(url: &str, allow_file: bool) -> Result<Remote, &'static str> {
    if url.is_empty()
        || url.len() > MAX_URL
        || !url.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err("invalid_url");
    }
    let (scheme, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (Scheme::Https, rest)
    } else if let Some(rest) = url.strip_prefix("ssh://") {
        (Scheme::Ssh, rest)
    } else if let Some(rest) = url.strip_prefix("file://") {
        if !allow_file {
            return Err("scheme_not_allowed");
        }
        (Scheme::File, rest)
    } else {
        return Err("scheme_not_allowed");
    };
    if scheme == Scheme::File {
        return if file_path_ok(rest) {
            Ok(Remote {
                scheme,
                url: url.to_owned(),
                host: String::new(),
                port: None,
            })
        } else {
            Err("invalid_url")
        };
    }
    let slash = rest.find('/').ok_or("invalid_url")?;
    let (authority, path) = rest.split_at(slash);
    if !path_ok(path) {
        return Err("invalid_url");
    }
    let host_part = match (scheme, authority.rsplit_once('@')) {
        (Scheme::Ssh, Some((user, host_part))) => {
            let user_ok = !user.is_empty()
                && user.len() <= 32
                && !user.starts_with('-')
                && user
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
            if !user_ok {
                return Err("invalid_url");
            }
            host_part
        }
        // ssh without a user, or https with user information: both refused.
        (Scheme::Ssh, None) => return Err("ssh_user_required"),
        (_, Some(_)) => return Err("credentials_in_url"),
        (_, None) => authority,
    };
    let (host, port) = split_host_port(host_part).ok_or("invalid_url")?;
    Ok(Remote {
        scheme,
        url: url.to_owned(),
        host,
        port,
    })
}

/// Names that are never a Git server for this export, listed or not: this machine and the metadata
/// services of the clouds (the SERVER makes the request on behalf of an administrator of an
/// organization, so an address of its own network must not be reachable through it).
const NEVER_NAMES: [&str; 6] = [
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
];

/// A host written as a number in any of the forms `getaddrinfo`/`inet_aton` read as an IPv4
/// address: the last label is only digits (`127.1`, `2130706433`, `017700000001`) or `0x` and hex
/// digits (`0x7f.1`). Such a host is decided here, never by a name rule.
pub(crate) fn numeric_form(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or("");
    !last.is_empty()
        && (last.bytes().all(|byte| byte.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())))
}

/// `a.b.c.d` with no leading zeros, nothing else (`Ipv4Addr::from_str` is strict; the round trip
/// makes sure the text is the canonical one).
pub(crate) fn canonical_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    host.parse::<std::net::Ipv4Addr>()
        .ok()
        .filter(|ip| ip.to_string() == host)
}

fn never_ipv4(ip: std::net::Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.octets()[0] == 0
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        // The metadata services of Alibaba Cloud and Oracle Cloud (169.254.169.254 is link-local).
        || ip == std::net::Ipv4Addr::new(100, 100, 100, 200)
        || ip == std::net::Ipv4Addr::new(192, 0, 0, 192)
}

/// Hosts the export never talks to, whatever the allow-list says: IPv6 literals (they cannot be
/// listed), a numeric host that is not a canonical IPv4 address, loopback, unspecified, link-local
/// and multicast IPv4, `localhost` and its subdomains, and the metadata names of the clouds.
fn never_reachable(host: &str) -> bool {
    if host.starts_with('[') {
        return true;
    }
    if numeric_form(host) {
        return canonical_ipv4(host).is_none_or(never_ipv4);
    }
    NEVER_NAMES.contains(&host) || host.ends_with(".localhost")
}

/// One entry of the allow-list of hosts the installation lets the Git export talk to
/// (`TARANTULA_GIT_EXPORT_ALLOWED_HOSTS`, set by whoever runs the SERVER, never by an organization):
/// a host name, `*.suffix` (any host under the suffix, not the suffix itself) or an IPv4 address in
/// its canonical dotted form (it only matches that exact literal). What the export never reaches
/// (`never_reachable`) cannot be listed: the configuration is refused instead of silently ignored.
pub fn valid_allowed_host(entry: &str) -> bool {
    let name = entry.strip_prefix("*.").unwrap_or(entry);
    if !host_ok(name) || name.starts_with('[') {
        return false;
    }
    if numeric_form(name) {
        return name == entry && canonical_ipv4(name).is_some_and(|ip| !never_ipv4(ip));
    }
    !never_reachable(name)
}

pub(crate) fn listed(host: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|entry| match entry.strip_prefix("*.") {
        Some(suffix) => host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}")),
        None => host.eq_ignore_ascii_case(entry),
    })
}

/// Whether the installation lets the export reach `remote`; `Err` is the stable code.
///
/// Closed by default (A3): without `TARANTULA_GIT_EXPORT_ALLOWED_HOSTS` nothing is reachable
/// (`host_allowlist_required`). With it, a host must be listed, and `never_reachable` hosts are
/// refused even when listed. An IPv4 literal passes only when the list names that exact literal
/// (an internal Git server by address), never through a wildcard. `relaxed` is the explicit test
/// mode of the exporter (`ExporterOptions::allow_any_host`): no list means any host and nothing
/// is `never_reachable`, so the tests can talk to a server on loopback; `serve` never sets it.
/// A `file://` URL has no host and exists only in tests.
///
/// Limit: the check is on the NAME. A listed name that resolves to a private address (DNS
/// rebinding, or an internal record) is reached; the list is only as trustworthy as the DNS of
/// the machine, which is why the list is the operator's and not an organization's.
pub fn host_check(
    remote: &Remote,
    allowed: Option<&[String]>,
    relaxed: bool,
) -> Result<(), &'static str> {
    if remote.scheme == Scheme::File {
        return Ok(());
    }
    let host = remote.host.as_str();
    if relaxed {
        return match allowed {
            None => Ok(()),
            Some(list) if listed(host.trim_matches(['[', ']']), list) => Ok(()),
            Some(_) => Err("host_not_allowed"),
        };
    }
    let Some(list) = allowed else {
        return Err("host_allowlist_required");
    };
    if never_reachable(host) {
        return Err("host_not_allowed");
    }
    let permitted = if numeric_form(host) {
        list.iter().any(|entry| entry == host)
    } else {
        listed(host, list)
    };
    if permitted {
        Ok(())
    } else {
        Err("host_not_allowed")
    }
}

/// A branch name the Git export will push to: letters, digits, `.`, `_`, `-` and `/` between
/// components; it never starts with `-`, `.` or a digit-less separator, never has `..`, `//`, a
/// component that starts with `.` or ends with `.lock`, and is not `HEAD`.
pub fn valid_branch(branch: &str) -> bool {
    let bytes = branch.as_bytes();
    !branch.is_empty()
        && branch.len() <= 100
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.ends_with(['/', '.'])
        && branch != "HEAD"
        && branch
            .split('/')
            .all(|part| !part.starts_with('.') && !part.ends_with(".lock"))
}

const RESERVED: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// One path segment the exporter writes: 1 to 64 of `A-Za-z0-9._-`, not starting with `.`, not a
/// device name of Windows (with or without an extension). Ids of the database always pass; the
/// base directory of a destination is the only free text and goes through the same test.
pub fn safe_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    !segment.is_empty()
        && segment.len() <= 64
        && bytes[0] != b'.'
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && !segment.ends_with('.')
        && !RESERVED.contains(
            &segment
                .split('.')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str(),
        )
}

/// The base directory of a destination: empty (the root) or up to four safe segments.
pub fn valid_base_dir(base: &str) -> bool {
    base.is_empty() || (base.split('/').count() <= 4 && base.split('/').all(safe_segment))
}

/// The one file of an asset: `<base>/<organization>/<site or "no-site">/<asset>/configuration.txt`.
/// Deterministic, and made only of identifiers the database generated (never of an asset name,
/// which is free text and could hold `../`): each segment is checked again here.
pub fn export_path(
    base_dir: &str,
    organization_id: &str,
    site_id: Option<&str>,
    asset_id: &str,
) -> Option<String> {
    let site = site_id.unwrap_or("no-site");
    if !valid_base_dir(base_dir)
        || ![organization_id, site, asset_id]
            .iter()
            .all(|part| safe_segment(part))
    {
        return None;
    }
    let tail = format!("{organization_id}/{site}/{asset_id}/configuration.txt");
    Some(if base_dir.is_empty() {
        tail
    } else {
        format!("{base_dir}/{tail}")
    })
}

pub fn valid_author_name(name: &str) -> bool {
    let count = name.chars().count();
    (1..=100).contains(&count)
        && name == name.trim()
        && !name
            .chars()
            .any(|ch| ch.is_control() || ch == '<' || ch == '>')
}

pub fn valid_author_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    email.len() <= 120
        && !local.is_empty()
        && !domain.is_empty()
        && local.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-')
        })
        && domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && !domain.contains('@')
}

// ---------------------------------------------------------------------------------------------
// SSH host key (pinned by an administrator)
// ---------------------------------------------------------------------------------------------

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8], padded: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for group in input.chunks(3) {
        let value = group.iter().enumerate().fold(0_u32, |acc, (index, byte)| {
            acc | (u32::from(*byte) << (16 - 8 * index))
        });
        for index in 0..4 {
            if index <= group.len() {
                out.push(char::from(
                    BASE64[((value >> (18 - 6 * index)) & 63) as usize],
                ));
            } else if padded {
                out.push('=');
            }
        }
    }
    out
}

/// Strict, canonical base64 (padding required, padding bits zero).
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(4) {
        return None;
    }
    let value = |byte: u8| BASE64.iter().position(|candidate| *candidate == byte);
    let groups = text.len() / 4;
    let mut out = Vec::with_capacity(groups * 3);
    for (index, group) in text.as_bytes().chunks_exact(4).enumerate() {
        let padding = group.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 || (padding > 0 && index + 1 != groups) {
            return None;
        }
        let mut acc = 0_u32;
        for symbol in &group[..4 - padding] {
            acc = (acc << 6) | u32::try_from(value(*symbol)?).ok()?;
        }
        acc <<= 6 * padding as u32;
        let bytes = acc.to_be_bytes();
        if (padding == 1 && bytes[3] != 0) || (padding == 2 && (bytes[2] != 0 || bytes[3] != 0)) {
            return None;
        }
        out.extend_from_slice(&bytes[1..4 - padding]);
    }
    Some(out)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostKey {
    pub kind: String,
    pub blob_base64: String,
    /// `SHA256:` + 43 base64 characters, the shape of `ssh-keygen -lf`.
    pub fingerprint: String,
}

impl HostKey {
    /// The two parts of a `known_hosts` entry after the host name.
    pub fn line(&self) -> String {
        format!("{} {}", self.kind, self.blob_base64)
    }
}

const HOST_KEY_KINDS: [&str; 5] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
];

/// `ssh-ed25519 AAAA...` (a trailing comment is dropped). The base64 blob must decode and name the
/// same algorithm as the first field, so the line pasted is a real public key and not free text.
pub fn parse_host_key(line: &str) -> Result<HostKey, &'static str> {
    if line.len() > 1000 || !line.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err("invalid_host_key");
    }
    let mut fields = line.split_whitespace();
    let (Some(kind), Some(blob)) = (fields.next(), fields.next()) else {
        return Err("invalid_host_key");
    };
    if !HOST_KEY_KINDS.contains(&kind) {
        return Err("host_key_algorithm_not_allowed");
    }
    let decoded = base64_decode(blob).ok_or("invalid_host_key")?;
    // The blob starts with a length-prefixed algorithm name.
    let length = decoded
        .get(..4)
        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize)
        .ok_or("invalid_host_key")?;
    if decoded.get(4..4 + length) != Some(kind.as_bytes()) || decoded.len() <= 4 + length {
        return Err("invalid_host_key");
    }
    Ok(HostKey {
        kind: kind.to_owned(),
        blob_base64: blob.to_owned(),
        fingerprint: format!(
            "SHA256:{}",
            base64_encode(digest(&SHA256, &decoded).as_ref(), false)
        ),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn urls_are_an_allow_list_and_hostile_ones_are_refused() {
        for good in [
            "https://git.example.net/team/configs.git",
            "https://git.example.net:8443/team/configs",
            "ssh://git@git.example.net/team/configs.git",
            "ssh://backup_user@git.example.net:2222/team/configs.git",
            "ssh://git@[2001:db8::1]:22/team/configs.git",
        ] {
            assert!(parse_remote(good, false).is_ok(), "{good}");
        }
        for (bad, why) in [
            ("http://git.example.net/x.git", "scheme_not_allowed"),
            ("git://git.example.net/x.git", "scheme_not_allowed"),
            ("git@git.example.net:team/x.git", "scheme_not_allowed"),
            ("ext::sh -c touch% /tmp/pwn", "invalid_url"),
            ("ext::sh,-c,touch%s,/tmp/pwn", "scheme_not_allowed"),
            ("fd::17/x", "scheme_not_allowed"),
            ("file:///srv/repo.git", "scheme_not_allowed"),
            ("--upload-pack=touch /tmp/pwn", "invalid_url"),
            ("--upload-pack=touch", "scheme_not_allowed"),
            ("-c", "scheme_not_allowed"),
            (
                "https://user:pw@git.example.net/x.git",
                "credentials_in_url",
            ),
            ("https://user@git.example.net/x.git", "credentials_in_url"),
            ("ssh://git.example.net/x.git", "ssh_user_required"),
            ("ssh://git@-oProxyCommand=touch/x.git", "invalid_url"),
            (
                "ssh://-oProxyCommand=x@git.example.net/x.git",
                "invalid_url",
            ),
            // The same attacks with only the characters the lists allow: the leading dash is what refuses.
            ("ssh://git@-oProxyCommand/x.git", "invalid_url"),
            ("ssh://-oProxyCommand@git.example.net/x.git", "invalid_url"),
            ("https://-host.example.net/x.git", "invalid_url"),
            (
                "ssh://git@git.example.net/x.git?upload-pack=evil",
                "invalid_url",
            ),
            ("ssh://git@git.example.net/x.git#frag", "invalid_url"),
            ("https://git.example.net/x/../../etc", "invalid_url"),
            (
                "https://git.example.net/x --upload-pack=evil",
                "invalid_url",
            ),
            ("https://git.example.net/x;touch", "invalid_url"),
            ("https://git.example.net:99999/x", "invalid_url"),
            ("https://git.example.net:0/x", "invalid_url"),
            ("https://.example.net/x", "invalid_url"),
            ("https://git..example.net/x", "invalid_url"),
            ("https:///x", "invalid_url"),
            ("https://git.example.net", "invalid_url"),
            ("", "invalid_url"),
        ] {
            assert_eq!(parse_remote(bad, false).map(|_| ()), Err(why), "{bad}");
        }
        let long = format!("https://git.example.net/{}", "a".repeat(300));
        assert_eq!(parse_remote(&long, false).map(|_| ()), Err("invalid_url"));
        // Control characters and non-ASCII never pass.
        for bad in [
            "https://git.example.net/x\n",
            "https://git.example.net/\u{e9}",
            "https://git.example.net/x\u{0}",
        ] {
            assert!(parse_remote(bad, false).is_err(), "{bad:?}");
        }
        assert!(parse_remote("file:///tmp/remote.git", true).is_ok());
        assert!(parse_remote("file:///C:/Users/x/remote.git", true).is_ok());
        assert!(parse_remote("file://../x", true).is_err());
        assert!(parse_remote("file:///a/../b", true).is_err());
    }

    #[test]
    fn the_installation_can_limit_the_hosts_and_a_suffix_entry_is_not_the_suffix_itself() {
        let remote = |url: &str| parse_remote(url, true).unwrap();
        let list = |items: &[&str]| -> Vec<String> {
            items.iter().map(|item| (*item).to_owned()).collect()
        };
        let allowed = list(&["git.example.net", "*.corp.example.net"]);
        let strict = |url: &str, list: Option<&[String]>| host_check(&remote(url), list, false);
        // The test mode keeps the old meaning: no list, any host.
        assert!(host_check(&remote("https://git.example.net/x.git"), None, true).is_ok());
        assert!(strict("https://GIT.example.net/x.git", Some(&allowed)).is_ok());
        assert!(strict("ssh://git@a.corp.example.net/x.git", Some(&allowed)).is_ok());
        assert!(strict("ssh://git@a.b.corp.example.net/x.git", Some(&allowed)).is_ok());
        for refused in [
            "https://corp.example.net/x.git",
            "https://evilcorp.example.net/x.git",
            "https://git.example.net.evil.io/x.git",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/x.git",
            "ssh://git@[::1]/x.git",
            "https://localhost/x.git",
        ] {
            assert_eq!(
                strict(refused, Some(&allowed)),
                Err("host_not_allowed"),
                "{refused}"
            );
            assert_eq!(
                host_check(&remote(refused), Some(&allowed), true),
                Err("host_not_allowed"),
                "{refused}"
            );
        }
        assert_eq!(
            strict("https://git.example.net/x.git", Some(&[])),
            Err("host_not_allowed"),
            "an empty list allows nothing"
        );
        assert!(strict("file:///tmp/r.git", Some(&[])).is_ok());
        for good in [
            "git.example.net",
            "*.example.net",
            "a-b.example.net",
            "10.1.2.3",
        ] {
            assert!(valid_allowed_host(good), "{good}");
        }
        for bad in [
            "",
            "*",
            "*.",
            "*example.net",
            "[::1]",
            "-x.example.net",
            "a b",
            "a/b",
            "http://x.net",
            "x..net",
            // What the export never reaches cannot be listed, and neither can a wildcard or a
            // non-canonical form of an address.
            "localhost",
            "*.localhost",
            "app.localhost",
            "127.0.0.1",
            "169.254.169.254",
            "metadata.google.internal",
            "0.0.0.0",
            "*.10.1.2.3",
            "127.1",
            "2130706433",
            "0x7f.1",
            "010.1.2.3",
        ] {
            assert!(!valid_allowed_host(bad), "{bad:?}");
        }
    }

    #[test]
    fn closed_by_default_and_an_address_or_this_machine_is_never_reached_even_when_listed() {
        let remote = |url: &str| parse_remote(url, false).unwrap();
        let list = |items: &[&str]| -> Vec<String> {
            items.iter().map(|item| (*item).to_owned()).collect()
        };
        // No list: nothing is reachable, not even a sensible host (A3: closed by default).
        assert_eq!(
            host_check(&remote("https://git.example.net/x.git"), None, false),
            Err("host_allowlist_required")
        );
        // Every spelling of this machine and of the metadata services, with the host LISTED too.
        let everything = list(&[
            "localhost",
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0x7f.1",
            "017700000001",
            "0.0.0.0",
            "169.254.169.254",
            "metadata.google.internal",
            "100.100.100.200",
            "[::1]",
            "*.localhost",
            "app.localhost",
        ]);
        for url in [
            "https://localhost/x.git",
            "https://app.localhost/x.git",
            "https://127.0.0.1/x.git",
            "https://127.1/x.git",
            "https://2130706433/x.git",
            "https://0x7f.1/x.git",
            "https://017700000001/x.git",
            "https://0.0.0.0/x.git",
            "https://169.254.169.254/x.git",
            "https://metadata.google.internal/x.git",
            "https://100.100.100.200/x.git",
            "ssh://git@[::1]/x.git",
            "ssh://git@[fe80::1]/x.git",
        ] {
            assert_eq!(
                host_check(&remote(url), Some(&everything), false),
                Err("host_not_allowed"),
                "{url}"
            );
        }
        // An internal Git server by address: only the exact literal that is listed.
        let internal = list(&["10.1.2.3", "*.example.net"]);
        assert!(host_check(&remote("https://10.1.2.3/x.git"), Some(&internal), false).is_ok());
        for url in [
            "https://10.1.2.4/x.git",
            "https://010.1.2.3/x.git",
            "https://167838211/x.git",
            "https://a.10.1.2.3/x.git",
        ] {
            assert_eq!(
                host_check(&remote(url), Some(&internal), false),
                Err("host_not_allowed"),
                "{url}"
            );
        }
        // A wildcard that happens to be a suffix of the address (it cannot be configured, but the
        // check does not rely on that) never matches an address.
        assert_eq!(
            host_check(
                &remote("https://10.1.2.3/x.git"),
                Some(&list(&["*.1.2.3"])),
                false
            ),
            Err("host_not_allowed")
        );
        // The explicit test mode lets a test talk to a server on loopback.
        assert!(host_check(&remote("https://127.0.0.1:1/x.git"), None, true).is_ok());
    }

    #[test]
    fn known_hosts_names_follow_the_port() {
        let default = parse_remote("ssh://git@Git.Example.net/x.git", false).unwrap();
        assert_eq!(default.known_hosts_name(), "git.example.net");
        let other = parse_remote("ssh://git@git.example.net:2222/x.git", false).unwrap();
        assert_eq!(other.known_hosts_name(), "[git.example.net]:2222");
        let v6 = parse_remote("ssh://git@[2001:db8::1]:2200/x.git", false).unwrap();
        assert_eq!(v6.known_hosts_name(), "[2001:db8::1]:2200");
    }

    #[test]
    fn branches_are_an_allow_list_that_never_looks_like_an_option() {
        for good in [
            "main",
            "backup/configs",
            "release-1.2",
            "a",
            "tarantula/export_1",
        ] {
            assert!(valid_branch(good), "{good}");
        }
        for bad in [
            "",
            "-main",
            "--upload-pack=x",
            "-c",
            ".hidden",
            "a..b",
            "a//b",
            "a/",
            "a.",
            "a.lock",
            "a/.b",
            "a/b.lock",
            "HEAD",
            "a b",
            "a~1",
            "a^",
            "a:b",
            "a?b",
            "a*b",
            "a[b",
            "a\\b",
            "a@{b}",
            "a\nb",
            "\u{e9}",
            &"x".repeat(101),
        ] {
            assert!(!valid_branch(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_path_is_made_of_ids_and_a_hostile_name_cannot_enter_it() {
        let path = export_path("configs", "org-1", Some("site-1"), "asset-1").unwrap();
        assert_eq!(path, "configs/org-1/site-1/asset-1/configuration.txt");
        assert_eq!(
            export_path("", "org-1", None, "asset-1").unwrap(),
            "org-1/no-site/asset-1/configuration.txt"
        );
        for hostile in [
            "..",
            "../..",
            "a/b",
            "a\\b",
            ".git",
            ".hidden",
            "",
            "a b",
            "a\0b",
            "con",
            "NUL.txt",
            "aux",
            "x.",
            &"a".repeat(65),
        ] {
            assert!(
                export_path("", "org-1", Some("s"), hostile).is_none(),
                "asset {hostile:?}"
            );
            assert!(
                export_path("", hostile, Some("s"), "a").is_none(),
                "organization {hostile:?}"
            );
            assert!(
                export_path("", "org-1", Some(hostile), "a").is_none(),
                "site {hostile:?}"
            );
            // "a/b" is a valid base directory (two segments); the others are not.
            assert!(
                !valid_base_dir(hostile) || hostile.is_empty() || hostile == "a/b",
                "base {hostile:?}"
            );
        }
        assert!(export_path("a/b/c/d/e", "o", None, "a").is_none());
        assert!(export_path("../x", "o", None, "a").is_none());
        assert!(export_path("/abs", "o", None, "a").is_none());
        assert!(valid_base_dir("") && valid_base_dir("net/backups"));
    }

    #[test]
    fn the_author_cannot_smuggle_a_header_or_a_line_break() {
        assert!(valid_author_name("Tarantula Backup") && valid_author_name("José"));
        for bad in [
            "",
            " x",
            "x ",
            "a<b",
            "a>b",
            "a\nb",
            "a\u{0}b",
            &"x".repeat(101),
        ] {
            assert!(!valid_author_name(bad), "{bad:?}");
        }
        assert!(valid_author_email("backup@example.net"));
        for bad in [
            "",
            "a",
            "a@",
            "@b",
            "a b@c",
            "a@b@c",
            "a@b\nc",
            "a<@b",
            &format!("{}@x.io", "a".repeat(120)),
        ] {
            assert!(!valid_author_email(bad), "{bad:?}");
        }
    }

    #[test]
    fn base64_round_trips_and_matches_the_known_vectors() {
        for (input, padded, plain) in [
            (&b""[..], "", ""),
            (b"f", "Zg==", "Zg"),
            (b"fo", "Zm8=", "Zm8"),
            (b"foo", "Zm9v", "Zm9v"),
            (b"foob", "Zm9vYg==", "Zm9vYg"),
        ] {
            assert_eq!(base64_encode(input, true), padded);
            assert_eq!(base64_encode(input, false), plain);
            if !input.is_empty() {
                assert_eq!(base64_decode(padded).as_deref(), Some(input));
            }
        }
        assert!(
            base64_decode("Zg=").is_none()
                && base64_decode("Zh==").is_none()
                && base64_decode("Zg==Zg==").is_none()
        );
    }

    /// An Ed25519 public key made up on the spot: the blob is `string "ssh-ed25519" || string key`.
    pub fn sample_host_key(seed: u8) -> String {
        let mut blob = Vec::new();
        blob.extend_from_slice(&11_u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32_u32.to_be_bytes());
        blob.extend_from_slice(&[seed; 32]);
        format!("ssh-ed25519 {}", base64_encode(&blob, true))
    }

    #[test]
    fn a_host_key_must_be_a_real_public_key_of_the_declared_algorithm() {
        let line = sample_host_key(7);
        let key = parse_host_key(&format!("{line} backup-host")).unwrap();
        assert_eq!(key.kind, "ssh-ed25519");
        assert_eq!(key.line(), line);
        assert!(key.fingerprint.starts_with("SHA256:") && key.fingerprint.len() == 7 + 43);
        assert_ne!(
            key.fingerprint,
            parse_host_key(&sample_host_key(8)).unwrap().fingerprint
        );
        let blob = line.split(' ').nth(1).unwrap();
        for bad in [
            "".to_owned(),
            "ssh-ed25519".to_owned(),
            format!("ssh-dss {blob}"),
            format!("ecdsa-sha2-nistp256 {blob}"), // the blob names another algorithm
            "ssh-ed25519 AAAA".to_owned(),
            format!("ssh-ed25519 {}!", blob),
            format!("ssh-ed25519 {blob}\n{blob}"),
            format!("ssh-ed25519 {}", "A".repeat(2000)),
        ] {
            assert!(parse_host_key(&bad).is_err(), "{bad:?}");
        }
    }
}
