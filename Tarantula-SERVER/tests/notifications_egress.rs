//! 04-T9: what an outbound notification may reach (DEC-129 P-43). Hostile spellings of an address, every special
//! range, the list of the installation (closed when empty), the resolution done ONCE with every answer checked.
//! No database and no socket: the proofs through a real socket are in `notifications.rs`.

mod notifications_support;

use std::net::{IpAddr, Ipv4Addr};

use notifications_support::Scripted;
use tarantula_server::egress::{
    Class, Entry, Refused, check_ip, classify, match_url, resolve_checked, valid_entry_host,
};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn list(host: &str, allow_private: bool) -> Vec<Entry> {
    vec![Entry {
        host: host.to_owned(),
        port: 443,
        allow_private,
    }]
}

#[test]
fn the_ranges_that_are_never_reachable_are_never_reachable() {
    for text in [
        // metadata of the clouds, in every spelling a name can resolve to
        "169.254.169.254",
        "100.100.100.200",
        "192.0.0.192",
        "fd00:ec2::254",
        // the whole link-local range (v4 and v6: some clouds answer metadata on neighbours of the well-known address)
        // and the virtual public address of Azure
        "169.254.0.1",
        "169.254.1.1",
        "169.254.170.2",
        "169.254.255.254",
        "fe80::1",
        "fe80::a9fe:a9fe",
        "febf::1",
        "168.63.129.16",
        // this network, broadcast, multicast, reserved
        "0.0.0.0",
        "0.1.2.3",
        "255.255.255.255",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        // benchmarking
        "198.18.0.1",
        "198.19.255.255",
        // IPv6: unspecified, mapped, compatible, NAT64, 6to4, site-local, multicast, Teredo, outside 2000::/3
        "::",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:8.8.8.8",
        "::8.8.8.8",
        "64:ff9b::7f00:1",
        "64:ff9b::808:808",
        "2002:7f00:1::",
        "2002:808:808::",
        "fec0::1",
        "ff02::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "4000::1",
    ] {
        assert_eq!(classify(ip(text)), Class::Never, "{text}");
        // not even an entry that frees the private ranges reaches them
        assert_eq!(check_ip(ip(text), true), Err(Refused::Blocked), "{text}");
        assert_eq!(check_ip(ip(text), false), Err(Refused::Blocked), "{text}");
    }
}

#[test]
fn private_ranges_need_the_entry_to_free_them_and_public_ones_do_not() {
    for text in [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "100.64.0.1",
        "::1",
        "fc00::1",
        "fd12:3456::1",
    ] {
        assert_eq!(classify(ip(text)), Class::Private, "{text}");
        assert_eq!(check_ip(ip(text), false), Err(Refused::Blocked), "{text}");
        assert_eq!(
            check_ip(ip(text), true),
            Ok(()),
            "{text} is allowed by the entry that says so"
        );
    }
    // The control: public addresses pass with and without the flag (the neighbours of the private ranges too).
    for text in [
        "8.8.8.8",
        "93.184.216.34",
        "172.32.0.1",
        "172.15.255.255",
        "100.128.0.1",
        "100.63.255.255",
        "198.20.0.1",
        // the neighbours of the link-local range and of Azure's address are ordinary public addresses
        "169.253.255.255",
        "169.255.0.1",
        "168.63.129.15",
        "168.63.129.17",
        "168.63.128.16",
        "2606:4700::1",
        "2a00:1450::1",
    ] {
        assert_eq!(classify(ip(text)), Class::Public, "{text}");
        assert_eq!(check_ip(ip(text), false), Ok(()), "{text}");
    }
}

#[test]
fn hostile_urls_are_refused_and_the_listed_one_passes() {
    let allowed = list("hooks.example.org", false);
    // The control: the listed host, over https, on the listed port.
    let good = match_url("https://hooks.example.org/path/to/hook", &allowed).expect("listed");
    assert_eq!(
        (good.host.as_str(), good.port, good.path.as_str()),
        ("hooks.example.org", 443, "/path/to/hook")
    );
    assert!(!good.allow_private && good.literal.is_none());
    // `https://host` with no path is the form of a Slack channel: the path is `/`.
    assert_eq!(
        match_url("https://hooks.example.org", &allowed)
            .unwrap()
            .path,
        "/"
    );

    for (url, expected) in [
        ("http://hooks.example.org/x", Refused::InvalidUrl),
        ("ftp://hooks.example.org/x", Refused::InvalidUrl),
        ("https://user:pass@hooks.example.org/x", Refused::InvalidUrl),
        (
            "https://hooks.example.org@evil.example/x",
            Refused::InvalidUrl,
        ),
        ("https://hooks.example.org/x?token=1", Refused::InvalidUrl),
        ("https://hooks.example.org/x#frag", Refused::InvalidUrl),
        ("https://hooks.example.org:8443/x", Refused::NotAllowed),
        ("https://other.example.org/x", Refused::NotAllowed),
        (
            "https://hooks.example.org.evil.example/x",
            Refused::NotAllowed,
        ),
        ("https://evilhooks.example.org/x", Refused::NotAllowed),
        // numeric spellings of an address: never "a name that happens to be listed"
        ("https://2130706433/x", Refused::Blocked),
        ("https://0x7f000001/x", Refused::Blocked),
        ("https://0x7f.1/x", Refused::Blocked),
        ("https://017700000001/x", Refused::Blocked),
        ("https://127.1/x", Refused::Blocked),
        ("https://127.0.0.1/x", Refused::NotAllowed),
        (
            "https://169.254.169.254/latest/meta-data",
            Refused::NotAllowed,
        ),
        ("https://[::1]/x", Refused::Blocked),
        ("https://[::ffff:127.0.0.1]/x", Refused::Blocked),
        ("https://[::ffff:169.254.169.254]/x", Refused::Blocked),
        ("https://[64:ff9b::7f00:1]/x", Refused::Blocked),
        ("https://[2002:7f00:1::]/x", Refused::Blocked),
        ("https://[fec0::1]/x", Refused::Blocked),
        ("https://localhost/x", Refused::Blocked),
        ("https://app.localhost/x", Refused::Blocked),
        ("https://metadata.google.internal/x", Refused::Blocked),
        ("https://metadata.example.org/x", Refused::Blocked),
    ] {
        assert_eq!(match_url(url, &allowed).unwrap_err(), expected, "{url}");
    }
    // Closed by default: the same good URL with the list empty reaches nothing.
    assert_eq!(
        match_url("https://hooks.example.org/x", &[]).unwrap_err(),
        Refused::NotAllowed
    );
}

#[test]
fn a_listed_name_is_not_an_address_and_a_wildcard_is_not_its_own_suffix() {
    let wildcard = list("*.example.org", false);
    assert!(match_url("https://a.example.org/x", &wildcard).is_ok());
    assert!(match_url("https://a.b.example.org/x", &wildcard).is_ok());
    assert_eq!(
        match_url("https://example.org/x", &wildcard).unwrap_err(),
        Refused::NotAllowed
    );
    assert_eq!(
        match_url("https://example.org.evil/x", &wildcard).unwrap_err(),
        Refused::NotAllowed
    );

    // An IPv4 literal passes only when the list names exactly that literal, and never through a wildcard.
    let literal = list("203.0.113.7", false);
    let matched = match_url("https://203.0.113.7/x", &literal).expect("the exact literal");
    assert_eq!(matched.literal, Some(Ipv4Addr::new(203, 0, 113, 7)));
    assert_eq!(
        match_url("https://203.0.113.8/x", &literal).unwrap_err(),
        Refused::NotAllowed
    );
    assert_eq!(
        match_url("https://203.0.113.7/x", &wildcard).unwrap_err(),
        Refused::NotAllowed
    );
    assert_eq!(
        match_url("https://0xcb007107/x", &literal).unwrap_err(),
        Refused::Blocked
    );
}

#[test]
fn the_entries_an_administrator_may_write_exclude_this_machine_and_the_metadata_names() {
    for good in [
        "hooks.example.org",
        "*.example.org",
        "10.0.0.5",
        "203.0.113.7",
    ] {
        assert!(valid_entry_host(good), "{good}");
    }
    for bad in [
        "",
        "localhost",
        "*.localhost",
        "app.localhost",
        "metadata",
        "metadata.google.internal",
        "metadata.example.org",
        "127.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "[::1]",
        "*.127.0.0.1",
        "2130706433",
        "0x7f.1",
        "-a.example.org",
        "a..example.org",
        "http://x.example.org",
        "a.example.org/x",
        "A B",
    ] {
        assert!(!valid_entry_host(bad), "{bad}");
    }
}

#[tokio::test]
async fn the_name_is_resolved_once_and_every_answer_must_pass() {
    // One blocked address among public ones refuses the host (a name cannot smuggle in a private record).
    let resolver = Scripted::new();
    resolver.set("mixed.test", &["93.184.216.34", "10.0.0.8"]);
    assert_eq!(
        resolve_checked(resolver.as_ref(), "mixed.test", 443, None, false)
            .await
            .unwrap_err(),
        Refused::Blocked
    );
    // The control: the same name with public answers only resolves, to those exact addresses, once.
    resolver.set("clean.test", &["93.184.216.34", "2606:4700::1"]);
    let addresses = resolve_checked(resolver.as_ref(), "clean.test", 8443, None, false)
        .await
        .unwrap();
    assert_eq!(
        addresses
            .iter()
            .map(|address| (address.ip(), address.port()))
            .collect::<Vec<_>>(),
        vec![(ip("93.184.216.34"), 8443), (ip("2606:4700::1"), 8443)]
    );
    // `allow_private` frees a private answer, never a metadata one in the same answer.
    resolver.set("internal.test", &["10.1.2.3"]);
    assert!(
        resolve_checked(resolver.as_ref(), "internal.test", 443, None, true)
            .await
            .is_ok()
    );
    assert_eq!(
        resolve_checked(resolver.as_ref(), "internal.test", 443, None, false)
            .await
            .unwrap_err(),
        Refused::Blocked
    );
    resolver.set("cloud.test", &["10.1.2.3", "169.254.169.254"]);
    assert_eq!(
        resolve_checked(resolver.as_ref(), "cloud.test", 443, None, true)
            .await
            .unwrap_err(),
        Refused::Blocked
    );
    // No answer, or an error: nothing to connect to. A literal asks no DNS at all.
    resolver.set("empty.test", &[]);
    assert_eq!(
        resolve_checked(resolver.as_ref(), "empty.test", 443, None, true)
            .await
            .unwrap_err(),
        Refused::Unresolved
    );
    assert_eq!(
        resolve_checked(resolver.as_ref(), "unknown.test", 443, None, true)
            .await
            .unwrap_err(),
        Refused::Unresolved
    );
    let before = resolver.calls();
    let literal = resolve_checked(
        resolver.as_ref(),
        "203.0.113.7",
        443,
        Some(Ipv4Addr::new(203, 0, 113, 7)),
        false,
    )
    .await
    .unwrap();
    assert_eq!(literal.len(), 1);
    assert_eq!(resolver.calls(), before, "a literal is not resolved");
}

#[test]
fn the_relay_comes_from_the_environment_with_tls_required_and_a_password_that_never_prints() {
    use std::collections::HashMap;
    use tarantula_server::notifications::relay_from_environment;
    let read = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        relay_from_environment(move |name| map.get(name).cloned())
    };
    assert!(read(&[]).unwrap().is_none(), "no host: no relay");
    let relay = read(&[
        ("TARANTULA_SMTP_HOST", "Mail.Example.org"),
        ("TARANTULA_SMTP_FROM", "Tarantula <tarantula@example.org>"),
        ("TARANTULA_SMTP_USERNAME", "relay"),
        ("TARANTULA_SMTP_PASSWORD", "s3cret-pass"),
    ])
    .unwrap()
    .expect("a relay");
    assert_eq!(
        (
            relay.host.as_str(),
            relay.port,
            relay.implicit_tls,
            relay.allow_private
        ),
        ("mail.example.org", 587, false, false)
    );
    assert!(
        !format!("{relay:?}").contains("s3cret-pass"),
        "Debug never prints the password"
    );
    let implicit = read(&[
        ("TARANTULA_SMTP_HOST", "mail.example.org"),
        ("TARANTULA_SMTP_FROM", "a@example.org"),
        ("TARANTULA_SMTP_TLS", "implicit"),
    ])
    .unwrap()
    .unwrap();
    assert_eq!((implicit.port, implicit.implicit_tls), (465, true));
    for bad in [
        vec![
            ("TARANTULA_SMTP_HOST", "localhost"),
            ("TARANTULA_SMTP_FROM", "a@example.org"),
        ],
        vec![
            ("TARANTULA_SMTP_HOST", "127.0.0.1"),
            ("TARANTULA_SMTP_FROM", "a@example.org"),
        ],
        vec![
            ("TARANTULA_SMTP_HOST", "metadata.google.internal"),
            ("TARANTULA_SMTP_FROM", "a@example.org"),
        ],
        vec![
            ("TARANTULA_SMTP_HOST", "*.example.org"),
            ("TARANTULA_SMTP_FROM", "a@example.org"),
        ],
        vec![("TARANTULA_SMTP_HOST", "mail.example.org")],
        vec![
            ("TARANTULA_SMTP_HOST", "mail.example.org"),
            ("TARANTULA_SMTP_FROM", "not an address"),
        ],
        vec![
            ("TARANTULA_SMTP_HOST", "mail.example.org"),
            ("TARANTULA_SMTP_FROM", "a@example.org"),
            ("TARANTULA_SMTP_TLS", "none"),
        ],
        vec![
            ("TARANTULA_SMTP_HOST", "mail.example.org"),
            ("TARANTULA_SMTP_FROM", "a@example.org"),
            ("TARANTULA_SMTP_TLS", "plain"),
        ],
        vec![
            ("TARANTULA_SMTP_HOST", "mail.example.org"),
            ("TARANTULA_SMTP_FROM", "a@example.org"),
            ("TARANTULA_SMTP_PORT", "0"),
        ],
        vec![
            ("TARANTULA_SMTP_HOST", "mail.example.org"),
            ("TARANTULA_SMTP_FROM", "a@example.org"),
            ("TARANTULA_SMTP_USERNAME", "only-a-user"),
        ],
        vec![
            ("TARANTULA_SMTP_HOST", "mail.example.org"),
            ("TARANTULA_SMTP_FROM", "a@example.org"),
            ("TARANTULA_SMTP_ALLOW_PRIVATE", "yes"),
        ],
    ] {
        assert!(read(&bad).is_err(), "{bad:?}");
    }
}
