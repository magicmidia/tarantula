//! Last look at a sanitized configuration before it leaves for a repository (03-T17, P-31).
//!
//! The text is already the SANITIZED representation: the model's redactions replaced the secrets the
//! model knows (`<redacted>`). This scan looks for what a model may have missed and refuses the
//! whole version when it finds something that looks like a secret that was NOT redacted. It is a
//! BEST-EFFORT heuristic over a vocabulary of keywords, a defence in depth and not a guarantee
//! (AGENTS.md: a sanitization is never presented as able to detect an unknown secret): a secret
//! without a known keyword in front of it passes, and a line that merely looks like one is refused
//! (visible: `refused`, with the code). A refusal never blocks the other versions or the central
//! backup.
//!
//! Shapes it knows (each one is a test): a private key block; `user:password@` in a URL;
//! `keyword [type] value` (Cisco, Huawei, Aruba, FortiOS, Junos); `keyword=value` (RouterOS);
//! `tacacs`/`radius`/`isakmp` `key value`; SNMPv3 `auth <algorithm> value priv <algorithm> [bits]
//! value`. An occurrence counts as redacted when a redaction marker follows it in the same line
//! before the next keyword: the catalog prints qualifiers between the two (`password
//! irreversible-cipher <redacted>`, `snmp-agent community read cipher <redacted>`, `password manager
//! user-name "x" plaintext <redacted>`).
//!
//! The answer is a fixed code, never the text that matched: a refusal that quoted the secret would
//! put it in the status, the audit trail or a log.

/// Words that introduce a secret in the configuration of network equipment. Compared as a whole
/// token, lower case, so `password-encryption` or `secret-exchange` are not matches.
const KEYWORDS: [&str; 19] = [
    "password",
    "passwd",
    "passphrase",
    "psksecret",
    "secret",
    "psk",
    "pre-shared-key",
    "shared-key",
    "key-string",
    "token",
    "api-key",
    "apikey",
    "encrypted-password",
    "authentication-key",
    "authentication-password",
    "privacy-password",
    "private-key",
    "community",
    "key",
];

/// Algorithms that SNMPv3 puts between `auth`/`priv` and the pass phrase.
const AUTH_ALGORITHMS: [&str; 8] = [
    "md5", "sha", "sha1", "sha-1", "sha224", "sha256", "sha384", "sha512",
];
const PRIV_ALGORITHMS: [&str; 7] = [
    "des", "3des", "aes", "aes128", "aes192", "aes256", "3des-ede",
];

/// What a redaction looks like, whatever the model chose to print: the marker of the catalog, or a
/// mask made only of `*` or `x`.
fn is_redacted(value: &str) -> bool {
    let value = value.trim_matches(|ch| matches!(ch, '"' | '\'' | ';' | ','));
    value.contains("<redacted>")
        || value.eq_ignore_ascii_case("[redacted]")
        || value.eq_ignore_ascii_case("redacted")
        || (!value.is_empty() && value.bytes().all(|byte| byte == b'*'))
        || (value.len() >= 4 && value.bytes().all(|byte| byte == b'x' || byte == b'X'))
}

/// The value that follows the keyword at `tokens[at]`: an optional encryption type (a single digit,
/// or `enc` as FortiOS prints it) is skipped. `None` when the line ends there (`no password`,
/// `password` alone).
fn value_after<'a>(tokens: &[&'a str], at: usize) -> Option<&'a str> {
    let next = *tokens.get(at + 1)?;
    if next == "enc" || (next.len() == 1 && next.as_bytes()[0].is_ascii_digit()) {
        return tokens.get(at + 2).copied();
    }
    Some(next)
}

/// Whether the keyword at `tokens[at]` counts in THIS line. `community` needs SNMP in the line
/// (BGP has communities); a bare `key` needs a protocol that has a shared key (`key chain` and
/// `key 1` are not secrets).
fn applies(token: &str, tokens: &[&str]) -> bool {
    let has = |prefixes: &[&str]| {
        tokens
            .iter()
            .any(|other| prefixes.iter().any(|prefix| other.starts_with(prefix)))
    };
    match token {
        "community" => has(&["snmp"]),
        "key" => has(&["tacacs", "radius", "isakmp", "hwtacacs"]),
        _ => KEYWORDS.contains(&token),
    }
}

/// `keyword=value` (RouterOS prints `password=...`, `wpa2-pre-shared-key=...`): the part before the
/// `=` is a keyword or ends in one after a `-` or `_`.
fn assignment_leaks(token: &str) -> bool {
    let Some((name, value)) = token.split_once('=') else {
        return false;
    };
    let value = value.trim_matches(|ch| matches!(ch, '"' | '\''));
    let secret_name = KEYWORDS
        .iter()
        .filter(|keyword| !matches!(**keyword, "community" | "key"))
        .any(|keyword| {
            name == *keyword
                || name
                    .strip_suffix(keyword)
                    .is_some_and(|rest| rest.ends_with(['-', '_']))
        });
    secret_name && !value.is_empty() && !is_redacted(value)
}

/// SNMPv3 users: `auth sha <phrase> priv aes 128 <phrase>`. `tokens[at]` is `auth`/`authentication`
/// or `priv`/`privacy`; the algorithm (and the key size) must be there for the next token to be a
/// pass phrase, so `authentication mode` and the like are left alone.
fn snmp_phrase_leaks(tokens: &[&str], at: usize) -> bool {
    let privacy = matches!(tokens[at], "priv" | "privacy");
    let algorithms: &[&str] = if privacy {
        &PRIV_ALGORITHMS
    } else {
        &AUTH_ALGORITHMS
    };
    let mut next = at + 1;
    if !tokens
        .get(next)
        .is_some_and(|token| algorithms.contains(token))
    {
        return false;
    }
    next += 1;
    if privacy
        && tokens
            .get(next)
            .is_some_and(|token| matches!(*token, "128" | "192" | "256"))
    {
        next += 1;
    }
    tokens.get(next).is_some_and(|phrase| !is_redacted(phrase))
}

/// `Some(code)` when the text must not be exported.
pub fn scan(text: &str) -> Option<&'static str> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("-----begin") && lower.contains("private key") {
            return Some("secret_detected");
        }
        // user:password@host inside a URL.
        let mut rest = line;
        while let Some(at) = rest.find("://") {
            let after = &rest[at + 3..];
            let end = after
                .find(['/', ' ', '\t', '"', '\''])
                .unwrap_or(after.len());
            if let Some((userinfo, _)) = after[..end].rsplit_once('@')
                && let Some((_, password)) = userinfo.split_once(':')
                && !is_redacted(password)
            {
                return Some("secret_detected");
            }
            rest = &after[end..];
        }
        let tokens: Vec<&str> = lower
            .split_whitespace()
            .map(|token| token.trim_matches(|ch| matches!(ch, '"' | '\'' | ';' | '{' | '}')))
            .collect();
        let snmp = tokens.iter().any(|token| token.starts_with("snmp"));
        for (at, token) in tokens.iter().enumerate() {
            if assignment_leaks(token)
                || (snmp
                    && matches!(*token, "auth" | "authentication" | "priv" | "privacy")
                    && snmp_phrase_leaks(&tokens, at))
            {
                return Some("secret_detected");
            }
            if !applies(token, &tokens) {
                continue;
            }
            // Redacted when the marker comes before the next keyword of the same line.
            let following = &tokens[at + 1..];
            let span = following
                .iter()
                .position(|other| applies(other, &tokens))
                .map_or(following, |end| &following[..end]);
            if !span.iter().any(|other| is_redacted(other))
                && let Some(value) = value_after(&tokens, at)
                && !is_redacted(value)
            {
                return Some("secret_detected");
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_catalog_redacts_passes_and_what_it_missed_is_refused() {
        let clean = "hostname sw1\nenable secret 9 <redacted>\nusername admin privilege 15 password 7 <redacted>\nsnmp-server community <redacted> RO\nservice password-encryption\nno enable password\nline vty 0 4\n password-policy minimum 8\nroute-map X permit 10\n set community 65000:100 additive\ninterface Vlan1\n description secret-exchange link\nset password ENC <redacted>\nkey chain K1\n key 1\n";
        assert_eq!(scan(clean), None);
        assert_eq!(scan("enable secret ********\n"), None);
        assert_eq!(scan("password xxxxxxxx\n"), None);
        for leaked in [
            "enable secret 9 $9$abcdefghijklmnop",
            "enable secret Sup3rS3cret",
            "username admin password hunter2",
            "username admin password 7 0822455D0A16",
            "snmp-server community public RO",
            "snmp-server host 10.0.0.1 version 2c community Verysecret",
            "set encrypted-password \"$6$salt$hashhashhash\";",
            "pre-shared-key cisco123",
            "key-string 7 060506324F41",
            "set api-key abcdef0123456789",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "ntp server https://admin:Passw0rd@time.example.net/x",
            "SET PASSWORD Hunter2",
        ] {
            assert_eq!(scan(leaked), Some("secret_detected"), "{leaked}");
        }
        assert_eq!(
            scan("url https://admin:<redacted>@time.example.net/x"),
            None
        );
    }

    #[test]
    fn a_qualifier_between_the_keyword_and_the_marker_is_still_a_redaction() {
        // What the catalog really prints for Huawei and Aruba (A1): the marker is not the next token.
        for redacted in [
            "password irreversible-cipher <redacted>",
            "snmp-agent community read cipher <redacted>",
            "snmp-agent community write cipher <redacted>",
            "password manager user-name \"admin\" plaintext <redacted>",
            "password operator user-name \"op\" ciphertext <redacted>",
            "local-user admin password cipher <redacted>",
            "set password ENC <redacted>",
        ] {
            assert_eq!(scan(redacted), None, "{redacted}");
        }
        // The same lines with a literal secret in that position are refused.
        for leaked in [
            "password irreversible-cipher $1a$AbCdEfGh",
            "snmp-agent community read cipher Verysecret",
            "password manager user-name \"admin\" plaintext Hunter2",
            "local-user admin password cipher Hunter2",
        ] {
            assert_eq!(scan(leaked), Some("secret_detected"), "{leaked}");
        }
        // A marker after ANOTHER keyword does not redact the first one.
        assert_eq!(
            scan("username admin password hunter2 secret <redacted>"),
            Some("secret_detected")
        );
    }

    #[test]
    fn the_shapes_that_have_no_keyword_next_to_the_value_are_refused_too() {
        for leaked in [
            // RouterOS prints key=value.
            "add name=admin password=Hunter2 group=full",
            "set [ find default-name=wlan1 ] wpa2-pre-shared-key=Sup3rS3cret",
            "/snmp community add name=x authentication-password=Abc12345",
            // AAA servers.
            "tacacs-server key 7 0822455D0A16",
            "tacacs-server host 10.0.0.1 key Sup3rS3cret",
            "radius-server key cisco123",
            "radius-server shared-key cipher Sup3rS3cret",
            "crypto isakmp key Sup3rS3cret address 1.2.3.4",
            // SNMPv3 users.
            "snmp-server user bob grp v3 auth sha AuthPass123 priv aes 128 PrivPass123",
            "snmp-server user bob grp v3 auth md5 AuthPass123",
        ] {
            assert_eq!(scan(leaked), Some("secret_detected"), "{leaked}");
        }
        for clean in [
            "add name=admin password=<redacted> group=full",
            "add name=admin password=\"\" group=full",
            "set [ find default-name=wlan1 ] wpa2-pre-shared-key=<redacted>",
            "tacacs-server key 7 <redacted>",
            "radius-server host 10.0.0.1 key <redacted>",
            "crypto isakmp key <redacted> address 1.2.3.4",
            "snmp-server user bob grp v3 auth sha <redacted> priv aes 128 <redacted>",
            "snmp-server user bob grp v3 authentication mode",
            "authentication mode sha",
        ] {
            assert_eq!(scan(clean), None, "{clean}");
        }
    }

    #[test]
    fn the_answer_never_quotes_the_text() {
        let verdict = scan("enable secret S3cr3t-marker-123").unwrap();
        assert!(
            !verdict.contains("S3cr3t")
                && verdict
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch == '_')
        );
    }
}
