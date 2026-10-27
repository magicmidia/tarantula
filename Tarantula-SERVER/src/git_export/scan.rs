//! Last look at a sanitized configuration before it leaves for a repository (03-T17, P-31).
//!
//! The text is already the SANITIZED representation: the model's redactions replaced the secrets the
//! model knows (`<redacted>`). This scan looks for what a model may have missed and refuses the
//! whole version when it finds something that looks like a secret that was NOT redacted. It is a
//! defence in depth over a heuristic, not a guarantee (AGENTS.md: a sanitization is never presented
//! as able to detect an unknown secret); a refusal is visible (`refused`, with the code) and never
//! blocks the other versions or the central backup.
//!
//! The answer is a fixed code, never the text that matched: a refusal that quoted the secret would
//! put it in the status, the audit trail or a log.

/// Words that introduce a secret in the configuration of network equipment. Compared as a whole
/// token, lower case, so `password-encryption` or `secret-exchange` are not matches.
const KEYWORDS: [&str; 13] = [
    "password",
    "passwd",
    "secret",
    "psk",
    "pre-shared-key",
    "key-string",
    "token",
    "api-key",
    "apikey",
    "encrypted-password",
    "authentication-key",
    "private-key",
    "community",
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
            if !KEYWORDS.contains(token) || (*token == "community" && !snmp) {
                continue;
            }
            if let Some(value) = value_after(&tokens, at)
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
        let clean = "hostname sw1\nenable secret 9 <redacted>\nusername admin privilege 15 password 7 <redacted>\nsnmp-server community <redacted> RO\nservice password-encryption\nno enable password\nline vty 0 4\n password-policy minimum 8\nroute-map X permit 10\n set community 65000:100 additive\ninterface Vlan1\n description secret-exchange link\nset password ENC <redacted>\n";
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
            "crypto isakmp key x address 1.2.3.4\nkey-string 7 060506324F41",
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
