//! Typed errors. Nothing here carries a secret, a URL, the raw text of a non-Problem answer or an
//! operating-system message: the variants say WHAT failed with fixed words, and the only free text (a
//! Problem's `title`/`detail`) is the SERVER's, kept raw in its field and made terminal-safe in `Display`
//! (CONTRATO-CLI rule 9; `sanitize_for_terminal`).

use std::{collections::BTreeMap, fmt, io};

use serde_json::Value;

use crate::idempotency::IdempotencyKey;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug)]
pub enum Error {
    /// The client was set up wrongly (URL, credential, CA file) or a credential is missing; nothing was sent.
    Config(ConfigError),
    /// An argument of the call has a form the API cannot accept (a path segment, a query value, a key);
    /// nothing was sent. Form only: business rules are the SERVER's.
    InvalidInput(&'static str),
    /// DNS, TCP, TLS, timeout or a broken connection.
    Transport(TransportError),
    /// A `3xx` answer. Redirects are never followed: the bearer must not follow them to another host.
    Redirect { status: u16 },
    /// The answer is bigger than the limit; the exchange fails visibly, nothing is truncated.
    ResponseTooLarge { limit: usize },
    /// The answer is not what the contract says (wrong media type, invalid JSON, a required member absent).
    MalformedResponse(Malformed),
    /// An error status that is not a Problem Details document (a proxy's HTML, for example). The body is
    /// never passed on: it may be hostile text.
    UnexpectedStatus { status: u16 },
    /// `GET /api/v1` answered a major version this client does not speak.
    UnsupportedApiVersion { found: String },
    /// The SERVER answered with a Problem Details document (RFC 9457). Boxed: it is by far the biggest variant.
    Problem(Box<Problem>),
    /// A mutation whose request may or may not have been applied: the connection failed or timed out after
    /// the request could have reached the SERVER, and the retries did not settle it. Never resend without
    /// the SAME `key` (the SERVER then replays the first result instead of applying twice); `key` is `None`
    /// for an operation that has no key and is not idempotent by nature, so there is nothing safe to resend.
    ///
    /// Once a mutation had an ambiguous attempt, NO later answer that is not a `2xx` settles it: a `412` or a `409`
    /// may be the effect of the first attempt (the revision moved because it WAS applied), and a `429`/`503` that
    /// ran out of repetitions says nothing about the first. `cause` is the ambiguous failure and `later` the status
    /// of the answer that came after it, if one did (REV2).
    OutcomeUnknown {
        key: Option<IdempotencyKey>,
        cause: TransportError,
        later: Option<u16>,
    },
    /// A mutation the SERVER answered with `2xx` (so it WAS applied) whose answer could not be read: too large, not
    /// the media type of the contract, invalid JSON, a required member absent. Never an error without the key: it
    /// is the one the person needs to look the result up or to repeat. `key` is `None` only for an operation that
    /// has none.
    AppliedUnreadable {
        key: Option<IdempotencyKey>,
        status: u16,
        cause: Unreadable,
    },
}

/// Why the answer of an applied mutation could not be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unreadable {
    TooLarge { limit: usize },
    Malformed(Malformed),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    InvalidUrl(&'static str),
    /// `http://` is only for a loopback address: the credential must never cross a network in clear.
    InsecureTransport,
    InvalidCredentialForm,
    /// The credential was issued for another origin (`scheme://host:port`).
    CredentialOriginMismatch,
    MissingCredential,
    InvalidCaFile,
    InvalidIdempotencyKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Malformed {
    WrongContentType,
    InvalidJson,
    MissingRevision,
    InvalidHeader,
    CursorLoop,
    /// A page with no item that still names a next page: a server that does not advance.
    EmptyPageWithCursor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportError {
    pub kind: TransportKind,
    /// `true` when a byte of the request may have reached the SERVER (everything after the TLS handshake).
    pub request_may_have_been_sent: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportKind {
    Dns,
    Connect(io::ErrorKind),
    Tls(TlsFailure),
    /// The connect phase (`connect`) or the whole answer (`response`) did not finish in time.
    Timeout(Phase),
    /// The connection failed or closed while the exchange was running.
    Closed(io::ErrorKind),
    /// The peer is not speaking HTTP/1.1 as expected.
    Protocol,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Connect,
    Response,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsFailure {
    UnknownIssuer,
    NameMismatch,
    Expired,
    NotYetValid,
    Revoked,
    Other,
}

impl TransportError {
    pub(crate) fn before_send(kind: TransportKind) -> Self {
        Self {
            kind,
            request_may_have_been_sent: false,
        }
    }

    pub(crate) fn after_send(kind: TransportKind) -> Self {
        Self {
            kind,
            request_may_have_been_sent: true,
        }
    }
}

/// How a Problem is to be treated, from its status (the contract's vocabulary of the CLI: a stable
/// classification, so the callers never compare numbers).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProblemKind {
    /// 400
    BadRequest,
    /// 401
    Unauthorized,
    /// 403
    Forbidden,
    /// 404
    NotFound,
    /// 409
    Conflict,
    /// 412: the revision (`If-Match`) is no longer current. Never retried by the client.
    RevisionConflict,
    /// 413
    PayloadTooLarge,
    /// 422
    Unprocessable,
    /// 428: the operation requires `If-Match`.
    RevisionRequired,
    /// 429
    RateLimited,
    /// 5xx
    Server,
    Other,
}

/// The `application/problem+json` answer of the SERVER. `code` and the `errors` codes are the stable
/// vocabulary of the API: the client does not reinterpret them (unknown codes pass through).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Problem {
    pub status: u16,
    pub kind: ProblemKind,
    pub code: String,
    pub title: String,
    pub detail: String,
    /// Field name to short code, only on `400 invalid_request`.
    pub errors: BTreeMap<String, String>,
    /// Other members of the document (counters such as `limit`), as the SERVER sent them.
    pub extra: BTreeMap<String, Value>,
    /// `Retry-After` in seconds, when the header is a number.
    pub retry_after: Option<u64>,
}

pub(crate) fn kind_of(status: u16) -> ProblemKind {
    match status {
        400 => ProblemKind::BadRequest,
        401 => ProblemKind::Unauthorized,
        403 => ProblemKind::Forbidden,
        404 => ProblemKind::NotFound,
        409 => ProblemKind::Conflict,
        412 => ProblemKind::RevisionConflict,
        413 => ProblemKind::PayloadTooLarge,
        422 => ProblemKind::Unprocessable,
        428 => ProblemKind::RevisionRequired,
        429 => ProblemKind::RateLimited,
        500..=599 => ProblemKind::Server,
        _ => ProblemKind::Other,
    }
}

impl Problem {
    /// Reads the document; `None` when it is not a Problem Details object with the members the contract
    /// requires (`status`, `code`, `title`; `detail` may be absent in other servers' documents).
    pub(crate) fn from_body(status: u16, body: &[u8], retry_after: Option<u64>) -> Option<Self> {
        let Value::Object(mut object) = serde_json::from_slice(body).ok()? else {
            return None;
        };
        let text =
            |object: &mut serde_json::Map<String, Value>, name: &str| match object.remove(name) {
                Some(Value::String(text)) => Some(text),
                _ => None,
            };
        let code = text(&mut object, "code")?;
        let title = text(&mut object, "title")?;
        let detail = text(&mut object, "detail").unwrap_or_default();
        let errors = match object.remove("errors") {
            Some(Value::Object(fields)) => fields
                .into_iter()
                .filter_map(|(field, code)| match code {
                    Value::String(code) => Some((field, code)),
                    _ => None,
                })
                .collect(),
            _ => BTreeMap::new(),
        };
        // Members that RFC 9457 itself defines are not "extra".
        for name in ["type", "status", "instance"] {
            object.remove(name);
        }
        Some(Self {
            status,
            kind: kind_of(status),
            code,
            title,
            detail,
            errors,
            extra: object.into_iter().collect(),
            retry_after,
        })
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "HTTP {} {}: {}",
            self.status,
            sanitize_for_terminal(&self.code),
            sanitize_for_terminal(&self.title)
        )?;
        let detail = sanitize_for_terminal(&self.detail);
        if !detail.is_empty() {
            let shown: String = detail.chars().take(240).collect();
            write!(formatter, " ({shown})")?;
        }
        Ok(())
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self.kind {
            TransportKind::Dns => "the server name could not be resolved",
            TransportKind::Connect(_) => "could not connect to the server",
            TransportKind::Tls(TlsFailure::UnknownIssuer) => {
                "the server certificate was issued by an unknown authority"
            }
            TransportKind::Tls(TlsFailure::NameMismatch) => {
                "the server certificate is not valid for this name"
            }
            TransportKind::Tls(TlsFailure::Expired) => "the server certificate has expired",
            TransportKind::Tls(TlsFailure::NotYetValid) => {
                "the server certificate is not valid yet"
            }
            TransportKind::Tls(TlsFailure::Revoked) => "the server certificate was revoked",
            TransportKind::Tls(TlsFailure::Other) => "the TLS handshake failed",
            TransportKind::Timeout(Phase::Connect) => "timed out connecting to the server",
            TransportKind::Timeout(Phase::Response) => "timed out waiting for the server",
            TransportKind::Closed(_) => "the connection to the server was interrupted",
            TransportKind::Protocol => "the server did not answer as HTTP/1.1",
        };
        formatter.write_str(text)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(formatter, "invalid client configuration: {error:?}"),
            Self::InvalidInput(reason) => write!(formatter, "invalid argument: {reason}"),
            Self::Transport(error) => error.fmt(formatter),
            Self::Redirect { status } => {
                write!(
                    formatter,
                    "the server answered a redirect ({status}), which is never followed"
                )
            }
            Self::ResponseTooLarge { limit } => {
                write!(formatter, "the answer exceeds the limit of {limit} bytes")
            }
            Self::MalformedResponse(kind) => {
                write!(
                    formatter,
                    "the answer does not follow the contract ({kind:?})"
                )
            }
            Self::UnexpectedStatus { status } => {
                write!(
                    formatter,
                    "unexpected HTTP status {status} without a problem document"
                )
            }
            Self::UnsupportedApiVersion { found } => write!(
                formatter,
                "unsupported API version {:?}",
                sanitize_for_terminal(found)
            ),
            Self::Problem(problem) => problem.fmt(formatter),
            Self::AppliedUnreadable { key, status, cause } => {
                write!(
                    formatter,
                    "the server applied the request (HTTP {status}) but the answer could not be read ({cause:?})"
                )?;
                if let Some(key) = key {
                    write!(formatter, " (idempotency key {})", key.as_str())?;
                }
                Ok(())
            }
            Self::OutcomeUnknown { key, cause, later } => {
                write!(formatter, "the outcome is unknown: {cause}")?;
                if let Some(status) = later {
                    write!(
                        formatter,
                        "; a later attempt was answered HTTP {status}, which does not settle it"
                    )?;
                }
                if let Some(key) = key {
                    write!(
                        formatter,
                        " (repeat with the same idempotency key {})",
                        key.as_str()
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {}

/// Makes text from the SERVER (or, through it, from equipment) safe to print on a terminal: removes the
/// escape character and the escape sequences (CSI, OSC, DCS/SOS/PM/APC, with their payload up to the
/// terminator), every other C0/C1 control (a newline or tab becomes a space), DEL and the bidirectional
/// overrides. The result contains only printable characters.
pub fn sanitize_for_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\u{1b}' => match chars.next() {
                Some('[') => skip_csi(&mut chars),
                Some(']') => skip_string(&mut chars),
                Some('P' | 'X' | '^' | '_') => skip_string(&mut chars),
                // ESC followed by one more character (a two-character sequence), or nothing.
                _ => {}
            },
            '\u{9b}' => skip_csi(&mut chars),
            '\u{9d}' | '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => skip_string(&mut chars),
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => {}
            // Bidirectional overrides and marks (U+061C included), zero-width characters, the byte order mark and the
            // line and paragraph separators: none is a control, all of them reach a terminal unseen.
            '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{206f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{2060}'..='\u{2064}'
            | '\u{061c}'
            | '\u{feff}'
            | '\u{00ad}'
            | '\u{180e}'
            // Interlinear annotation marks and the Unicode "tag" characters: invisible, and a way to smuggle text.
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Parameter and intermediate bytes up to the final byte (0x40..=0x7E).
fn skip_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for ch in chars.by_ref() {
        if ('\u{40}'..='\u{7e}').contains(&ch) {
            return;
        }
    }
}

/// A string control (OSC and friends) ends at BEL, at the string terminator (ESC `\` or C1 ST) or at the
/// end of the text; an unterminated one swallows the rest, which is the safe reading of hostile input.
fn skip_string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(ch) = chars.next() {
        match ch {
            '\u{7}' | '\u{9c}' => return,
            '\u{1b}' => {
                if chars.peek() == Some(&'\\') {
                    chars.next();
                }
                return;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_escapes_are_removed_with_their_payload() {
        let hostile = "ok\u{1b}]52;c;c2VjcmV0\u{7} clipboard \u{1b}[2J\u{1b}[31mred\u{1b}[0m \u{9b}2Jx \u{1b}]0;title\u{1b}\\end\u{7}\u{8}\n\u{202e}z\u{7f}";
        let clean = sanitize_for_terminal(hostile);
        assert_eq!(clean, "ok clipboard red x end z");
        assert!(clean.chars().all(|c| !c.is_control()));
        // Control: ordinary text, accents and symbols pass untouched.
        assert_eq!(
            sanitize_for_terminal("Ação [ok] ]52; 100%"),
            "Ação [ok] ]52; 100%"
        );
    }

    #[test]
    fn invisible_format_characters_are_removed_too() {
        for (name, character) in [
            ("arabic letter mark", '\u{061c}'),
            ("line separator", '\u{2028}'),
            ("paragraph separator", '\u{2029}'),
            ("zero width space", '\u{200b}'),
            ("zero width joiner", '\u{200d}'),
            ("word joiner", '\u{2060}'),
            ("byte order mark", '\u{feff}'),
            ("bidi isolate", '\u{2068}'),
            ("interlinear annotation anchor", '\u{fff9}'),
            ("interlinear annotation terminator", '\u{fffb}'),
            ("tag space", '\u{e0020}'),
            ("tag latin small letter a", '\u{e0061}'),
            ("cancel tag", '\u{e007f}'),
        ] {
            assert_eq!(
                sanitize_for_terminal(&format!("a{character}b")),
                "ab",
                "{name}"
            );
        }
    }

    #[test]
    fn an_unterminated_string_control_swallows_the_rest() {
        assert_eq!(sanitize_for_terminal("a\u{1b}]52;c;AAAA"), "a");
        assert_eq!(sanitize_for_terminal("a\u{1b}"), "a");
    }

    #[test]
    fn a_problem_is_read_by_its_members_and_shown_safely() {
        let body = br#"{"type":"about:blank","title":"Conflict\u001b[2J","status":409,"detail":"x\u001b]52;c;QQ==\u0007y","code":"token_limit_reached","limit":2,"errors":{"name":"required","bad":5}}"#;
        let problem = Problem::from_body(409, body, Some(3)).expect("a problem");
        assert_eq!(problem.kind, ProblemKind::Conflict);
        assert_eq!(problem.code, "token_limit_reached");
        assert_eq!(problem.extra.get("limit"), Some(&Value::from(2)));
        assert_eq!(
            problem.errors.get("name").map(String::as_str),
            Some("required")
        );
        assert!(!problem.errors.contains_key("bad"));
        assert_eq!(problem.retry_after, Some(3));
        let shown = Error::Problem(Box::new(problem)).to_string();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains("52;c"),
            "{shown}"
        );
        assert!(shown.contains("token_limit_reached"));
        // Not a Problem: no `code`, not an object, not JSON.
        assert!(Problem::from_body(500, br#"{"title":"t"}"#, None).is_none());
        assert!(Problem::from_body(500, b"[]", None).is_none());
        assert!(Problem::from_body(500, b"<html>", None).is_none());
    }
}
