//! `Client`: builds the request of an operation, sends it, repeats it when that is safe, and turns the
//! answer into a typed value or a typed error. The typed methods of the API (`api.rs`) are thin: they
//! assemble a `Call` and pick one of `json` / `versioned` / `accepted` / `nothing` / `open`.
//!
//! What is repeated, and when (CONTRATO-CLI 06-T3), at most twice, always with the SAME idempotency key:
//! - before a byte could have been sent (DNS, TCP connect, connect timeout): any operation;
//! - `429` with `Retry-After` of at most 30 s: any operation (the SERVER did not run it);
//! - `503` with `Retry-After` of at most 30 s: reads and mutations that have a key or are idempotent by
//!   nature;
//! - an ambiguous failure (timeout or closed connection after the request could have been sent): ONLY a
//!   mutation that has a key or is idempotent by nature. If it still fails, the error is `OutcomeUnknown`
//!   with the key, so the person repeats consciously.
//!
//! `4xx` (except `429`), `409`, `412` and `428` are never repeated, and the client never "retries with the
//! revision it just read": that decision is the person's.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use hyper::{
    Method,
    body::Bytes,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::time::sleep;
use zeroize::Zeroizing;

use crate::{
    config::{Config, MAX_PROBLEM_BYTES, Retry, Timeouts},
    error::{
        ConfigError, Error, Malformed, Phase, Problem, TransportError, TransportKind, Unreadable,
    },
    idempotency::{IdempotencyKey, Revision},
    operation::{API_INFO, Operation, Replay},
    page::{Accepted, Versioned},
    secret::Secret,
    transport::{Head, Prepared, Reply, Transport},
};

/// The body of a request. A JSON body may carry a password or a TOTP code, so it is wiped when dropped.
pub(crate) enum Body {
    None,
    Json(Zeroizing<Vec<u8>>),
    Csv(Vec<u8>),
}

const MAX_REQUEST_BODY: usize = 16 * 1024 * 1024;
const MAX_QUERY_VALUE: usize = 4096;

/// One call of an operation, as the typed methods assemble it.
pub(crate) struct Call<'a> {
    op: &'static Operation,
    path: &'a [&'a str],
    query: Vec<(&'static str, String)>,
    headers: Vec<(&'static str, &'a str)>,
    if_match: Option<&'a Revision>,
    body: Body,
}

impl<'a> Call<'a> {
    pub(crate) fn new(op: &'static Operation) -> Self {
        Self {
            op,
            path: &[],
            query: Vec::new(),
            headers: Vec::new(),
            if_match: None,
            body: Body::None,
        }
    }

    pub(crate) fn path(mut self, segments: &'a [&'a str]) -> Self {
        self.path = segments;
        self
    }

    pub(crate) fn query(mut self, pairs: Vec<(&'static str, String)>) -> Self {
        self.query = pairs;
        self
    }

    /// An optional header the operation declares (the only one today is `X-Client-Info` of `login`).
    pub(crate) fn header(mut self, name: &'static str, value: Option<&'a str>) -> Self {
        if let Some(value) = value {
            self.headers.push((name, value));
        }
        self
    }

    pub(crate) fn if_match(mut self, revision: &'a Revision) -> Self {
        self.if_match = Some(revision);
        self
    }

    pub(crate) fn json<T: Serialize + ?Sized>(mut self, body: &T) -> Result<Self, Error> {
        let mut buffer = Zeroizing::new(Vec::with_capacity(4096));
        serde_json::to_writer(&mut *buffer, body)
            .map_err(|_| Error::InvalidInput("the request body could not be serialized"))?;
        if buffer.len() > MAX_REQUEST_BODY {
            return Err(Error::InvalidInput("the request body is too large"));
        }
        self.body = Body::Json(buffer);
        Ok(self)
    }

    pub(crate) fn csv(mut self, body: &[u8]) -> Result<Self, Error> {
        if body.len() > MAX_REQUEST_BODY {
            return Err(Error::InvalidInput("the request body is too large"));
        }
        self.body = Body::Csv(body.to_vec());
        Ok(self)
    }
}

/// `GET /api/v1`: what the SERVER says it is; `api_version` is `v1`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApiInfo {
    pub name: String,
    pub api_version: String,
}

/// An answer to download (CSV or NDJSON export, log or report file): handed out in chunks, never loaded
/// whole. Dropping it closes the connection.
pub struct Download {
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    reply: Reply,
}

impl Download {
    /// The next chunk, `None` at the end. A broken or stalled connection is an error: a download that
    /// stopped early is never presented as complete.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, Error> {
        self.reply.next_chunk().await
    }
}

/// Where a `Client` made by `with_raw_capture` leaves the JSON body, exactly as the SERVER sent it, of the last `2xx`
/// answer it read. The typed value still validates the answer (a body that does not fit the model is an error), but
/// the typed model omits what the client does not know and the `null` members it skips, so a caller that must show
/// "the body of the SERVER" (the CLI, CONTRATO-CLI rule 8) shows this instead of re-serializing the model.
#[derive(Clone, Default)]
pub struct RawCapture(Arc<Mutex<Option<serde_json::Value>>>);

impl RawCapture {
    /// The body of the last answer read through the client that owns this capture; `None` when it read none.
    pub fn take(&self) -> Option<serde_json::Value> {
        self.0.lock().ok().and_then(|mut slot| slot.take())
    }

    fn put(&self, value: serde_json::Value) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(value);
        }
    }
}

#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
    key: Option<IdempotencyKey>,
    capture: Option<RawCapture>,
}

struct Inner {
    transport: Transport,
    credential: Option<Secret>,
    timeouts: Timeouts,
    retry: Retry,
    max_response_bytes: usize,
    origin: String,
}

enum Outcome {
    Buffered(Head, Vec<u8>),
    Stream(Reply),
}

/// What an answer that was read still needs to say if its body turns out unreadable: the operation changes
/// something, and the key it carried.
struct Applied {
    mutates: bool,
    key: Option<IdempotencyKey>,
}

/// An unreadable answer of a mutation the SERVER answered `2xx` is "applied, answer unreadable" (with the key and
/// the status), never a plain contract error (a mutation that was applied must not look like one that was not).
fn unreadable<T>(result: Result<T, Error>, applied: &Applied, status: u16) -> Result<T, Error> {
    match result {
        Err(Error::MalformedResponse(cause)) if applied.mutates => Err(Error::AppliedUnreadable {
            key: applied.key.clone(),
            status,
            cause: Unreadable::Malformed(cause),
        }),
        other => other,
    }
}

/// Why one attempt did not give an answer to return.
enum Step {
    Transport(TransportError),
    /// `429`/`503` that carries a `Retry-After`.
    Again {
        status: u16,
        wait: Duration,
        error: Error,
    },
    Final(Error),
}

impl Step {
    fn from_error(error: Error) -> Self {
        match error {
            Error::Transport(transport) => Self::Transport(transport),
            other => Self::Final(other),
        }
    }
}

impl Client {
    pub fn new(config: Config) -> Result<Self, Error> {
        let transport = Transport::new(&config)?;
        Ok(Self {
            inner: Arc::new(Inner {
                transport,
                origin: config.base.origin(),
                credential: config.credential,
                timeouts: config.timeouts,
                retry: config.retry,
                max_response_bytes: config.max_response_bytes,
            }),
            key: None,
            capture: None,
        })
    }

    /// `scheme://host:port` this client talks to.
    pub fn origin(&self) -> &str {
        &self.inner.origin
    }

    /// A copy whose mutations all use `key` instead of a generated one: to resume an operation after the
    /// process died (the key shown by an `OutcomeUnknown`). Use it for ONE logical operation.
    pub fn with_idempotency_key(&self, key: IdempotencyKey) -> Self {
        Self {
            inner: self.inner.clone(),
            key: Some(key),
            capture: self.capture.clone(),
        }
    }

    /// A copy (same key) that also leaves the raw body of its last `2xx` answer in the returned `RawCapture`. Use it
    /// for ONE operation: a second call overwrites the first.
    pub fn with_raw_capture(&self) -> (Self, RawCapture) {
        let capture = RawCapture::default();
        let client = Self {
            inner: self.inner.clone(),
            key: self.key.clone(),
            capture: Some(capture.clone()),
        };
        (client, capture)
    }

    /// `GET /api/v1`, without a credential: the handshake of `doctor`/`status`. Another major version of the
    /// API is `UnsupportedApiVersion`.
    pub async fn api_info(&self) -> Result<ApiInfo, Error> {
        let info: ApiInfo = self.json(Call::new(&API_INFO)).await?;
        let major = info
            .api_version
            .strip_prefix('v')
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
        if major != Some("1") {
            return Err(Error::UnsupportedApiVersion {
                found: info.api_version.chars().take(32).collect(),
            });
        }
        Ok(info)
    }

    // ---- typed answers -----------------------------------------------------------------------------

    fn parse<T: DeserializeOwned>(&self, head: &Head, body: &[u8]) -> Result<T, Error> {
        let Some(capture) = &self.capture else {
            return parse_json(head, body);
        };
        let raw: serde_json::Value = parse_json(head, body)?;
        let typed =
            T::deserialize(&raw).map_err(|_| Error::MalformedResponse(Malformed::InvalidJson))?;
        capture.put(raw);
        Ok(typed)
    }

    pub(crate) async fn json<T: DeserializeOwned>(&self, call: Call<'_>) -> Result<T, Error> {
        let (head, body, applied) = self.buffered(call).await?;
        unreadable(self.parse(&head, &body), &applied, head.status)
    }

    pub(crate) async fn versioned<T: DeserializeOwned>(
        &self,
        call: Call<'_>,
    ) -> Result<Versioned<T>, Error> {
        let (head, body, applied) = self.buffered(call).await?;
        let read = || -> Result<Versioned<T>, Error> {
            let value = self.parse(&head, &body)?;
            let etag = head
                .etag
                .as_deref()
                .ok_or(Error::MalformedResponse(Malformed::MissingRevision))
                .and_then(|text| {
                    Revision::parse(text)
                        .map_err(|_| Error::MalformedResponse(Malformed::MissingRevision))
                })?;
            Ok(Versioned { value, etag })
        };
        unreadable(read(), &applied, head.status)
    }

    pub(crate) async fn accepted<T: DeserializeOwned>(
        &self,
        call: Call<'_>,
    ) -> Result<Accepted<T>, Error> {
        let (head, body, applied) = self.buffered(call).await?;
        let read = || -> Result<Accepted<T>, Error> {
            let receipt = self.parse(&head, &body)?;
            let location = match head.location.clone() {
                Some(text)
                    if text.starts_with('/')
                        && text.len() <= 1024
                        && !text.chars().any(char::is_control) =>
                {
                    Some(text)
                }
                Some(_) => return Err(Error::MalformedResponse(Malformed::InvalidHeader)),
                None => None,
            };
            Ok(Accepted { receipt, location })
        };
        unreadable(read(), &applied, head.status)
    }

    pub(crate) async fn nothing(&self, call: Call<'_>) -> Result<(), Error> {
        self.buffered(call).await.map(|_| ())
    }

    pub(crate) async fn open(&self, call: Call<'_>) -> Result<Download, Error> {
        match self.drive(call, true).await? {
            (Outcome::Stream(reply), _) => Ok(Download {
                content_type: reply.head.content_type.clone(),
                content_length: reply.head.content_length,
                reply,
            }),
            (Outcome::Buffered(..), _) => {
                Err(Error::InvalidInput("internal: a download was buffered"))
            }
        }
    }

    async fn buffered(&self, call: Call<'_>) -> Result<(Head, Vec<u8>, Applied), Error> {
        let mutates = call.op.mutates();
        match self.drive(call, false).await? {
            (Outcome::Buffered(head, body), key) => Ok((head, body, Applied { mutates, key })),
            (Outcome::Stream(_), _) => Err(Error::InvalidInput("internal: an answer was streamed")),
        }
    }

    // ---- sending and repeating ---------------------------------------------------------------------

    async fn drive(
        &self,
        call: Call<'_>,
        stream: bool,
    ) -> Result<(Outcome, Option<IdempotencyKey>), Error> {
        let op = call.op;
        let (prepared, key) = self.prepare(&call)?;
        let timeouts = self.inner.timeouts;
        let (deadline, idle) = if stream {
            (timeouts.download, Some(timeouts.download_idle))
        } else {
            (timeouts.response, None)
        };
        let retry = self.inner.retry;
        let mut attempt = 0;
        // The first attempt of a mutation that may have reached the SERVER without an answer: from then on the
        // outcome of the whole operation is unknown unless a `2xx` settles it.
        let mut ambiguous: Option<TransportError> = None;
        loop {
            match self
                .step(&prepared, deadline, idle, stream, op.mutates())
                .await
            {
                Ok(outcome) => return Ok((outcome, key)),
                Err(Step::Final(error)) => return Err(settle(error, op, &key, ambiguous)),
                Err(Step::Transport(failure)) => {
                    if failure.request_may_have_been_sent && op.mutates() {
                        ambiguous.get_or_insert(failure);
                    }
                    let repeatable = if failure.request_may_have_been_sent {
                        op.replay() == Replay::Safe
                    } else {
                        // A certificate problem is not going to fix itself in two seconds.
                        matches!(
                            failure.kind,
                            TransportKind::Dns
                                | TransportKind::Connect(_)
                                | TransportKind::Timeout(Phase::Connect)
                        )
                    };
                    if repeatable && attempt < retry.backoff.len() {
                        sleep(retry.backoff[attempt]).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(match ambiguous {
                        Some(cause) => Error::OutcomeUnknown {
                            key,
                            cause,
                            later: None,
                        },
                        None => Error::Transport(failure),
                    });
                }
                Err(Step::Again {
                    status,
                    wait,
                    error,
                }) => {
                    let allowed = attempt < retry.backoff.len()
                        && wait <= retry.max_retry_after
                        && (status == 429 || op.replay() != Replay::Never);
                    if allowed {
                        sleep(wait).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(settle(error, op, &key, ambiguous));
                }
            }
        }
    }

    async fn step(
        &self,
        prepared: &Prepared,
        deadline: Duration,
        idle: Option<Duration>,
        stream: bool,
        mutates: bool,
    ) -> Result<Outcome, Step> {
        let reply = self
            .inner
            .transport
            .send(prepared, deadline, idle)
            .await
            .map_err(Step::from_error)?;
        let status = reply.head.status;
        if (300..400).contains(&status) {
            return Err(Step::Final(Error::Redirect { status }));
        }
        if (200..300).contains(&status) {
            if stream {
                return Ok(Outcome::Stream(reply));
            }
            let head = reply.head.clone();
            let body = match reply.collect(self.inner.max_response_bytes).await {
                Ok(body) => body,
                // The SERVER answered `2xx`: the mutation was applied. The key is added by `settle`.
                Err(Error::ResponseTooLarge { limit }) if mutates => {
                    return Err(Step::Final(Error::AppliedUnreadable {
                        key: None,
                        status,
                        cause: Unreadable::TooLarge { limit },
                    }));
                }
                Err(other) => return Err(Step::from_error(other)),
            };
            return Ok(Outcome::Buffered(head, body));
        }
        if !(400..600).contains(&status) {
            return Err(Step::Final(Error::UnexpectedStatus { status }));
        }
        let retry_after = reply
            .head
            .retry_after
            .as_deref()
            .and_then(|text| text.trim().parse::<u64>().ok());
        let json = reply.head.content_type.as_deref().is_some_and(is_json);
        let body = match reply.collect(MAX_PROBLEM_BYTES).await {
            Ok(body) => body,
            Err(Error::ResponseTooLarge { .. }) => {
                return Err(Step::Final(Error::UnexpectedStatus { status }));
            }
            Err(other) => return Err(Step::from_error(other)),
        };
        let problem = if json {
            Problem::from_body(status, &body, retry_after)
        } else {
            None
        };
        let error = problem.map_or(Error::UnexpectedStatus { status }, |problem| {
            Error::Problem(Box::new(problem))
        });
        match retry_after {
            Some(seconds) if status == 429 || status == 503 => Err(Step::Again {
                status,
                wait: Duration::from_secs(seconds),
                error,
            }),
            _ => Err(Step::Final(error)),
        }
    }

    fn prepare(&self, call: &Call<'_>) -> Result<(Prepared, Option<IdempotencyKey>), Error> {
        let op = call.op;
        let mut target = expand(op.path, call.path)?;
        for (index, (name, value)) in call.query.iter().enumerate() {
            if value.len() > MAX_QUERY_VALUE {
                return Err(Error::InvalidInput("a query value is too long"));
            }
            target.push(if index == 0 { '?' } else { '&' });
            target.push_str(name);
            target.push('=');
            percent_encode(value, &mut target);
        }
        let mut headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        if op.authenticated {
            let credential = self
                .inner
                .credential
                .as_ref()
                .ok_or(Error::Config(ConfigError::MissingCredential))?;
            let value = Zeroizing::new(format!("Bearer {}", credential.expose()));
            let mut header = HeaderValue::from_str(&value)
                .map_err(|_| Error::Config(ConfigError::InvalidCredentialForm))?;
            header.set_sensitive(true);
            headers.push((AUTHORIZATION, header));
        }
        let key = if op.idempotency_key {
            let key = match &self.key {
                Some(key) => key.clone(),
                None => IdempotencyKey::generate()?,
            };
            headers.push((
                HeaderName::from_static("idempotency-key"),
                HeaderValue::from_str(key.as_str())
                    .map_err(|_| Error::InvalidInput("invalid idempotency key"))?,
            ));
            Some(key)
        } else {
            None
        };
        if op.if_match {
            let revision = call
                .if_match
                .ok_or(Error::InvalidInput("this operation requires a revision"))?;
            headers.push((
                HeaderName::from_static("if-match"),
                HeaderValue::from_str(revision.as_header())
                    .map_err(|_| Error::InvalidInput("invalid revision"))?,
            ));
        }
        for (name, value) in &call.headers {
            if value.is_empty()
                || value.len() > 128
                || !value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            {
                return Err(Error::InvalidInput(
                    "a header value must be short printable ASCII",
                ));
            }
            headers.push((
                HeaderName::from_static(name),
                HeaderValue::from_str(value)
                    .map_err(|_| Error::InvalidInput("invalid header value"))?,
            ));
        }
        let body = match &call.body {
            Body::None => Zeroizing::new(Vec::new()),
            Body::Json(bytes) => {
                headers.push((CONTENT_TYPE, HeaderValue::from_static("application/json")));
                bytes.clone()
            }
            Body::Csv(bytes) => {
                headers.push((CONTENT_TYPE, HeaderValue::from_static("text/csv")));
                Zeroizing::new(bytes.clone())
            }
        };
        let method =
            Method::from_bytes(op.method.as_bytes()).map_err(|_| Error::InvalidInput("method"))?;
        Ok((
            Prepared {
                method,
                target,
                headers,
                body: Arc::new(body),
            },
            key,
        ))
    }
}

/// The final error of an operation. A mutation that had an ambiguous attempt and then got an answer that is not a
/// `2xx` (a `412` or `409` that is the effect of the first attempt, a `429`/`503` out of repetitions, a proxy's
/// error) is still `OutcomeUnknown`, with the key: nothing of what came later says whether the first attempt was
/// applied. An applied-but-unreadable `2xx` gets its key here.
fn settle(
    error: Error,
    op: &Operation,
    key: &Option<IdempotencyKey>,
    ambiguous: Option<TransportError>,
) -> Error {
    let later = match &error {
        Error::Problem(problem) => Some(problem.status),
        Error::UnexpectedStatus { status } | Error::Redirect { status } => Some(*status),
        Error::AppliedUnreadable { status, cause, .. } => {
            return Error::AppliedUnreadable {
                key: key.clone(),
                status: *status,
                cause: *cause,
            };
        }
        _ => return error,
    };
    match ambiguous {
        Some(cause) if op.mutates() => Error::OutcomeUnknown {
            key: key.clone(),
            cause,
            later,
        },
        _ => error,
    }
}

/// `/api/v1` plus the template with each `{name}` replaced by a checked segment.
fn expand(template: &str, segments: &[&str]) -> Result<String, Error> {
    let mut out = String::from("/api/v1");
    let mut used = 0;
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let end = rest[start..]
            .find('}')
            .ok_or(Error::InvalidInput("internal: unterminated path template"))?;
        let segment = segments
            .get(used)
            .ok_or(Error::InvalidInput("a path parameter is missing"))?;
        if !valid_segment(segment) {
            return Err(Error::InvalidInput(
                "a path parameter must be 1 to 256 characters of letters, digits, '-', '.', '_' or '~'",
            ));
        }
        out.push_str(segment);
        used += 1;
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    if used != segments.len() {
        return Err(Error::InvalidInput("too many path parameters"));
    }
    Ok(out)
}

/// Form only: a segment is never `.`/`..` and never carries a character that changes the route.
fn valid_segment(segment: &str) -> bool {
    (1..=256).contains(&segment.len())
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn percent_encode(value: &str, out: &mut String) {
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
}

fn is_json(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media == "application/json" || media == "application/problem+json"
}

fn parse_json<T: DeserializeOwned>(head: &Head, body: &[u8]) -> Result<T, Error> {
    if !head.content_type.as_deref().is_some_and(is_json) {
        return Err(Error::MalformedResponse(Malformed::WrongContentType));
    }
    serde_json::from_slice(body).map_err(|_| Error::MalformedResponse(Malformed::InvalidJson))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_parameters_are_checked_and_never_change_the_route() {
        let template = "/organizations/{organizationId}/sites/{siteId}";
        assert_eq!(
            expand(template, &["org-1", "a.b_c~d"]).unwrap(),
            "/api/v1/organizations/org-1/sites/a.b_c~d"
        );
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a?b",
            "a#b",
            "a%2Fb",
            "a b",
            "ação",
            &"x".repeat(257),
        ] {
            assert!(expand(template, &["org", bad]).is_err(), "{bad:?}");
        }
        assert!(expand(template, &["only-one"]).is_err());
        assert!(expand(template, &["a", "b", "c"]).is_err());
        assert_eq!(expand("", &[]).unwrap(), "/api/v1");
    }

    #[test]
    fn query_values_are_percent_encoded() {
        let mut out = String::new();
        percent_encode("a b&c=d/é", &mut out);
        assert_eq!(out, "a%20b%26c%3Dd%2F%C3%A9");
    }
}
