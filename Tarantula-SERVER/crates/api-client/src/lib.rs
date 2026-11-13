//! `tarantula-api-client` (06-T3): the typed client of the SERVER's administrative API (`/api/v1`), the
//! only door the CLI/TUI use (DEC-029/033/034). It is transport and form only: it decides no authorization,
//! keeps no cache and no queue, and never reports success without a `2xx` from the SERVER.
//!
//! - One async method per operation of `protocol/admin.openapi.yaml`, named after its `operationId` in
//!   snake case (`listSites` is `Client::list_sites`), with typed input and output (`models`). The route,
//!   the `Idempotency-Key` and the `If-Match` of each come from the table in `operations`, which
//!   `tests/coverage.rs` checks against the OpenAPI, so a new operation cannot be forgotten.
//! - Mutations get an `Idempotency-Key` generated once and reused in every repetition; methods that need
//!   `If-Match` take a `Revision`, so they do not compile without it.
//! - Errors are typed (`Error`, `Problem`); text that came from the server is made terminal-safe in
//!   `Display` (`sanitize_for_terminal`).
//! - TLS is verified always (no way to turn it off); `http://` only for loopback; redirects are never
//!   followed; the credential is a `Secret`.

mod api;
mod client;
mod config;
mod error;
mod idempotency;
pub mod models;
mod operation;
pub mod operations;
mod page;
mod secret;
mod transport;

pub use client::{ApiInfo, Client, Download, RawCapture};
pub use config::{Config, DEFAULT_MAX_RESPONSE_BYTES, Retry, Timeouts};
pub use error::{
    ConfigError, Error, Malformed, Phase, Problem, ProblemKind, Result, TlsFailure, TransportError,
    TransportKind, Unreadable, sanitize_for_terminal,
};
pub use hyper::body::Bytes;
pub use idempotency::{IdempotencyKey, Revision};
pub use operation::Operation;
pub use page::{
    Accepted, Collected, DEFAULT_MAX_ITEMS, Page, PageQuery, Pager, Polled, Versioned,
    collect_pages, poll_until,
};
pub use secret::Secret;
