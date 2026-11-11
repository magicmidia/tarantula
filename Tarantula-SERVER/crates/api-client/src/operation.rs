//! What the client knows about one operation of the OpenAPI: its route and the parts of the contract that
//! change how a call is made (does it take `Idempotency-Key`? `If-Match`? is it safe to repeat?). The table
//! of all of them is `operations.rs`; `tests/coverage.rs` compares it with `protocol/admin.openapi.yaml`.

#[derive(Debug, Eq, PartialEq)]
pub struct Operation {
    pub id: &'static str,
    /// `GET`, `POST`, `PUT`, `PATCH` or `DELETE`.
    pub method: &'static str,
    /// Relative to `/api/v1`, with `{name}` placeholders as in the OpenAPI.
    pub path: &'static str,
    /// Declares the `Idempotency-Key` header: the client generates one per logical mutation.
    pub idempotency_key: bool,
    /// Declares the `If-Match` header: the method requires a `Revision`.
    pub if_match: bool,
    /// `x-idempotent-by-nature`: repeating the same request has the same effect without a key.
    pub idempotent_by_nature: bool,
    /// `x-read-only`: a `POST` that changes nothing.
    pub read_only: bool,
    /// Needs a credential (`security: bearerAuth`); `login` and the handshake do not, and never get one.
    pub authenticated: bool,
    /// `role`, `denied` or `self` (`x-service-access`): informative for the callers, not used to decide.
    pub service_access: &'static str,
}

/// What may be repeated after a failure whose outcome is not known.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Replay {
    /// A read: repeated only when the request certainly did not run (before sending, `429`, `503`).
    Read,
    /// A mutation with a key or idempotent by nature: also repeated after an ambiguous failure.
    Safe,
    /// A mutation with neither: repeated only before anything was sent (and on `429`).
    Never,
}

impl Operation {
    pub(crate) fn replay(&self) -> Replay {
        if self.method == "GET" || self.read_only {
            Replay::Read
        } else if self.idempotency_key || self.idempotent_by_nature {
            Replay::Safe
        } else {
            Replay::Never
        }
    }

    pub(crate) fn mutates(&self) -> bool {
        !matches!(self.replay(), Replay::Read)
    }
}

/// `GET /api/v1`: the handshake. Not an operation of the OpenAPI document.
pub(crate) static API_INFO: Operation = Operation {
    id: "apiInfo",
    method: "GET",
    path: "",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: false,
    service_access: "role",
};
