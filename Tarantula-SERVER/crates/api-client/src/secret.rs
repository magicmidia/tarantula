//! `Secret`: a text that must never be printed (session, service token, password, TOTP code).
//!
//! It is wiped from memory when dropped, has no `Display`, and its `Debug` is redacted, so a `{:?}` of
//! any request, response, configuration or error that holds one cannot leak it (CONTRATO-CLI rule 3).
//! The only ways out are `expose` (for the one place that must send it) and `Serialize` (the request
//! body of the operation that carries it). The buffers of `hyper`/`serde_json` that pass the text on
//! are NOT wiped: a declared limit of using stock components (as in `collections_cli.rs`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// The text. Call it only where it must leave the process (the `Authorization` header, a request body).
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Constant time, so a comparison of secrets (tests, a stored credential against a given one) leaks nothing.
impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (self.0.as_bytes(), other.0.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0_u8, |diff, (x, y)| diff | (x ^ y)) == 0
    }
}

impl Eq for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(<redacted>)")
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_never_printed() {
        let secret = Secret::new("tsa_planted-secret-value");
        assert!(!format!("{secret:?}").contains("planted"));
        assert!(!format!("{:?}", Some(&secret)).contains("planted"));
        // Control: the one deliberate way out still works.
        assert_eq!(secret.expose(), "tsa_planted-secret-value");
        assert_eq!(
            serde_json::to_string(&secret).unwrap(),
            "\"tsa_planted-secret-value\""
        );
    }
}
