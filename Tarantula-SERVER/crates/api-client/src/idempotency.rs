//! `IdempotencyKey` (one per logical mutation) and `Revision` (the `ETag` that `If-Match` quotes).

use std::fmt;

use ring::rand::{SecureRandom, SystemRandom};

use crate::error::{ConfigError, Error};

/// 1 to 128 printable ASCII characters (`src/auth.rs::idempotency_key` on the SERVER).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// 128 random bits as 32 lowercase hexadecimal characters.
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0_u8; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| Error::InvalidInput("no source of randomness"))?;
        Ok(Self(bytes.iter().map(|b| format!("{b:02x}")).collect()))
    }

    /// A key the caller keeps, to resume after the process died (`--idempotency-key`).
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        if (1..=128).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic()) {
            Ok(Self(value))
        } else {
            Err(Error::Config(ConfigError::InvalidIdempotencyKey))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The revision of a resource as the SERVER shows it: the text of an `ETag`, with its quotes (`"3"`).
/// A method that changes a revisioned resource takes one, so it does not compile without it.
#[derive(Clone, Eq, PartialEq)]
pub struct Revision(String);

impl Revision {
    /// Accepts `"3"` (an `ETag` as read) and `3` (what a person types); a weak validator is refused. Whether a
    /// revision is acceptable to a given operation is the SERVER's to say.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let digits = text
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap_or(text);
        // `"0"` is a revision the SERVER really shows (the recovery material that does not exist yet).
        if (1..=19).contains(&digits.len())
            && (digits == "0" || !digits.starts_with('0'))
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            Ok(Self(format!("\"{digits}\"")))
        } else {
            Err(Error::InvalidInput("a revision is a positive integer"))
        }
    }

    /// The header value (`"3"`).
    pub fn as_header(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Revision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Revision({})", self.0)
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_random_and_well_formed() {
        let (a, b) = (
            IdempotencyKey::generate().unwrap(),
            IdempotencyKey::generate().unwrap(),
        );
        assert_ne!(a, b);
        assert_eq!(a.as_str().len(), 32);
        assert!(a.as_str().bytes().all(|c| c.is_ascii_hexdigit()));
        for bad in ["", "has space", "ação", &"x".repeat(129)] {
            assert!(IdempotencyKey::new(bad).is_err(), "{bad:?}");
        }
        assert!(IdempotencyKey::new("x".repeat(128)).is_ok());
    }

    #[test]
    fn a_revision_is_a_quoted_positive_integer() {
        assert_eq!(Revision::parse("3").unwrap().as_header(), "\"3\"");
        assert_eq!(Revision::parse("\"12\"").unwrap().as_header(), "\"12\"");
        for bad in ["", "03", "W/\"3\"", "\"3", "-1", "a", "\"\"", "00", "1 "] {
            assert!(Revision::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(Revision::parse("\"0\"").unwrap().as_header(), "\"0\"");
    }
}
