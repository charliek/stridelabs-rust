//! A string that never prints: tokens, codes, verifiers and `state`.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use subtle::ConstantTimeEq;

/// A secret string. `Debug` and `Display` print `[redacted]`, so a secret
/// inside any `Debug` value, log field or panic message stays hidden; the only
/// way to the value is [`Secret::expose`], which names the intent at the call.
///
/// Memory is not wiped when one is dropped.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The value, for the one place that must send or store it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Compare without telling, by the time it takes, where the first
    /// difference is.
    pub(crate) fn matches(&self, other: &str) -> bool {
        self.0.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.matches(&other.0)
    }
}

impl Eq for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// 256 random bits, base64url without padding (43 characters): a `state`, a
/// `nonce`, a PKCE verifier, or the value of an app's session cookie.
pub fn random_token() -> Secret {
    Secret(URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_never_show_the_value() {
        let secret = Secret::new("rt-abc123");
        assert_eq!(format!("{secret:?} {secret}"), "[redacted] [redacted]");
        assert_eq!(format!("{:?}", Some(&secret)), "Some([redacted])");
        assert_eq!(secret.expose(), "rt-abc123");
    }

    #[test]
    fn only_the_same_value_matches() {
        let secret = Secret::new("state-12345");
        assert!(secret.matches("state-12345"));
        for other in ["state-12346", "state-1234", "state-123456", ""] {
            assert!(!secret.matches(other), "{other}");
        }
    }

    #[test]
    fn random_tokens_are_long_url_safe_and_distinct() {
        let (a, b) = (random_token(), random_token());
        assert_eq!(a.expose().len(), 43);
        assert!(a
            .expose()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert!(a != b);
    }
}
