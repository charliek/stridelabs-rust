//! Why a token was rejected — and, just as importantly, what that answer is
//! allowed to say.
//!
//! # The redaction rule
//!
//! **No variant of [`AuthError`] carries any part of the token.** Not the
//! token, not a claim value, not the `kid`. Every one of those is
//! attacker-supplied on precisely the requests that produce an error, and
//! these strings end up in logs and (via the `http` feature) potentially near
//! a response body. A fixed message per failure mode is enough to debug with
//! and gives a prober nothing to work with.
//!
//! [`AuthError::InvalidToken`] is the one variant with a payload derived from
//! the token at all, and even it is a *classification*: the `jsonwebtoken`
//! error kind is mapped to one of a fixed set of phrases by the crate's
//! `invalid_token`, never rendered with `Display`. That is a deliberate
//! departure from the original implementation this crate replaced, whose
//! `format!("token rejected: {e}")` could quote the claim value that failed
//! to deserialize.
//!
//! # Why this crate has its own error type
//!
//! `AuthError` is a plain `thiserror` enum with no HTTP in it, so the crate's
//! default build doesn't drag in `stridelabs-http` (or axum, or anything that
//! knows what a status code is). Services that use the house error type turn
//! on the `http` feature and get the [`From`] impl below.

/// Why an access token was not accepted.
///
/// `#[non_exhaustive]`: a new failure mode is a new variant, and that must
/// not break a consumer's `match`. Map with a wildcard arm, and decide there
/// whether an unknown variant is the server's fault or the token's.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// No `Authorization: Bearer …` header on the request.
    #[error("missing bearer token")]
    MissingToken,
    /// Not a JWT at all — the header couldn't be decoded; or, under
    /// [`crate::ScreenPolicy::Strict`], the token failed one of its
    /// structural checks (its size, its three segments, the header, the
    /// payload). Either way no key was looked up.
    #[error("malformed token")]
    MalformedToken,
    /// The JWT header has no `kid`, so there is no way to say which of the
    /// issuer's keys should have signed it. slauth always sets one. Under
    /// [`crate::ScreenPolicy::Strict`] an empty `kid` is missing too.
    #[error("token is missing a key id")]
    MissingKid,
    /// The token's `kid` is not in a JWKS still inside its TTL — one just
    /// refetched, or, inside the refetch floor
    /// ([`crate::MIN_REFETCH_INTERVAL`] at the defaults; see [`crate::jwks`]),
    /// one that lacks a kid an earlier fetched set held (a retired key) — or
    /// names only keys unfit for RS256 signatures: not RSA, or an `alg`,
    /// `use` or `key_ops` that says otherwise (an encryption key, say), and
    /// for ML-DSA-44 ones too, where the checks accept that. Only
    /// a set inside its TTL gives this verdict; without one the answer is
    /// [`AuthError::Jwks`].
    #[error("token signed by an unknown key")]
    UnknownKid,
    /// Inside the refetch floor, the token's `kid` is in no set this cache
    /// has fetched, and the refetch that could find it was suppressed: the
    /// issuer may have rotated to a key not fetched yet, or the kid is
    /// forged. The token is refused either way; unlike
    /// [`AuthError::UnknownKid`], this is no verdict from the issuer, so the
    /// house mappings treat it as a temporary server-side condition (a 503,
    /// as for [`AuthError::Jwks`]), and the next lookup past the floor
    /// refetches.
    #[error("token signed by a key not seen yet; refetch suppressed")]
    UnseenKid,
    /// Signature, `iss`, `aud`, `exp` or claim-shape check failed. The
    /// payload is a fixed classification (a fixed phrase per
    /// `jsonwebtoken` error kind), never token-derived text.
    #[error("token rejected: {0}")]
    InvalidToken(String),
    /// No `email` claim, or an empty one.
    #[error("token is missing an email claim")]
    MissingEmail,
    /// No `sub` claim, or an empty one.
    #[error("token is missing a subject claim")]
    MissingSubject,
    /// The issuer's JWKS could not be fetched or parsed, or held no keys at
    /// all (an empty set is a failed fetch, never cached), or the cache holds
    /// no set inside its TTL and could not get one for this lookup (each
    /// case is listed on [`crate::JwksCache::jwks_for_kid`]). A set past its
    /// TTL is never served. It is no verdict on the token, so it is a 503
    /// ([`AuthError::is_unavailable`]). The payload
    /// names the failure but never the JWKS URL, whose query string or
    /// userinfo may hold a credential: a `reqwest::Error` is rendered
    /// `without_url()`.
    #[error("JWKS unavailable: {0}")]
    Jwks(String),
    /// Only from a [`crate::JwksCache`] built with
    /// [`report_unusable_keys(true)`](crate::JwksCache::report_unusable_keys):
    /// the issuer's key set, inside its TTL, holds the token's `kid`, but no
    /// key under it can verify an RS256 signature (nor an ML-DSA-44 one, where
    /// the checks accept that), for the reason given: that of the first key
    /// under the kid, as an RS256 key, so a broken ML-DSA-44 key is
    /// [`UnusableReason::NotRsa`]. It is refused before any signature
    /// check, after at most one refetch per refetch floor (see
    /// [`crate::jwks`]).
    ///
    /// The issuer published that kid, so the defect is the issuer's, not the
    /// token's: map it where [`AuthError::Jwks`] goes (a 503), as the house
    /// mappings do, so a broken key entry does not sign out every holder of
    /// a valid token. Like every variant it carries no kid, although this kid
    /// is the issuer's own value: log the reason, and find the key in the
    /// issuer's set.
    #[error("no key under the token's key id can verify RS256: {0}")]
    UnusableKey(UnusableReason),
}

impl AuthError {
    /// Whether this says nothing about the token: the issuer's keys could not
    /// be had, or the one the token names not yet, or cannot be used
    /// ([`AuthError::Jwks`], [`AuthError::UnseenKid`],
    /// [`AuthError::UnusableKey`]). Answer it with a `503`, so the client
    /// keeps its token and retries; everything else is a verdict on the
    /// token, a `401`.
    ///
    /// The one place that line is drawn: the `http` feature's mapping and
    /// stridelabs-mcp's endpoint both ask it, and a consumer that maps
    /// `AuthError` itself can.
    pub fn is_unavailable(&self) -> bool {
        // No wildcard: a new variant has to be put on one side or the other.
        match self {
            AuthError::Jwks(_) | AuthError::UnseenKid | AuthError::UnusableKey(_) => true,
            AuthError::MissingToken
            | AuthError::MalformedToken
            | AuthError::MissingKid
            | AuthError::UnknownKid
            | AuthError::InvalidToken(_)
            | AuthError::MissingEmail
            | AuthError::MissingSubject => false,
        }
    }
}

/// Why no key under a kid can verify an RS256 signature
/// ([`AuthError::UnusableKey`]): the first key's reason, a fixed phrase.
///
/// `#[non_exhaustive]`: a new reason is a new variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum UnusableReason {
    /// Not an RSA key: an EC, OKP or `oct` key, or a key type jsonwebtoken
    /// does not model.
    #[error("not an RSA key")]
    NotRsa,
    /// An RSA key whose `n` or `e` is missing, not a string, not unpadded
    /// base64url, empty, or not in minimal form (a leading zero octet); whose
    /// `e` is even, 1, or over 33 bits; or whose `n` is even. The RS256
    /// verifier (aws-lc-rs) refuses each.
    #[error("its n or e is missing or malformed")]
    MalformedComponents,
    /// An RSA key whose modulus is outside 2048–8192 bits, the sizes the
    /// RS256 verifier accepts.
    #[error("its modulus is not 2048 to 8192 bits")]
    ModulusSize,
    /// An `alg` other than `RS256`.
    #[error("its alg is not RS256")]
    Alg,
    /// A `use` other than `sig`.
    #[error("its use is not sig")]
    Use,
    /// A `key_ops` without `verify`.
    #[error("its key_ops exclude verify")]
    KeyOps,
}

/// Classify a `jsonwebtoken` failure into an [`AuthError::InvalidToken`].
///
/// The mapping is total but lossy on purpose: several distinct kinds collapse
/// onto the same phrase, because the extra precision would only ever be
/// useful to someone trying to shape a token that gets through.
pub(crate) fn invalid_token(err: &jsonwebtoken::errors::Error) -> AuthError {
    use jsonwebtoken::errors::ErrorKind;

    let reason = match err.kind() {
        ErrorKind::InvalidSignature => "signature is invalid",
        ErrorKind::ExpiredSignature => "token has expired",
        ErrorKind::ImmatureSignature => "token is not valid yet",
        ErrorKind::InvalidIssuer => "issuer is not accepted",
        ErrorKind::InvalidAudience => "audience is not accepted",
        ErrorKind::InvalidSubject => "subject is not accepted",
        ErrorKind::InvalidAlgorithm | ErrorKind::InvalidAlgorithmName => {
            "algorithm is not accepted"
        }
        ErrorKind::MissingRequiredClaim(_) => "a required claim is missing",
        // `Json` means the claims deserialized badly — its `Display` can
        // quote the offending value, so it is classified like the rest.
        ErrorKind::Json(_) => "claims are malformed",
        // Everything else (base64, UTF-8, key-shape and the non-exhaustive
        // tail) means the bytes we were handed aren't a usable token.
        _ => "token is malformed",
    };
    AuthError::InvalidToken(reason.to_string())
}

/// Map an authentication failure onto the house HTTP error type.
///
/// - A failure that is no verdict on the token ([`AuthError::is_unavailable`]:
///   this service couldn't get or use the issuer's keys) becomes
///   `AppError::ServiceUnavailable`, so the detail is logged and the client
///   gets a 503 with a fixed body: it keeps its token and retries. It is the
///   status stridelabs-mcp's endpoint answers the same failure with.
/// - Everything else becomes `AppError::Unauthorized` with a **single generic
///   message**, deliberately not the specific reason. That payload is
///   returned to the client verbatim, and telling a caller *which* check
///   failed ("audience is not accepted" vs "signature is invalid") is a free
///   oracle for anyone assembling a token. The specific `AuthError` is still
///   available to the caller before the conversion, which is where it
///   belongs: in a log line, not a response.
#[cfg(feature = "http")]
impl From<AuthError> for stridelabs_http::AppError {
    fn from(err: AuthError) -> stridelabs_http::AppError {
        if !err.is_unavailable() {
            return stridelabs_http::AppError::Unauthorized(
                "invalid or missing credentials".into(),
            );
        }
        let detail = match err {
            AuthError::Jwks(detail) => detail,
            err => err.to_string(),
        };
        stridelabs_http::AppError::ServiceUnavailable(anyhow::anyhow!("slauth JWKS: {detail}"))
    }
}

#[cfg(all(test, feature = "http"))]
mod http_tests {
    use http::StatusCode;
    use stridelabs_http::AppError;

    use super::*;

    /// The status, and the detail the log line gets but the client does not.
    #[test]
    fn what_is_no_verdict_on_the_token_is_a_503_with_its_detail_kept_back() {
        for (err, expected) in [
            (
                AuthError::Jwks("endpoint returned 503".into()),
                "slauth JWKS: endpoint returned 503",
            ),
            (
                AuthError::UnseenKid,
                "slauth JWKS: token signed by a key not seen yet; refetch suppressed",
            ),
            (
                AuthError::UnusableKey(UnusableReason::ModulusSize),
                "slauth JWKS: no key under the token's key id can verify RS256: \
                 its modulus is not 2048 to 8192 bits",
            ),
        ] {
            assert!(err.is_unavailable(), "{expected}");
            let app: AppError = err.into();

            assert_eq!(app.status(), StatusCode::SERVICE_UNAVAILABLE, "{expected}");
            assert!(!app.to_string().contains("JWKS"), "{app}");
            let AppError::ServiceUnavailable(detail) = app else {
                panic!("{expected}: not ServiceUnavailable");
            };
            assert_eq!(detail.to_string(), expected);
        }
    }

    #[test]
    fn every_other_failure_is_a_generic_401() {
        let cases = [
            AuthError::MissingToken,
            AuthError::MalformedToken,
            AuthError::MissingKid,
            AuthError::UnknownKid,
            AuthError::InvalidToken("signature is invalid".into()),
            AuthError::MissingEmail,
            AuthError::MissingSubject,
        ];

        for err in cases {
            let reason = err.to_string();
            assert!(!err.is_unavailable(), "{reason}");
            let app: AppError = err.into();

            assert_eq!(app.status(), StatusCode::UNAUTHORIZED, "{reason}");
            assert_eq!(
                app.to_string(),
                "invalid or missing credentials",
                "the specific reason must not reach the client ({reason})"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::errors::{Error as JwtError, ErrorKind};

    use super::*;

    #[test]
    fn jsonwebtoken_errors_are_classified_not_rendered() {
        let cases = [
            (ErrorKind::InvalidSignature, "signature is invalid"),
            (ErrorKind::ExpiredSignature, "token has expired"),
            (ErrorKind::InvalidIssuer, "issuer is not accepted"),
            (ErrorKind::InvalidAudience, "audience is not accepted"),
            (ErrorKind::InvalidAlgorithm, "algorithm is not accepted"),
            (ErrorKind::InvalidToken, "token is malformed"),
        ];

        for (kind, expected) in cases {
            let AuthError::InvalidToken(reason) = invalid_token(&JwtError::from(kind)) else {
                unreachable!("invalid_token only ever builds InvalidToken");
            };
            assert_eq!(reason, expected);
        }
    }

    #[test]
    fn malformed_claims_do_not_leak_the_offending_value() {
        // A claims-shape failure is the case where `Display` on the original
        // error would quote token content back at us.
        let json_err: serde_json::Error =
            serde_json::from_str::<u8>("\"hunter2\"").expect_err("must not parse");
        assert!(json_err.to_string().contains("hunter2"), "premise check");

        let err = invalid_token(&JwtError::from(ErrorKind::Json(json_err.into())));

        assert_eq!(err.to_string(), "token rejected: claims are malformed");
        assert!(!err.to_string().contains("hunter2"));
    }
}
