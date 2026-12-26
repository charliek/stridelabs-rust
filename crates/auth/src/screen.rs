//! What a token must look like before its key is looked up.
//!
//! [`crate::Verifier::verify_bearer_claims`] (and so `verify_bearer`) reads
//! the token's `kid` and asks the [`crate::JwksCache`] for it, which may
//! fetch. A [`ScreenPolicy`] decides what is checked first. Under either
//! policy a refusal here is a verdict on the token ([`AuthError::MalformedToken`],
//! [`AuthError::MissingKid`] or [`AuthError::InvalidToken`]), made with no
//! key lookup: no fetch, and never an [`AuthError::Jwks`], an
//! [`AuthError::UnseenKid`] or an [`AuthError::UnusableKey`], whatever the
//! issuer is doing.
//!
//! Neither policy decides whether the token is good: the signature and the
//! claims are checked once a key is in hand, as before.
//!
//! [`check`] runs the same screen on its own, for a consumer with no
//! verifier at hand.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::{decode_header, Algorithm, Header};
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;

use crate::error::AuthError;
use crate::ml_dsa;
use crate::verify::SigningAlgorithm;

/// The longest token [`ScreenPolicy::Strict`] looks at, in bytes: 16 KiB.
/// An access token from slauth is about 1–2 KiB, its RS256 signature
/// alone 342 characters (an ML-DSA-44 one is 3,227, so about 4 KiB); a longer
/// one is refused before anything in it is decoded.
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// The longest `kid` [`ScreenPolicy::Strict`] looks up, in bytes. slauth's
/// are UUIDs (36 bytes); a longer one is refused before the lookup, so it is
/// never held, compared against a key set or logged.
pub const MAX_KID_BYTES: usize = 256;

/// What a [`crate::Verifier`] checks before it looks the token's key up
/// ([`crate::Verifier::screen`]).
///
/// `#[non_exhaustive]`: another policy can join without breaking a
/// consumer's `match`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScreenPolicy {
    /// What every verifier has always done: the header must parse (so its
    /// `alg` is one jsonwebtoken knows, `none` excluded), else
    /// [`AuthError::MalformedToken`]; and it must carry a `kid`, else
    /// [`AuthError::MissingKid`]. Anything else wrong with the token is
    /// found after the key lookup, which may fetch the issuer's set.
    ///
    /// Two things are checked as well where the algorithms accepted are not
    /// RS256 alone ([`crate::ClaimChecks::with_algorithms`]): an `alg` that
    /// is not one of them is [`AuthError::InvalidToken`] ("algorithm is not
    /// accepted"), and an ML-DSA-44 token's header is read strictly (below)
    /// and must name a `kid` that is not empty.
    #[default]
    Basic,
    /// Everything [`ScreenPolicy::Basic`] checks and more, all before the
    /// key lookup, in this order:
    ///
    /// | check | refusal |
    /// |---|---|
    /// | at most [`MAX_TOKEN_BYTES`] | [`AuthError::MalformedToken`] |
    /// | exactly three dot-separated segments, none empty | [`AuthError::MalformedToken`] |
    /// | each segment unpadded base64url (jsonwebtoken's own decoding) | [`AuthError::MalformedToken`] |
    /// | a header jsonwebtoken parses | [`AuthError::MalformedToken`] |
    /// | no `crit` header parameter, whatever its value (`[]` and `null` included) | [`AuthError::InvalidToken`] |
    /// | a payload that is UTF-8 throughout and a JSON object (its members are not read here) | [`AuthError::MalformedToken`] |
    /// | `alg` RS256, or another algorithm the verifier accepts | [`AuthError::InvalidToken`] ("algorithm is not accepted") |
    /// | a `kid`, not empty | [`AuthError::MissingKid`] |
    /// | a `kid` of at most [`MAX_KID_BYTES`] | [`AuthError::InvalidToken`] |
    ///
    /// So a token that cannot verify, or that this crate would only refuse
    /// once a key was in hand (HS256, say), costs no lookup, and can neither
    /// make the cache fetch nor be answered with an outage while the issuer
    /// is down. `crit` is refused in any form because RFC 7515 §4.1.11
    /// requires a recipient to refuse a `crit` naming an extension it does
    /// not support, this crate supports none, and `[]` and `null` are not
    /// valid `crit` values either. The refusal's reason (a fixed phrase,
    /// nothing from the token) is logged at `debug`.
    ///
    /// **An ML-DSA-44 token's header**, where that algorithm is accepted, is
    /// read by this crate, since jsonwebtoken cannot: `alg`, `kid` and `typ`
    /// strings (a `null` `kid` or `typ` is an absent one), no member named
    /// twice, and no `crit` under either policy.
    Strict,
}

/// Whether `token` passes `policy`'s screen: exactly what a
/// [`crate::Verifier`] with that policy ([`crate::Verifier::screen`]) checks
/// before it looks the token's key up, from the same code, and nothing more:
/// no key, no signature, no claims, no I/O.
///
/// For a consumer that answers some tokens with no verifier at hand (an
/// issuer not configured yet, say) and wants a verifier's order: a token
/// this refuses is the token's fault, a 401, whatever the issuer is doing,
/// and only one that passes can be the occasion for an outage's 503. The
/// errors are the screen's ([`ScreenPolicy`] lists them per policy), and a
/// [`ScreenPolicy::Strict`] refusal's reason is logged at `debug`, as a
/// verifier logs it.
///
/// ```
/// use stridelabs_auth::{screen, AuthError, ScreenPolicy};
///
/// // A payload of `{"x":"\xff"}`: not UTF-8, which only the strict screen reads.
/// let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.eyJ4Ijoi_yJ9.AA";
///
/// assert!(matches!(
///     screen::check(token, ScreenPolicy::Strict),
///     Err(AuthError::MalformedToken)
/// ));
/// // The basic screen reads the header alone, which parses and names a kid.
/// assert!(screen::check(token, ScreenPolicy::Basic).is_ok());
/// ```
///
/// This is the screen of a verifier that accepts RS256 alone, the default.
/// [`check_with`] takes the algorithms.
pub fn check(token: &str, policy: ScreenPolicy) -> Result<(), AuthError> {
    check_with(token, policy, &[SigningAlgorithm::Rs256])
}

/// [`check`] for a verifier that accepts `algorithms`
/// ([`crate::ClaimChecks::algorithms`]).
pub fn check_with(
    token: &str,
    policy: ScreenPolicy,
    algorithms: &[SigningAlgorithm],
) -> Result<(), AuthError> {
    screened(token, policy, algorithms).map(|_screened| ())
}

/// A token its screen let through to the key lookup.
#[derive(Debug)]
pub(crate) enum Screened {
    /// jsonwebtoken reads its header, and is what verifies it.
    Jwt { kid: String },
    /// An ML-DSA-44 token, and what a verdict needs of its own header.
    MlDsa44 { kid: String, typ: Option<String> },
}

impl Screened {
    pub(crate) fn kid(&self) -> &str {
        match self {
            Screened::Jwt { kid } | Screened::MlDsa44 { kid, .. } => kid,
        }
    }
}

const CRIT: &str = "critical header parameters are not supported";
const ALGORITHM: &str = "algorithm is not accepted";

/// `token`, if `policy` lets it through to the key lookup of a verifier that
/// accepts `algorithms`: the one implementation of the screen, behind
/// [`check`], [`check_with`] and the verifier.
pub(crate) fn screened(
    token: &str,
    policy: ScreenPolicy,
    algorithms: &[SigningAlgorithm],
) -> Result<Screened, AuthError> {
    match policy {
        ScreenPolicy::Basic => basic(token, algorithms),
        ScreenPolicy::Strict => strict(token, algorithms).map_err(|(reason, err)| {
            tracing::debug!(reason, "bearer token refused before the key lookup");
            err
        }),
    }
}

/// Whether a header jsonwebtoken reads names an algorithm in `algorithms`:
/// the one of them it knows is RS256.
fn accepts(algorithms: &[SigningAlgorithm], header: &Header) -> bool {
    header.alg == Algorithm::RS256 && algorithms.contains(&SigningAlgorithm::Rs256)
}

/// [`ScreenPolicy::Basic`]'s checks.
fn basic(token: &str, algorithms: &[SigningAlgorithm]) -> Result<Screened, AuthError> {
    let invalid = |reason: &str| AuthError::InvalidToken(reason.to_owned());

    if algorithms.contains(&SigningAlgorithm::MlDsa44) {
        if let Some(header) = ml_dsa::Header::of(token) {
            if header.crit {
                return Err(invalid(CRIT));
            }
            return match header.kid {
                Some(kid) if !kid.is_empty() => Ok(Screened::MlDsa44 {
                    kid,
                    typ: header.typ,
                }),
                _ => Err(AuthError::MissingKid),
            };
        }
    }
    let header = decode_header(token).map_err(|_| AuthError::MalformedToken)?;
    // With RS256 alone, any other algorithm is refused where it always was:
    // after the key lookup.
    if algorithms != [SigningAlgorithm::Rs256] && !accepts(algorithms, &header) {
        return Err(invalid(ALGORITHM));
    }
    let kid = header.kid.ok_or(AuthError::MissingKid)?;
    Ok(Screened::Jwt { kid })
}

/// [`ScreenPolicy::Strict`]'s checks, in its table's order; a refusal comes
/// with its reason for the log line.
fn strict(
    token: &str,
    algorithms: &[SigningAlgorithm],
) -> Result<Screened, (&'static str, AuthError)> {
    let malformed = |reason| (reason, AuthError::MalformedToken);
    let invalid = |reason: &'static str| (reason, AuthError::InvalidToken(reason.to_owned()));

    if token.len() > MAX_TOKEN_BYTES {
        return Err(malformed("over the size bound"));
    }
    let mut segments = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(malformed("not three segments"));
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(malformed("an empty segment"));
    }
    let (Ok(header_json), Ok(payload_json), Ok(_)) = (
        URL_SAFE_NO_PAD.decode(header),
        URL_SAFE_NO_PAD.decode(payload),
        URL_SAFE_NO_PAD.decode(signature),
    ) else {
        return Err(malformed("a segment that is not unpadded base64url"));
    };
    let ml_dsa = algorithms
        .contains(&SigningAlgorithm::MlDsa44)
        .then(|| ml_dsa::Header::read(&header_json))
        .flatten();
    let (accepted, has_crit, kid, ml_dsa_typ) = match ml_dsa {
        Some(header) => (true, header.crit, header.kid, Some(header.typ)),
        None => {
            // `decode_header`'s own parse, on the bytes decoded above:
            // jsonwebtoken refuses a header whose `alg` it does not know,
            // `none` included.
            let header: Header =
                serde_json::from_slice(&header_json).map_err(|_| malformed("not a JWT header"))?;
            // `Header::crit` cannot tell `"crit": null` from no `crit`; the
            // member can. (The header just parsed, so it is a JSON object.)
            let has_crit =
                serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&header_json)
                    .map_or(true, |members| members.contains_key("crit"));
            (accepts(algorithms, &header), has_crit, header.kid, None)
        }
    };
    if has_crit {
        return Err(invalid(CRIT));
    }
    // UTF-8 first, and whole: skipping the members below does not validate
    // the strings it skips, and JSON text is UTF-8 (RFC 8259 §8.1).
    let Ok(payload_text) = std::str::from_utf8(&payload_json) else {
        return Err(malformed("a payload that is not UTF-8"));
    };
    if serde_json::from_str::<JsonObject>(payload_text).is_err() {
        return Err(malformed("a payload that is not a JSON object"));
    }
    if !accepted {
        return Err(invalid(ALGORITHM));
    }
    match kid {
        None => Err(("no kid", AuthError::MissingKid)),
        Some(kid) if kid.is_empty() => Err(("an empty kid", AuthError::MissingKid)),
        Some(kid) if kid.len() > MAX_KID_BYTES => Err(invalid("key id is too long")),
        Some(kid) => Ok(match ml_dsa_typ {
            Some(typ) => Screened::MlDsa44 { kid, typ },
            None => Screened::Jwt { kid },
        }),
    }
}

/// A JSON object, its members skipped without being kept. Anything else (an
/// array, a string, a number, `null`, text that is not JSON, an object with
/// trailing bytes) fails to deserialize.
struct JsonObject;

impl<'de> Deserialize<'de> for JsonObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<JsonObject, D::Error> {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = JsonObject;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<JsonObject, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(JsonObject)
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }
}

#[cfg(test)]
mod tests;
