//! ML-DSA-44 (FIPS 204; in tokens and key sets, RFC 9964): what jsonwebtoken
//! 11 cannot do, and no more.
//!
//! jsonwebtoken neither reads a header whose `alg` is `ML-DSA-44` nor keeps
//! that `alg` when it reads a key set. So this module reads the token's
//! header ([`Header`]) and the published keys ([`published_keys`]) itself,
//! strictly, and checks the signature with aws-lc-rs ([`decode`]). The claims
//! are still jsonwebtoken's to judge, by the same `Validation` as an RS256
//! token's: there is no second copy of those rules.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::LazyLock;

use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_44};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Validation};
use serde::de::{DeserializeOwned, Deserializer, MapAccess, Visitor};
use serde::Deserialize;

use crate::answer::members;
use crate::error::{invalid_token, AuthError};
use crate::json::Json;

/// The algorithm's name, in a token's header and on a key (RFC 9964 §5).
pub(crate) const NAME: &str = "ML-DSA-44";

/// An ML-DSA-44 public key's length (FIPS 204, table 2).
const PUBLIC_KEY_BYTES: usize = 1312;

/// An ML-DSA-44 token's own header, as far as a verdict reads it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) kid: Option<String>,
    pub(crate) typ: Option<String>,
    /// Whether there is a `crit` member, whatever its value.
    pub(crate) crit: bool,
}

impl Header {
    /// `json` as an ML-DSA-44 token's header, or `None` when it is not one:
    /// not one JSON object, a member named twice (whichever it is), another
    /// `alg`, a `kid` or `typ` that is neither a string nor `null`, which
    /// is read as absent, as jsonwebtoken reads it, or another member that
    /// jsonwebtoken would refuse the header for ([`OtherMembers`]).
    pub(crate) fn read(json: &[u8]) -> Option<Header> {
        let mut members = members(json)?;
        if members.get("alg").and_then(Json::as_str) != Some(NAME) {
            return None;
        }
        serde_json::from_slice::<OtherMembers>(json).ok()?;
        let mut text = |name| match members.remove(name) {
            None | Some(Json::Null) => Some(None),
            Some(Json::String(text)) => Some(Some(text)),
            Some(_) => None,
        };
        Some(Header {
            kid: text("kid")?,
            typ: text("typ")?,
            crit: members.contains_key("crit"),
        })
    }

    /// [`Header::read`] on the header of `token`, which must have exactly
    /// three segments.
    pub(crate) fn of(token: &str) -> Option<Header> {
        let mut segments = token.split('.');
        let (Some(header), Some(_), Some(_), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return None;
        };
        Header::read(&URL_SAFE_NO_PAD.decode(header).ok()?)
    }
}

/// The members no verdict reads, with the types jsonwebtoken's `Header` gives
/// them: a header that has one of another type is refused before the key
/// lookup, as an RS256 token's is, not after a fetch.
#[derive(Deserialize)]
#[expect(dead_code, reason = "read for their types alone")]
struct OtherMembers {
    cty: Option<String>,
    jku: Option<String>,
    jwk: Option<Jwk>,
    x5u: Option<String>,
    x5c: Option<Vec<String>>,
    x5t: Option<String>,
    #[serde(rename = "x5t#S256")]
    x5t_s256: Option<String>,
    enc: Option<String>,
    zip: Option<String>,
    url: Option<String>,
    nonce: Option<String>,
}

/// A published ML-DSA-44 public key, of the right length by construction.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PublicKey(Box<[u8; PUBLIC_KEY_BYTES]>);

/// Public, but 1,312 numbers in a log line help nobody.
impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(..)")
    }
}

/// The ML-DSA-44 keys in `jwks_json`, the key set as it was fetched: per
/// `kid`, the first one that can verify. Any other key is not here, whatever
/// is wrong with it, and a text that is no key set holds none.
pub(crate) fn published_keys(jwks_json: &[u8]) -> HashMap<String, PublicKey> {
    #[derive(Deserialize)]
    struct Published {
        keys: Vec<Entry>,
    }

    let mut usable = HashMap::new();
    if let Ok(published) = serde_json::from_slice::<Published>(jwks_json) {
        for (kid, key) in published.keys.iter().filter_map(Entry::usable) {
            usable.entry(kid).or_insert(key);
        }
    }
    usable
}

/// One entry of a key set: its members, or `None` when it names one twice.
/// (That is this entry's defect alone, so it is not an error, which would
/// lose the whole set.)
struct Entry(Option<BTreeMap<String, Json>>);

impl Entry {
    /// This entry's `kid` and key, if it is a public key for ML-DSA-44
    /// signatures (RFC 9964 §3): `kty` `AKP`, `alg` exactly `ML-DSA-44`
    /// (required on such a key, and the only thing that says which algorithm
    /// it is for), a `pub` of the right length in unpadded base64url, `use`
    /// absent or `sig`, `key_ops` absent or holding `verify`, and no `priv`,
    /// which a published key must not have.
    fn usable(&self) -> Option<(String, PublicKey)> {
        let members = self.0.as_ref()?;
        let text = |name: &str| members.get(name).and_then(Json::as_str);
        let for_signatures = match members.get("use") {
            None => true,
            Some(key_use) => key_use.as_str() == Some("sig"),
        };
        let for_verifying = match members.get("key_ops") {
            None => true,
            Some(Json::Array(ops)) => ops.iter().any(|op| op.as_str() == Some("verify")),
            Some(_) => false,
        };
        let fit = text("kty") == Some("AKP")
            && text("alg") == Some(NAME)
            && for_signatures
            && for_verifying
            && !members.contains_key("priv");
        if !fit {
            return None;
        }
        let key = URL_SAFE_NO_PAD.decode(text("pub")?).ok()?;
        let key = key.into_boxed_slice().try_into().ok()?;
        Some((text("kid")?.to_owned(), PublicKey(key)))
    }
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Entry, D::Error> {
        struct EntryVisitor;

        impl<'de> Visitor<'de> for EntryVisitor {
            type Value = Entry;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entry, A::Error> {
                let (mut members, mut repeated) = (BTreeMap::new(), false);
                while let Some((name, value)) = map.next_entry::<String, Json>()? {
                    repeated |= members.insert(name, value).is_some();
                }
                Ok(Entry((!repeated).then_some(members)))
            }
        }

        deserializer.deserialize_map(EntryVisitor)
    }
}

/// Whether `signature`, a token's third segment, is `key`'s over exactly
/// `signed`, its first two as they were sent. The refusals are an RS256
/// signature's: not base64url is a malformed token, anything else (a wrong
/// length included) an invalid signature.
fn verify(signed: &str, signature: &str, key: &PublicKey) -> Result<(), ErrorKind> {
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(ErrorKind::Base64)?;
    UnparsedPublicKey::new(&ML_DSA_44, key.0.as_slice())
        .verify(signed.as_bytes(), &signature)
        .map_err(|_| ErrorKind::InvalidSignature)
}

/// The claims of `token`, once `key` has verified its signature, under
/// `validation`: jsonwebtoken's `decode`, for the algorithm it lacks.
///
/// jsonwebtoken has no way to judge claims without a signature it verifies
/// itself. So, only after the ML-DSA signature has passed, the payload segment
/// is signed again, byte for byte as it was sent, with an HS256 key made at
/// random once per process, and `decode` runs on that, its `validation`
/// unchanged but for the algorithm. **Neither that key nor that token leaves
/// this function**, and a token from outside gets here only as an ML-DSA-44
/// one, whose signature is checked first, so no HS256 token can stand in for
/// it. The header is replaced too: a caller judges the token's own.
pub(crate) fn decode<C: DeserializeOwned>(
    token: &str,
    key: &PublicKey,
    mut validation: Validation,
) -> Result<C, AuthError> {
    static INTERNAL_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);

    let refused = |kind: ErrorKind| invalid_token(&kind.into());
    let (signed, signature) = token
        .rsplit_once('.')
        .ok_or_else(|| refused(ErrorKind::InvalidToken))?;
    verify(signed, signature, key).map_err(refused)?;

    let (_header, payload) = signed
        .split_once('.')
        .ok_or_else(|| refused(ErrorKind::InvalidToken))?;
    // {"alg":"HS256"}
    let internal = format!("eyJhbGciOiJIUzI1NiJ9.{payload}");
    let mac = jsonwebtoken::crypto::sign(
        internal.as_bytes(),
        &EncodingKey::from_secret(&*INTERNAL_KEY),
        Algorithm::HS256,
    )
    .map_err(|err| invalid_token(&err))?;
    validation.algorithms = vec![Algorithm::HS256];
    jsonwebtoken::decode::<C>(
        format!("{internal}.{mac}"),
        &DecodingKey::from_secret(&*INTERNAL_KEY),
        &validation,
    )
    .map(|data| data.claims)
    .map_err(|err| invalid_token(&err))
}

#[cfg(test)]
mod tests;
