//! Proving to slauth which app is asking: signed client assertions
//! (`private_key_jwt`, RFC 7523), feature `client-assertion`.
//!
//! slauth has no shared client secrets. An app's backend holds a private key,
//! slauth's registry its public half, and each request that needs the app's
//! identity carries a short JWT signed with the key. [`AssertionSigner`]
//! makes those JWTs. `Introspector` (feature `introspection`) is its first
//! user; the signer names no endpoint, because an assertion is addressed to
//! the issuer and slauth reads the same one at every endpoint that takes one.
//!
//! ```no_run
//! # fn load() -> String { String::new() }
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use stridelabs_auth::AssertionSigner;
//!
//! // The PKCS#8 PEM `slauth admin client-key new` wrote, from the app's
//! // secret store.
//! let pem: String = load();
//! let signer = AssertionSigner::from_pkcs8_pem("my-app-server", "https://auth.example.com", &pem)?;
//! // The registry's `kid` for this key: a wrong or stale key shows at boot.
//! println!("slauth client key {}", signer.thumbprint());
//! # Ok(())
//! # }
//! ```
//!
//! # What is signed
//!
//! - Header: `alg` (`EdDSA`, `ES256` or `ML-DSA-44`, by the key), `typ`
//!   `client-authentication+jwt`, and always `kid`, the key's RFC 7638
//!   thumbprint, which is how slauth picks among an app's registered keys.
//! - Claims: `iss` and `sub` both the client id, `aud` the issuer exactly,
//!   `iat` now, `exp` [`ASSERTION_LIFETIME`] later, and a random 128-bit
//!   `jti`.
//!
//! **An assertion is good for one request.** slauth spends its `jti` whatever
//! the outcome, so a retry signs a new one. [`ClientAssertion`] is not
//! `Clone`, to keep that visible.
//!
//! An ML-DSA-44 assertion is about 3.6 KB for a short client id, where the
//! others are about 400 bytes. It travels in a form's body, never in a header
//! or an address.
//!
//! # Never the key
//!
//! No error here, and no `Debug`, holds key material or an assertion: errors
//! are fixed strings, [`AssertionSigner`]'s `Debug` shows the client id, the
//! issuer and the public thumbprint, and [`ClientAssertion`]'s shows nothing.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
    ML_DSA_44_SIGNING,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::config::redact_issuer;
use crate::ml_dsa;

/// The `client_assertion_type` of every [`ClientAssertion`] (RFC 7523 §2.2).
pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// From an assertion's `iat` to its `exp`: the longest slauth accepts.
pub const ASSERTION_LIFETIME: Duration = Duration::from_secs(60);

/// The longest client id, in bytes: slauth's limit on `iss` and `sub`.
const MAX_CLIENT_ID_BYTES: usize = 255;

/// The header `typ` of a client assertion.
const ASSERTION_TYP: &str = "client-authentication+jwt";

/// The algorithm a key signs with. slauth accepts these and no other, and
/// `ML-DSA-44` only from the release that takes such client keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AssertionAlgorithm {
    /// `EdDSA`, with an Ed25519 key.
    EdDsa,
    /// `ES256`, with a P-256 key.
    Es256,
    /// `ML-DSA-44`, the smallest parameter set of FIPS 204, a post-quantum
    /// signature (RFC 9964), with a key of that set.
    MlDsa44,
}

impl AssertionAlgorithm {
    /// The JWS `alg` value: `"EdDSA"`, `"ES256"` or `"ML-DSA-44"`.
    pub fn as_str(self) -> &'static str {
        match self {
            AssertionAlgorithm::EdDsa => "EdDSA",
            AssertionAlgorithm::Es256 => "ES256",
            AssertionAlgorithm::MlDsa44 => ml_dsa::NAME,
        }
    }
}

/// Why an [`AssertionSigner`] could not be built: a startup configuration
/// error. The messages are fixed and quote nothing they were given.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AssertionSignerError {
    /// The client id is empty or longer than 255 bytes.
    #[error("a client id is 1 to 255 bytes")]
    ClientId,
    /// The issuer is empty.
    #[error("the issuer is empty")]
    Issuer,
    /// Not text holding exactly one complete PEM block with a base64 body.
    #[error("the client key is not one complete PEM block")]
    Pem,
    /// A PEM block of another kind: an encrypted key, a SEC1 (`EC PRIVATE
    /// KEY`) or PKCS#1 one, a public key, a certificate.
    #[error(
        "the client key is not an unencrypted PKCS#8 key (a PEM block labelled PRIVATE KEY), \
         as `slauth admin client-key new` writes"
    )]
    NotPkcs8,
    /// A PKCS#8 key that is none of Ed25519, P-256 and ML-DSA-44 (another
    /// size of ML-DSA, say), or is damaged.
    #[error("the client key is not an Ed25519, P-256 or ML-DSA-44 key, or it is damaged")]
    UnsupportedKey,
}

/// Why [`AssertionSigner::sign`] signed nothing. Neither is expected on a
/// working host.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AssertionSignError {
    /// The system clock reads a time before 1970.
    #[error("the system clock is before 1970")]
    Clock,
    /// The cryptographic library failed to sign.
    #[error("signing the client assertion failed")]
    Signing,
}

enum Key {
    Ed25519(Ed25519KeyPair),
    P256(EcdsaKeyPair),
    MlDsa44(PqdsaKeyPair),
}

struct Inner {
    client_id: String,
    issuer: String,
    key: Key,
    thumbprint: String,
}

/// Signs client assertions for one client id at one issuer with one private
/// key ([module docs](self)). Build it once at startup; cloning is an `Arc`
/// bump.
#[derive(Clone)]
pub struct AssertionSigner(Arc<Inner>);

impl AssertionSigner {
    /// A signer for `client_id` (`<app>-server` for a resource server) at
    /// `issuer`, with the private key in `pem`: an unencrypted PKCS#8 PEM,
    /// Ed25519, P-256 or ML-DSA-44, as `slauth admin client-key new` writes.
    /// The key decides the algorithm.
    ///
    /// An ML-DSA-44 key reads in each form of RFC 9881 §6: its 32-byte `seed`,
    /// which slauth writes; `both` the seed and the expanded key, which OpenSSL
    /// writes, and which must then agree; or the `expandedKey` alone.
    ///
    /// `issuer` is slauth's, exactly as discovery's `issuer` spells it: it is
    /// the assertion's whole `aud`, so a trailing slash too many is an
    /// `invalid_client`. Text outside the PEM block is ignored.
    pub fn from_pkcs8_pem(
        client_id: impl Into<String>,
        issuer: impl Into<String>,
        pem: &str,
    ) -> Result<AssertionSigner, AssertionSignerError> {
        AssertionSigner::from_pkcs8_der(client_id, issuer, &pkcs8_der(pem)?)
    }

    /// [`AssertionSigner::from_pkcs8_pem`] for a key already decoded to DER.
    pub fn from_pkcs8_der(
        client_id: impl Into<String>,
        issuer: impl Into<String>,
        der: &[u8],
    ) -> Result<AssertionSigner, AssertionSignerError> {
        let (client_id, issuer) = (client_id.into(), issuer.into());
        if client_id.is_empty() || client_id.len() > MAX_CLIENT_ID_BYTES {
            return Err(AssertionSignerError::ClientId);
        }
        if issuer.is_empty() {
            return Err(AssertionSignerError::Issuer);
        }
        // The library's own reasons are dropped: one message covers them all.
        let key = if let Ok(pair) = Ed25519KeyPair::from_pkcs8(der) {
            Key::Ed25519(pair)
        } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der) {
            Key::P256(pair)
        } else if let Ok(pair) = PqdsaKeyPair::from_pkcs8(&ML_DSA_44_SIGNING, der) {
            Key::MlDsa44(pair)
        } else {
            return Err(AssertionSignerError::UnsupportedKey);
        };
        let thumbprint = thumbprint(&key).ok_or(AssertionSignerError::UnsupportedKey)?;
        Ok(AssertionSigner(Arc::new(Inner {
            client_id,
            issuer,
            key,
            thumbprint,
        })))
    }

    /// The client id the assertions name (`iss` and `sub`).
    pub fn client_id(&self) -> &str {
        &self.0.client_id
    }

    /// The issuer the assertions are addressed to (`aud`).
    pub fn issuer(&self) -> &str {
        &self.0.issuer
    }

    /// The key's RFC 7638 SHA-256 thumbprint, base64url: the `kid` of every
    /// assertion, and the `kid` slauth's registry must hold for this app.
    /// Public. Log it at boot, so a key from another app or environment is
    /// seen before the first refusal.
    pub fn thumbprint(&self) -> &str {
        &self.0.thumbprint
    }

    /// The algorithm the key signs with.
    pub fn algorithm(&self) -> AssertionAlgorithm {
        match self.0.key {
            Key::Ed25519(_) => AssertionAlgorithm::EdDsa,
            Key::P256(_) => AssertionAlgorithm::Es256,
            Key::MlDsa44(_) => AssertionAlgorithm::MlDsa44,
        }
    }

    /// Sign a fresh assertion, for one request.
    pub fn sign(&self) -> Result<ClientAssertion, AssertionSignError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AssertionSignError::Clock)?;
        self.sign_at(now.as_secs())
    }

    fn sign_at(&self, now: u64) -> Result<ClientAssertion, AssertionSignError> {
        let inner = &*self.0;
        let jti: [u8; 16] = rand::random();
        let header = json!({
            "alg": self.algorithm().as_str(),
            "typ": ASSERTION_TYP,
            "kid": inner.thumbprint,
        });
        let claims = json!({
            "iss": inner.client_id,
            "sub": inner.client_id,
            "aud": inner.issuer,
            "iat": now,
            "exp": now + ASSERTION_LIFETIME.as_secs(),
            "jti": URL_SAFE_NO_PAD.encode(jti),
        });
        let mut jws = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signed = jws.as_bytes();
        let signature = match &inner.key {
            Key::Ed25519(pair) => pair.try_sign(signed).map(|made| made.as_ref().to_vec()),
            Key::P256(pair) => pair
                .sign(&SystemRandom::new(), signed)
                .map(|made| made.as_ref().to_vec()),
            Key::MlDsa44(pair) => {
                let mut made = vec![0; ML_DSA_44_SIGNING.signature_len()];
                pair.sign(signed, &mut made).map(|_| made)
            }
        }
        .map_err(|_| AssertionSignError::Signing)?;
        jws.push('.');
        jws.push_str(&URL_SAFE_NO_PAD.encode(signature));
        Ok(ClientAssertion(jws))
    }
}

impl fmt::Debug for AssertionSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionSigner")
            .field("client_id", &self.0.client_id)
            .field("issuer", &redact_issuer(&self.0.issuer))
            .field("algorithm", &self.algorithm())
            .field("thumbprint", &self.0.thumbprint)
            .finish_non_exhaustive()
    }
}

/// One signed assertion, a credential until its request is made: send it
/// once, over TLS, and never log it. Its `Debug` shows nothing of it.
pub struct ClientAssertion(String);

impl ClientAssertion {
    /// The compact JWS, the form's `client_assertion`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The two form fields that authenticate a request:
    /// `client_assertion_type` and `client_assertion`.
    pub fn form_params(&self) -> [(&'static str, &str); 2] {
        [
            ("client_assertion_type", CLIENT_ASSERTION_TYPE),
            ("client_assertion", &self.0),
        ]
    }
}

impl fmt::Debug for ClientAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientAssertion(<redacted>)")
    }
}

/// RFC 7638: SHA-256 over the public JWK's required members alone, in
/// lexicographic order with no whitespace. base64url needs no JSON escaping.
/// `None` for a P-256 point that is not in the uncompressed form.
fn thumbprint(key: &Key) -> Option<String> {
    let jwk = match key {
        Key::Ed25519(pair) => format!(
            r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(pair.public_key().as_ref())
        ),
        Key::P256(pair) => {
            // 0x04, then x and y, 32 bytes each.
            let [4, point @ ..] = pair.public_key().as_ref() else {
                return None;
            };
            let (x, y) = point.split_at_checked(32).filter(|(_, y)| y.len() == 32)?;
            format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                URL_SAFE_NO_PAD.encode(x),
                URL_SAFE_NO_PAD.encode(y)
            )
        }
        // RFC 9964 §6: `alg` is a required member of an `AKP` key.
        Key::MlDsa44(pair) => format!(
            r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
            ml_dsa::NAME,
            URL_SAFE_NO_PAD.encode(pair.public_key().as_ref())
        ),
    };
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(jwk.as_bytes())))
}

/// The DER in `pem`'s one block, which must be labelled `PRIVATE KEY`.
///
/// By hand, not with a PEM crate: jsonwebtoken's `use_pem` brings a dozen
/// crates into production graphs that this crate keeps out of them.
fn pkcs8_der(pem: &str) -> Result<Vec<u8>, AssertionSignerError> {
    const BEGIN: &str = "-----BEGIN ";
    const DASHES: &str = "-----";
    let label_of = |line: &str| {
        line.strip_prefix(BEGIN)
            .and_then(|rest| rest.strip_suffix(DASHES))
            .map(str::to_owned)
    };
    let mut lines = pem.lines().map(str::trim);
    let label = lines.find_map(label_of).ok_or(AssertionSignerError::Pem)?;
    if label != "PRIVATE KEY" {
        return Err(AssertionSignerError::NotPkcs8);
    }
    let end = format!("-----END {label}{DASHES}");
    let mut body = String::new();
    loop {
        match lines.next() {
            None => return Err(AssertionSignerError::Pem),
            Some(line) if line == end => break,
            Some(line) => body.push_str(line),
        }
    }
    // Two keys in one secret: which one is meant can't be known.
    if lines.any(|line| label_of(line).is_some()) {
        return Err(AssertionSignerError::Pem);
    }
    STANDARD.decode(body).map_err(|_| AssertionSignerError::Pem)
}

#[cfg(test)]
mod tests;
