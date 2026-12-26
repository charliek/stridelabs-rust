//! Offline token minting for tests (feature `test-support`).
//!
//! Everything here signs with one of **two throwaway RSA keypairs and two
//! throwaway ML-DSA-44 ones committed to this repository**. None is a secret
//! and none must ever be trusted anywhere: see
//! `crates/auth/testdata/README.md`. The feature gate exists to keep these
//! keys — and the ability to mint a token that this crate will accept — out of
//! a production build's API surface.
//!
//! ```
//! use stridelabs_auth::test_support::{TestClaims, TestKey};
//! use stridelabs_auth::Verifier;
//!
//! let key = TestKey::primary();
//! let token = key.mint(
//!     &TestClaims::new("https://auth.test", "my-service")
//!         .subject("user-1")
//!         .email("u@example.com")
//!         .build(),
//! );
//!
//! let identity = Verifier::verify_with_jwks(
//!     &token, &key.jwks(), key.kid(), "https://auth.test", "my-service",
//! ).unwrap();
//! assert_eq!(identity.sub, "user-1");
//! ```
//!
//! To exercise the network path too, serve [`TestKey::jwks_json`] from a
//! wiremock server and point a [`crate::SlauthConfig`]'s `jwks_url` at it.
//!
//! [`MlDsaTestKey`] is [`TestKey`]'s sibling for a service that accepts
//! ML-DSA-44 ([`crate::ClaimChecks::with_algorithms`]). Its tokens verify only
//! through a key set served to a [`crate::JwksCache`].

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_44_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::Serialize;
use serde_json::{json, Map, Value};

/// The `kid` of [`TestKey::primary`].
pub const PRIMARY_KID: &str = "stridelabs-test-key-1";
/// The `kid` of [`TestKey::secondary`].
pub const SECONDARY_KID: &str = "stridelabs-test-key-2";

/// A stand-in issuer, for tests that don't care what it is.
pub const ISSUER: &str = "https://auth.test.stridelabs.ai";
/// A stand-in audience, for tests that don't care what it is.
pub const AUDIENCE: &str = "stridelabs-test-service";

const PRIMARY_PEM: &str = include_str!("../testdata/test_signing_key.pem");
const PRIMARY_JWKS: &str = include_str!("../testdata/test_jwks.json");
const SECONDARY_PEM: &str = include_str!("../testdata/test_signing_key_2.pem");
const SECONDARY_JWKS: &str = include_str!("../testdata/test_jwks_2.json");

/// One of the committed test keypairs, with its public half as a JWKS.
#[derive(Debug, Clone, Copy)]
pub struct TestKey {
    pem: &'static str,
    jwks_json: &'static str,
    kid: &'static str,
}

impl TestKey {
    /// The key a test should reach for by default.
    pub fn primary() -> TestKey {
        TestKey {
            pem: PRIMARY_PEM,
            jwks_json: PRIMARY_JWKS,
            kid: PRIMARY_KID,
        }
    }

    /// A second, unrelated keypair.
    ///
    /// For the two cases that need a key the verifier does *not* trust: a
    /// signature made by the wrong key (sign with this one, label it with
    /// [`PRIMARY_KID`] via [`TestKey::mint_with_kid`]), and a rotation the
    /// JWKS cache has to notice (serve this key's JWKS on the second fetch).
    pub fn secondary() -> TestKey {
        TestKey {
            pem: SECONDARY_PEM,
            jwks_json: SECONDARY_JWKS,
            kid: SECONDARY_KID,
        }
    }

    /// The `kid` [`TestKey::mint`] stamps on its tokens.
    pub fn kid(&self) -> &'static str {
        self.kid
    }

    /// The PKCS#1 private key, for a test that needs to sign something this
    /// module doesn't mint (a token with no `kid`, say).
    pub fn pem(&self) -> &'static str {
        self.pem
    }

    /// This key's public half as JWKS **JSON text** — the body to serve from
    /// a mock issuer endpoint.
    pub fn jwks_json(&self) -> &'static str {
        self.jwks_json
    }

    /// This key's public half, parsed.
    pub fn jwks(&self) -> JwkSet {
        serde_json::from_str(self.jwks_json).expect("committed test JWKS is valid")
    }

    /// Sign `claims` as an RS256 JWT carrying this key's `kid`.
    ///
    /// Takes anything `Serialize` — a [`TestClaims`] built value, or a
    /// hand-written `serde_json::json!` object for a shape [`TestClaims`]
    /// can't express.
    pub fn mint<T: Serialize>(&self, claims: &T) -> String {
        self.mint_with_kid(self.kid, claims)
    }

    /// As [`TestKey::mint`], but stamps a `kid` of the caller's choosing —
    /// including one that names a *different* key.
    pub fn mint_with_kid<T: Serialize>(&self, kid: &str, claims: &T) -> String {
        self.mint_with_kid_and_typ(kid, Some("JWT"), claims)
    }

    /// As [`TestKey::mint`], with the header's `typ` set to `typ`, or left
    /// out for `None` ([`TestKey::mint`] writes `JWT`, jsonwebtoken's
    /// default).
    ///
    /// `Some("at+jwt")` mints an access token typed as slauth types them
    /// from its plan-032 token release (RFC 9068), which
    /// [`crate::ClaimChecks::with_access_token_type`] requires; `JWT` is
    /// what an older release, or an ID token, carries.
    pub fn mint_with_typ<T: Serialize>(&self, typ: Option<&str>, claims: &T) -> String {
        self.mint_with_kid_and_typ(self.kid, typ, claims)
    }

    /// [`TestKey::mint_with_kid`] and [`TestKey::mint_with_typ`] at once: a
    /// `kid` and a `typ` of the caller's choosing.
    pub fn mint_with_kid_and_typ<T: Serialize>(
        &self,
        kid: &str,
        typ: Option<&str>,
        claims: &T,
    ) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());
        header.typ = typ.map(str::to_owned);
        let key =
            EncodingKey::from_rsa_pem(self.pem.as_bytes()).expect("committed test key parses");
        encode(&header, claims, &key).expect("signing a test token cannot fail")
    }
}

/// One of the committed ML-DSA-44 test keypairs: [`TestKey`]'s sibling for the
/// tokens [`crate::SigningAlgorithm::MlDsa44`] is about.
///
/// ```
/// use stridelabs_auth::test_support::{MlDsaTestKey, TestClaims, TestKey};
///
/// // What an issuer that signs with both publishes: serve it to the service
/// // under test in place of `TestKey::jwks_json`.
/// let jwks = MlDsaTestKey::primary().jwks_json_with(TestKey::primary());
/// // A token the service must accept once it accepts ML-DSA-44...
/// let claims = TestClaims::new("https://auth.test", "my-service").build();
/// let good = MlDsaTestKey::primary().mint(&claims);
/// // ...and one it must refuse: signed by a key the issuer never published.
/// let bad = MlDsaTestKey::secondary().mint_with_kid(MlDsaTestKey::primary().kid(), &claims);
/// # assert!(jwks.contains("ML-DSA-44") && good != bad);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct MlDsaTestKey {
    /// The private key, as RFC 9964 writes one: FIPS 204's 32-byte seed.
    seed: [u8; 32],
    kid: &'static str,
}

impl MlDsaTestKey {
    /// The key a test should reach for by default.
    pub fn primary() -> MlDsaTestKey {
        MlDsaTestKey {
            seed: [0x5A; 32],
            kid: "stridelabs-test-ml-dsa-key-1",
        }
    }

    /// A second, unrelated keypair, for a signature made by the wrong key
    /// and for a rotation, as [`TestKey::secondary`] is.
    pub fn secondary() -> MlDsaTestKey {
        MlDsaTestKey {
            seed: [0xA5; 32],
            kid: "stridelabs-test-ml-dsa-key-2",
        }
    }

    /// The `kid` [`MlDsaTestKey::mint`] stamps on its tokens.
    pub fn kid(&self) -> &'static str {
        self.kid
    }

    /// This key's public half as a JWK (RFC 9964 §3), for a key set of the
    /// test's own making.
    ///
    /// There is no `JwkSet` form, as [`TestKey::jwks`] has: jsonwebtoken's
    /// type loses the `alg` that says what this key is for.
    pub fn jwk(&self) -> Value {
        json!({
            "kty": "AKP",
            "alg": "ML-DSA-44",
            "use": "sig",
            "kid": self.kid,
            "pub": URL_SAFE_NO_PAD.encode(self.keypair().public_key()),
        })
    }

    /// This key's public half as JWKS JSON text, the body to serve from a
    /// mock issuer endpoint.
    pub fn jwks_json(&self) -> String {
        json!({ "keys": [self.jwk()] }).to_string()
    }

    /// [`MlDsaTestKey::jwks_json`] with `rsa`'s key listed first, as an
    /// issuer that signs with both algorithms publishes them.
    pub fn jwks_json_with(&self, rsa: TestKey) -> String {
        let mut set: Value =
            serde_json::from_str(rsa.jwks_json).expect("committed test JWKS is valid");
        set["keys"]
            .as_array_mut()
            .expect("a JWKS holds a keys array")
            .push(self.jwk());
        set.to_string()
    }

    /// Sign `claims` as an ML-DSA-44 JWT carrying this key's `kid`, typed
    /// `at+jwt`: slauth signs nothing but access tokens with this algorithm.
    /// (An RS256 [`TestKey::mint`] writes `JWT`.)
    pub fn mint<T: Serialize>(&self, claims: &T) -> String {
        self.mint_with_kid(self.kid, claims)
    }

    /// As [`MlDsaTestKey::mint`], but stamps a `kid` of the caller's
    /// choosing, including one that names a *different* key.
    pub fn mint_with_kid<T: Serialize>(&self, kid: &str, claims: &T) -> String {
        self.mint_with_kid_and_typ(kid, Some("at+jwt"), claims)
    }

    /// As [`MlDsaTestKey::mint`], with the header's `typ` set to `typ`, or
    /// left out for `None`.
    pub fn mint_with_typ<T: Serialize>(&self, typ: Option<&str>, claims: &T) -> String {
        self.mint_with_kid_and_typ(self.kid, typ, claims)
    }

    /// [`MlDsaTestKey::mint_with_kid`] and [`MlDsaTestKey::mint_with_typ`] at
    /// once.
    pub fn mint_with_kid_and_typ<T: Serialize>(
        &self,
        kid: &str,
        typ: Option<&str>,
        claims: &T,
    ) -> String {
        let mut header = json!({ "alg": "ML-DSA-44", "kid": kid });
        if let Some(typ) = typ {
            header["typ"] = json!(typ);
        }
        let claims = serde_json::to_vec(claims).expect("test claims serialize");
        self.mint_raw(&header.to_string(), &claims)
    }

    /// A token over exactly this header and payload, neither parsed nor
    /// checked, for a shape the others cannot write (a member named twice, a
    /// payload that is not UTF-8).
    pub fn mint_raw(&self, header_json: &str, payload: &[u8]) -> String {
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_json),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let mut signature = vec![0; ML_DSA_44_SIGNING.signature_len()];
        self.keypair()
            .sign(signed.as_bytes(), &mut signature)
            .expect("signing a test token cannot fail");
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn keypair(&self) -> PqdsaKeyPair {
        PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &self.seed).expect("a 32-byte seed is a key")
    }
}

/// The primary test key's JWKS, parsed. Shorthand for
/// `TestKey::primary().jwks()`.
pub fn test_jwks() -> JwkSet {
    TestKey::primary().jwks()
}

/// The primary test key's JWKS as JSON text, for serving from a mock issuer.
pub fn test_jwks_json() -> &'static str {
    TestKey::primary().jwks_json()
}

/// A claim set to mint, with every field a rejection test needs to spoil.
///
/// Defaults are a token that verifies: a subject, an email, a name, and an
/// hour of validity. Each setter takes the token one step away from that.
/// [`TestClaims::claim`] adds anything else a token for another purpose
/// carries (`scope`, `scp`, `client_id`, …).
///
/// A token from an issuer whose tokens carry no `aud` (WorkOS's) is
/// `TestClaims::new(issuer, "").without_audience()`, checked with
/// [`crate::Audience::NotValidated`].
#[derive(Debug, Clone)]
pub struct TestClaims {
    issuer: String,
    /// `None`: no `aud` claim at all.
    audience: Option<String>,
    sub: String,
    email: Option<String>,
    name: Option<String>,
    expires_in_secs: i64,
    /// `None`: no `nbf` claim, the default.
    not_before_in_secs: Option<i64>,
    extra: Map<String, Value>,
}

impl TestClaims {
    /// A valid claim set for `issuer`/`audience`.
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> TestClaims {
        TestClaims {
            issuer: issuer.into(),
            audience: Some(audience.into()),
            sub: "test-subject".to_string(),
            email: Some("user@example.com".to_string()),
            name: Some("Test User".to_string()),
            expires_in_secs: 3600,
            not_before_in_secs: None,
            extra: Map::new(),
        }
    }

    /// Set `sub`. Pass `""` for the empty-subject rejection case.
    ///
    /// Named `subject` rather than `sub` because a method called `sub` on a
    /// value type reads as subtraction (and clippy says so).
    pub fn subject(mut self, sub: impl Into<String>) -> TestClaims {
        self.sub = sub.into();
        self
    }

    /// Set `email`. Pass `""` for the empty-email rejection case.
    pub fn email(mut self, email: impl Into<String>) -> TestClaims {
        self.email = Some(email.into());
        self
    }

    /// Omit the `email` claim entirely.
    pub fn without_email(mut self) -> TestClaims {
        self.email = None;
        self
    }

    /// Set `name`.
    pub fn name(mut self, name: impl Into<String>) -> TestClaims {
        self.name = Some(name.into());
        self
    }

    /// Omit the `name` claim entirely.
    pub fn without_name(mut self) -> TestClaims {
        self.name = None;
        self
    }

    /// Seconds from now until `exp`. **Negative for an already-expired
    /// token** — which is how an expiry test avoids sleeping.
    pub fn expires_in(mut self, secs: i64) -> TestClaims {
        self.expires_in_secs = secs;
        self
    }

    /// Omit the `aud` claim entirely, as WorkOS's access tokens do (the
    /// audience given to [`TestClaims::new`] is then unused).
    pub fn without_audience(mut self) -> TestClaims {
        self.audience = None;
        self
    }

    /// Add an `nbf` claim this many seconds from now: **positive for a token
    /// not valid yet**, negative for one valid since then. No `nbf` is minted
    /// unless this is called.
    pub fn not_before_in(mut self, secs: i64) -> TestClaims {
        self.not_before_in_secs = Some(secs);
        self
    }

    /// Add the claim `name` with `value`, e.g.
    /// `.claim("scope", json!("files:read files:write"))` or
    /// `.claim("scp", json!(["files:read"]))`.
    ///
    /// Applied last, so it **replaces** a claim this builder sets itself:
    /// `.claim("aud", json!(["a", "b"]))` mints an audience array, and
    /// `.claim("exp", json!(0))` an expiry of the epoch. Setting the same
    /// name twice keeps the second value.
    pub fn claim(mut self, name: impl Into<String>, value: Value) -> TestClaims {
        self.extra.insert(name.into(), value);
        self
    }

    /// Render to the JSON object [`TestKey::mint`] signs.
    pub fn build(&self) -> Value {
        let now = unix_now();
        let mut claims = json!({
            "iss": self.issuer,
            "sub": self.sub,
            "iat": now,
            "exp": now + self.expires_in_secs,
        });
        let object = claims
            .as_object_mut()
            .expect("built from an object literal");
        if let Some(audience) = &self.audience {
            object.insert("aud".to_string(), json!(audience));
        }
        if let Some(secs) = self.not_before_in_secs {
            object.insert("nbf".to_string(), json!(now + secs));
        }
        if let Some(email) = &self.email {
            object.insert("email".to_string(), json!(email));
        }
        if let Some(name) = &self.name {
            object.insert("name".to_string(), json!(name));
        }
        for (name, value) in &self.extra {
            object.insert(name.clone(), value.clone());
        }
        claims
    }
}

fn unix_now() -> i64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the system clock is not before 1970")
        .as_secs();
    i64::try_from(seconds).expect("the year is not 292277026596")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_keypairs_are_different() {
        assert_ne!(TestKey::primary().pem(), TestKey::secondary().pem());
        assert_ne!(
            TestKey::primary().jwks_json(),
            TestKey::secondary().jwks_json()
        );
    }

    #[test]
    fn each_jwks_holds_exactly_its_own_key() {
        for key in [TestKey::primary(), TestKey::secondary()] {
            let jwks = key.jwks();
            assert_eq!(jwks.keys.len(), 1);
            assert!(jwks.find(key.kid()).is_some());
        }
    }

    #[test]
    fn the_shorthands_point_at_the_primary_key() {
        assert_eq!(test_jwks_json(), TestKey::primary().jwks_json());
        assert!(test_jwks().find(PRIMARY_KID).is_some());
    }

    #[test]
    fn omitted_claims_are_absent_not_empty() {
        let claims = TestClaims::new(ISSUER, AUDIENCE)
            .without_email()
            .without_name()
            .build();

        assert!(claims.get("email").is_none());
        assert!(claims.get("name").is_none());
        assert!(claims.get("sub").is_some());
    }

    #[test]
    fn extra_claims_are_added_verbatim() {
        let claims = TestClaims::new(ISSUER, AUDIENCE)
            .claim("scope", json!("files:read files:write"))
            .claim("scp", json!(["files:read"]))
            .claim("client_id", json!("connector-1"))
            .build();

        assert_eq!(claims["scope"], json!("files:read files:write"));
        assert_eq!(claims["scp"], json!(["files:read"]));
        assert_eq!(claims["client_id"], json!("connector-1"));
        // The builder's own claims are untouched by an unrelated extra.
        assert_eq!(claims["iss"], json!(ISSUER));
        assert_eq!(claims["email"], json!("user@example.com"));
    }

    #[test]
    fn an_extra_claim_replaces_a_built_in_one_and_the_last_write_wins() {
        let claims = TestClaims::new(ISSUER, AUDIENCE)
            .claim("aud", json!([AUDIENCE, "another"]))
            .claim("scope", json!("first"))
            .claim("scope", json!("second"))
            .build();

        assert_eq!(claims["aud"], json!([AUDIENCE, "another"]));
        assert_eq!(claims["scope"], json!("second"));
    }

    #[test]
    fn without_extras_the_claim_set_is_unchanged() {
        let claims = TestClaims::new(ISSUER, AUDIENCE).build();
        let mut keys: Vec<&str> = claims
            .as_object()
            .expect("claims are an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();

        assert_eq!(keys, ["aud", "email", "exp", "iat", "iss", "name", "sub"]);
    }

    #[test]
    fn a_negative_expiry_is_in_the_past() {
        let claims = TestClaims::new(ISSUER, AUDIENCE).expires_in(-60).build();

        assert!(claims["exp"].as_i64().expect("exp") < unix_now());
    }

    #[test]
    fn without_audience_omits_aud_and_nothing_else() {
        let claims = TestClaims::new(ISSUER, AUDIENCE).without_audience().build();
        let mut keys: Vec<&str> = claims
            .as_object()
            .expect("claims are an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();

        assert_eq!(keys, ["email", "exp", "iat", "iss", "name", "sub"]);
        // `.claim` still adds one back, as it replaces any built-in claim.
        let readded = TestClaims::new(ISSUER, AUDIENCE)
            .without_audience()
            .claim("aud", json!("another"))
            .build();
        assert_eq!(readded["aud"], json!("another"));
    }

    #[test]
    fn not_before_in_sets_nbf_relative_to_now() {
        let before = unix_now();
        let future = TestClaims::new(ISSUER, AUDIENCE).not_before_in(30).build();
        let past = TestClaims::new(ISSUER, AUDIENCE).not_before_in(-30).build();
        let after = unix_now();

        // `nbf` and `iat` come from one reading of the clock.
        let iat = future["iat"].as_i64().expect("iat");
        assert_eq!(future["nbf"].as_i64().expect("nbf"), iat + 30);
        assert!((before + 30..=after + 30).contains(&future["nbf"].as_i64().expect("nbf")));
        assert_eq!(
            past["nbf"].as_i64().expect("nbf"),
            past["iat"].as_i64().expect("iat") - 30
        );
    }
}
