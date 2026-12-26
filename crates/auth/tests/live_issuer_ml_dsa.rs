//! ML-DSA-44 access tokens from a live issuer, over plain HTTP.
//!
//! As in `live_issuer.rs`, every test is `#[ignore]`d and **panics** when its
//! variables are missing, and obtains no token. A target of its own, because it
//! needs an issuer that signs access tokens with ML-DSA-44. Run it with
//! `cargo test -p stridelabs-auth --features test-support --test live_issuer_ml_dsa -- --ignored`.
//!
//! The variables:
//!
//! - `STRIDELABS_TEST_ISSUER`: the issuer's base URL, `http://…`;
//! - `STRIDELABS_TEST_AUDIENCE`: the audience the token was minted for;
//! - `STRIDELABS_TEST_ML_DSA_ACCESS_TOKEN`: an access token that issuer signed
//!   with ML-DSA-44, typed `at+jwt`;
//! - `STRIDELABS_TEST_SUBJECT` and `STRIDELABS_TEST_EMAIL`: its `sub` and
//!   `email`.

use serde_json::Value;
use stridelabs_auth::test_support::{MlDsaTestKey, TestClaims};
use stridelabs_auth::{
    Audience, AuthError, ClaimChecks, JwksCache, ScreenPolicy, SigningAlgorithm,
};

struct Harness {
    issuer: String,
    audience: String,
    token: String,
    subject: String,
    email: String,
    cache: JwksCache,
}

fn required(name: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!(
            "{name} is not set: these tests need a live issuer over plain HTTP that signs access \
             tokens with ML-DSA-44 (STRIDELABS_TEST_ISSUER, _AUDIENCE, _ML_DSA_ACCESS_TOKEN, \
             _SUBJECT and _EMAIL); they never skip"
        ),
    }
}

/// The variables, and an empty cache over the discovery document's `jwks_uri`.
async fn harness() -> Harness {
    let issuer = required("STRIDELABS_TEST_ISSUER");
    let http = reqwest::Client::new();
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let answer = http
        .get(&url)
        .send()
        .await
        .expect("GET the discovery document");
    assert!(
        answer.status().is_success(),
        "GET {url}: {}",
        answer.status()
    );
    let discovery: Value = answer.json().await.expect("the discovery document is JSON");
    let jwks_uri = discovery["jwks_uri"].as_str().expect("a jwks_uri");
    Harness {
        audience: required("STRIDELABS_TEST_AUDIENCE"),
        token: required("STRIDELABS_TEST_ML_DSA_ACCESS_TOKEN"),
        subject: required("STRIDELABS_TEST_SUBJECT"),
        email: required("STRIDELABS_TEST_EMAIL"),
        cache: JwksCache::new(jwks_uri, http),
        issuer,
    }
}

impl Harness {
    /// Every claim rule on, for a token signed with `algorithms`.
    fn checks(&self, algorithms: &[SigningAlgorithm]) -> ClaimChecks {
        ClaimChecks::new(&self.issuer, Audience::Required(self.audience.clone()))
            .with_integer_time_claims(true)
            .with_string_issuer(true)
            .with_access_token_type(true)
            .with_algorithms(algorithms.iter().copied())
    }

    async fn verify(&self, token: &str, checks: &ClaimChecks) -> Result<Value, AuthError> {
        self.cache
            .verify_claims(token, ScreenPolicy::Strict, checks)
            .await
    }
}

#[tokio::test]
#[ignore = "needs a live issuer that signs with ML-DSA-44: STRIDELABS_TEST_ISSUER"]
async fn the_access_token_verifies_once_ml_dsa_is_accepted() {
    use SigningAlgorithm::{MlDsa44, Rs256};
    let h = harness().await;
    for algorithms in [&[Rs256, MlDsa44][..], &[MlDsa44]] {
        let claims = h
            .verify(&h.token, &h.checks(algorithms))
            .await
            .unwrap_or_else(|e| panic!("{algorithms:?}: expected it to verify, got {e:?}"));
        assert_eq!(claims["sub"], h.subject.as_str());
        assert_eq!(claims["email"], h.email.as_str());
    }
    let err = h.verify(&h.token, &h.checks(&[Rs256])).await;
    assert!(matches!(err, Err(AuthError::MalformedToken)), "{err:?}");
}

#[tokio::test]
#[ignore = "needs a live issuer that signs with ML-DSA-44: STRIDELABS_TEST_ISSUER"]
async fn a_signature_by_another_key_is_refused() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let h = harness().await;
    let checks = h.checks(&[SigningAlgorithm::MlDsa44]);
    let header = h.token.split('.').next().expect("a header");
    let header = URL_SAFE_NO_PAD.decode(header).expect("base64url");
    let header: Value = serde_json::from_slice(&header).expect("a JSON header");
    let kid = header["kid"].as_str().expect("a kid");
    let forged = MlDsaTestKey::primary()
        .mint_with_kid(kid, &TestClaims::new(&*h.issuer, &*h.audience).build());
    match h.verify(&forged, &checks).await {
        Err(AuthError::InvalidToken(reason)) if reason == "signature is invalid" => {}
        other => panic!("expected an invalid signature, got {other:?}"),
    }
}
