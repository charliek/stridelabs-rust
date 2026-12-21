//! `stridelabs-auth` against a live issuer, over plain HTTP.
//!
//! Every test is `#[ignore]`d and **panics** when its variables are missing, so
//! a lane that forgets to provide an issuer fails loudly instead of passing
//! with nothing checked. Run them with
//! `cargo test -p stridelabs-auth --features test-support --test live_issuer -- --ignored`.
//!
//! The variables, all read once by [`harness`] and never set:
//!
//! - `STRIDELABS_TEST_ISSUER`: the issuer's base URL, `http://…` (this
//!   workspace's reqwest has no TLS, so an HTTPS issuer is not supported);
//! - `STRIDELABS_TEST_AUDIENCE`: the audience the access token was minted for;
//! - `STRIDELABS_TEST_ACCESS_TOKEN`: an access token from that issuer;
//! - `STRIDELABS_TEST_SUBJECT` and `STRIDELABS_TEST_EMAIL`: its `sub` and `email`;
//! - `STRIDELABS_TEST_ID_TOKEN`: an ID token for the same user, needed only by
//!   [`id_token_is_refused_as_an_access_token`] and
//!   [`access_token_is_typed_and_id_token_is_not`].
//!
//! [`access_token_is_typed_and_id_token_is_not`] needs an issuer that types
//! its access tokens `at+jwt` (RFC 9068): slauth from its plan-032 token
//! release.
//!
//! With the `introspection` feature, [`introspection`]'s tests run too, and
//! need an issuer that serves RFC 7662 introspection to a resource server
//! with an Ed25519 and a P-256 key registered:
//!
//! - `STRIDELABS_TEST_INTROSPECTION_ENDPOINT` and
//!   `STRIDELABS_TEST_RESOURCE_SERVER` (its client id);
//! - `STRIDELABS_TEST_RESOURCE_SERVER_{ED25519,ES256}_KEY` (the path of a
//!   PKCS#8 PEM) and `…_KID` (the registered `kid`);
//! - `STRIDELABS_TEST_HOST_TOKEN`, active for it, with its `_AUDIENCE` and
//!   `_SUBJECT`; `STRIDELABS_TEST_EXPIRED_HOST_TOKEN`; and
//!   `STRIDELABS_TEST_OTHER_HOST_TOKEN`, another resource server's.
//!
//! slauth's `libs/server/scripts/run-client-tests.sh` sets them all.
//!
//! The tests obtain no token: whoever runs the issuer hands one over.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::Value;
use stridelabs_auth::test_support::{TestClaims, TestKey};
use stridelabs_auth::{
    Audience, AuthError, ClaimChecks, ScopeClaim, ScopeSource, SlauthConfig, Verifier,
};

struct Harness {
    issuer: String,
    audience: String,
    access_token: String,
    subject: String,
    email: String,
    /// Read here with the rest, but required only by the ID-token test.
    id_token: Option<String>,
    http: reqwest::Client,
}

fn required(name: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!(
            "{name} is not set: these tests need a live issuer over plain HTTP \
             (STRIDELABS_TEST_ISSUER, _AUDIENCE, _ACCESS_TOKEN, _SUBJECT, _EMAIL, \
             and _ID_TOKEN for the ID-token test); they never skip"
        ),
    }
}

/// The one place the environment is read.
fn harness() -> Harness {
    // Kept exactly as given: `iss` is compared as a string, so a trailing
    // slash is part of the issuer. Only the discovery URL drops it.
    let issuer = required("STRIDELABS_TEST_ISSUER");
    assert!(
        issuer.starts_with("http://"),
        "STRIDELABS_TEST_ISSUER must be a plain http:// URL (this workspace's reqwest has no TLS), got {issuer:?}"
    );
    Harness {
        issuer,
        audience: required("STRIDELABS_TEST_AUDIENCE"),
        access_token: required("STRIDELABS_TEST_ACCESS_TOKEN"),
        subject: required("STRIDELABS_TEST_SUBJECT"),
        email: required("STRIDELABS_TEST_EMAIL"),
        id_token: std::env::var("STRIDELABS_TEST_ID_TOKEN")
            .ok()
            .filter(|v| !v.is_empty()),
        http: reqwest::Client::new(),
    }
}

impl Harness {
    /// `jwks_uri` from the issuer's discovery document.
    async fn jwks_uri(&self) -> String {
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .unwrap_or_else(|e| panic!("GET {url} failed: {e}"));
        assert!(
            resp.status().is_success(),
            "GET {url}: expected 2xx, got {}",
            resp.status()
        );
        let doc: Value = resp
            .json()
            .await
            .unwrap_or_else(|e| panic!("GET {url}: body is not JSON: {e}"));
        doc["jwks_uri"]
            .as_str()
            .unwrap_or_else(|| panic!("discovery document at {url} has no string jwks_uri: {doc}"))
            .to_owned()
    }

    /// A fresh verifier (so an empty key cache) under the profile's rules.
    fn verifier(&self, issuer: &str, audience: &str, jwks_url: String) -> Verifier {
        Verifier::new(
            SlauthConfig {
                issuer: issuer.to_owned(),
                jwks_url,
                audience: audience.to_owned(),
                pat_validate_url: None,
            },
            self.http.clone(),
        )
    }
}

fn expect_invalid(result: Result<impl std::fmt::Debug, AuthError>, reason: &str) {
    match result {
        Err(AuthError::InvalidToken(got)) if got == reason => {}
        other => panic!("expected AuthError::InvalidToken({reason:?}), got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "needs a live issuer: STRIDELABS_TEST_ISSUER"]
async fn profile_accepts_the_access_token() {
    let h = harness();
    let verifier = h.verifier(&h.issuer, &h.audience, h.jwks_uri().await);
    let claims: Value = verifier
        .verify_bearer_claims(&h.access_token)
        .await
        .unwrap_or_else(|e| panic!("expected the access token to verify, got {e:?}"));

    assert_eq!(claims["iss"], h.issuer.as_str(), "iss in {claims}");
    let aud_ok = match &claims["aud"] {
        Value::String(a) => *a == h.audience,
        Value::Array(a) => a.iter().any(|v| v == h.audience.as_str()),
        _ => false,
    };
    assert!(
        aud_ok,
        "expected aud to contain {:?}, got {}",
        h.audience, claims["aud"]
    );
    assert_eq!(claims["sub"], h.subject.as_str(), "sub in {claims}");
    assert_eq!(claims["email"], h.email.as_str(), "email in {claims}");
    // `scope` (slauth from its plan-032 token release, beside `scp`) or
    // `scp` alone (before it): either way, scopes this crate reads.
    let claim = |name: &str| {
        Option::<ScopeClaim>::deserialize(&claims[name])
            .unwrap_or_else(|e| panic!("{name} is not a scope claim: {e}"))
    };
    let scopes = ScopeSource::ScopeThenScp.scopes(claim("scope"), claim("scp"));
    assert!(
        !scopes.is_empty(),
        "expected a non-empty scope or scp, got scope {} and scp {}",
        claims["scope"],
        claims["scp"]
    );
    // Where both are present, they say the same thing.
    if !claims["scope"].is_null() && !claims["scp"].is_null() {
        assert_eq!(
            ScopeSource::Union.scopes(claim("scope"), None),
            ScopeSource::Union.scopes(None, claim("scp")),
            "scope {} and scp {} differ",
            claims["scope"],
            claims["scp"]
        );
    }
}

#[tokio::test]
#[ignore = "needs a live issuer: STRIDELABS_TEST_ISSUER"]
async fn for_issuer_accepts_the_access_token() {
    let h = harness();
    let checks = ClaimChecks::new(h.issuer.clone(), Audience::Required(h.audience.clone()));
    let verifier = Verifier::for_issuer(checks, h.jwks_uri().await, None, h.http.clone());
    let claims: Value = verifier
        .verify_bearer_claims(&h.access_token)
        .await
        .unwrap_or_else(|e| panic!("expected the access token to verify, got {e:?}"));
    assert_eq!(claims["sub"], h.subject.as_str(), "sub in {claims}");
}

#[tokio::test]
#[ignore = "needs a live issuer: STRIDELABS_TEST_ISSUER"]
async fn wrong_audience_is_refused() {
    let h = harness();
    let wrong = format!("wrong-audience-{:08x}", rand::random::<u32>());
    let verifier = h.verifier(&h.issuer, &wrong, h.jwks_uri().await);
    expect_invalid(
        verifier.verify_bearer(&h.access_token).await,
        "audience is not accepted",
    );
}

#[tokio::test]
#[ignore = "needs a live issuer: STRIDELABS_TEST_ISSUER"]
async fn wrong_issuer_is_refused() {
    let h = harness();
    // The right keys, a different expected `iss`: the signature verifies and
    // the issuer check is what refuses.
    let verifier = h.verifier(
        "http://wrong-issuer.invalid",
        &h.audience,
        h.jwks_uri().await,
    );
    expect_invalid(
        verifier.verify_bearer(&h.access_token).await,
        "issuer is not accepted",
    );
}

#[tokio::test]
#[ignore = "needs a live issuer: STRIDELABS_TEST_ISSUER"]
async fn tampered_signature_is_refused() {
    let h = harness();
    let (head, sig) = h
        .access_token
        .rsplit_once('.')
        .unwrap_or_else(|| panic!("the access token has no signature segment"));
    let mut raw = URL_SAFE_NO_PAD
        .decode(sig)
        .unwrap_or_else(|e| panic!("the signature segment is not base64url: {e}"));
    assert!(!raw.is_empty(), "the signature segment is empty");
    let mid = raw.len() / 2;
    raw[mid] ^= 0xff;
    let tampered = format!("{head}.{}", URL_SAFE_NO_PAD.encode(&raw));
    assert_ne!(tampered, h.access_token, "the token was not changed");

    let verifier = h.verifier(&h.issuer, &h.audience, h.jwks_uri().await);
    expect_invalid(
        verifier.verify_bearer(&tampered).await,
        "signature is invalid",
    );
}

#[tokio::test]
#[ignore = "needs a live issuer: STRIDELABS_TEST_ISSUER"]
async fn unknown_key_is_refused() {
    let h = harness();
    let claims = TestClaims::new(h.issuer.clone(), h.audience.clone()).build();
    let kid = format!("kid-not-in-the-jwks-{:08x}", rand::random::<u32>());
    let token = TestKey::primary().mint_with_kid(&kid, &claims);

    // A fresh verifier has fetched nothing, so this lookup fetches the real
    // issuer's key set, finds no such kid in it, and refuses the key.
    let verifier = h.verifier(&h.issuer, &h.audience, h.jwks_uri().await);
    match verifier.verify_bearer(&token).await {
        Err(AuthError::UnknownKid) => {}
        other => panic!("expected AuthError::UnknownKid, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "needs a live issuer: STRIDELABS_TEST_ISSUER"]
async fn id_token_is_refused_as_an_access_token() {
    let h = harness();
    let id_token = h.id_token.clone().unwrap_or_else(|| {
        panic!("STRIDELABS_TEST_ID_TOKEN is not set: this test needs the user's ID token")
    });
    // An ID token's `aud` is the client, not the resource server.
    let verifier = h.verifier(&h.issuer, &h.audience, h.jwks_uri().await);
    expect_invalid(
        verifier.verify_bearer(&id_token).await,
        "audience is not accepted",
    );
}

#[tokio::test]
#[ignore = "needs a live issuer: STRIDELABS_TEST_ISSUER"]
async fn access_token_is_typed_and_id_token_is_not() {
    let h = harness();
    let id_token = h.id_token.clone().unwrap_or_else(|| {
        panic!("STRIDELABS_TEST_ID_TOKEN is not set: this test needs the user's ID token")
    });
    let jwks_uri = h.jwks_uri().await;
    let typed = h
        .verifier(&h.issuer, &h.audience, jwks_uri.clone())
        .with_access_token_type(true);
    let claims: Value = typed
        .verify_bearer_claims(&h.access_token)
        .await
        .unwrap_or_else(|e| panic!("expected the access token to verify as at+jwt, got {e:?}"));
    assert_eq!(claims["sub"], h.subject.as_str(), "sub in {claims}");

    // With the audience out of the way (an ID token's names the client), the
    // type alone refuses the ID token...
    let any_audience = ClaimChecks::new(h.issuer.clone(), Audience::NotValidated);
    let typed_any_audience = Verifier::for_issuer(
        any_audience.clone().with_access_token_type(true),
        jwks_uri.clone(),
        None,
        h.http.clone(),
    );
    expect_invalid(
        typed_any_audience
            .verify_bearer_claims::<Value>(&id_token)
            .await,
        "token type is not accepted",
    );
    // ...which, its control, verifies once the type is not required.
    let untyped_any_audience = Verifier::for_issuer(any_audience, jwks_uri, None, h.http.clone());
    untyped_any_audience
        .verify_bearer_claims::<Value>(&id_token)
        .await
        .unwrap_or_else(|e| panic!("expected the ID token to verify without the type, got {e:?}"));
}

/// RFC 7662 introspection, authenticated by this crate's `AssertionSigner`.
#[cfg(feature = "introspection")]
mod introspection {
    use std::time::{SystemTime, UNIX_EPOCH};

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::Ed25519KeyPair;
    use serde_json::json;
    use stridelabs_auth::{
        is_slauth_pat, AssertionAlgorithm, AssertionSigner, Introspector, PatValidationError,
        PatValidator, CLIENT_ASSERTION_TYPE,
    };

    use super::*;

    /// The two registered keys: the variables' infix, and the algorithm.
    const KEYS: [(&str, AssertionAlgorithm); 2] = [
        ("ED25519", AssertionAlgorithm::EdDsa),
        ("ES256", AssertionAlgorithm::Es256),
    ];

    fn issuer() -> String {
        required("STRIDELABS_TEST_ISSUER")
    }

    fn client_id() -> String {
        required("STRIDELABS_TEST_RESOURCE_SERVER")
    }

    fn endpoint() -> String {
        required("STRIDELABS_TEST_INTROSPECTION_ENDPOINT")
    }

    fn key_pem(key: &str) -> String {
        let path = required(&format!("STRIDELABS_TEST_RESOURCE_SERVER_{key}_KEY"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("the {key} key file: {e}"))
    }

    fn signer(key: &str, issuer: &str) -> AssertionSigner {
        AssertionSigner::from_pkcs8_pem(client_id(), issuer, &key_pem(key))
            .unwrap_or_else(|e| panic!("the {key} key: {e}"))
    }

    fn http() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("a client builds")
    }

    fn introspector(signer: AssertionSigner) -> Introspector {
        Introspector::new(endpoint(), http(), signer)
    }

    fn host_token() -> (String, String) {
        (
            required("STRIDELABS_TEST_HOST_TOKEN"),
            required("STRIDELABS_TEST_HOST_TOKEN_AUDIENCE"),
        )
    }

    fn unavailable() -> PatValidationError {
        PatValidationError::Unavailable {
            reason: "Authentication service error".to_owned(),
        }
    }

    fn rejected(reason: &str) -> PatValidationError {
        PatValidationError::Rejected {
            reason: reason.to_owned(),
        }
    }

    #[tokio::test]
    #[ignore = "needs a live issuer: STRIDELABS_TEST_INTROSPECTION_ENDPOINT"]
    async fn an_active_token_resolves_with_either_algorithm() {
        let (token, audience) = host_token();
        let subject = required("STRIDELABS_TEST_HOST_TOKEN_SUBJECT");
        for (key, algorithm) in KEYS {
            let signer = signer(key, &issuer());
            assert_eq!(signer.algorithm(), algorithm);
            assert_eq!(
                signer.thumbprint(),
                required(&format!("STRIDELABS_TEST_RESOURCE_SERVER_{key}_KID")),
                "{key}: the kid the registry holds"
            );
            let introspector = introspector(signer);
            // Twice with one signer: each request's assertion is its own.
            for _ in 0..2 {
                let pat = introspector
                    .introspect(&token, &audience)
                    .await
                    .unwrap_or_else(|e| panic!("{key}: expected an active answer, got {e:?}"));
                assert_eq!(pat.identity.to_string(), subject, "{key}");
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                assert!(pat.expires_at > Some(now.as_secs()), "{key}: {pat:?}");
                assert_eq!(pat.scope, None, "{key}: this token carries no scope");
            }

            // Through a validator: the same answer for a token shaped like a
            // PAT, and a refusal without a call for one that is not.
            let expected = if is_slauth_pat(&token) {
                Ok(subject.clone())
            } else {
                Err(rejected("Invalid PAT format"))
            };
            assert_eq!(
                PatValidator::introspecting(introspector, audience.clone())
                    .validate(&token)
                    .await
                    .map(|identity| identity.to_string()),
                expected,
                "{key}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "needs a live issuer: STRIDELABS_TEST_INTROSPECTION_ENDPOINT"]
    async fn a_token_that_is_expired_unknown_or_another_apps_is_rejected() {
        let (_, audience) = host_token();
        for (key, _) in KEYS {
            let introspector = introspector(signer(key, &issuer()));
            for token in [
                required("STRIDELABS_TEST_EXPIRED_HOST_TOKEN"),
                required("STRIDELABS_TEST_OTHER_HOST_TOKEN"),
                format!("no-such-token-{:08x}", rand::random::<u32>()),
            ] {
                assert_eq!(
                    introspector.introspect(&token, &audience).await,
                    Err(rejected("Invalid or expired PAT")),
                    "{key}"
                );
            }
        }
    }

    /// The live control for the `aud` check: the token is active, and only
    /// the audience this caller expects is wrong.
    #[tokio::test]
    #[ignore = "needs a live issuer: STRIDELABS_TEST_INTROSPECTION_ENDPOINT"]
    async fn an_answer_without_the_expected_audience_is_unavailable() {
        let (token, _) = host_token();
        assert_eq!(
            introspector(signer("ED25519", &issuer()))
                .introspect(&token, "another-app")
                .await,
            Err(unavailable())
        );
    }

    /// The wrong-key control: the right client id, and a key nobody
    /// registered. Were authentication not checked, this token is active.
    #[tokio::test]
    #[ignore = "needs a live issuer: STRIDELABS_TEST_INTROSPECTION_ENDPOINT"]
    async fn an_unregistered_key_is_unavailable() {
        let (token, audience) = host_token();
        let key = Ed25519KeyPair::generate_pkcs8v1(&SystemRandom::new()).expect("a key");
        let signer =
            AssertionSigner::from_pkcs8_der(client_id(), issuer(), key.as_ref()).expect("a signer");
        assert_eq!(
            introspector(signer).introspect(&token, &audience).await,
            Err(unavailable())
        );
    }

    #[tokio::test]
    #[ignore = "needs a live issuer: STRIDELABS_TEST_INTROSPECTION_ENDPOINT"]
    async fn an_assertion_for_another_issuer_is_unavailable() {
        let (token, audience) = host_token();
        // A trailing slash too many: the issuer is compared exactly.
        let signer = signer("ED25519", &format!("{}/", issuer()));
        assert_eq!(
            introspector(signer).introspect(&token, &audience).await,
            Err(unavailable())
        );
    }

    async fn post(token: &str, assertion: &str) -> u16 {
        http()
            .post(endpoint())
            .form(&[
                ("token", token),
                ("client_assertion_type", CLIENT_ASSERTION_TYPE),
                ("client_assertion", assertion),
            ])
            .send()
            .await
            .unwrap_or_else(|e| panic!("the introspection request failed: {e}"))
            .status()
            .as_u16()
    }

    /// Why every request signs its own: slauth takes an assertion once.
    #[tokio::test]
    #[ignore = "needs a live issuer: STRIDELABS_TEST_INTROSPECTION_ENDPOINT"]
    async fn a_reused_assertion_is_refused() {
        let (token, _) = host_token();
        for (key, _) in KEYS {
            let assertion = signer(key, &issuer()).sign().expect("signs");
            assert_eq!(post(&token, assertion.as_str()).await, 200, "{key}: once");
            assert_eq!(post(&token, assertion.as_str()).await, 400, "{key}: twice");
        }
    }

    /// Why every assertion carries the `kid`: the same claims under the same
    /// key are refused without it, or under a wrong one.
    #[tokio::test]
    #[ignore = "needs a live issuer: STRIDELABS_TEST_INTROSPECTION_ENDPOINT"]
    async fn an_assertion_needs_the_registered_kid() {
        let (token, _) = host_token();
        let key = jsonwebtoken::EncodingKey::from_ed_pem(key_pem("ED25519").as_bytes())
            .expect("the ED25519 key");
        let kid = signer("ED25519", &issuer()).thumbprint().to_owned();
        for (kid, status) in [
            (Some(kid), 200),
            (None, 400),
            (Some("no-such-kid".to_owned()), 400),
        ] {
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
            header.typ = Some("client-authentication+jwt".to_owned());
            header.kid = kid.clone();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let claims = json!({
                "iss": client_id(), "sub": client_id(), "aud": issuer(),
                "iat": now, "exp": now + 60,
                "jti": format!("{:032x}", rand::random::<u128>()),
            });
            let assertion = jsonwebtoken::encode(&header, &claims, &key).expect("signs");
            assert_eq!(post(&token, &assertion).await, status, "kid {kid:?}");
        }
    }
}
