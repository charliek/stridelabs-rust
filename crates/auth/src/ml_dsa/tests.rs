//! ML-DSA-44 access tokens, through [`JwksCache::verify_claims`] and
//! [`Verifier`] against a mock issuer that counts its fetches, and beside
//! RS256 tokens over the same bytes, whose verdicts they must share.

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wiremock::MockServer;

use super::*;
use crate::error::UnusableReason;
use crate::mock_issuer::{issuer, issuer_then, jwks_body, jwks_url_of, requests};
use crate::screen::{self, MAX_TOKEN_BYTES};
use crate::test_support::{
    MlDsaTestKey, TestClaims, TestKey, AUDIENCE, ISSUER, PRIMARY_KID, SECONDARY_KID,
};
use crate::{Audience, ClaimChecks, Claims, JwksCache, ScreenPolicy, SigningAlgorithm, Verifier};

const SCREENS: [ScreenPolicy; 2] = [ScreenPolicy::Basic, ScreenPolicy::Strict];

fn ml_kid() -> &'static str {
    MlDsaTestKey::primary().kid()
}

fn claims() -> TestClaims {
    TestClaims::new(ISSUER, AUDIENCE)
}

/// The default: RS256 alone.
fn checks() -> ClaimChecks {
    ClaimChecks::new(ISSUER, Audience::Required(AUDIENCE.into()))
}

fn both() -> ClaimChecks {
    checks().with_slauth_algorithms()
}

fn ml_dsa_only() -> ClaimChecks {
    checks().with_algorithms([SigningAlgorithm::MlDsa44])
}

/// The key set of an issuer that signs with both algorithms.
fn both_keys() -> String {
    MlDsaTestKey::primary().jwks_json_with(TestKey::primary())
}

fn key_set(keys: &[Value]) -> String {
    json!({ "keys": keys }).to_string()
}

fn rsa_jwk(key: TestKey) -> Value {
    let set: Value = serde_json::from_str(key.jwks_json()).expect("the committed JWKS");
    set["keys"][0].clone()
}

/// `jwk` with `changes`' members set.
fn with(mut jwk: Value, changes: Value) -> Value {
    for (name, value) in changes.as_object().expect("an object") {
        jwk[name] = value.clone();
    }
    jwk
}

fn without(mut jwk: Value, name: &str) -> Value {
    jwk.as_object_mut().expect("an object").remove(name);
    jwk
}

/// A cache of its own over `server`, its clock frozen (`cfg(test)`).
fn cache(server: &MockServer) -> JwksCache {
    JwksCache::new(jwks_url_of(server), reqwest::Client::new())
}

/// A cache that has already fetched `jwks`, and its issuer, which fails the
/// test at its end if it was asked again.
async fn warm(jwks: &str) -> (MockServer, JwksCache) {
    let server = issuer(jwks_body(jwks), 1).await;
    let cache = cache(&server);
    let _any = cache.jwks_for_kid(PRIMARY_KID).await;
    assert_eq!(requests(&server).await, 1, "the cache is warm");
    (server, cache)
}

/// `header` and `payload`, as they are, signed RS256 by the primary key.
fn rs256_raw(header: &str, payload: &[u8]) -> String {
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let key = EncodingKey::from_rsa_pem(TestKey::primary().pem().as_bytes())
        .expect("committed test key parses");
    let signature =
        jsonwebtoken::crypto::sign(signed.as_bytes(), &key, Algorithm::RS256).expect("sign");
    format!("{signed}.{signature}")
}

/// A token MACed with `secret`: what an algorithm confusion presents.
fn hs256(kid: &str, secret: &[u8]) -> String {
    let mut header = jsonwebtoken::Header::new(Algorithm::HS256);
    header.kid = Some(kid.to_owned());
    header.typ = Some("at+jwt".to_owned());
    jsonwebtoken::encode(
        &header,
        &claims().build(),
        &EncodingKey::from_secret(secret),
    )
    .expect("mint a token")
}

/// A verdict: the claims, or the refusal as it renders.
type Verdict = Result<Value, String>;

async fn verdict(
    cache: &JwksCache,
    token: &str,
    screen: ScreenPolicy,
    checks: &ClaimChecks,
) -> Verdict {
    cache
        .verify_claims::<Value>(token, screen, checks)
        .await
        .map_err(|err| err.to_string())
}

const MALFORMED: &str = "malformed token";
const MISSING_KID: &str = "token is missing a key id";
const UNKNOWN_KID: &str = "token signed by an unknown key";
const ALGORITHM: &str = "token rejected: algorithm is not accepted";
const SIGNATURE: &str = "token rejected: signature is invalid";
const CRIT: &str = "token rejected: critical header parameters are not supported";

#[track_caller]
fn refused(verdict: Verdict, expected: &str, context: &str) {
    assert_eq!(verdict, Err(expected.to_owned()), "{context}");
}

// --- the signature -----------------------------------------------------------

/// RFC 9964 appendix A.1's own ML-DSA-44 key and token: `(jwk, jws)`.
fn rfc_9964() -> (Value, String) {
    let example: Value =
        serde_json::from_str(include_str!("../../testdata/rfc9964_ml_dsa_44.json"))
            .expect("the RFC's example");
    let jws = example["jws"].as_str().expect("the token").to_owned();
    (example["jwk"].clone(), jws)
}

fn only_key(jwk: &Value) -> Option<PublicKey> {
    let keys = published_keys(key_set(std::slice::from_ref(jwk)).as_bytes());
    assert!(keys.len() <= 1);
    keys.into_values().next()
}

#[test]
fn rfc_9964s_own_token_verifies_under_its_own_key_and_no_change_of_it_does() {
    let (jwk, jws) = rfc_9964();
    let key = only_key(&without(jwk.clone(), "priv")).expect("the RFC's public key is usable");
    assert!(only_key(&jwk).is_none(), "published with its private half");
    let (signed, signature) = jws.rsplit_once('.').expect("a signature");
    verify(signed, signature, &key).expect("the RFC's token verifies");
    let header = Header::of(&jws).expect("the RFC's header is read");
    assert_eq!(header.kid.as_deref(), jwk["kid"].as_str());
    assert_eq!((header.typ, header.crit), (None, false));

    let raw = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
    assert_eq!(raw.len(), 2420);
    let changed_at = |at: usize| {
        let mut raw = raw.clone();
        raw[at] ^= 1;
        raw
    };
    let refused = |signed: &str, signature: &[u8], key: &PublicKey| {
        let signature = URL_SAFE_NO_PAD.encode(signature);
        matches!(
            verify(signed, &signature, key),
            Err(ErrorKind::InvalidSignature)
        )
    };
    let (header_segment, payload) = signed.split_once('.').expect("two segments");
    let other_payload = URL_SAFE_NO_PAD.encode("It's a safe business.");
    assert!(refused(
        &format!("{header_segment}.{other_payload}"),
        &raw,
        &key
    ));
    assert!(refused(&format!("{signed}A"), &raw, &key));
    assert!(refused(&format!("e30.{payload}"), &raw, &key), "the header");
    for at in [0, 100, 2419] {
        assert!(refused(signed, &changed_at(at), &key), "octet {at}");
    }
    assert!(refused(signed, &raw[..2419], &key), "a byte short");
    let long: Vec<u8> = raw.iter().copied().chain([0]).collect();
    assert!(refused(signed, &long, &key), "a byte long");
    assert!(refused(signed, &[], &key), "no signature");
    let other = only_key(&MlDsaTestKey::primary().jwk()).expect("usable");
    assert!(refused(signed, &raw, &other), "another key");
}

#[tokio::test]
async fn a_changed_or_foreign_token_is_refused_as_an_rs256_one_is() {
    let (_server, cache) = warm(&both_keys()).await;
    let good = MlDsaTestKey::primary().mint(&claims().build());
    let (signed, signature) = good.rsplit_once('.').expect("a signature");
    let raw = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
    let resigned = |raw: &[u8]| format!("{signed}.{}", URL_SAFE_NO_PAD.encode(raw));
    let (header, _) = signed.split_once('.').expect("two segments");
    let other_claims = URL_SAFE_NO_PAD.encode(claims().subject("someone else").build().to_string());
    let long: Vec<u8> = raw.iter().copied().chain([0]).collect();

    for screen in SCREENS {
        for checks in [both(), ml_dsa_only()] {
            verdict(&cache, &good, screen, &checks)
                .await
                .expect("the control verifies");
            for (case, token) in [
                (
                    "other claims",
                    format!("{header}.{other_claims}.{signature}"),
                ),
                ("a byte short", resigned(&raw[..2419])),
                ("a byte long", resigned(&long)),
                (
                    "another key under this kid",
                    MlDsaTestKey::secondary().mint_with_kid(ml_kid(), &claims().build()),
                ),
            ] {
                refused(
                    verdict(&cache, &token, screen, &checks).await,
                    SIGNATURE,
                    case,
                );
            }
        }
        // Not base64url at all: a malformed token, by whichever name the
        // screen gives it, and the same one RS256 gets.
        let expected = match screen {
            ScreenPolicy::Strict => MALFORMED,
            _ => "token rejected: token is malformed",
        };
        let rs256 = TestKey::primary().mint(&claims().build());
        for token in [&good, &rs256] {
            let (signed, _) = token.rsplit_once('.').expect("a signature");
            let bad = format!("{signed}.not!base64url");
            refused(
                verdict(&cache, &bad, screen, &both()).await,
                expected,
                "base64",
            );
        }
    }
}

// --- opting in ---------------------------------------------------------------

#[test]
fn algorithms_default_to_rs256_alone_and_are_a_set() {
    use SigningAlgorithm::{MlDsa44, Rs256};
    assert_eq!(checks().algorithms(), [Rs256]);
    assert_eq!(both().algorithms(), [Rs256, MlDsa44]);
    assert_eq!(checks().with_algorithms([MlDsa44, Rs256, MlDsa44]), both());
    assert_eq!(ml_dsa_only().algorithms(), [MlDsa44]);
    assert!(checks().with_algorithms([]).algorithms().is_empty());
    assert!(format!("{:?}", both()).contains("algorithms: [Rs256, MlDsa44]"));
}

/// A verifier that has not opted in, by any constructor, refuses an ML-DSA-44
/// token as it always refused a header jsonwebtoken cannot read, and fetches
/// nothing for it. Its control is the same token under the checks that accept
/// it.
#[tokio::test]
async fn only_a_verifier_that_opts_in_accepts_ml_dsa() {
    let token = MlDsaTestKey::primary().mint(&claims().build());
    let server = issuer(jwks_body(&both_keys()), 1).await;
    let http = reqwest::Client::new();
    let config = crate::SlauthConfig {
        issuer: ISSUER.into(),
        jwks_url: jwks_url_of(&server),
        audience: AUDIENCE.into(),
        pat_validate_url: None,
    };
    for screen in SCREENS {
        for verifier in [
            Verifier::new(config.clone(), http.clone()),
            Verifier::for_issuer(checks(), jwks_url_of(&server), None, http.clone()),
            Verifier::with_cache(checks(), cache(&server)),
        ] {
            let err = verifier.screen(screen).verify_bearer(&token).await;
            let err = err.expect_err("not opted in");
            assert!(matches!(err, AuthError::MalformedToken), "{err}");
        }
        let default = screen::check(&token, screen);
        assert!(matches!(default, Err(AuthError::MalformedToken)));
        screen::check_with(&token, screen, both().algorithms()).expect("accepted");
    }
    assert_eq!(requests(&server).await, 0);

    let opted_in = Verifier::with_cache(both(), cache(&server)).screen(ScreenPolicy::Strict);
    let identity = opted_in.verify_bearer(&token).await.expect("opted in");
    assert_eq!(identity.sub, "test-subject");
    let rs256 = TestKey::primary().mint(&claims().build());
    opted_in.verify_bearer(&rs256).await.expect("RS256 still");
}

/// Dropping RS256 is what protects a service, so it must hold on every path a
/// `ClaimChecks` takes, and an empty list refuses everything.
#[tokio::test]
async fn an_algorithm_off_the_list_is_refused_on_every_path() {
    let (_server, cache) = warm(&both_keys()).await;
    let rs256 = TestKey::primary().mint_with_typ(Some("at+jwt"), &claims().build());
    let ml_dsa = MlDsaTestKey::primary().mint(&claims().build());
    let none = checks().with_algorithms([]);
    for screen in SCREENS {
        for checks in [ml_dsa_only(), none.clone()] {
            refused(
                verdict(&cache, &rs256, screen, &checks).await,
                ALGORITHM,
                "RS256",
            );
        }
        refused(
            verdict(&cache, &ml_dsa, screen, &none).await,
            MALFORMED,
            "ML-DSA",
        );
    }
    let set = TestKey::primary().jwks();
    for checks in [ml_dsa_only(), none] {
        let err = Verifier::claims_with_jwks_checked::<Value>(&rs256, &set, PRIMARY_KID, &checks);
        refused(err.map_err(|e| e.to_string()), ALGORITHM, "over a JwkSet");
    }
    Verifier::claims_with_jwks_checked::<Value>(&rs256, &set, PRIMARY_KID, &both())
        .expect("the control: RS256 on the list");
    // A `JwkSet` never verifies ML-DSA-44, whatever the list.
    let set = serde_json::from_str(&both_keys()).expect("a JwkSet");
    Verifier::claims_with_jwks_checked::<Value>(&ml_dsa, &set, ml_kid(), &both())
        .expect_err("ML-DSA over a JwkSet");
}

// --- the key decides ---------------------------------------------------------

/// Every way to name one algorithm and be verified by another is refused, as
/// the token's fault, with no fetch beyond the one that warmed the cache.
#[tokio::test]
async fn the_published_key_decides_the_algorithm_never_the_header() {
    let good = claims().build();
    let ml_public = MlDsaTestKey::primary().jwk()["pub"].clone();
    let ml_public = URL_SAFE_NO_PAD
        .decode(ml_public.as_str().expect("pub"))
        .expect("base64url");
    let modulus = rsa_jwk(TestKey::primary())["n"].clone();
    let modulus = URL_SAFE_NO_PAD
        .decode(modulus.as_str().expect("n"))
        .expect("base64url");
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(json!({ "alg": "none", "kid": ml_kid() }).to_string()),
        URL_SAFE_NO_PAD.encode(good.to_string())
    );
    let cases = [
        (
            "ML-DSA-44 naming the RSA kid",
            MlDsaTestKey::primary().mint_with_kid(PRIMARY_KID, &good),
            ALGORITHM,
        ),
        (
            "RS256 naming the ML-DSA kid",
            TestKey::primary().mint_with_kid(ml_kid(), &good),
            ALGORITHM,
        ),
        (
            "HS256 with the ML-DSA key",
            hs256(ml_kid(), &ml_public),
            ALGORITHM,
        ),
        (
            "HS256 with the ML-DSA key's text",
            hs256(ml_kid(), URL_SAFE_NO_PAD.encode(&ml_public).as_bytes()),
            ALGORITHM,
        ),
        (
            "HS256 with the modulus",
            hs256(PRIMARY_KID, &modulus),
            ALGORITHM,
        ),
        (
            "HS256 with the modulus, the ML-DSA kid",
            hs256(ml_kid(), &modulus),
            ALGORITHM,
        ),
        (
            "HS256 with an empty secret",
            hs256(ml_kid(), b""),
            ALGORITHM,
        ),
        ("none", none, MALFORMED),
    ];
    for reporting in [false, true] {
        let (_server, cache) = warm(&both_keys()).await;
        let cache = cache.report_unusable_keys(reporting);
        // Past the refetch floor, so that a fetch is allowed: none happens.
        cache.advance_for_test(crate::MIN_REFETCH_INTERVAL * 2);
        for screen in SCREENS {
            for (case, token, expected) in &cases {
                let context = format!("{case}, {screen:?}, reporting {reporting}");
                refused(
                    verdict(&cache, token, screen, &both()).await,
                    expected,
                    &context,
                );
            }
        }
    }
}

/// An HS256 token never reaches the internal HS256 step: whatever its key, it
/// is refused before any key is looked up, so before the signature.
#[tokio::test]
async fn an_hs256_token_from_outside_is_refused_before_any_lookup() {
    let server = issuer(jwks_body(&both_keys()), 0).await;
    let cache = cache(&server);
    for screen in SCREENS {
        for checks in [both(), ml_dsa_only()] {
            for secret in [&b""[..], &[0; 32], b"secret"] {
                let token = hs256(ml_kid(), secret);
                refused(
                    verdict(&cache, &token, screen, &checks).await,
                    ALGORITHM,
                    "HS256",
                );
            }
        }
    }
    // Nor does the internal token's own shape, with no kid.
    let bare = hs256(ml_kid(), b"");
    let payload = bare.split('.').nth(1).expect("a payload");
    let bare = format!("eyJhbGciOiJIUzI1NiJ9.{payload}.AAAA");
    for screen in SCREENS {
        refused(
            verdict(&cache, &bare, screen, &both()).await,
            ALGORITHM,
            "bare",
        );
    }
}

/// While the issuer is down, a token whose algorithm is off the list is still
/// the token's fault, under both screens, with no fetch; one on the list is
/// the outage's.
#[tokio::test]
async fn a_token_off_the_list_is_no_outage() {
    let server = issuer(wiremock::ResponseTemplate::new(503), 1).await;
    let cache = cache(&server);
    let rs256 = TestKey::primary().mint(&claims().build());
    let ml_dsa = MlDsaTestKey::primary().mint(&claims().build());
    for screen in SCREENS {
        refused(
            verdict(&cache, &rs256, screen, &ml_dsa_only()).await,
            ALGORITHM,
            "RS256",
        );
        refused(
            verdict(&cache, &ml_dsa, screen, &checks()).await,
            MALFORMED,
            "ML-DSA",
        );
    }
    assert_eq!(requests(&server).await, 0);
    let down = verdict(&cache, &ml_dsa, ScreenPolicy::Strict, &both()).await;
    assert!(down.expect_err("down").starts_with("JWKS unavailable"));
}

#[tokio::test]
async fn an_unknown_and_a_retired_kid_are_answered_as_for_rs256() {
    let retired = key_set(&[rsa_jwk(TestKey::secondary())]);
    let server = issuer_then(jwks_body(&both_keys()), jwks_body(&retired)).await;
    let cache = cache(&server);
    let ml_dsa = MlDsaTestKey::primary().mint(&claims().build());
    let unseen = MlDsaTestKey::secondary().mint(&claims().build());
    let strict = ScreenPolicy::Strict;
    verdict(&cache, &ml_dsa, strict, &both())
        .await
        .expect("held");
    refused(
        verdict(&cache, &unseen, strict, &both()).await,
        "token signed by a key not seen yet; refetch suppressed",
        "inside the floor",
    );
    cache.advance_for_test(crate::MIN_REFETCH_INTERVAL);
    refused(
        verdict(&cache, &unseen, strict, &both()).await,
        UNKNOWN_KID,
        "refetched",
    );
    refused(
        verdict(&cache, &ml_dsa, strict, &both()).await,
        UNKNOWN_KID,
        "retired",
    );
}

// --- one verdict for both algorithms ------------------------------------------

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// Leeways and offsets far enough apart that no verdict changes while a test
/// runs.
const LEEWAY: u64 = 3600;
const OFFSET: u64 = LEEWAY / 2;

/// The marker `serde_json`'s `raw_value` feature reads as what it holds.
fn marker(holding: &str) -> String {
    format!(r#"{{"$serde_json::private::RawValue":{}}}"#, json!(holding))
}

/// Member values, as JSON text, of every type and near-miss a claim rule
/// tells apart.
fn values(now: u64) -> Vec<String> {
    let mut values: Vec<String> = [
        "null",
        "true",
        "\"\"",
        "\"x\"",
        "0",
        "-1",
        "1.5",
        "1e400",
        "-0",
        "[]",
        "[1]",
        "{}",
        "18446744073709551615",
        "18446744073709551616",
        r#""\ud800""#,
        r#"{"a":1,"a":2}"#,
    ]
    .map(str::to_owned)
    .into();
    values.extend([
        json!(ISSUER).to_string(),
        json!([ISSUER]).to_string(),
        json!([ISSUER, 1]).to_string(),
        json!(AUDIENCE).to_string(),
        json!([AUDIENCE]).to_string(),
        json!(["other", AUDIENCE]).to_string(),
        json!([AUDIENCE, null]).to_string(),
        marker(&json!(ISSUER).to_string()),
        marker(&json!(AUDIENCE).to_string()),
        format!("[{}]", marker(&json!(AUDIENCE).to_string())),
        marker(&now.to_string()),
        marker("not json"),
    ]);
    for time in [
        now - 3 * LEEWAY,
        now - OFFSET,
        now + OFFSET,
        now + 3 * LEEWAY,
    ] {
        values.push(time.to_string());
        values.push(format!("{time}.0"));
        values.push(format!("{time}.5"));
        values.push(format!("{time}e0"));
        values.push(format!("{}.{:03}e3", time / 1000, time % 1000));
        values.push(format!("\"{time}\""));
    }
    values
}

/// The members of a good payload, as JSON text, in order.
fn good_members(now: u64) -> Vec<(String, String)> {
    let time = |offset: u64| (now + offset).to_string();
    [
        ("iss", json!(ISSUER).to_string()),
        ("aud", json!([AUDIENCE]).to_string()),
        ("exp", time(3 * LEEWAY)),
        ("nbf", now.to_string()),
        ("iat", now.to_string()),
        ("sub", json!("subject").to_string()),
    ]
    .map(|(name, value)| (name.to_owned(), value))
    .into()
}

fn object(members: &[(String, String)]) -> Vec<u8> {
    let members: Vec<String> = members
        .iter()
        .map(|(name, value)| format!("\"{name}\":{value}"))
        .collect();
    format!("{{{}}}", members.join(",")).into_bytes()
}

/// `name` with its first letter escaped: the same member name.
fn escaped(name: &str) -> String {
    format!("\\u{:04x}{}", name.as_bytes()[0], &name[1..])
}

/// Payloads one step from a good one: each claim absent, of every value, and
/// named twice in both orders, escaped or not; and texts that are no object.
fn payloads(now: u64) -> Vec<Vec<u8>> {
    let good = good_members(now);
    let mut payloads = vec![object(&good)];
    for at in 0..good.len() {
        let mut absent = good.clone();
        absent.remove(at);
        payloads.push(object(&absent));
        for value in values(now) {
            let mut one = good.clone();
            one[at].1 = value;
            payloads.push(object(&one));
        }
        for name in [good[at].0.clone(), escaped(&good[at].0)] {
            let mut alone = good.clone();
            alone[at].0.clone_from(&name);
            payloads.push(object(&alone));
            for value in [good[at].1.clone(), "1".into(), json!("other").to_string()] {
                let mut last = good.clone();
                last.push((name.clone(), value.clone()));
                payloads.push(object(&last));
                let mut first = good.clone();
                first.insert(0, (name.clone(), value));
                payloads.push(object(&first));
            }
        }
    }
    let text = String::from_utf8(object(&good)).expect("UTF-8");
    for raw in ["", " ", "null", "[]", "{", "{}", "{}{}", "\"x\"", "\0"] {
        payloads.push(raw.into());
    }
    payloads.push(format!("{text} ").into());
    payloads.push(format!("{text}x").into());
    payloads.push(format!("\u{feff}{text}").into());
    payloads.push(format!("[{text}]").into());
    payloads.push(marker(&text).into());
    let open = &text.as_bytes()[..text.len() - 1];
    payloads.push([open, b",\"x\":\"\xff\"}"].concat());
    payloads.push([open, b",\"\xff\":1}"].concat());
    payloads
}

/// Payloads several steps from a good one, from `rng`.
fn random_payload(now: u64, rng: &mut StdRng) -> Vec<u8> {
    let values = values(now);
    let mut members = good_members(now);
    for _ in 0..rng.random_range(1..=3) {
        let at = rng.random_range(0..members.len());
        match rng.random_range(0..4) {
            0 if members.len() > 1 => drop(members.remove(at)),
            1 => {
                let name = members[at].0.clone();
                let to = rng.random_range(0..=members.len());
                let value = values[rng.random_range(0..values.len())].clone();
                members.insert(to, (name, value));
            }
            2 => {
                let to = rng.random_range(0..members.len());
                members.swap(at, to);
            }
            _ => members[at].1 = values[rng.random_range(0..values.len())].clone(),
        }
    }
    let mut payload = object(&members);
    if rng.random_range(0..8) == 0 {
        let at = rng.random_range(0..payload.len());
        payload[at] = rng.random();
    }
    payload
}

/// Every combination of the claim rules, all accepting both algorithms.
fn every_checks() -> Vec<ClaimChecks> {
    let mut every = Vec::new();
    for audience in [
        Audience::Required(AUDIENCE.into()),
        Audience::IfPresent(AUDIENCE.into()),
        Audience::NotValidated,
    ] {
        for bits in 0..32_u32 {
            let on = |bit: u32| bits & (1 << bit) != 0;
            every.push(
                ClaimChecks::new(ISSUER, audience.clone())
                    .with_slauth_algorithms()
                    .with_leeway(Duration::from_secs(if on(0) { LEEWAY } else { 0 }))
                    .with_nbf_validation(on(1))
                    .with_integer_time_claims(on(2))
                    .with_string_issuer(on(3))
                    .with_access_token_type(on(4)),
            );
        }
    }
    every
}

/// **The property the internal HS256 step rests on.** The same raw payload,
/// signed both ways, gets the same verdict, reason and claims, under every
/// screen and every combination of the claim rules; and an RS256 token's is
/// the one it gets from checks that accept RS256 alone.
#[tokio::test]
async fn the_same_payload_gets_the_same_verdict_under_either_algorithm() {
    let (_server, cache) = warm(&both_keys()).await;
    let now = unix_now();
    let every = every_checks();
    let seed: u64 = rand::random();
    let mut rng = StdRng::seed_from_u64(seed);
    let (mut accepted, mut reasons) = (0, std::collections::BTreeSet::new());

    let fixed = payloads(now).into_iter().map(|payload| (payload, None));
    let random: Vec<_> = (0..1500)
        .map(|_| (random_payload(now, &mut rng), Some(rng.random_range(0..96))))
        .collect();
    for (payload, only) in fixed.chain(random) {
        // One of the two types, so that half the rule's cases pass it.
        let typ = if payload.len() % 2 == 0 {
            "at+jwt"
        } else {
            "JWT"
        };
        let header =
            |alg: &str, kid: &str| format!(r#"{{"typ":"{typ}","alg":"{alg}","kid":"{kid}"}}"#);
        let rs256 = rs256_raw(&header("RS256", PRIMARY_KID), &payload);
        let ml_dsa = MlDsaTestKey::primary().mint_raw(&header("ML-DSA-44", ml_kid()), &payload);
        for (at, checks) in every.iter().enumerate() {
            if only.is_some_and(|only| only != at) {
                continue;
            }
            for screen in SCREENS {
                let expected = verdict(&cache, &rs256, screen, checks).await;
                let got = verdict(&cache, &ml_dsa, screen, checks).await;
                let context = || {
                    let payload = String::from_utf8_lossy(&payload);
                    format!("{payload}, typ {typ}, {screen:?}, {checks:?}, seed {seed}")
                };
                assert_eq!(got, expected, "{}", context());
                let default = checks.clone().with_algorithms([SigningAlgorithm::Rs256]);
                let default = verdict(&cache, &rs256, screen, &default).await;
                assert_eq!(expected, default, "the default list: {}", context());
                match expected {
                    Ok(_) => accepted += 1,
                    Err(reason) => drop(reasons.insert(reason)),
                }
            }
        }
        // A claims type that can refuse a value `Value` takes.
        let accepting = both();
        let typed = async |token: String| {
            cache
                .verify_claims::<Claims>(&token, ScreenPolicy::Basic, &accepting)
                .await
                .map(|claims| format!("{claims:?}"))
                .map_err(|err| err.to_string())
        };
        assert_eq!(typed(ml_dsa).await, typed(rs256).await, "seed {seed}");
    }
    // The corpus reached every kind of verdict, so agreement means something.
    assert!(accepted > 1000, "{accepted} accepted");
    for reason in [
        "malformed token",
        "token rejected: a required claim is missing",
        "token rejected: a time claim is not a whole number of seconds",
        "token rejected: audience is not accepted",
        "token rejected: claims are malformed",
        "token rejected: issuer is not accepted",
        "token rejected: the issuer claim is not a string",
        "token rejected: token has expired",
        "token rejected: token is malformed",
        "token rejected: token is not valid yet",
        "token rejected: token type is not accepted",
    ] {
        assert!(reasons.contains(reason), "never {reason}: {reasons:?}");
    }
}

// --- the token's own header ----------------------------------------------------

/// The members of a header, beside its `alg`: for each, the token's own header
/// gets an ML-DSA-44 token the verdict an RS256 one gets.
#[tokio::test]
async fn the_tokens_own_header_is_judged_as_an_rs256_ones_is() {
    let (_server, cache) = warm(&both_keys()).await;
    let payload = claims().build().to_string();
    let typed = both().with_access_token_type(true);
    let mut seen = std::collections::BTreeSet::new();
    let kid = r#""kid":"KID""#;
    // The members no verdict reads, each with values of every type.
    let other_members = [
        "cty", "jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256", "enc", "zip", "url", "nonce",
    ]
    .into_iter()
    .flat_map(|name| {
        let values = [
            r#""text""#,
            "1",
            "null",
            "true",
            "{}",
            r#"["text"]"#,
            "[1]",
            r#"{"kty":"oct","k":"AA"}"#,
        ];
        values.map(|value| format!(r#"{kid},"typ":"at+jwt","{name}":{value}"#))
    });
    for members in [
        String::new(),
        kid.to_owned(),
        format!(r#"{kid},"typ":"JWT""#),
        format!(r#"{kid},"typ":"at+jwt""#),
        format!(r#"{kid},"typ":"Application/AT+JWT""#),
        format!(r#"{kid},"\u0074yp":"at+jwt""#),
        format!(r#"{kid},"typ":"""#),
        format!(r#"{kid},"typ":null"#),
        format!(r#"{kid},"typ":1"#),
        format!(r#"{kid},"typ":["at+jwt"]"#),
        format!(r#"{kid},"typ":{}"#, marker("\"at+jwt\"")),
        format!(r#"{kid},"typ":"at+jwt","typ":"at+jwt""#),
        format!(r#"{kid},"typ":"JWT","\u0074yp":"at+jwt""#),
        format!(r#"{kid},{kid},"typ":"at+jwt""#),
        r#""kid":null,"typ":"at+jwt""#.to_owned(),
        r#""kid":"","typ":"at+jwt""#.to_owned(),
        r#""kid":5,"typ":"at+jwt""#.to_owned(),
        r#""kid":["KID"],"typ":"at+jwt""#.to_owned(),
        format!(r#""kid":{},"typ":"at+jwt""#, marker("\"KID\"")),
        r#""kid":"never published","typ":"at+jwt""#.to_owned(),
        format!(r#"{kid},"typ":"at+jwt","x":{{"y":[1]}}"#),
        format!(r#"{kid},"typ":"at+jwt","x":1e400"#),
        format!(r#"{kid},"typ":"at+jwt"}}{{"#),
        format!(r#"{kid},"typ":"at+jwt","alg":"ALG""#),
    ]
    .into_iter()
    .chain(other_members)
    {
        for alg in [r#""ALG""#, r#"["ALG"]"#, "5", "null"] {
            let header = |name: &str, kid: &str| {
                format!(r#"{{"alg":{alg},{members}}}"#)
                    .replace(",}", "}")
                    .replace("ALG", name)
                    .replace("KID", kid)
            };
            let rs256 = rs256_raw(&header("RS256", PRIMARY_KID), payload.as_bytes());
            let ml_dsa = MlDsaTestKey::primary()
                .mint_raw(&header("ML-DSA-44", ml_kid()), payload.as_bytes());
            for screen in SCREENS {
                for checks in [&both(), &typed] {
                    let expected = verdict(&cache, &rs256, screen, checks).await;
                    let got = verdict(&cache, &ml_dsa, screen, checks).await;
                    assert_eq!(got, expected, "alg {alg}, {members}, {screen:?}");
                    seen.insert(expected.err().unwrap_or_default());
                }
            }
        }
    }
    for verdict in [
        "",
        MALFORMED,
        MISSING_KID,
        "token rejected: token type is not accepted",
    ] {
        assert!(seen.contains(verdict), "never {verdict:?}: {seen:?}");
    }
}

/// A header with a member of the wrong type is the token's defect, whoever
/// reads it: no fetch, and no outage's error, over a cache that has no keys and
/// an issuer that is down.
#[tokio::test]
async fn a_header_member_of_the_wrong_type_is_refused_before_any_lookup() {
    let server = MockServer::start().await;
    let cache = cache(&server);
    for member in [r#""cty":1"#, r#""x5c":"text""#, r#""jwk":1"#] {
        let header = format!(r#"{{"alg":"ML-DSA-44","kid":"{}",{member}}}"#, ml_kid());
        let token =
            MlDsaTestKey::primary().mint_raw(&header, claims().build().to_string().as_bytes());
        for screen in SCREENS {
            refused(
                verdict(&cache, &token, screen, &both()).await,
                MALFORMED,
                member,
            );
        }
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// Where an ML-DSA-44 token's header is read more strictly than jsonwebtoken
/// reads an RS256 one's: `crit` under the basic screen too, and any member
/// named twice. An RS256 token's verdicts are what they were, opted in or not.
#[tokio::test]
async fn an_ml_dsa_header_is_read_strictly_under_either_screen() {
    let (_server, cache) = warm(&both_keys()).await;
    let payload = claims().build().to_string();
    let basic = ScreenPolicy::Basic;
    let strict = ScreenPolicy::Strict;
    let tokens = |members: &str| {
        let header = |alg: &str, kid: &str| format!(r#"{{"alg":"{alg}","kid":"{kid}",{members}}}"#);
        (
            rs256_raw(&header("RS256", PRIMARY_KID), payload.as_bytes()),
            MlDsaTestKey::primary().mint_raw(&header("ML-DSA-44", ml_kid()), payload.as_bytes()),
        )
    };
    for crit in ["[]", "null", r#"["exp"]"#] {
        let (rs256, ml_dsa) = tokens(&format!(r#""crit":{crit}"#));
        for screen in SCREENS {
            refused(verdict(&cache, &ml_dsa, screen, &both()).await, CRIT, crit);
        }
        refused(verdict(&cache, &rs256, strict, &both()).await, CRIT, crit);
        for checks in [checks(), both()] {
            verdict(&cache, &rs256, basic, &checks)
                .await
                .unwrap_or_else(|err| panic!("RS256 as it was, crit {crit}: {err}"));
        }
    }
    let (rs256, ml_dsa) = tokens(r#""x":1,"x":1"#);
    for screen in SCREENS {
        refused(
            verdict(&cache, &ml_dsa, screen, &both()).await,
            MALFORMED,
            "x twice",
        );
        for checks in [checks(), both()] {
            verdict(&cache, &rs256, screen, &checks)
                .await
                .unwrap_or_else(|err| panic!("RS256 as it was, x twice: {err}"));
        }
    }
    // The type rule reads the token's own header, and is off by default.
    let untyped = MlDsaTestKey::primary().mint_with_typ(None, &claims().build());
    verdict(&cache, &untyped, strict, &both())
        .await
        .expect("no type asked for");
    // Two or four segments are no ML-DSA-44 token.
    let good = MlDsaTestKey::primary().mint(&claims().build());
    let (two, _) = good.rsplit_once('.').expect("a signature");
    for token in [two.to_owned(), format!("{good}.AA"), format!("e30.{good}")] {
        for screen in SCREENS {
            refused(
                verdict(&cache, &token, screen, &both()).await,
                MALFORMED,
                "segments",
            );
        }
    }
}

/// An empty `kid` names no key: `MissingKid` from `verify_claims` whatever the
/// screen and the algorithms, with no fetch.
#[tokio::test]
async fn an_empty_kid_is_missing_under_both_screens() {
    let server = issuer(jwks_body(&both_keys()), 0).await;
    let cache = cache(&server);
    let rs256 = TestKey::primary().mint_with_kid("", &claims().build());
    let ml_dsa = MlDsaTestKey::primary().mint_with_kid("", &claims().build());
    for screen in SCREENS {
        for checks in [checks(), both()] {
            refused(
                verdict(&cache, &rs256, screen, &checks).await,
                MISSING_KID,
                "RS256",
            );
        }
        refused(
            verdict(&cache, &ml_dsa, screen, &both()).await,
            MISSING_KID,
            "ML-DSA",
        );
        // A verifier refuses the ML-DSA-44 one before the lookup too.
        let screened = screen::check_with(&ml_dsa, screen, both().algorithms());
        assert!(matches!(screened, Err(AuthError::MissingKid)));
    }
}

// --- the published keys --------------------------------------------------------

/// The primary ML-DSA-44 key, spoiled one way at a time, each still an entry
/// jsonwebtoken reads.
fn unusable_keys() -> Vec<(&'static str, Value)> {
    let jwk = || MlDsaTestKey::primary().jwk();
    let public = jwk()["pub"].as_str().expect("pub").to_owned();
    let octets = URL_SAFE_NO_PAD.decode(&public).expect("base64url");
    let long: Vec<u8> = octets.iter().copied().chain([0]).collect();
    // 1,312 octets leave two characters for the last one, so `==` is what
    // padding adds.
    let set = |changes: Value| with(jwk(), changes);
    vec![
        ("no alg", without(jwk(), "alg")),
        ("alg null", set(json!({ "alg": null }))),
        ("alg ML-DSA-65", set(json!({ "alg": "ML-DSA-65" }))),
        ("alg ml-dsa-44", set(json!({ "alg": "ml-dsa-44" }))),
        ("alg RS256", set(json!({ "alg": "RS256" }))),
        ("no pub", without(jwk(), "pub")),
        ("pub a number", set(json!({ "pub": 1 }))),
        ("pub empty", set(json!({ "pub": "" }))),
        (
            "pub an octet short",
            set(json!({ "pub": URL_SAFE_NO_PAD.encode(&octets[..1311]) })),
        ),
        (
            "pub an octet long",
            set(json!({ "pub": URL_SAFE_NO_PAD.encode(&long) })),
        ),
        ("pub padded", set(json!({ "pub": format!("{public}==") }))),
        (
            "pub not base64url",
            set(json!({ "pub": format!("+/{}", &public[2..]) })),
        ),
        ("use enc", set(json!({ "use": "enc" }))),
        ("use null", set(json!({ "use": null }))),
        ("key_ops sign", set(json!({ "key_ops": ["sign"] }))),
        ("key_ops empty", set(json!({ "key_ops": [] }))),
        ("key_ops null", set(json!({ "key_ops": null }))),
        (
            "a private member",
            set(json!({ "priv": URL_SAFE_NO_PAD.encode([0x5A; 32]) })),
        ),
        ("a private member, null", set(json!({ "priv": null }))),
        ("kty unknown", set(json!({ "kty": "XYZ" }))),
        ("no kty", without(jwk(), "kty")),
    ]
}

#[test]
fn only_a_well_formed_public_key_for_ml_dsa_44_signatures_is_usable() {
    let jwk = MlDsaTestKey::primary().jwk();
    let usable = only_key(&jwk).expect("the control is usable");
    assert_eq!(
        published_keys(MlDsaTestKey::primary().jwks_json().as_bytes()),
        HashMap::from([(ml_kid().to_owned(), usable.clone())])
    );
    for changes in [
        json!({ "key_ops": ["verify"] }),
        json!({ "key_ops": ["sign", "verify"] }),
        json!({ "x": { "priv": 1 } }),
    ] {
        assert_eq!(
            only_key(&with(jwk.clone(), changes.clone())).as_ref(),
            Some(&usable),
            "{changes}"
        );
    }
    assert!(only_key(&without(jwk.clone(), "use")).is_some());
    for (case, key) in unusable_keys() {
        assert!(only_key(&key).is_none(), "{case}");
    }
    assert!(only_key(&without(jwk.clone(), "kid")).is_none(), "no kid");
    assert!(only_key(&with(jwk.clone(), json!({ "kid": 1 }))).is_none());

    // A member named twice, escaped or not, spoils its own key alone.
    let text = jwk.to_string();
    let other = MlDsaTestKey::secondary();
    for twice in [
        r#""alg":"ML-DSA-44""#,
        r#""\u0061lg":"ML-DSA-65""#,
        r#""x":1,"x":1"#,
    ] {
        let spoiled = format!("{},{twice}}}", &text[..text.len() - 1]);
        let keys = published_keys(format!(r#"{{"keys":[{spoiled},{}]}}"#, other.jwk()).as_bytes());
        assert_eq!(keys.keys().collect::<Vec<_>>(), [other.kid()], "{twice}");
    }
    for no_set in ["", "{}", "[]", "null", r#"{"keys":{}}"#, r#"{"keys":[1]}"#] {
        assert!(published_keys(no_set.as_bytes()).is_empty(), "{no_set}");
    }
}

/// A kid whose only key cannot be used is the unusable-key rules', as for
/// RS256: `UnknownKid` by default, `UnusableKey` over a cache that reports.
#[tokio::test]
async fn a_token_naming_only_an_unusable_key_is_refused_by_the_unusable_key_rules() {
    let ml_dsa = MlDsaTestKey::primary().mint(&claims().build());
    for (case, key) in unusable_keys() {
        for reporting in [false, true] {
            let server = issuer(jwks_body(&key_set(std::slice::from_ref(&key))), 1).await;
            let cache = cache(&server).report_unusable_keys(reporting);
            for _ in 0..2 {
                let err = cache
                    .verify_claims::<Value>(&ml_dsa, ScreenPolicy::Strict, &both())
                    .await
                    .expect_err(case);
                match (reporting, &err) {
                    (false, AuthError::UnknownKid) | (true, AuthError::UnusableKey(_)) => {}
                    _ => panic!("{case}, reporting {reporting}: {err}"),
                }
            }
        }
    }
}

/// Keys sharing a kid: the first usable one for the token's algorithm, so
/// neither a broken key nor the other algorithm's hides it, in either order.
#[tokio::test]
async fn keys_sharing_a_kid_are_all_considered() {
    let ml_dsa = MlDsaTestKey::primary().mint(&claims().build());
    let good = MlDsaTestKey::primary().jwk();
    let shared_rsa = with(rsa_jwk(TestKey::primary()), json!({ "kid": ml_kid() }));
    let rs256 = TestKey::primary().mint_with_kid(ml_kid(), &claims().build());
    let mut pairs: Vec<_> = unusable_keys()
        .into_iter()
        .map(|(case, key)| (case, key, false))
        .collect();
    pairs.push(("an RSA key", shared_rsa, true));
    for (case, other, rsa) in pairs {
        for keys in [[other.clone(), good.clone()], [good.clone(), other]] {
            for reporting in [false, true] {
                let server = issuer(jwks_body(&key_set(&keys)), 1).await;
                let cache = cache(&server).report_unusable_keys(reporting);
                let strict = ScreenPolicy::Strict;
                verdict(&cache, &ml_dsa, strict, &both())
                    .await
                    .unwrap_or_else(|err| panic!("{case}: {err}"));
                let got = verdict(&cache, &rs256, strict, &both()).await;
                if rsa {
                    got.unwrap_or_else(|err| panic!("{case}, RS256: {err}"));
                } else {
                    refused(got, ALGORITHM, case);
                }
            }
        }
    }
    // Two usable ones: the first, as for RS256.
    let second = with(MlDsaTestKey::secondary().jwk(), json!({ "kid": ml_kid() }));
    for (keys, verifies) in [
        ([good.clone(), second.clone()], true),
        ([second, good], false),
    ] {
        let (_server, cache) = warm(&key_set(&keys)).await;
        let got = verdict(&cache, &ml_dsa, ScreenPolicy::Strict, &both()).await;
        assert_eq!(got.is_ok(), verifies);
    }
}

// --- one cache, several lists ---------------------------------------------------

/// Checks that accept different algorithms share one cache: whichever asks
/// first, each gets its own answer, from one fetch, from memory and after a
/// refetch, whether or not the cache reports unusable keys.
#[tokio::test]
async fn checks_with_different_algorithms_share_one_cache_in_either_order() {
    let rs256 = TestKey::primary().mint(&claims().build());
    let ml_dsa = MlDsaTestKey::primary().mint(&claims().build());
    // Signed by nobody the kid names, but the lookup comes first.
    let crossed = TestKey::primary().mint_with_kid(ml_kid(), &claims().build());
    for reporting in [false, true] {
        // The default checks' answers are what they were before there was a
        // choice: a kid with no RSA key is unusable, or unknown.
        let as_before = if reporting {
            AuthError::UnusableKey(UnusableReason::NotRsa).to_string()
        } else {
            UNKNOWN_KID.to_owned()
        };
        let mut asked = vec![
            (&ml_dsa, both(), None),
            (&crossed, checks(), Some(as_before.as_str())),
            (&ml_dsa, checks(), Some(MALFORMED)),
            (&ml_dsa, ml_dsa_only(), None),
            (&rs256, checks(), None),
            (&rs256, both(), None),
            (&rs256, ml_dsa_only(), Some(ALGORITHM)),
            (&crossed, both(), Some(ALGORITHM)),
        ];
        for _order in 0..2 {
            // The cold fetch, then one per floor for the default checks'
            // unusable kid, when that is reported.
            let server = issuer(jwks_body(&both_keys()), if reporting { 2 } else { 1 }).await;
            let cache = cache(&server).report_unusable_keys(reporting);
            for round in 0..3 {
                if round == 2 {
                    cache.advance_for_test(crate::MIN_REFETCH_INTERVAL);
                }
                for (token, checks, expected) in &asked {
                    let got = verdict(&cache, token, ScreenPolicy::Strict, checks).await;
                    let context = format!("round {round}, reporting {reporting}, {checks:?}");
                    match expected {
                        None => drop(got.unwrap_or_else(|err| panic!("{context}: {err}"))),
                        Some(expected) => refused(got, expected, &context),
                    }
                }
            }
            asked.reverse();
        }
    }
}

/// `jwks_for_kid` answers for any key type as it did: the whole set for a kid
/// it holds, an EC and an ML-DSA one included, and what is unusable is what
/// cannot verify RS256.
#[tokio::test]
async fn jwks_for_kid_is_unchanged_by_keys_of_other_types() {
    let ec = json!({
        "kty": "EC", "crv": "P-256", "kid": "ec", "use": "sig", "alg": "ES256",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
    });
    let keys = [
        ec,
        MlDsaTestKey::primary().jwk(),
        rsa_jwk(TestKey::primary()),
    ];
    let (_server, cache) = warm(&key_set(&keys)).await;
    for kid in ["ec", ml_kid(), PRIMARY_KID] {
        let set = cache.jwks_for_kid(kid).await.expect(kid);
        assert_eq!(set.keys.len(), 3);
        assert!(set.find(kid).is_some());
    }
    let set = cache.jwks_for_kid("ec").await.expect("ec");
    jsonwebtoken::DecodingKey::from_jwk(set.find("ec").expect("ec")).expect("still a key");
    assert!(matches!(
        cache.jwks_for_kid(SECONDARY_KID).await,
        Err(AuthError::UnseenKid)
    ));
    let cache = cache.report_unusable_keys(true);
    for kid in ["ec", ml_kid()] {
        let err = cache.jwks_for_kid(kid).await.expect_err(kid);
        assert!(
            matches!(err, AuthError::UnusableKey(UnusableReason::NotRsa)),
            "{err}"
        );
    }
}

// --- size and secrets ------------------------------------------------------------

/// A person with the longest name and address, many scopes and many roles: the
/// token is several times a typical one and still inside the strict screen's
/// bound.
#[tokio::test]
async fn a_large_token_fits_the_strict_screens_bound() {
    let (_server, cache) = warm(&both_keys()).await;
    let many = |what: &str| -> Vec<String> { (0..40).map(|n| format!("{what}:{n}")).collect() };
    let large = claims()
        .name("\u{1F600}".repeat(255))
        .email(format!("{}@{}.example", "a".repeat(64), "b".repeat(181)))
        .claim("scope", json!(many("resource:read").join(" ")))
        .claim("roles", json!(many("administrator")))
        .build();
    let token = MlDsaTestKey::primary().mint(&large);
    assert!(
        token.len() > 6000 && token.len() < MAX_TOKEN_BYTES / 2,
        "{}",
        token.len()
    );
    let got = verdict(&cache, &token, ScreenPolicy::Strict, &both()).await;
    assert_eq!(got, Ok(large));
}

/// No refusal, and no `Debug`, carries any part of the token or a key.
#[tokio::test]
async fn no_error_or_debug_carries_the_token_or_a_key() {
    let (_server, cache) = warm(&both_keys()).await;
    let claims = claims().subject("hunter2").expires_in(-9999).build();
    let token = MlDsaTestKey::primary().mint(&claims);
    let err = cache
        .verify_claims::<Value>(&token, ScreenPolicy::Strict, &both())
        .await
        .expect_err("expired");
    let rendered = format!("{err} {err:?}");
    for part in token.split('.').chain(["hunter2", ml_kid()]) {
        assert!(!rendered.contains(part), "{rendered}");
    }
    let key = only_key(&MlDsaTestKey::primary().jwk()).expect("usable");
    assert_eq!(format!("{key:?}"), "PublicKey(..)");
}
