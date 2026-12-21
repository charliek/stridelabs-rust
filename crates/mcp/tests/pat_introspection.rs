//! `SlauthPatCredential` over an introspecting `PatValidator`: the scope that
//! narrows the ceiling, the cache's deadline (the expiry, the 300 s cap) and
//! entries of its own, and the statuses at the HTTP boundary.

mod support;

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use stridelabs_auth::{AssertionSigner, Introspector, PatValidator, SLAUTH_PAT_PREFIX};
use stridelabs_mcp::{
    introspected_pat_cache_key, pat_cache_key, AuthMethod, CachedIntrospection, CachedPat,
    CredentialVerifier, McpAuthLayer, PatCache, PatCacheFuture, SlauthPatCredential, VerifyError,
    AUTH_LOG_TARGET,
};
use support::*;
use uuid::Uuid;
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

const IDENTITY: &str = "6f1c1b7e-2d4f-4c55-9a51-0d7e2b1f3a10";
const SLAUTH: &str = "https://auth.example.com";
const AUDIENCE: &str = "https://notes.example.com/mcp";
/// RFC 8037 appendix A's published test key.
const KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g
-----END PRIVATE KEY-----";
/// Where the tests' clock starts (Unix seconds).
const NOW: u64 = 1_760_000_000;

fn pat() -> String {
    format!("{SLAUTH_PAT_PREFIX}{}", "g".repeat(43))
}

fn identity() -> Uuid {
    Uuid::parse_str(IDENTITY).unwrap()
}

fn active(extra: Value) -> Value {
    let mut answer = json!({
        "active": true, "sub": IDENTITY, "aud": ["notes", AUDIENCE], "iss": SLAUTH,
        "iat": NOW - 1_000, "token_type": "Bearer",
    });
    answer
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    answer
}

/// A slauth answering every introspection with `answer`.
async fn slauth(answer: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(path("/oauth2/introspect"))
        .respond_with(answer)
        .mount(&server)
        .await;
    server
}

async fn slauth_active(extra: Value) -> MockServer {
    slauth(ResponseTemplate::new(200).set_body_json(active(extra))).await
}

fn validator(slauth: &MockServer, audience: &str) -> PatValidator {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let signer = AssertionSigner::from_pkcs8_pem("notes-server", SLAUTH, KEY).unwrap();
    let introspector =
        Introspector::new(format!("{}/oauth2/introspect", slauth.uri()), http, signer);
    PatValidator::introspecting(introspector, audience)
}

fn credential(slauth: &MockServer) -> SlauthPatCredential {
    SlauthPatCredential::new(validator(slauth, AUDIENCE), ["notes:read", "notes:write"])
}

async fn calls(slauth: &MockServer) -> usize {
    slauth.received_requests().await.expect("recording").len()
}

fn scopes(scopes: &[&str]) -> BTreeSet<String> {
    scopes.iter().map(|s| (*s).to_owned()).collect()
}

/// An in-memory cache of both kinds of entry, one map each, and the clock.
#[derive(Clone, Default)]
struct TestCache(Arc<CacheState>);

#[derive(Default)]
struct CacheState {
    now: Arc<AtomicU64>,
    validated: Mutex<HashMap<String, CachedPat>>,
    introspected: Mutex<HashMap<String, CachedIntrospection>>,
    /// Every introspected write, with its store TTL.
    sets: Mutex<Vec<(String, CachedIntrospection, Duration)>>,
}

impl TestCache {
    fn new() -> TestCache {
        let cache = TestCache::default();
        cache.set_now(NOW);
        cache
    }

    fn set_now(&self, now: u64) {
        self.0.now.store(now, Ordering::SeqCst);
    }

    fn on(&self, credential: SlauthPatCredential) -> SlauthPatCredential {
        let now = Arc::clone(&self.0.now);
        credential
            .with_cache(self.clone())
            .with_clock(move || now.load(Ordering::SeqCst))
    }

    fn sets(&self) -> Vec<(String, CachedIntrospection, Duration)> {
        self.0.sets.lock().unwrap().clone()
    }
}

impl PatCache for TestCache {
    fn get<'a>(&'a self, key: &'a str) -> PatCacheFuture<'a, Option<CachedPat>> {
        Box::pin(async move { Ok(self.0.validated.lock().unwrap().get(key).copied()) })
    }

    fn set<'a>(&'a self, key: &'a str, entry: CachedPat, _: Duration) -> PatCacheFuture<'a, ()> {
        Box::pin(async move {
            self.0
                .validated
                .lock()
                .unwrap()
                .insert(key.to_owned(), entry);
            Ok(())
        })
    }

    fn get_introspection<'a>(
        &'a self,
        key: &'a str,
    ) -> PatCacheFuture<'a, Option<CachedIntrospection>> {
        Box::pin(async move { Ok(self.0.introspected.lock().unwrap().get(key).cloned()) })
    }

    fn set_introspection<'a>(
        &'a self,
        key: &'a str,
        entry: CachedIntrospection,
        ttl: Duration,
    ) -> PatCacheFuture<'a, ()> {
        Box::pin(async move {
            let mut sets = self.0.sets.lock().unwrap();
            sets.push((key.to_owned(), entry.clone(), ttl));
            self.0
                .introspected
                .lock()
                .unwrap()
                .insert(key.to_owned(), entry);
            Ok(())
        })
    }
}

/// A `PatCache` written before introspection: the two required methods only.
struct OldCache;

impl PatCache for OldCache {
    fn get<'a>(&'a self, _: &'a str) -> PatCacheFuture<'a, Option<CachedPat>> {
        // Would be a hit, were it ever asked.
        Box::pin(async { Ok(Some(CachedPat::new(Uuid::nil(), u64::MAX))) })
    }

    fn set<'a>(&'a self, _: &'a str, _: CachedPat, _: Duration) -> PatCacheFuture<'a, ()> {
        Box::pin(async { panic!("an introspected answer is never stored without its scope") })
    }
}

// --- the scope and the ceiling --------------------------------------------------

#[tokio::test]
async fn the_answers_scope_narrows_the_ceiling_and_never_widens_it() {
    for (extra, granted) in [
        (json!({}), &["notes:read", "notes:write"][..]),
        (json!({"scope": "notes:read"}), &["notes:read"]),
        (
            json!({"scope": "notes:write admin notes:read"}),
            &["notes:read", "notes:write"],
        ),
        (json!({"scope": "admin"}), &[]),
        (json!({"scope": ""}), &[]),
    ] {
        let slauth = slauth_active(extra.clone()).await;
        let cache = TestCache::new();
        let credential = cache.on(credential(&slauth));
        // Fresh, then from the cache: the same grant.
        for from in ["slauth", "the cache"] {
            let principal = credential.verify(&pat()).await.expect("active");
            assert_eq!(principal.scopes, scopes(granted), "{extra} from {from}");
            assert_eq!(principal.subject, IDENTITY);
            assert_eq!(principal.auth_method, AuthMethod::Token);
        }
        assert_eq!(calls(&slauth).await, 1, "{extra}: the second was a hit");
    }
}

// --- the cache's deadline -------------------------------------------------------

#[tokio::test]
async fn an_entry_ends_at_the_earliest_of_the_ttl_the_cap_and_the_expiry() {
    for (exp, ttl, ends) in [
        (None, None, 120),
        (None, Some(30), 30),
        (None, Some(300), 300),
        (None, Some(301), 300),
        (None, Some(86_400), 300),
        (Some(NOW + 45), None, 45),
        (Some(NOW + 45), Some(86_400), 45),
        (Some(NOW + 10_000), Some(86_400), 300),
    ] {
        let case = format!("exp {exp:?}, ttl {ttl:?}");
        let slauth = slauth_active(exp.map_or(json!({}), |exp| json!({ "exp": exp }))).await;
        let cache = TestCache::new();
        let mut credential = cache.on(credential(&slauth));
        if let Some(ttl) = ttl {
            credential = credential.with_cache_ttl(Duration::from_secs(ttl));
        }

        credential.verify(&pat()).await.expect("active");
        assert_eq!(
            cache.sets(),
            [(
                introspected_pat_cache_key(&pat(), AUDIENCE),
                CachedIntrospection::new(identity(), NOW + ends, None),
                Duration::from_secs(ends),
            )],
            "{case}"
        );

        cache.set_now(NOW + ends - 1);
        credential.verify(&pat()).await.expect("a hit");
        assert_eq!(calls(&slauth).await, 1, "{case}: served to its last second");
        cache.set_now(NOW + ends);
        credential.verify(&pat()).await.expect("asked again");
        assert_eq!(calls(&slauth).await, 2, "{case}: and not after it");
    }
}

#[tokio::test]
async fn an_answer_already_past_its_expiry_is_not_cached() {
    for exp in [NOW, NOW - 5] {
        let slauth = slauth_active(json!({ "exp": exp })).await;
        let cache = TestCache::new();
        let credential = cache.on(credential(&slauth));
        for _ in 0..2 {
            credential.verify(&pat()).await.expect("slauth said active");
        }
        assert_eq!(calls(&slauth).await, 2);
        assert!(cache.sets().is_empty());
    }
}

#[tokio::test]
async fn refusals_and_outages_are_never_cached() {
    for (answer, expected) in [
        (
            ResponseTemplate::new(200).set_body_json(json!({"active": false})),
            VerifyError::invalid("Invalid or expired PAT"),
        ),
        (
            ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_client"})),
            VerifyError::unavailable("Authentication service error"),
        ),
    ] {
        let slauth = slauth(answer).await;
        let cache = TestCache::new();
        let credential = cache.on(credential(&slauth));
        for _ in 0..2 {
            assert_eq!(credential.verify(&pat()).await, Err(expected.clone()));
        }
        assert_eq!(calls(&slauth).await, 2);
        assert!(cache.sets().is_empty());
    }
}

// --- whose entries it reads -----------------------------------------------------

/// An entry the validate endpoint's path cached, in the same store and under
/// the same prefix: never honoured, even by an app that kept its prefix.
#[tokio::test]
async fn an_old_routes_entry_is_not_read() {
    let slauth = slauth(ResponseTemplate::new(200).set_body_json(json!({"active": false}))).await;
    let cache = TestCache::new();
    cache
        .set(
            &pat_cache_key(&pat()),
            CachedPat::new(identity(), NOW + 100),
            Duration::from_secs(100),
        )
        .await
        .unwrap();

    assert_eq!(
        cache.on(credential(&slauth)).verify(&pat()).await,
        Err(VerifyError::invalid("Invalid or expired PAT"))
    );
}

#[tokio::test]
async fn an_answer_for_one_audience_is_never_served_for_another() {
    let slauth = slauth_active(json!({})).await;
    let cache = TestCache::new();
    let of = |audience| {
        cache.on(SlauthPatCredential::new(
            validator(&slauth, audience),
            ["notes:read"],
        ))
    };

    of(AUDIENCE).verify(&pat()).await.expect("active");
    of("notes").verify(&pat()).await.expect("active");
    assert_eq!(calls(&slauth).await, 2, "each audience asked for itself");
    assert_eq!(
        of("https://other.example.com/mcp").verify(&pat()).await,
        Err(VerifyError::unavailable("Authentication service error"))
    );
}

#[test]
fn the_key_is_a_digest_of_the_token_and_the_audience() {
    let key = introspected_pat_cache_key("abc", "notes");
    // hashlib.sha256(b"abc\0notes").hexdigest()[:32]
    assert_eq!(key, "ab1aeaa8a2f318ca4d4bd5b3431ca249");
    assert_ne!(key, introspected_pat_cache_key("abc", "note"));
    assert_ne!(key, introspected_pat_cache_key("abcn", "otes"));
    assert_ne!(introspected_pat_cache_key("abc", ""), pat_cache_key("abc"));
}

#[tokio::test]
async fn a_cache_without_introspection_support_is_skipped_with_a_warning() {
    let (capture, _guard) = Capture::install();
    let slauth = slauth_active(json!({"scope": "notes:read"})).await;
    let credential = credential(&slauth).with_cache(OldCache);

    for _ in 0..2 {
        let principal = credential.verify(&pat()).await.expect("active");
        assert_eq!(principal.subject, IDENTITY, "never the old cache's entry");
        assert_eq!(principal.scopes, scopes(&["notes:read"]));
    }

    assert_eq!(calls(&slauth).await, 2);
    assert_eq!(capture.take(AUTH_LOG_TARGET).len(), 2, "one warning each");
}

// --- at the boundary --------------------------------------------------------------

#[tokio::test]
async fn an_inactive_pat_is_a_401_and_an_outage_a_503() {
    for (answer, status, error) in [
        (
            ResponseTemplate::new(200).set_body_json(json!({"active": false})),
            StatusCode::UNAUTHORIZED,
            "invalid_token",
        ),
        (
            ResponseTemplate::new(405),
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        ),
        (
            ResponseTemplate::new(200).set_body_json(active(json!({"aud": ["another-app"]}))),
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        ),
    ] {
        let slauth = slauth(answer).await;
        let jwks = good_jwks().await;
        let verifier = verifier(&jwks).with_credential(SLAUTH_PAT_PREFIX, credential(&slauth));
        let app = axum::Router::new()
            .route("/mcp", axum::routing::post(|| async { "in" }))
            .layer(McpAuthLayer::new(verifier));
        let base = serve(app).await;

        let response = post(
            &base,
            &[("authorization", &format!("Bearer {}", pat()))],
            &tools_call("whoami", json!({})),
        )
        .await;

        assert_eq!(response.status(), status);
        let body: Value = response.json().await.expect("a JSON body");
        assert_eq!(body["error"], error);
    }
}
