//! What a REST route on `stridelabs-auth` and `stridelabs-http` answers a
//! bearer token it refuses, whole: status, body and headers. stridelabs-mcp's
//! `auth` tests put the same cases to an MCP endpoint, and both answer each
//! with the same status.

use axum::body::to_bytes;
use axum::response::{IntoResponse, Response};
use http::header::{AUTHORIZATION, RETRY_AFTER, WWW_AUTHENTICATE};
use http::{Request, StatusCode};
use serde_json::{json, Value};
use stridelabs_auth::test_support::{TestClaims, TestKey};
use stridelabs_auth::{bearer_token, Audience, ClaimChecks, JwksCache, Verifier};
use stridelabs_http::AppResult;
use wiremock::{Mock, MockServer, ResponseTemplate};

const ISSUER: &str = "https://auth.test.stridelabs.ai";
const AUDIENCE: &str = "widgets";

async fn issuer(response: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(response)
        .mount(&server)
        .await;
    server
}

/// The primary key's set, `change` made to the key.
fn key_set(change: Value) -> ResponseTemplate {
    let mut set: Value = serde_json::from_str(TestKey::primary().jwks_json()).expect("a JWKS");
    let key = set["keys"][0].as_object_mut().expect("a key");
    key.extend(change.as_object().expect("an object").clone());
    ResponseTemplate::new(200).set_body_json(set)
}

fn verifier(server: &MockServer, report_unusable_keys: bool) -> Verifier {
    let cache = JwksCache::new(server.uri(), reqwest::Client::new())
        .report_unusable_keys(report_unusable_keys);
    Verifier::with_cache(
        ClaimChecks::new(ISSUER, Audience::Required(AUDIENCE.into())),
        cache,
    )
}

fn token() -> String {
    TestKey::primary().mint(&TestClaims::new(ISSUER, AUDIENCE).build())
}

/// A route as an app writes one: `?` on both of this crate's errors.
async fn route(verifier: &Verifier, token: &str) -> Response {
    async fn handler(verifier: &Verifier, token: &str) -> AppResult<&'static str> {
        let request = Request::get("/v1/widgets").header(AUTHORIZATION, format!("Bearer {token}"));
        let (parts, ()) = request.body(()).expect("a request").into_parts();
        let _: Value = verifier.verify_bearer_claims(bearer_token(&parts)?).await?;
        Ok("widgets")
    }
    handler(verifier, token).await.into_response()
}

async fn assert_refused(
    case: &str,
    verifier: &Verifier,
    token: &str,
    status: StatusCode,
    body: Value,
) {
    let response = route(verifier, token).await;

    assert_eq!(response.status(), status, "{case}");
    // No door sends the first: adding it is a change to both. The second is
    // the MCP endpoint's alone, on its 401s.
    for header in [RETRY_AFTER, WWW_AUTHENTICATE] {
        assert!(
            response.headers().get(&header).is_none(),
            "{case}: {header}"
        );
    }
    let bytes = to_bytes(response.into_body(), 1 << 16).await.expect("body");
    let got: Value = serde_json::from_slice(&bytes).expect("JSON");
    assert_eq!(got, body, "{case}: the body says neither which key nor why");
}

async fn assert_unavailable(case: &str, verifier: &Verifier, token: &str) {
    let body = json!({"error": {
        "message": "temporarily unavailable; retry shortly",
        "type": "Service Unavailable",
    }});
    let status = StatusCode::SERVICE_UNAVAILABLE;
    assert_refused(case, verifier, token, status, body).await;
}

async fn assert_unauthorized(case: &str, verifier: &Verifier, token: &str) {
    let body = json!({"error": {
        "message": "invalid or missing credentials",
        "type": "Unauthorized",
    }});
    assert_refused(case, verifier, token, StatusCode::UNAUTHORIZED, body).await;
}

#[tokio::test]
async fn keys_that_cannot_be_had_are_a_503_whatever_the_cache_reports() {
    let claims = TestClaims::new(ISSUER, AUDIENCE).build();
    for reports in [false, true] {
        let down = issuer(ResponseTemplate::new(500)).await;
        assert_unavailable("an outage", &verifier(&down, reports), &token()).await;
        let empty = issuer(ResponseTemplate::new(200).set_body_json(json!({"keys": []}))).await;
        assert_unavailable("no keys", &verifier(&empty, reports), &token()).await;

        let up = issuer(key_set(json!({}))).await;
        let warm = verifier(&up, reports);
        // The control: with its keys, the same route lets the same token in.
        assert_eq!(route(&warm, &token()).await.status(), StatusCode::OK);
        let unseen = TestKey::secondary().mint(&claims);
        assert_unavailable("a key not seen yet", &warm, &unseen).await;

        // And a bad token is still the caller's.
        let forged = TestKey::secondary().mint_with_kid(TestKey::primary().kid(), &claims);
        assert_unauthorized("a forged signature", &warm, &forged).await;
        assert_unauthorized("not a token", &warm, "not-a-jwt").await;
        let fresh = verifier(&up, reports);
        assert_unauthorized("a key the issuer lacks", &fresh, &unseen).await;
    }
}

/// A published key that can verify nothing: a 503 where the cache reports it.
/// The control is the same key where it does not, a 401 as ever, but for the
/// one that cannot even be read.
#[tokio::test]
async fn a_published_key_nobody_can_use_is_a_503_where_it_is_reported() {
    for (case, change, unreported) in [
        (
            "for encryption",
            json!({"use": "enc"}),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "another type",
            json!({"kty": "XYZ"}),
            StatusCode::UNAUTHORIZED,
        ),
        ("even e", json!({"e": "AQAA"}), StatusCode::UNAUTHORIZED),
        (
            "bad base64",
            json!({"n": "***"}),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let server = issuer(key_set(change)).await;
        assert_unavailable(case, &verifier(&server, true), &token()).await;

        let quiet = verifier(&server, false);
        if unreported == StatusCode::UNAUTHORIZED {
            assert_unauthorized(case, &quiet, &token()).await;
        } else {
            assert_unavailable(case, &quiet, &token()).await;
        }
    }
}
