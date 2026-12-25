use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::Ed25519KeyPair;
use aws_lc_rs::signature::KeyPair as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};
use tracing_subscriber::fmt::MakeWriter;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use super::*;
use crate::slauth_pat::PatValidator;

const PAT: &str = "slp_live_Zq3-xY_7bN0pLmK2vR9sT4wU8aC1dE5fG6hJ0kMnOpQ";
const CLIENT: &str = "my-app-server";
const ISSUER: &str = "https://auth.example.com";
const AUDIENCE: &str = "my-app";
const IDENTITY: &str = "550e8400-e29b-41d4-a716-446655440000";
const PATH: &str = "/oauth2/introspect";

fn identity() -> Uuid {
    Uuid::parse_str(IDENTITY).expect("a UUID")
}

fn pat(expires_at: Option<u64>, scope: Option<&[&str]>) -> ValidatedPat {
    ValidatedPat {
        identity: identity(),
        expires_at,
        scope: scope.map(|scope| scope.iter().map(|s| (*s).to_owned()).collect()),
    }
}

fn rejected() -> PatValidationError {
    PatValidationError::rejected("Invalid or expired PAT")
}

fn service_error() -> PatValidationError {
    PatValidationError::unavailable("Authentication service error")
}

/// An active answer, as slauth writes one.
fn active() -> Value {
    json!({
        "active": true,
        "sub": IDENTITY,
        "aud": [AUDIENCE, "https://my-app.example.com/mcp"],
        "iss": ISSUER,
        "exp": 4_102_444_800_u64,
        "iat": 1_760_000_000,
        "token_type": "Bearer",
    })
}

/// [`active`] with `member` replaced, or removed for `None`.
fn active_with(member: &str, value: Option<Value>) -> Value {
    let mut answer = active();
    let object = answer.as_object_mut().expect("an object");
    match value {
        Some(value) => object.insert(member.to_owned(), value),
        None => object.remove(member),
    };
    answer
}

/// A key, and what a registry holds of it.
struct TestClient {
    signer: AssertionSigner,
    public: DecodingKey,
}

fn client() -> TestClient {
    let der = Ed25519KeyPair::generate_pkcs8v1(&SystemRandom::new()).expect("a key");
    let pair = Ed25519KeyPair::from_pkcs8(der.as_ref()).expect("reads back");
    let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    TestClient {
        signer: AssertionSigner::from_pkcs8_der(CLIENT, ISSUER, der.as_ref()).expect("a signer"),
        public: DecodingKey::from_ed_components(&x).expect("a public key"),
    }
}

/// slauth's side of the exchange: one registered key, each assertion checked
/// as slauth checks it and spent once, then `answer`. Anything wrong with the
/// request is slauth's 400.
struct FakeSlauth {
    kid: String,
    public: DecodingKey,
    spent: Mutex<BTreeSet<String>>,
    answer: ResponseTemplate,
}

impl FakeSlauth {
    fn authenticate(&self, request: &Request) -> Result<(), &'static str> {
        if request.headers.contains_key("authorization") {
            return Err("an Authorization header");
        }
        let form = form(request);
        let field = |name: &str| -> Result<&str, &'static str> {
            let mut values = form.iter().filter(|(n, _)| n == name);
            match (values.next(), values.next()) {
                (Some((_, value)), None) => Ok(value),
                _ => Err("a field missing or sent twice"),
            }
        };
        if form.len() != 3 || field("token")? != PAT {
            return Err("the form");
        }
        if field("client_assertion_type")?
            != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        {
            return Err("the assertion type");
        }
        let assertion = field("client_assertion")?;
        let header = jsonwebtoken::decode_header(assertion).map_err(|_| "the header")?;
        if header.kid.as_deref() != Some(&self.kid) {
            return Err("the kid");
        }
        if header.typ.as_deref() != Some("client-authentication+jwt") {
            return Err("the typ");
        }
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_audience(&[ISSUER]);
        validation.set_issuer(&[CLIENT]);
        let claims = jsonwebtoken::decode::<Value>(assertion, &self.public, &validation)
            .map_err(|_| "the signature or claims")?
            .claims;
        let jti = claims["jti"].as_str().ok_or("the jti")?;
        if !self.spent.lock().unwrap().insert(jti.to_owned()) {
            return Err("a replay");
        }
        Ok(())
    }
}

impl Respond for FakeSlauth {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        match self.authenticate(request) {
            Ok(()) => self.answer.clone(),
            // Named in a header, so a failing test can say which check it was.
            Err(why) => ResponseTemplate::new(400)
                .insert_header("x-refused", why)
                .set_body_json(json!({"error": "invalid_client"})),
        }
    }
}

fn form(request: &Request) -> Vec<(String, String)> {
    let mut url = reqwest::Url::parse("http://form.test/").expect("a URL");
    url.set_query(Some(
        std::str::from_utf8(&request.body).expect("a UTF-8 form"),
    ));
    url.query_pairs().into_owned().collect()
}

/// A slauth that knows `client`'s key and gives `answer` once it has
/// authenticated the request; `calls` requests are expected.
async fn slauth(client: &TestClient, answer: ResponseTemplate, calls: u64) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(PATH))
        .respond_with(FakeSlauth {
            kid: client.signer.thumbprint().to_owned(),
            public: client.public.clone(),
            spent: Mutex::default(),
            answer,
        })
        .expect(calls)
        .mount(&server)
        .await;
    server
}

/// The client the docs ask for.
fn no_redirects() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a client builds")
}

fn introspector(server: &MockServer, client: &TestClient) -> Introspector {
    Introspector::new(
        format!("{}{PATH}", server.uri()),
        no_redirects(),
        client.signer.clone(),
    )
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

/// What a validator expecting [`AUDIENCE`] makes of `answer`, from a slauth
/// that authenticated the request.
async fn outcome(answer: ResponseTemplate) -> Result<ValidatedPat, PatValidationError> {
    let client = client();
    let server = slauth(&client, answer, 1).await;
    PatValidator::introspecting(introspector(&server, &client), AUDIENCE)
        .resolve(PAT)
        .await
}

// --- the mapping, row by row -------------------------------------------------

#[tokio::test]
async fn an_active_answer_is_the_identity_the_expiry_and_the_scope() {
    assert_eq!(
        outcome(ok(active())).await,
        Ok(pat(Some(4_102_444_800), None))
    );
    // A PAT with no expiry, and a scope slauth's PATs don't carry yet.
    assert_eq!(
        outcome(ok(active_with("exp", None))).await,
        Ok(pat(None, None))
    );
    for (scope, read) in [
        (
            "notes:read  notes:write",
            &["notes:read", "notes:write"][..],
        ),
        ("", &[]),
    ] {
        assert_eq!(
            outcome(ok(active_with("scope", Some(json!(scope))))).await,
            Ok(pat(Some(4_102_444_800), Some(read))),
            "{scope:?}"
        );
    }
    // RFC 7662 lets `aud` be one string.
    assert!(outcome(ok(active_with("aud", Some(json!(AUDIENCE)))))
        .await
        .is_ok());
    // slauth's clock judged it active; `cache_deadline` keeps it uncached.
    assert_eq!(
        outcome(ok(active_with("exp", Some(json!(1))))).await,
        Ok(pat(Some(1), None))
    );
}

#[tokio::test]
async fn validate_returns_the_identity_of_the_same_answer() {
    let client = client();
    let server = slauth(&client, ok(active()), 1).await;
    let validator = PatValidator::introspecting(introspector(&server, &client), AUDIENCE);
    assert_eq!(validator.validate(PAT).await, Ok(identity()));
    assert_eq!(validator.expected_audience(), Some(AUDIENCE));
}

#[tokio::test]
async fn an_inactive_answer_is_a_rejection_with_one_fixed_reason() {
    assert_eq!(outcome(ok(json!({"active": false}))).await, Err(rejected()));
    // Nothing else in the answer changes the verdict or reaches the reason.
    assert_eq!(
        outcome(ok(
            json!({"active": false, "reason": "revoked", "sub": IDENTITY})
        ))
        .await,
        Err(rejected())
    );
}

#[tokio::test]
async fn a_200_with_anything_else_is_unavailable() {
    for (member, value) in [
        ("active", None),
        ("active", Some(json!("true"))),
        ("active", Some(json!(1))),
        ("active", Some(Value::Null)),
        ("active", Some(json!("false"))),
        ("iss", None),
        ("iss", Some(json!("https://other.example.com"))),
        ("iss", Some(json!(format!("{ISSUER}/")))),
        ("iss", Some(json!([ISSUER]))),
        ("aud", None),
        ("aud", Some(json!("other-app"))),
        (
            "aud",
            Some(json!(["other-app", "https://my-app.example.com/mcp"])),
        ),
        ("aud", Some(json!([]))),
        ("aud", Some(json!([AUDIENCE, 1]))),
        ("sub", None),
        ("sub", Some(json!("not-a-uuid"))),
        ("sub", Some(json!(""))),
        ("exp", Some(Value::Null)),
        ("exp", Some(json!("4102444800"))),
        ("exp", Some(json!(4_102_444_800.5))),
        ("exp", Some(json!(-1))),
        ("scope", Some(Value::Null)),
        ("scope", Some(json!(["notes:read"]))),
    ] {
        assert_eq!(
            outcome(ok(active_with(member, value.clone()))).await,
            Err(service_error()),
            "{member} = {value:?}"
        );
    }
}

#[tokio::test]
async fn any_other_status_is_unavailable_whatever_its_body_says() {
    for status in [201, 204, 302, 400, 401, 403, 404, 405, 413, 429, 500, 503] {
        for body in [active(), json!({"active": false})] {
            assert_eq!(
                outcome(ResponseTemplate::new(status).set_body_json(body)).await,
                Err(service_error()),
                "{status}"
            );
        }
    }
}

#[tokio::test]
async fn a_body_that_is_not_a_json_object_is_unavailable() {
    for body in ["", "<html>", "[]", "true", r#"{"active":tr"#] {
        assert_eq!(
            outcome(ResponseTemplate::new(200).set_body_string(body)).await,
            Err(service_error()),
            "{body:?}"
        );
    }
}

/// [`active`]'s text with `member` (JSON text, name and value) written once
/// more, before the rest and after it: a parser that keeps the last copy and
/// one that keeps the first each get their turn.
fn repeated(member: &str) -> [String; 2] {
    let answer = active().to_string();
    let inside = &answer[1..answer.len() - 1];
    [
        format!("{{{member},{inside}}}"),
        format!("{{{inside},{member}}}"),
    ]
}

/// RFC 8259 leaves a repeated name undefined, so such an answer is no
/// verdict: not active, and not refused either, whichever copy comes last.
#[tokio::test]
async fn an_answer_that_names_a_member_twice_is_unavailable() {
    let inactive = r#""active":false"#;
    let mut bodies = vec![
        format!("{{{inactive},{inactive}}}"),
        format!(r#"{{{inactive},"sub":"a","sub":"b"}}"#),
    ];
    for member in [
        inactive.to_owned(),
        // The same copy twice is as malformed as two that differ.
        r#""active":true"#.to_owned(),
        // `active`, spelled with an escape.
        r#""\u0061ctive":false"#.to_owned(),
        r#""sub":"6f1c1b7e-2d4f-4c55-9a51-0d7e2b1f3a10""#.to_owned(),
        format!(r#""sub":"{IDENTITY}""#),
        r#""aud":["other-app"]"#.to_owned(),
        format!(r#""aud":"{AUDIENCE}""#),
        r#""iss":"https://other.example.com""#.to_owned(),
        format!(r#""iss":"{ISSUER}""#),
        r#""exp":1"#.to_owned(),
        r#""exp":4102444800"#.to_owned(),
        // One this crate doesn't read: the answer is malformed all the same.
        r#""iat":1"#.to_owned(),
    ] {
        bodies.extend(repeated(&member));
    }
    // `scope` is not in `active()`.
    bodies.push(repeated(r#""scope":"a","scope":"b""#)[1].clone());
    let mut read = Vec::new();
    for body in bodies {
        let outcome = outcome(ResponseTemplate::new(200).set_body_string(body.as_str())).await;
        if outcome != Err(service_error()) {
            read.push(format!("{body}: {outcome:?}"));
        }
    }
    assert!(read.is_empty(), "read as a verdict:\n{}", read.join("\n"));
}

/// [`active`]'s text with `member` holding `value` (JSON text), and
/// `active` first, so an answer is not malformed for its order.
fn active_with_text(member: &str, value: &str) -> String {
    let rest = active_with(member, None).to_string();
    format!("{{\"{member}\":{value},{}", &rest[1..])
}

/// serde_json's private raw-value marker around `json`.
fn raw_value(json: &str) -> String {
    format!(r#"{{"$serde_json::private::RawValue":{}}}"#, json!(json))
}

/// An object is never a member's value, whatever it holds. With serde_json's
/// `raw_value` on, a `Value` reads the marker object as the JSON in its
/// string, so each of these was once the member it wraps.
#[tokio::test]
async fn an_object_in_a_members_place_is_unavailable_marker_or_not() {
    // Not vacuous: `raw_value` is on in this build (axum, a dev-dependency).
    assert_eq!(
        serde_json::from_str::<Value>(&raw_value("true")).expect("parses"),
        json!(true),
        "serde_json's raw_value is on in this build"
    );
    let mut read = Vec::new();
    for (member, held) in [
        ("active", "true".to_owned()),
        ("active", "false".to_owned()),
        ("iss", format!("\"{ISSUER}\"")),
        ("aud", format!("\"{AUDIENCE}\"")),
        ("aud", format!("[\"{AUDIENCE}\"]")),
        ("sub", format!("\"{IDENTITY}\"")),
        ("exp", "4102444800".to_owned()),
        ("scope", "\"notes:read\"".to_owned()),
    ] {
        // The control: the same text outside an object is a verdict.
        let plain =
            outcome(ResponseTemplate::new(200).set_body_string(active_with_text(member, &held)))
                .await;
        assert_ne!(plain, Err(service_error()), "{member}: {held}");
        for value in [raw_value(&held), format!(r#"{{"x":{held}}}"#)] {
            let body = active_with_text(member, &value);
            let outcome = outcome(ResponseTemplate::new(200).set_body_string(body.as_str())).await;
            if outcome != Err(service_error()) {
                read.push(format!("{body}: {outcome:?}"));
            }
        }
    }
    // One level down: an audience that is the object, beside one that isn't
    // and alone.
    let audience = raw_value(&format!("\"{AUDIENCE}\""));
    for aud in [
        format!("[{audience}]"),
        format!("[\"{AUDIENCE}\",{audience}]"),
        format!(r#"["{AUDIENCE}",{{"x":1}}]"#),
    ] {
        let body = active_with_text("aud", &aud);
        let outcome = outcome(ResponseTemplate::new(200).set_body_string(body.as_str())).await;
        if outcome != Err(service_error()) {
            read.push(format!("{body}: {outcome:?}"));
        }
    }
    assert!(read.is_empty(), "read as a verdict:\n{}", read.join("\n"));
}

/// A member no verdict reads may be any JSON, the marker object included.
#[tokio::test]
async fn an_object_in_a_member_nothing_reads_changes_nothing() {
    for value in [raw_value("1"), r#"{"x":1}"#.to_owned()] {
        let body = active_with_text("iat", &value);
        assert_eq!(
            outcome(ResponseTemplate::new(200).set_body_string(body.as_str())).await,
            Ok(pat(Some(4_102_444_800), None)),
            "{body}"
        );
    }
}

/// Only the answer's own members count: a name repeated inside a member this
/// crate doesn't read, or used at two depths, decides nothing.
#[tokio::test]
async fn a_name_repeated_below_the_top_level_changes_nothing() {
    for member in [
        r#""ext":{"a":1,"a":2}"#,
        r#""ext":{"active":false,"sub":"other"}"#,
        r#""ext":[{"active":false},{"active":false}]"#,
    ] {
        for body in repeated(member) {
            assert_eq!(
                outcome(ResponseTemplate::new(200).set_body_string(body.as_str())).await,
                Ok(pat(Some(4_102_444_800), None)),
                "{body}"
            );
        }
    }
}

#[tokio::test]
async fn a_body_over_the_limit_is_unavailable_and_one_at_it_is_read() {
    let padded = |len: usize| {
        let mut body = active().to_string();
        body.push_str(&" ".repeat(len - body.len()));
        ResponseTemplate::new(200).set_body_string(body)
    };
    assert!(outcome(padded(MAX_ANSWER_BYTES)).await.is_ok());
    assert_eq!(
        outcome(padded(MAX_ANSWER_BYTES + 1)).await,
        Err(service_error())
    );
}

#[tokio::test]
async fn a_slow_answer_is_cut_off_at_the_deadline() {
    let client = client();
    let server = slauth(&client, ok(active()).set_delay(Duration::from_secs(5)), 1).await;
    let validator = PatValidator::introspecting(introspector(&server, &client), AUDIENCE)
        .with_timeout(Duration::from_millis(100));

    let started = Instant::now();
    let outcome = validator.validate(PAT).await;

    assert_eq!(
        outcome,
        Err(PatValidationError::unavailable(
            "Authentication service timeout"
        ))
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// The deadline covers the body, not only the head: a server that sends its
/// head at once and then stalls.
#[tokio::test]
async fn a_body_that_stalls_is_cut_off_at_the_deadline() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let address = listener.local_addr().expect("an address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accepts");
        let _ = socket.read(&mut [0; 4096]).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"active\":")
            .await
            .expect("writes");
        std::future::pending::<()>().await;
    });
    let introspector = Introspector::new(
        format!("http://{address}{PATH}"),
        no_redirects(),
        client().signer,
    )
    .with_timeout(Duration::from_millis(200));

    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        introspector.introspect(PAT, AUDIENCE),
    )
    .await
    .expect("the deadline ends the call");
    server.abort();

    assert_eq!(
        outcome,
        Err(PatValidationError::unavailable(
            "Authentication service timeout"
        ))
    );
}

#[test]
fn the_deadline_is_five_seconds_and_can_only_be_shortened() {
    let introspector = Introspector::new("http://slauth.test", no_redirects(), client().signer);
    assert_eq!(introspector.timeout, Duration::from_secs(5));
    for (given, held) in [(60_000, 5_000), (5_000, 5_000), (100, 100)] {
        let introspector = introspector
            .clone()
            .with_timeout(Duration::from_millis(given));
        assert_eq!(introspector.timeout, Duration::from_millis(held));
        // Through a validator, the same.
        let validator = PatValidator::introspecting(introspector, AUDIENCE)
            .with_timeout(Duration::from_millis(given));
        let debug = format!("{validator:?}");
        let held = format!("timeout: {:?}", Duration::from_millis(held));
        assert!(debug.contains(&held), "{debug}");
    }
}

#[tokio::test]
async fn an_unreachable_slauth_is_unavailable() {
    for url in ["http://127.0.0.1:1/oauth2/introspect", "not a url"] {
        let introspector = Introspector::new(url, no_redirects(), client().signer);
        assert_eq!(
            introspector.introspect(PAT, AUDIENCE).await,
            Err(PatValidationError::unavailable(
                "Authentication service unavailable"
            )),
            "{url}"
        );
    }
}

/// A redirect whose target would say `active`. With the client the docs ask
/// for, the target never hears of it. A following client can't re-send the
/// body on a 307, and on a 303 it asks without one and is refused.
#[tokio::test]
async fn a_redirect_is_never_an_answer() {
    for (status, http, followed) in [
        (307, no_redirects(), 0),
        (303, no_redirects(), 0),
        (307, reqwest::Client::new(), 0),
        (308, reqwest::Client::new(), 0),
        (303, reqwest::Client::new(), 1),
    ] {
        let client = client();
        let server = MockServer::start().await;
        Mock::given(path(PATH))
            .respond_with(ResponseTemplate::new(status).insert_header("location", "/elsewhere"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/elsewhere"))
            .respond_with(ok(active()))
            .expect(followed)
            .mount(&server)
            .await;
        let introspector = Introspector::new(
            format!("{}{PATH}", server.uri()),
            http,
            client.signer.clone(),
        );

        assert_eq!(
            introspector.introspect(PAT, AUDIENCE).await,
            Err(service_error())
        );
        server.verify().await;
    }
}

// --- the request -------------------------------------------------------------

/// The fake spends each `jti` once, so a reused assertion would be a 400.
#[tokio::test]
async fn every_call_signs_an_assertion_of_its_own() {
    let client = client();
    let server = slauth(&client, ok(active()), 5).await;
    let introspector = introspector(&server, &client);
    for _ in 0..5 {
        assert!(introspector.introspect(PAT, AUDIENCE).await.is_ok());
    }
}

/// A client told to retry what slauth answers when it is busy: the assertion
/// is spent by then, so the request must not go out again.
#[tokio::test]
async fn a_clients_retry_policy_does_not_resend_the_assertion() {
    let retrying = || {
        let policy = reqwest::retry::for_host("127.0.0.1")
            .max_retries_per_request(2)
            .classify_fn(|exchange| match exchange.status() {
                Some(StatusCode::SERVICE_UNAVAILABLE) => exchange.retryable(),
                _ => exchange.success(),
            });
        reqwest::Client::builder()
            .retry(policy)
            .build()
            .expect("a client builds")
    };
    let client = client();
    let server = slauth(&client, ResponseTemplate::new(503), 1).await;
    let endpoint = format!("{}{PATH}", server.uri());
    let introspector = Introspector::new(endpoint.clone(), retrying(), client.signer.clone());
    assert_eq!(
        introspector.introspect(PAT, AUDIENCE).await,
        Err(service_error())
    );
    server.verify().await;

    // The policy is a real one: it re-sends a body that can be cloned.
    let server = MockServer::start().await;
    Mock::given(path(PATH))
        .respond_with(ResponseTemplate::new(503))
        .expect(2..)
        .mount(&server)
        .await;
    retrying()
        .post(format!("{}{PATH}", server.uri()))
        .form(&[("token", PAT)])
        .send()
        .await
        .expect("answers");
}

/// A body reqwest can't clone still states its length, once: Google's front
/// end answers a `POST` without one with a 411.
#[tokio::test]
async fn the_request_is_a_form_that_states_its_length() {
    let client = client();
    let server = slauth(&client, ok(active()), 1).await;
    introspector(&server, &client)
        .introspect(PAT, AUDIENCE)
        .await
        .expect("active");
    let request = &server.received_requests().await.expect("recording")[0];
    let values = |name: &str| -> Vec<&str> {
        let values = request.headers.get_all(name).iter();
        values.map(|value| value.to_str().expect("text")).collect()
    };
    assert_eq!(values("content-length"), [request.body.len().to_string()]);
    assert!(values("transfer-encoding").is_empty());
    assert_eq!(
        values("content-type"),
        ["application/x-www-form-urlencoded"]
    );
}

/// The control for the fake itself: it refuses an assertion shown twice.
#[tokio::test]
async fn the_fake_refuses_a_replayed_assertion() {
    let client = client();
    let server = slauth(&client, ok(active()), 2).await;
    let assertion = client.signer.sign().expect("signs");
    let [assertion_type, assertion] = assertion.form_params();
    for status in [200, 400] {
        let response = no_redirects()
            .post(format!("{}{PATH}", server.uri()))
            .form(&[("token", PAT), assertion_type, assertion])
            .send()
            .await
            .expect("answers");
        assert_eq!(response.status(), status);
    }
}

/// A key the registry doesn't hold: slauth's 400, an outage here.
#[tokio::test]
async fn a_key_slauth_does_not_know_is_unavailable() {
    let (registered, held) = (client(), client());
    let server = slauth(&registered, ok(active()), 1).await;
    assert_eq!(
        introspector(&server, &held).introspect(PAT, AUDIENCE).await,
        Err(service_error())
    );
}

#[tokio::test]
async fn the_app_is_named_in_the_user_agent() {
    let client = client();
    let server = slauth(&client, ok(active()), 2).await;
    let app = AppName::new("my-app").expect("a name");
    let named = introspector(&server, &client).with_app_name(&app);
    named.introspect(PAT, AUDIENCE).await.expect("active");
    // Named through the validator, the same.
    let validator =
        PatValidator::introspecting(introspector(&server, &client), AUDIENCE).with_app_name(&app);
    assert_eq!(validator.app_name(), Some(&app));
    validator.validate(PAT).await.expect("active");

    for request in server.received_requests().await.expect("recording") {
        assert_eq!(
            request.headers.get("user-agent"),
            Some(app.user_agent()),
            "{:?}",
            request.headers
        );
    }
}

#[tokio::test]
async fn a_token_not_shaped_like_a_pat_is_refused_without_a_call() {
    let client = client();
    let server = slauth(&client, ok(active()), 0).await;
    let validator = PatValidator::introspecting(introspector(&server, &client), AUDIENCE);
    for token in ["", "slp_live_short", "eyJhbGciOiJSUzI1NiJ9.e30.sig"] {
        assert_eq!(
            validator.validate(token).await,
            Err(PatValidationError::rejected("Invalid PAT format")),
            "{token:?}"
        );
    }
}

/// #198 must not come back when introspection fails: whatever it answers,
/// nothing but the introspection endpoint is ever called.
#[tokio::test]
async fn no_failure_falls_back_to_the_validate_endpoint() {
    for status in [400, 401, 404, 405, 500, 503] {
        let client = client();
        let server = MockServer::start().await;
        Mock::given(path("/api/v1/pat/validate"))
            .respond_with(ok(json!({"valid": true, "identity_id": IDENTITY})))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(path(PATH))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
        let validator = PatValidator::introspecting(introspector(&server, &client), AUDIENCE);
        assert_eq!(validator.validate(PAT).await, Err(service_error()));
        assert_eq!(
            server.received_requests().await.expect("recording").len(),
            1,
            "{status}: one request per call"
        );
    }
}

/// One introspector, two surfaces with their own audience.
#[tokio::test]
async fn the_audience_is_each_validators_own() {
    let client = client();
    let server = slauth(&client, ok(active()), 3).await;
    let introspector = introspector(&server, &client);
    for (audience, accepted) in [
        (AUDIENCE, true),
        ("https://my-app.example.com/mcp", true),
        ("other-app", false),
    ] {
        let outcome = PatValidator::introspecting(introspector.clone(), audience)
            .validate(PAT)
            .await;
        assert_eq!(outcome.is_ok(), accepted, "{audience}: {outcome:?}");
    }
}

// --- the cache deadline --------------------------------------------------------

#[test]
fn the_cache_deadline_is_the_earliest_of_the_ttl_the_cap_and_the_expiry() {
    const ASKED: u64 = 1_760_000_000;
    let secs = Duration::from_secs;
    for (expires_at, ttl, deadline) in [
        (None, secs(120), ASKED + 120),
        (None, secs(300), ASKED + 300),
        (None, secs(301), ASKED + 300),
        (None, Duration::MAX, ASKED + 300),
        (Some(ASKED + 1_000), secs(120), ASKED + 120),
        (Some(ASKED + 1_000), secs(3_600), ASKED + 300),
        (Some(ASKED + 60), secs(120), ASKED + 60),
        (Some(ASKED - 1), secs(120), ASKED - 1),
        (None, Duration::from_millis(900), ASKED),
    ] {
        assert_eq!(
            pat(expires_at, None).cache_deadline(ASKED, ttl),
            deadline,
            "{expires_at:?} {ttl:?}"
        );
    }
    assert_eq!(pat(None, None).cache_deadline(u64::MAX, secs(1)), u64::MAX);
}

// --- what is logged, and what never is -------------------------------------------

#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log sink").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogSink {
    type Writer = LogSink;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn failures_log_their_level_and_never_the_token_the_assertion_or_the_url() {
    let error = |status| ResponseTemplate::new(status).set_body_string(format!("echo {PAT}"));
    // (the answer, the level, a piece of the line, whether the key is named)
    let cases = [
        (error(400), "ERROR", "check that its registry", true),
        (error(401), "ERROR", "check that its registry", true),
        (
            error(405),
            "WARN",
            "unexpected slauth introspection status",
            false,
        ),
        (
            error(503),
            "WARN",
            "unexpected slauth introspection status",
            false,
        ),
        (error(200), "WARN", "other than a JSON object", false),
        // The repeated name is the answer's own text, so it is not logged.
        (
            ResponseTemplate::new(200)
                .set_body_string(format!(r#"{{"active":true,"{PAT}":1,"{PAT}":2}}"#)),
            "WARN",
            "names a member twice",
            false,
        ),
        (
            ok(active_with("aud", Some(json!([PAT])))),
            "ERROR",
            "member=\"aud\"",
            true,
        ),
        (
            ok(active_with("active", Some(json!(PAT)))),
            "ERROR",
            "member=\"active\"",
            true,
        ),
        (
            ResponseTemplate::new(200).set_body_string("x".repeat(MAX_ANSWER_BYTES + 1)),
            "WARN",
            "exceeded the size limit",
            false,
        ),
        (
            ResponseTemplate::new(200).set_delay(Duration::from_secs(5)),
            "WARN",
            "timed out",
            false,
        ),
    ];
    // Twice, asserting on the second pass: tracing caches a callsite's
    // interest globally, and another test's thread may have reached one first
    // (`slauth_pat`'s twin of this test says more).
    for assert in [false, true] {
        for (answer, level, text, names_key) in &cases {
            let client = client();
            let server = MockServer::start().await;
            Mock::given(path(PATH))
                .respond_with(answer.clone())
                .mount(&server)
                .await;
            let introspector = Introspector::new(
                format!("{}{PATH}?key=CANARY-token", server.uri()),
                no_redirects(),
                client.signer.clone(),
            )
            .with_timeout(Duration::from_millis(500));
            let sink = LogSink::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(sink.clone())
                .with_ansi(false)
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            let err = introspector
                .introspect(PAT, AUDIENCE)
                .await
                .expect_err("a failure");
            drop(guard);
            if !assert {
                continue;
            }
            let logs = String::from_utf8(sink.0.lock().unwrap().clone()).expect("UTF-8");
            assert!(matches!(err, PatValidationError::Unavailable { .. }));
            assert_eq!(logs.lines().count(), 1, "{logs}");
            assert!(
                logs.contains(level) && logs.contains(text),
                "{text}: {logs}"
            );
            assert_eq!(
                logs.contains(client.signer.thumbprint()),
                *names_key,
                "{text}: {logs}"
            );
            let request = &server.received_requests().await.expect("recording")[0];
            let assertion = form(request)
                .into_iter()
                .find_map(|(name, value)| (name == "client_assertion").then_some(value))
                .expect("an assertion");
            let everything = format!("{logs} {err} {err:?} {introspector:?}");
            for secret in [&PAT["slp_live_".len()..], &assertion, "CANARY"] {
                assert!(!everything.contains(secret), "leaked: {everything}");
            }
        }
    }
}

#[test]
fn a_validators_debug_names_the_audience_and_redacts_the_endpoint() {
    let introspector = Introspector::new(
        "https://user:CANARY@slauth.example/oauth2/introspect?key=CANARY",
        no_redirects(),
        client().signer,
    );
    let secret = "https://user:CANARY@my-app.example.com/mcp?key=CANARY";
    let validator = PatValidator::introspecting(introspector.clone(), secret);
    assert_eq!(
        validator.expected_audience(),
        Some(secret),
        "compared whole"
    );
    let debug = format!("{validator:?}");
    assert!(!debug.contains("CANARY"), "{debug}");
    let debug = format!("{:?}", PatValidator::introspecting(introspector, AUDIENCE));
    assert!(!debug.contains("CANARY"), "{debug}");
    assert!(
        debug.contains("https://slauth.example/oauth2/introspect"),
        "{debug}"
    );
    assert!(debug.contains(AUDIENCE), "{debug}");
}
