//! ML-DSA-44 client assertions against a live issuer, over plain HTTP.
//!
//! As in `live_issuer.rs`, every test is `#[ignore]`d and **panics** when its
//! variables are missing. A target of its own, because it needs an issuer with
//! a client whose registered key is an ML-DSA-44 one. Run it with
//! `cargo test -p stridelabs-auth --features client-assertion --test live_issuer_ml_dsa_assertion -- --ignored`.
//!
//! The variables:
//!
//! - `STRIDELABS_TEST_ISSUER`: the issuer's base URL, `http://…`, exactly as
//!   its discovery document spells `issuer`;
//! - `STRIDELABS_TEST_CONFIDENTIAL_CLIENT`: a client there that authenticates
//!   with `private_key_jwt` and may use the authorization code grant;
//! - `STRIDELABS_TEST_CONFIDENTIAL_CLIENT_REDIRECT`: a redirect address of it;
//! - `STRIDELABS_TEST_CONFIDENTIAL_CLIENT_ML_DSA_44_KEY` (the path of a PKCS#8
//!   PEM) and `…_ML_DSA_44_KID` (the registered `kid`).
//!
//! The tests sign nobody in. They present a code that was never issued, which
//! the issuer looks at only once the client has shown who it is: the answer is
//! `invalid_grant` for a client it believed and `invalid_client` for one it
//! did not.

use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_44_SIGNING};
use serde_json::Value;
use stridelabs_auth::{AssertionAlgorithm, AssertionSigner, CLIENT_ASSERTION_TYPE};

fn required(name: &str) -> String {
    let name = format!("STRIDELABS_TEST_{name}");
    match std::env::var(&name) {
        Ok(value) if !value.is_empty() => value,
        _ => panic!(
            "{name} is not set: these tests need a live issuer over plain HTTP, with a client \
             whose key is an ML-DSA-44 one (see the file's header); they never skip"
        ),
    }
}

/// The client's signer, its assertions addressed to `issuer`.
fn signer(issuer: &str) -> AssertionSigner {
    let path = required("CONFIDENTIAL_CLIENT_ML_DSA_44_KEY");
    let pem = std::fs::read_to_string(path).expect("the key file");
    AssertionSigner::from_pkcs8_pem(required("CONFIDENTIAL_CLIENT"), issuer, &pem)
        .expect("the client's key")
}

/// The token endpoint, from the discovery document.
async fn token_endpoint(http: &reqwest::Client) -> String {
    let url = format!(
        "{}/.well-known/openid-configuration",
        required("ISSUER").trim_end_matches('/')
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
    let document: Value = answer.json().await.expect("the discovery document is JSON");
    document["token_endpoint"]
        .as_str()
        .expect("a token_endpoint")
        .to_owned()
}

/// What the issuer answers a made-up code that comes with `assertion`: the
/// status, and the OAuth error code.
async fn exchange(assertion: Option<&str>) -> (u16, String) {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a client builds");
    let (client, redirect) = (
        required("CONFIDENTIAL_CLIENT"),
        required("CONFIDENTIAL_CLIENT_REDIRECT"),
    );
    let (code, verifier) = (random(), random());
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", &redirect),
        ("client_id", &client),
        ("code_verifier", &verifier),
    ];
    if let Some(assertion) = assertion {
        form.push(("client_assertion_type", CLIENT_ASSERTION_TYPE));
        form.push(("client_assertion", assertion));
    }
    let request = http.post(token_endpoint(&http).await).form(&form);
    let answer = request.send().await.expect("the token request");
    let status = answer.status().as_u16();
    let body: Value = answer.json().await.expect("the answer is JSON");
    (
        status,
        body["error"].as_str().unwrap_or_default().to_owned(),
    )
}

/// 64 characters, as long as a code verifier must at least be and more.
fn random() -> String {
    format!("{:064x}", rand::random::<u128>())
}

fn said(error: &str) -> (u16, String) {
    (400, error.to_owned())
}

#[tokio::test]
#[ignore = "needs a live issuer with an ML-DSA-44 client key: STRIDELABS_TEST_ISSUER"]
async fn the_issuer_believes_an_ml_dsa_44_assertion() {
    let signer = signer(&required("ISSUER"));
    assert_eq!(signer.algorithm(), AssertionAlgorithm::MlDsa44);
    assert_eq!(
        signer.thumbprint(),
        required("CONFIDENTIAL_CLIENT_ML_DSA_44_KID"),
        "the kid the registry holds"
    );
    // Twice with one signer: each request's assertion is its own.
    for _ in 0..2 {
        let assertion = signer.sign().expect("signs");
        assert_eq!(
            exchange(Some(assertion.as_str())).await,
            said("invalid_grant")
        );
    }
}

#[tokio::test]
#[ignore = "needs a live issuer with an ML-DSA-44 client key: STRIDELABS_TEST_ISSUER"]
async fn the_issuer_refuses_any_other() {
    let issuer = required("ISSUER");
    let own = signer(&issuer);
    let sign = |signer: &AssertionSigner| signer.sign().expect("signs").as_str().to_owned();

    assert_eq!(exchange(None).await, said("invalid_client"), "none");

    let once = sign(&own);
    assert_eq!(exchange(Some(&once)).await, said("invalid_grant"), "once");
    assert_eq!(exchange(Some(&once)).await, said("invalid_client"), "twice");

    let mut changed = sign(&own).into_bytes();
    let at = changed.len() - 9;
    changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
    let changed = String::from_utf8(changed).expect("ASCII");
    assert_eq!(
        exchange(Some(&changed)).await,
        said("invalid_client"),
        "a changed signature"
    );

    // A trailing slash too many: the issuer is compared exactly.
    let elsewhere = sign(&signer(&format!("{issuer}/")));
    assert_eq!(
        exchange(Some(&elsewhere)).await,
        said("invalid_client"),
        "for another issuer"
    );

    let key = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).expect("a key");
    let key = key.to_pkcs8v1().expect("writes");
    let stranger =
        AssertionSigner::from_pkcs8_der(required("CONFIDENTIAL_CLIENT"), &issuer, key.as_ref())
            .expect("a signer");
    assert_eq!(
        exchange(Some(&sign(&stranger))).await,
        said("invalid_client"),
        "a key nobody registered"
    );
}
