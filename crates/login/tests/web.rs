//! Signing a browser in on an app's server, whole and against each thing that
//! must stop it, and the cookies that go with it.

mod common;

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{client, unix_now, Fault, Issuer, CLIENT, RESOURCE};
use http::header::{HeaderMap, COOKIE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stridelabs_auth::test_support::{MlDsaTestKey, TestKey};
use stridelabs_auth::{AssertionSigner, SigningAlgorithm};
use stridelabs_login::web::{
    ClientAuth, Cookie, CookieError, CookieKey, PendingLogin, WebClient, WebError, WebSignIn,
    WebSignedIn,
};
use stridelabs_login::{ConfigError, DiscoveryError, Secret};
use url::Url;

const APP: &str = "https://app.example";
const CALLBACK: &str = "https://app.example/auth/callback";

/// What an app sends along: parcel's two members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Landing {
    #[serde(rename = "p")]
    provider: String,
    #[serde(rename = "r")]
    return_to: String,
}

fn landing(provider: &str) -> Landing {
    Landing {
        provider: provider.into(),
        return_to: "/p/abc?x=1".into(),
    }
}

fn web_client(issuer: &Issuer) -> WebClient {
    WebClient::new(&issuer.url, CLIENT, CALLBACK, "openid email").unwrap()
}

fn sign_in_at(issuer: &Issuer) -> WebSignIn {
    WebSignIn::new(web_client(issuer), client())
}

fn sign_in_accepting(issuer: &Issuer, algorithms: &[SigningAlgorithm]) -> WebSignIn {
    let named = web_client(issuer).with_id_token_algorithms(algorithms.iter().copied());
    WebSignIn::new(named.unwrap(), client())
}

/// Out to the provider and back again, as a browser does it.
async fn there_and_back(issuer: &Issuer, web: &WebSignIn) -> Result<WebSignedIn, WebError> {
    let (address, pending) = web.begin(landing("a"), None).await?;
    let back = issuer.browse(address.expose()).await;
    assert!(back.as_str().starts_with(CALLBACK));
    web.finish(&pending, back.query().unwrap()).await
}

#[tokio::test]
async fn a_browser_signs_in() {
    let issuer = Issuer::start().await;
    issuer.world().claims = json!({ "email_verified": true });
    let web = WebSignIn::new(
        web_client(&issuer).with_resource(RESOURCE).unwrap(),
        client(),
    );
    let (address, pending) = web
        .begin(landing("a"), Some("ada@example.test"))
        .await
        .unwrap();
    assert_eq!(pending.data(), &landing("a"));
    assert_eq!(format!("{pending:?}").matches("expires_at").count(), 1);
    assert!(!format!("{address:?} {address} {pending:?}").contains("state"));
    let back = issuer.browse(address.expose()).await;
    let signed_in = web.finish(&pending, back.query().unwrap()).await.unwrap();
    let identity = &signed_in.identity;
    assert_eq!(identity.subject, "u-ada");
    assert_eq!(identity.email.as_deref(), Some("ada@example.test"));
    assert!(identity.email_verified);
    assert_eq!(identity.name.as_deref(), Some("Ada Example"));
    assert!(!format!("{signed_in:?}").contains(signed_in.id_token.expose()));
    {
        let world = issuer.world();
        let asked = &world.last("/authorize").1;
        assert_eq!(asked["resource"], RESOURCE);
        assert_eq!(asked["login_hint"], "ada@example.test");
        assert_eq!(asked["redirect_uri"], CALLBACK);
        let (_, form, header) = world.last("/token");
        assert_eq!(form["client_id"], CLIENT);
        assert_eq!(*header, None);
        assert_eq!(world.count("/userinfo"), 0);
    }
    // The document and the keys are kept.
    there_and_back(&issuer, &web).await.unwrap();
    let keys = format!("{}/jwks", issuer.url);
    assert_eq!(web.jwks_uri().await.unwrap(), keys);
    assert_eq!(issuer.world().count("/discovery"), 1);
    assert_eq!(issuer.world().count("/jwks"), 1);
}

/// Two at once, one with a path and without `iss`: each finishes its own, and
/// neither is sent the other's code.
#[tokio::test]
async fn providers_side_by_side_are_not_mixed_up() {
    let (one, two) = (Issuer::start().await, Issuer::start_at("/realms/b").await);
    two.world().document = json!({ "authorization_response_iss_parameter_supported": null });
    two.world().redirect = vec![("iss", None)];
    two.world().subject = "bob".into();
    let (first, second) = (sign_in_at(&one), sign_in_at(&two));
    let (to_one, pending_one) = first.begin(landing("one"), None).await.unwrap();
    let (to_two, pending_two) = second.begin(landing("two"), None).await.unwrap();
    let back_one = one.browse(to_one.expose()).await;
    let back_two = two.browse(to_two.expose()).await;

    let crossed = first.finish(&pending_two, back_two.query().unwrap()).await;
    assert!(matches!(crossed, Err(WebError::NotThisSignIn)));
    let crossed = second.finish(&pending_one, back_one.query().unwrap()).await;
    assert!(matches!(crossed, Err(WebError::NotThisSignIn)));
    let crossed = second.finish(&pending_two, back_one.query().unwrap()).await;
    assert!(matches!(crossed, Err(WebError::NotThisSignIn)));
    assert_eq!(one.world().count("/token") + two.world().count("/token"), 0);

    let bob = second.finish(&pending_two, back_two.query().unwrap()).await;
    assert_eq!(bob.unwrap().identity.subject, "u-bob");
    let ada = first.finish(&pending_one, back_one.query().unwrap()).await;
    assert_eq!(ada.unwrap().identity.subject, "u-ada");
}

#[tokio::test]
async fn how_the_browser_comes_back_decides() {
    type Is = fn(&WebError) -> bool;
    type Back = Vec<(&'static str, Option<String>)>;
    let some = |text: &str| Some(text.to_owned());
    let cases: Vec<(Back, Is)> = vec![
        (vec![("state", some("other"))], |e| {
            matches!(e, WebError::NotThisSignIn)
        }),
        (vec![("state", None)], |e| {
            matches!(e, WebError::NotThisSignIn)
        }),
        (vec![("error", some("access_denied"))], |e| {
            matches!(e, WebError::Denied)
        }),
        (
            vec![("error", some("server_error"))],
            |e| matches!(e, WebError::Refused(code) if code == "server_error"),
        ),
        (vec![("code", None)], |e| matches!(e, WebError::NoCode)),
        (vec![("iss", some("https://other.example"))], |e| {
            matches!(e, WebError::OtherIssuer)
        }),
        (vec![("iss", None)], |e| matches!(e, WebError::OtherIssuer)),
        // Another issuer's error is not believed either.
        (vec![("iss", None), ("error", some("access_denied"))], |e| {
            matches!(e, WebError::OtherIssuer)
        }),
    ];
    for (redirect, is_it) in cases {
        let issuer = Issuer::start().await;
        issuer.world().redirect = redirect.clone();
        let refused = there_and_back(&issuer, &sign_in_at(&issuer)).await;
        let refused = refused.unwrap_err();
        assert!(is_it(&refused), "{redirect:?}: {refused:?}");
        assert_eq!(issuer.world().count("/token"), 0, "{redirect:?}");
    }
}

#[tokio::test]
async fn a_sign_in_has_ten_minutes() {
    let issuer = Issuer::start().await;
    let web = sign_in_at(&issuer);
    let (address, pending) = web.begin(landing("a"), None).await.unwrap();
    let back = issuer.browse(address.expose()).await;
    let mut old = serde_json::to_value(&pending).unwrap();
    let now = unix_now();
    let left = old["x"].as_u64().unwrap() - now;
    assert!((595..=600).contains(&left));
    old["x"] = json!(now);
    let old: PendingLogin<Landing> = serde_json::from_value(old).unwrap();
    let late = web.finish(&old, back.query().unwrap()).await;
    assert!(matches!(late, Err(WebError::Expired)));
    assert_eq!(issuer.world().count("/token"), 0);

    // An old or made-up callback has a fresh server ask nobody anything.
    let fresh = sign_in_at(&issuer);
    let late = fresh.finish(&old, back.query().unwrap()).await;
    assert!(matches!(late, Err(WebError::Expired)));
    let made_up = fresh.finish(&pending, "code=c&state=s").await;
    assert!(matches!(made_up, Err(WebError::NotThisSignIn)));
    assert_eq!(issuer.world().count("/discovery"), 1);
}

#[tokio::test]
async fn many_at_once_ask_for_the_document_once() {
    let issuer = Issuer::start().await;
    let web = std::sync::Arc::new(sign_in_at(&issuer));
    let one = || {
        let web = web.clone();
        tokio::spawn(async move { web.begin((), None).await.map(drop) })
    };
    // The one that asks is given up, as when its browser goes away.
    let given_up = one();
    tokio::task::yield_now().await;
    given_up.abort();
    let _ = given_up.await;
    let before = issuer.world().count("/discovery");
    let all: Vec<_> = (0..8).map(|_| one()).collect();
    for begun in all {
        begun.await.unwrap().unwrap();
    }
    assert!(issuer.world().count("/discovery") <= before + 1);
}

/// Each would wait for the one before, for up to ten seconds, only to ask the
/// same again.
#[tokio::test]
async fn an_outage_is_asked_about_once_in_a_while() {
    let issuer = Issuer::start().await;
    issuer.world().document = json!({ "status": 503 });
    let web = std::sync::Arc::new(sign_in_at(&issuer));
    let all: Vec<_> = (0..8)
        .map(|_| {
            let web = web.clone();
            tokio::spawn(async move { web.begin((), None).await.map(drop) })
        })
        .collect();
    for begun in all {
        let away = begun.await.unwrap().unwrap_err();
        assert!(matches!(away, WebError::Discovery(_)) && away.is_transient());
    }
    assert_eq!(issuer.world().count("/discovery"), 1);

    // And soon after it is back, signing in works.
    issuer.world().document = json!({});
    tokio::time::pause();
    assert!(web.begin((), None).await.is_err());
    tokio::time::advance(std::time::Duration::from_secs(5)).await;
    tokio::time::resume();
    web.begin((), None).await.unwrap();
    assert_eq!(issuer.world().count("/discovery"), 2);
}

/// Held for an hour, it would fail each sign-in that needs the broken part.
#[tokio::test]
async fn a_document_that_is_broken_anywhere_is_none() {
    let issuer = Issuer::start().await;
    issuer.world().document = json!({ "userinfo_endpoint": 7 });
    let web = sign_in_at(&issuer);
    let broken = web.begin((), None).await.map(drop).unwrap_err();
    assert!(matches!(broken, WebError::Discovery(_)) && broken.is_transient());
    issuer.world().document = json!({ "userinfo_endpoint": null });
    let web = sign_in_at(&issuer);
    web.begin((), None).await.unwrap();
}

/// A sign-in that ends in the ID token `mint` makes of sound claims.
async fn finish_with(
    issuer: &Issuer,
    web: &WebSignIn,
    mint: impl FnOnce(Value) -> String,
) -> Result<WebSignedIn, WebError> {
    let (address, pending) = web.begin((), None).await?;
    let back = issuer.browse(address.expose()).await;
    let now = unix_now();
    let id_token = mint(json!({
        "iss": issuer.url, "aud": CLIENT, "sub": "u", "iat": now, "exp": now + 60,
        "nonce": serde_json::to_value(&pending).unwrap()["n"],
    }));
    issuer.world().tokens = json!({ "id_token": id_token });
    web.finish(&pending, back.query().unwrap()).await
}

#[tokio::test]
async fn an_id_token_is_signed_with_an_algorithm_the_app_named() {
    use SigningAlgorithm::{MlDsa44, Rs256};
    let issuer = Issuer::start().await;
    // Optional, and not read here: whatever it says, for either algorithm.
    issuer.world().claims = json!({ "at_hash": "not-the-hash" });
    for (web, rs256, ml_dsa_44) in [
        (sign_in_at(&issuer), true, false),
        (sign_in_accepting(&issuer, &[Rs256]), true, false),
        (sign_in_accepting(&issuer, &[MlDsa44, Rs256]), true, true),
        (sign_in_accepting(&issuer, &[MlDsa44]), false, true),
    ] {
        for (ml_dsa, taken) in [(false, rs256), (true, ml_dsa_44)] {
            issuer.world().ml_dsa = ml_dsa;
            let finished = there_and_back(&issuer, &web).await;
            match finished {
                Ok(signed_in) if taken => assert_eq!(signed_in.identity.subject, "u-ada"),
                Err(WebError::IdToken(_)) if !taken => {}
                other => panic!("{web:?}, ML-DSA-44 {ml_dsa}: {other:?}"),
            }
        }
    }
}

/// With both algorithms accepted, the published key still says which one it is
/// for, and a token can't make it serve as the other.
#[tokio::test]
async fn a_key_vouches_for_its_own_algorithm_alone() {
    let issuer = Issuer::start().await;
    let web = sign_in_accepting(
        &issuer,
        &[SigningAlgorithm::Rs256, SigningAlgorithm::MlDsa44],
    );
    let (rsa, ml_dsa) = (TestKey::primary(), MlDsaTestKey::primary());
    let jwt = Some("JWT");
    let called_rs256 = |claims: &Value| {
        let header = json!({ "alg": "RS256", "typ": "JWT", "kid": ml_dsa.kid() });
        ml_dsa.mint_raw(&header.to_string(), claims.to_string().as_bytes())
    };
    let changed = |claims: &Value| {
        let mut token = ml_dsa.mint_with_typ(jwt, claims).into_bytes();
        let at = token.len() - 9;
        token[at] = if token[at] == b'A' { b'B' } else { b'A' };
        String::from_utf8(token).unwrap()
    };
    let another = MlDsaTestKey::secondary();
    let (algorithm, signature) = ("algorithm is not accepted", "signature is invalid");
    type Mint<'a> = &'a dyn Fn(&Value) -> String;
    let cases: [(&str, Mint<'_>, Option<&str>); 7] = [
        ("RS256", &|c| rsa.mint(c), None),
        ("ML-DSA-44", &|c| ml_dsa.mint_with_typ(jwt, c), None),
        (
            "RS256, naming the ML-DSA-44 key",
            &|c| rsa.mint_with_kid(ml_dsa.kid(), c),
            Some(algorithm),
        ),
        (
            "the ML-DSA-44 key's signature, called RS256",
            &called_rs256,
            Some(algorithm),
        ),
        (
            "ML-DSA-44, naming the RSA key",
            &|c| ml_dsa.mint_with_kid_and_typ(rsa.kid(), jwt, c),
            Some(algorithm),
        ),
        (
            "another ML-DSA-44 key under the published one's name",
            &|c| another.mint_with_kid_and_typ(ml_dsa.kid(), jwt, c),
            Some(signature),
        ),
        ("a changed signature", &changed, Some(signature)),
    ];
    for (case, mint, refusal) in cases {
        match (
            finish_with(&issuer, &web, |claims| mint(&claims)).await,
            refusal,
        ) {
            (Ok(_), None) => {}
            (Err(WebError::IdToken(said)), Some(why)) => {
                assert!(said.contains(why), "{case}: {said}")
            }
            (other, _) => panic!("{case}: {other:?}"),
        }
    }
    // Nor does any of them have the keys fetched again.
    assert_eq!(issuer.world().count("/jwks"), 1);
}

/// As slauth writes one: for an API, and with no nonce. An app whose API goes
/// by its client's name has only the second between the two.
#[tokio::test]
async fn an_access_token_is_no_id_token() {
    let issuer = Issuer::start().await;
    let web = sign_in_accepting(
        &issuer,
        &[SigningAlgorithm::Rs256, SigningAlgorithm::MlDsa44],
    );
    for (audience, why) in [
        (RESOURCE, "audience is not accepted"),
        (CLIENT, "it belongs to another sign-in"),
    ] {
        for ml_dsa in [false, true] {
            let finished = finish_with(&issuer, &web, |mut claims| {
                claims["aud"] = json!(audience);
                claims["client_id"] = json!(CLIENT);
                claims["scope"] = json!("openid email");
                claims.as_object_mut().unwrap().remove("nonce");
                let typ = Some("at+jwt");
                if ml_dsa {
                    MlDsaTestKey::primary().mint_with_typ(typ, &claims)
                } else {
                    TestKey::primary().mint_with_typ(typ, &claims)
                }
            });
            match finished.await {
                Err(WebError::IdToken(said)) => assert!(said.contains(why), "{said}"),
                other => panic!("for {audience}, ML-DSA-44 {ml_dsa}: {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn an_id_token_that_is_not_this_sign_ins_is_refused() {
    let both = [SigningAlgorithm::Rs256, SigningAlgorithm::MlDsa44];
    for claims in [
        json!({ "iss": "https://other.example" }),
        json!({ "aud": "other" }),
        json!({ "aud": [CLIENT, "api"] }),
        json!({ "aud": [CLIENT, "api"], "azp": "api" }),
        json!({ "azp": "api" }),
        json!({ "exp": 1 }),
        json!({ "iat": null }),
        json!({ "nonce": "other" }),
        json!({ "nonce": null }),
        json!({ "sub": " " }),
        json!({ "sub": null }),
    ] {
        let issuer = Issuer::start().await;
        issuer.world().claims = claims.clone();
        for ml_dsa in [false, true] {
            issuer.world().ml_dsa = ml_dsa;
            let refused = there_and_back(&issuer, &sign_in_accepting(&issuer, &both)).await;
            assert!(
                matches!(refused, Err(WebError::IdToken(_))),
                "{claims}, ML-DSA-44 {ml_dsa}: {refused:?}"
            );
        }
    }
    let issuer = Issuer::start().await;
    issuer.world().claims = json!({ "aud": [CLIENT, "api"], "azp": CLIENT });
    for ml_dsa in [false, true] {
        issuer.world().ml_dsa = ml_dsa;
        let web = sign_in_accepting(&issuer, &both);
        there_and_back(&issuer, &web).await.unwrap();
    }

    // Signed by a key that isn't the provider's, under the name of one that is.
    let web = sign_in_at(&issuer);
    for (key, taken) in [(TestKey::primary(), true), (TestKey::secondary(), false)] {
        let mint = |claims| key.mint_with_kid(TestKey::primary().kid(), &claims);
        let finished = finish_with(&issuer, &web, mint).await;
        assert_eq!(finished.is_ok(), taken, "{finished:?}");
    }
    for id_token in [json!("x.y.z"), json!(null)] {
        issuer.world().tokens = json!({ "id_token": id_token });
        let refused = there_and_back(&issuer, &sign_in_at(&issuer)).await;
        let refused = refused.unwrap_err();
        assert!(matches!(refused, WebError::IdToken(_)), "{refused:?}");
    }
}

#[tokio::test]
async fn a_client_shows_who_it_is_in_one_way() {
    let issuer = Issuer::start().await;
    let secret = || ClientAuth::Secret(Secret::new("s3 cret+/:"));
    let with = |auth| WebSignIn::new(web_client(&issuer).with_auth(auth).unwrap(), client());

    there_and_back(&issuer, &with(secret())).await.unwrap();
    let (_, form, header) = issuer.world().last("/token").clone();
    let header = header.unwrap();
    let sent = STANDARD.decode(header.strip_prefix("Basic ").unwrap());
    assert_eq!(sent.unwrap(), b"app-cli:s3+cret%2B%2F%3A");
    assert!(!form.contains_key("client_secret") && !form.contains_key("client_id"));

    issuer.world().document =
        json!({ "token_endpoint_auth_methods_supported": ["client_secret_post"] });
    there_and_back(&issuer, &with(secret())).await.unwrap();
    let (_, form, header) = issuer.world().last("/token").clone();
    assert_eq!(form["client_secret"], "s3 cret+/:");
    assert_eq!(form["client_id"], CLIENT);
    assert_eq!(header, None);

    let random = aws_lc_rs::rand::SystemRandom::new();
    let key = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&random).unwrap();
    let signer = AssertionSigner::from_pkcs8_der(CLIENT, &issuer.url, key.as_ref()).unwrap();
    let web = with(ClientAuth::Assertion(signer));
    there_and_back(&issuer, &web).await.unwrap();
    let (_, form, header) = issuer.world().last("/token").clone();
    let first = form["client_assertion"].clone();
    assert!(form["client_assertion_type"].ends_with("jwt-bearer"));
    assert_eq!(form["client_id"], CLIENT);
    assert!(header.is_none() && !form.contains_key("client_secret"));
    there_and_back(&issuer, &web).await.unwrap();
    assert_ne!(issuer.world().last("/token").1["client_assertion"], first);

    for (client_id, issuer_url) in [
        ("other", issuer.url.as_str()),
        (CLIENT, "https://b.example"),
    ] {
        let other = AssertionSigner::from_pkcs8_der(client_id, issuer_url, key.as_ref()).unwrap();
        let refused = web_client(&issuer).with_auth(ClientAuth::Assertion(other));
        assert!(matches!(refused, Err(ConfigError::ClientKey { .. })));
    }
    assert!(!format!("{:?}", secret()).contains("s3"));

    let refusal = json!({ "error": "invalid_client", "error_description": "canary" });
    issuer.world().faults.push_back(Fault::Answer(401, refusal));
    match there_and_back(&issuer, &web).await {
        Err(WebError::ClientRefused(why)) => {
            assert!(
                why.contains("must be registered") && !why.contains("canary"),
                "{why}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_email_can_come_from_userinfo() {
    let issuer = Issuer::start().await;
    issuer.world().claims = json!({ "email": null, "email_verified": true });
    issuer.world().userinfo = json!({ "sub": "u-ada", "email": " Ada@example.test " });
    let without = there_and_back(&issuer, &sign_in_at(&issuer)).await.unwrap();
    assert_eq!(without.identity.email, None);
    assert!(
        !without.identity.email_verified,
        "there is none to vouch for"
    );
    assert_eq!(issuer.world().count("/userinfo"), 0);

    let web = WebSignIn::new(web_client(&issuer).with_userinfo(), client());
    let with = there_and_back(&issuer, &web).await.unwrap().identity;
    assert_eq!(with.email.as_deref(), Some("Ada@example.test"));
    // The ID token's word was not about this email.
    assert!(!with.email_verified);
    let header = issuer.world().last("/userinfo").2.clone().unwrap();
    assert!(header.starts_with("Bearer at-canary"));

    issuer.world().userinfo = json!({ "sub": "u-bob", "email": "bob@example.test" });
    let other = there_and_back(&issuer, &web).await;
    let other = other.unwrap_err();
    assert!(matches!(other, WebError::Userinfo { .. }) && !other.is_transient());
}

/// What to tell the person: later, or that it won't work.
#[tokio::test]
async fn an_outage_is_told_from_a_refusal() {
    let issuer = Issuer::start().await;
    issuer.world().claims = json!({ "email": null });
    let web = || WebSignIn::new(web_client(&issuer).with_userinfo(), client());
    let nowhere = format!("{}/nowhere", issuer.url);
    let elsewhere = "https://other.example";
    let page = || Some(Fault::Answer(404, json!("a page")));
    let refusal = || Some(Fault::Answer(400, json!({ "error": "invalid_grant" })));
    type Is = fn(&WebError) -> bool;
    let discovery: Is = |e| matches!(e, WebError::Discovery(_));
    let exchange: Is = |e| matches!(e, WebError::Exchange(_));
    let keys: Is = |e| matches!(e, WebError::Keys(_));
    let userinfo: Is = |e| matches!(e, WebError::Userinfo { .. });
    for (document, fault, is_it, later) in [
        (json!({ "status": 404 }), None, discovery, true),
        (json!({ "issuer": elsewhere }), None, discovery, false),
        (json!({}), page(), exchange, true),
        (json!({}), refusal(), exchange, false),
        (json!({ "jwks_uri": nowhere }), None, keys, true),
        (
            json!({ "userinfo_endpoint": nowhere }),
            None,
            userinfo,
            true,
        ),
    ] {
        issuer.world().document = document.clone();
        issuer.world().faults.extend(fault);
        let failed = there_and_back(&issuer, &web()).await.unwrap_err();
        assert!(is_it(&failed), "{document}: {failed:?}");
        assert_eq!(failed.is_transient(), later, "{document}: {failed:?}");
    }

    issuer.world().document = json!({});
    let challenge = r#"Bearer error="insufficient_scope""#;
    for (answer, later) in [
        (json!({ "status": 403 }), true),
        (json!({ "status": 403, "challenge": challenge }), false),
        (json!({ "status": 401 }), false),
    ] {
        issuer.world().userinfo = answer.clone();
        let failed = there_and_back(&issuer, &web()).await.unwrap_err();
        assert!(userinfo(&failed), "{answer}: {failed:?}");
        assert_eq!(failed.is_transient(), later, "{answer}: {failed:?}");
    }
    for (code, later) in [
        ("temporarily_unavailable", true),
        ("server_error", true),
        ("invalid_scope", false),
    ] {
        issuer.world().redirect = vec![("error", Some(code.into()))];
        let failed = there_and_back(&issuer, &web()).await.unwrap_err();
        assert!(matches!(&failed, WebError::Refused(c) if c == code));
        assert_eq!(failed.is_transient(), later, "{code}");
    }
    issuer.world().redirect.clear();

    // Signed by a key that the provider may have only just made.
    issuer.world().claims = json!({});
    let web = sign_in_at(&issuer);
    there_and_back(&issuer, &web).await.unwrap();
    let mut claims = json!({ "iss": issuer.url, "aud": CLIENT, "sub": "u-1" });
    claims["iat"] = json!(unix_now());
    claims["exp"] = json!(unix_now() + 60);
    let id_token = TestKey::secondary().mint_with_kid("made-just-now", &claims);
    issuer.world().tokens = json!({ "id_token": id_token });
    let failed = there_and_back(&issuer, &web).await.unwrap_err();
    assert!(keys(&failed) && failed.is_transient(), "{failed:?}");
}

#[tokio::test]
async fn a_provider_that_is_not_what_it_should_be_is_refused() {
    let issuer = Issuer::start().await;
    for document in [
        json!({ "issuer": "https://other.example" }),
        json!({ "jwks_uri": null }),
        json!({ "token_endpoint": "http://other.example/token" }),
        json!({ "code_challenge_methods_supported": ["plain"] }),
    ] {
        issuer.world().document = document.clone();
        let web = sign_in_at(&issuer);
        let failed = match web.begin((), None).await {
            Err(failed) => failed,
            Ok((address, pending)) => {
                let back = issuer.browse(address.expose()).await;
                web.finish(&pending, back.query().unwrap())
                    .await
                    .unwrap_err()
            }
        };
        assert!(
            matches!(failed, WebError::Discovery(_)),
            "{document}: {failed:?}"
        );
        assert_eq!(issuer.world().count("/token"), 0, "{document}");
    }
    let gone = WebClient::new("http://127.0.0.1:9", CLIENT, CALLBACK, "openid").unwrap();
    match WebSignIn::new(gone, client()).begin((), None).await {
        Err(WebError::Discovery(err @ DiscoveryError::Transport(_))) => assert!(err.is_transient()),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn signing_out_at_the_provider() {
    let issuer = Issuer::start().await;
    let none = sign_in_at(&issuer).end_session_url(None, APP).await;
    assert!(none.unwrap().is_none());
    let page = format!("{}/end?theme=dark", issuer.url);
    issuer.world().document = json!({ "end_session_endpoint": page });
    let web = sign_in_at(&issuer);
    let url = web.end_session_url(Some("id.to.ken"), APP).await.unwrap();
    let url = Url::parse(url.unwrap().expose()).unwrap();
    let sent: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    assert_eq!(
        sent,
        [
            pair("theme", "dark"),
            pair("client_id", CLIENT),
            pair("post_logout_redirect_uri", APP),
            pair("id_token_hint", "id.to.ken"),
        ]
    );
}

/// What can't come back is found out on the way out.
#[tokio::test]
async fn only_a_value_that_comes_back_is_taken() {
    let issuer = Issuer::start().await;
    let web = sign_in_at(&issuer);
    assert!(web.begin((), None).await.is_ok());
    assert!(web
        .begin(json!({ "r": "/", "deep": [1] }), None)
        .await
        .is_ok());
    let refused = |begun: Result<_, WebError>| matches!(begun, Err(WebError::Data(_)));
    let text = web.begin(String::from("/"), None).await;
    assert!(refused(text.map(|_| ())));
    let list = web.begin(vec![1, 2], None).await;
    assert!(refused(list.map(|_| ())));
    for name in ["s", "n", "v", "x", "i"] {
        let taken = web.begin(json!({ name: "mine" }), None).await;
        assert!(refused(taken.map(|_| ())), "{name}");
    }
}

// --- cookies ---------------------------------------------------------------

/// Made by a Python program from parcel's description of its cookies (key
/// derivation, JSON, HMAC): not by this crate.
const SESSION_KEY: &str = "4682953a760ebf93170b6680a89f1df5b62975b90081b203e8d83145fa61571a";
const LOGIN_KEY: &str = "15612f8e4e7af27f8a7b7882bd16fb8ed30e4da28c819e85ef28a09d2e6556ff";
const PARCEL_SESSION: &str = "eyJ1IjoiMDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAwIiwiZSI6MiwiaSI6MTAwLCJ4Ijo0MTAyNDQ0ODAwLCJwIjoib2t0YSJ9.XyFNPOIO_llMxDrKM2n2HLnvMaPShHI-4LSNwImB3IA";
const PARCEL_LOGIN: &str = "eyJwIjoib2t0YSIsInMiOiJzdGF0ZS0xIiwibiI6Im5vbmNlLTEiLCJ2IjoidmVyaWZpZXItMSIsInIiOiIvcC9hYmM_eD0xIiwieCI6NDEwMjQ0NDgwMH0.76t_Bz1IdVPyPXwrDj-VCnGMTHZfnYBO87cXTh_xM5I";

fn key(hex: &str) -> CookieKey {
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(byte).collect();
    CookieKey::new(&bytes).unwrap()
}

/// parcel's session, whose bytes must not change at the switch.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Session {
    u: String,
    e: i32,
    i: i64,
    x: i64,
    p: String,
}

#[test]
fn parcels_cookies_open_and_a_session_is_written_the_same() {
    let session = Session {
        u: "00000000-0000-0000-0000-000000000000".into(),
        e: 2,
        i: 100,
        x: 4_102_444_800,
        p: "okta".into(),
    };
    let sessions = key(SESSION_KEY);
    assert_eq!(sessions.open(PARCEL_SESSION), Some(session));
    let again = sessions.seal(&sessions.open::<Session>(PARCEL_SESSION).unwrap());
    assert_eq!(again.unwrap(), PARCEL_SESSION);

    // A sign-in begun before the switch, and the other way round: the members
    // parcel reads, in any order. (Ours has `i` too, which it passes over.)
    let logins = key(LOGIN_KEY);
    let pending: PendingLogin<Landing> = logins.open(PARCEL_LOGIN).unwrap();
    assert_eq!(pending.data(), &landing("okta"));
    let back = logins.seal(&pending).unwrap();
    let mut fields: serde_json::Map<String, Value> = logins.open(&back).unwrap();
    for (name, value) in [("s", "state-1"), ("n", "nonce-1"), ("v", "verifier-1")] {
        assert_eq!(fields.remove(name), Some(json!(value)));
    }
    assert_eq!(fields.remove("x"), Some(json!(4_102_444_800_u64)));
    assert_eq!(json!(fields), json!({ "p": "okta", "r": "/p/abc?x=1" }));
}

#[test]
fn only_what_the_app_sealed_opens() {
    let sessions = key(SESSION_KEY);
    let (payload, tag) = PARCEL_SESSION.split_once('.').unwrap();
    let forged = PARCEL_LOGIN.split_once('.').unwrap().0;
    for bad in [
        String::new(),
        payload.into(),
        format!("{payload}."),
        format!("{forged}.{tag}"),
        format!("{payload}.{}", &tag[1..]),
        format!("{PARCEL_SESSION}="),
        format!("{PARCEL_SESSION}.{tag}"),
        PARCEL_LOGIN.into(),
    ] {
        assert!(sessions.open::<Value>(&bad).is_none(), "{bad}");
    }
    assert!(key(LOGIN_KEY).open::<Value>(PARCEL_SESSION).is_none());
    assert!(matches!(CookieKey::new(&[7; 31]), Err(CookieError::Key)));
    assert_eq!(format!("{sessions:?}"), "CookieKey([redacted])");
    let keys = std::collections::HashMap::from([((1, 2), 3)]);
    assert_eq!(sessions.seal(&keys), Err(CookieError::Json));
}

#[test]
fn a_cookie_is_held_to_this_app() {
    let day = Duration::from_secs(86_400);
    let session = Cookie::host(APP, "parcel_session").unwrap();
    assert_eq!(
        session.set("a.b-c_d", day).unwrap(),
        "__Host-parcel_session=a.b-c_d; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure"
    );
    assert_eq!(
        session.clear(),
        "__Host-parcel_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
    );
    let hint = Cookie::at_path(APP, "parcel_hint", "/auth/logout").unwrap();
    assert_eq!(
        hint.set("x", day).unwrap(),
        "__Secure-parcel_hint=x; Path=/auth/logout; Max-Age=86400; HttpOnly; SameSite=Lax; Secure"
    );
    // Nor does it print what it keeps.
    let mut answer = HeaderMap::new();
    answer.insert("set-cookie", session.set("canary", day).unwrap());
    assert!(!format!("{answer:?}").contains("canary"));
    let local = Cookie::host("http://localhost:8080", "parcel_session").unwrap();
    assert_eq!(
        local.set("x", day).unwrap(),
        "parcel_session=x; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax"
    );
}

#[test]
fn a_cookie_that_a_browser_would_misread_is_refused() {
    let session = Cookie::host(APP, "s").unwrap();
    for value in [
        "",
        "a;b",
        "a; Domain=evil.example",
        "a b",
        "a\nb",
        "a,b",
        "\"a\"",
        "é",
    ] {
        let refused = session.set(value, Duration::ZERO);
        assert_eq!(refused, Err(CookieError::Value), "{value:?}");
    }
    assert!(session.set(&"a".repeat(3900), Duration::ZERO).is_ok());
    let vast = session.set(&"a".repeat(4096), Duration::ZERO);
    assert!(matches!(vast, Err(CookieError::TooLarge(_))));
    for name in ["", "a b", "a=b", "a;b", "__Host-a"] {
        assert_eq!(Cookie::host(APP, name), Err(CookieError::Name), "{name}");
    }
    for path in ["", "a", "/a;b", "/a b", "/a\n"] {
        let refused = Cookie::at_path(APP, "a", path);
        assert_eq!(refused, Err(CookieError::Path), "{path:?}");
    }
    assert_eq!(Cookie::host("app", "a"), Err(CookieError::Origin));
    // One that could be made and not cleared.
    let vast = Cookie::host(APP, &"a".repeat(4096));
    assert!(matches!(vast, Err(CookieError::TooLarge(_))));
    let vast = Cookie::at_path(APP, "a", &format!("/{}", "a".repeat(4096)));
    assert!(matches!(vast, Err(CookieError::TooLarge(_))));
}

/// An ID token kept as the hint for signing out. One signed with ML-DSA-44 is
/// 3,891 bytes for a typical person, and longer with a long name or address.
#[test]
fn an_ml_dsa_44_id_token_fits_a_cookie_with_little_to_spare() {
    // The claims slauth writes, at their own lengths.
    let id_token = |email: &str, name: &str| {
        let uuid = "0f8e4c1a-3b7d-4e52-9c60-1a2b3c4d5e6f";
        MlDsaTestKey::primary().mint_with_kid_and_typ(
            &"k".repeat(43), // a thumbprint's length, as slauth's key id is
            Some("JWT"),
            &json!({
                "iss": "https://auth.stridelabs.ai", "aud": ["parcel"], "sub": uuid,
                "jti": uuid, "sid": uuid, "iat": 1_798_858_800, "exp": 1_798_862_400,
                "auth_time": 1_798_858_790, "nonce": "n".repeat(43), "at_hash": "h".repeat(22),
                "email": email, "email_verified": true, "name": name,
            }),
        )
    };
    let hint = Cookie::at_path(APP, "parcel_hint", "/auth/logout").unwrap();
    let week = Duration::from_secs(7 * 86_400);
    let keep = |value: &str| hint.set(value, week).map(|line| line.len());

    let typical = id_token("ada.lovelace@example.com", "Ada Lovelace");
    assert_eq!(typical.len(), 3891);
    assert_eq!(keep(&typical), Ok(3979));
    let long = id_token(
        &format!("{}@example.com", "a".repeat(242)),
        &"N".repeat(100),
    );
    assert!(matches!(keep(&long), Err(CookieError::TooLarge(_))));

    let keep = |bytes: usize| keep(&"a".repeat(bytes));
    assert_eq!(keep(4008), Ok(4096));
    assert_eq!(keep(4009), Err(CookieError::TooLarge(4097)));
}

#[test]
fn a_cookie_is_read_by_its_whole_name() {
    let mut headers = HeaderMap::new();
    let lines = [
        "a=1; parcel_session=planted; __Host-parcel_session=x=y",
        "b=2; c=",
    ];
    for line in lines {
        headers.append(COOKIE, line.try_into().unwrap());
    }
    let read = |app: &str, name: &str| Cookie::host(app, name).unwrap().read(&headers);
    assert_eq!(read(APP, "parcel_session"), Some("x=y"));
    assert_eq!(read(APP, "a"), None);
    assert_eq!(read("http://localhost", "b"), Some("2"));
    assert_eq!(read("http://localhost", "c"), None);
}
