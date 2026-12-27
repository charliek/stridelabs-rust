//! Signing in through a browser: the loopback redirect and the paste, whole
//! and against each thing that must stop them.

#[path = "common/cli.rs"]
mod cli;
mod common;

use cli::{browser_sign_in, config, signed_in};
use common::{client, Fault, Issuer, RESOURCE};
use serde_json::json;
use std::time::Duration;
use stridelabs_login::cli::{
    begin_device, begin_pasted, sign_in, CallbackError, ClientConfig, DeviceError, ListenerOptions,
    NotRevoked, Pages, Replaced, SignInError, Way,
};
use stridelabs_login::{DiscoveryError, TokenError, TransportError};

fn state_in(authorize_url: &str) -> String {
    let url = url::Url::parse(authorize_url).unwrap();
    let mut pairs = url.query_pairs().into_owned();
    pairs.find(|(name, _)| name == "state").unwrap().1
}

#[tokio::test]
async fn a_browser_on_this_machine_signs_in() {
    let issuer = Issuer::start().await;
    let config = config(&issuer).with_max_age(Duration::from_secs(300));
    let signed_in = browser_sign_in(&issuer, &config).await.unwrap();
    assert_eq!(signed_in.account.subject, "u-ada");
    assert_eq!(signed_in.account.email.as_deref(), Some("ada@example.test"));
    assert!(signed_in.access_token().expose().starts_with("at-canary"));

    let world = issuer.world();
    let asked = &world.last("/authorize").1;
    assert_eq!(asked["resource"], RESOURCE);
    assert_eq!(asked["max_age"], "300");
    assert_eq!(asked["scope"], "openid email offline_access");
    assert!(asked["redirect_uri"].starts_with("http://127.0.0.1:"));
    assert!(asked["state"].len() >= 43 && asked["nonce"].len() >= 43);
    assert_ne!(asked["state"], asked["nonce"]);
    let exchanged = &world.last("/token").1;
    assert_eq!(exchanged["redirect_uri"], asked["redirect_uri"]);
}

/// A provider with a path, without `iss`, S256 or a resource of its own: what
/// slauth has and others may not is not asked for.
#[tokio::test]
async fn a_plainer_provider_will_do() {
    let issuer = Issuer::start_at("/realms/a").await;
    issuer.world().document = json!({
        "authorization_response_iss_parameter_supported": null,
        "code_challenge_methods_supported": null,
        "revocation_endpoint": null,
        "device_authorization_endpoint": null,
    });
    issuer.world().redirect = vec![("iss", None)];
    let config = ClientConfig::new(&issuer.url, common::CLIENT, "openid").unwrap();
    let _ = browser_sign_in(&issuer, &config).await.unwrap();
    let world = issuer.world();
    let asked = &world.last("/authorize").1;
    assert!(!asked.contains_key("resource") && !asked.contains_key("max_age"));
}

#[tokio::test]
async fn a_pasted_address_signs_in_after_wrong_ones() {
    let issuer = Issuer::start().await;
    let pending = begin_pasted(&client(), &config(&issuer)).await.unwrap();
    let back = issuer.browse(pending.authorize_url().expose()).await;
    let earlier = begin_pasted(&client(), &config(&issuer)).await.unwrap();

    let not_it = |text: &str| {
        let wrong = pending.read_address(text).unwrap_err();
        assert!(matches!(wrong, CallbackError::NotTheAddress(_)), "{text}");
        assert!(!wrong.to_string().contains("canary"));
    };
    not_it("");
    not_it("yes");
    not_it(back.query().unwrap());
    not_it(back.as_str().replace("127.0.0.1", "127.0.0.2").as_str());
    not_it(pending.authorize_url().expose());
    let state = state_in(pending.authorize_url().expose());
    let stale = back.as_str().replace(&state, "another-state");
    let stale = pending.read_address(&stale).unwrap_err();
    assert!(matches!(stale, CallbackError::OtherSignIn));
    assert!(earlier.read_address(back.as_str()).is_err());

    // Nor is a code that was read for one sign-in sent off by another.
    let code = pending.read_address(back.as_str()).unwrap();
    let mixed_up = earlier.exchange(code).await;
    assert!(matches!(
        mixed_up,
        Err(SignInError::Callback(CallbackError::OtherSignIn))
    ));
    assert_eq!(issuer.world().count("/token"), 0);

    let code = pending.read_address(&format!("  {back}\n")).unwrap();
    let signed_in = pending.exchange(code).await.unwrap();
    assert_eq!(signed_in.account.subject, "u-ada");
}

#[tokio::test]
async fn a_chosen_port_is_used_by_both_ways() {
    let issuer = Issuer::start().await;
    // Below the ports a system hands out by itself, which other tests get.
    let free = |port: &u16| std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok();
    let port = (20_000..30_000).find(free).unwrap();
    let config = config(&issuer).with_redirect_port(port);
    let want = format!("http://127.0.0.1:{port}/callback");
    let _ = browser_sign_in(&issuer, &config).await.unwrap();
    assert_eq!(issuer.world().last("/authorize").1["redirect_uri"], want);
    let pending = begin_pasted(&client(), &config).await.unwrap();
    issuer.browse(pending.authorize_url().expose()).await;
    assert_eq!(issuer.world().last("/authorize").1["redirect_uri"], want);
}

#[tokio::test]
async fn how_the_browser_comes_back_decides() {
    type Is = fn(&CallbackError) -> bool;
    let some = |text: &str| Some(text.to_owned());
    type Back = Vec<(&'static str, Option<String>)>;
    let cases: Vec<(Back, Is)> = vec![
        (vec![("error", some("access_denied"))], |e| {
            matches!(
                e,
                CallbackError::Denied {
                    description: None,
                    ..
                }
            )
        }),
        (
            vec![
                ("error", some("server_error")),
                ("error_description", some("not\u{1b}[31m now")),
            ],
            |e| {
                matches!(e, CallbackError::Authorization { error, description }
                if error == "server_error" && description.as_ref().is_some_and(|d| d.expose() == "not[31m now"))
            },
        ),
        (vec![("code", None)], |e| {
            matches!(e, CallbackError::MissingCode)
        }),
        (vec![("iss", some("https://other.example"))], |e| {
            matches!(e, CallbackError::OtherIssuer)
        }),
        // The document says the provider always names itself.
        (vec![("iss", None)], |e| {
            matches!(e, CallbackError::OtherIssuer)
        }),
    ];
    for (redirect, is_it) in cases {
        let issuer = Issuer::start().await;
        issuer.world().redirect = redirect.clone();
        match browser_sign_in(&issuer, &config(&issuer)).await {
            Err(SignInError::Callback(e)) if is_it(&e) => {}
            other => panic!("{redirect:?}: {other:?}"),
        }
        assert_eq!(issuer.world().count("/token"), 0, "{redirect:?}");
    }
}

/// "No" is said by the person, and also by a provider that has no place for
/// them in this app: its sentence is on the page they are looking at.
#[tokio::test]
async fn a_denial_says_why_in_the_browser() {
    let issuer = Issuer::start().await;
    let why = "No access to <this>\u{1b} application.";
    issuer.world().redirect = vec![
        ("error", Some("access_denied".into())),
        ("error_description", Some(why.into())),
    ];
    let (page, shown) = tokio::sync::oneshot::channel();
    let (browser, page) = (issuer.clone(), std::sync::Mutex::new(Some(page)));
    let opener = move |url: &str| {
        let (browser, url) = (browser.clone(), url.to_owned());
        let page = page.lock().unwrap().take().unwrap();
        tokio::spawn(async move {
            let back = browser.browse(&url).await;
            let answer = client().get(back).send().await.unwrap();
            page.send(answer.text().await.unwrap()).unwrap();
        });
        Ok(())
    };
    let options = ListenerOptions::new(Pages::new("App"));
    let denied = sign_in(&client(), &config(&issuer), &opener, &options).await;
    let denied = denied.unwrap_err();
    assert!(denied.to_string().contains("may not use the app"));
    assert!(!format!("{denied} {denied:?}").contains("No access"));
    // And for the terminal, if the app wants it there.
    let SignInError::Callback(CallbackError::Denied { description, .. }) = denied else {
        panic!("{denied:?}");
    };
    let said = description.unwrap();
    assert_eq!(said.expose(), "No access to <this> application.");
    let shown = shown.await.unwrap();
    assert!(shown.contains("No access to &lt;this&gt; application. (access_denied)"));
}

/// Nobody shows a page there: the sentence is only in the pasted address.
#[tokio::test]
async fn a_pasted_denial_says_why() {
    let issuer = Issuer::start().await;
    issuer.world().redirect = vec![
        ("error", Some("access_denied".into())),
        ("error_description", Some("No access.\u{1b}[2J".into())),
    ];
    let pending = begin_pasted(&client(), &config(&issuer)).await.unwrap();
    let back = issuer.browse(pending.authorize_url().expose()).await;
    match pending.read_address(back.as_str()) {
        Err(CallbackError::Denied { description, .. }) => {
            assert_eq!(description.unwrap().expose(), "No access.[2J");
        }
        other => panic!("{other:?}"),
    }
}

/// An ID token may leave the email and the name to userinfo, and then the
/// question whose account it is could be answered by nobody.
#[tokio::test]
async fn an_account_with_no_name_is_asked_about() {
    let issuer = Issuer::start().await;
    issuer.world().claims = json!({ "email": null, "name": null });
    let ada = json!({ "sub": "u-ada", "email": "ada@example.test", "name": "A\u{1b}da" });
    issuer.world().userinfo = ada.clone();
    let account = signed_in(&issuer).await.account;
    assert_eq!(account.email.as_deref(), Some("ada@example.test"));
    assert_eq!(account.name.as_deref(), Some("Ada"), "cleaned");
    let asked = issuer.world().last("/userinfo").2.clone().unwrap();
    assert!(asked.starts_with("Bearer at-canary"));

    // Whatever goes wrong with it, they are signed in.
    for (userinfo, document) in [
        (
            json!({ "sub": "u-bob", "email": "bob@example.test" }),
            json!({}),
        ),
        (json!({ "email": "ada@example.test" }), json!({})),
        (json!({ "status": 503 }), json!({})),
        (ada.clone(), json!({ "userinfo_endpoint": null })),
        (
            ada.clone(),
            json!({ "userinfo_endpoint": "https://evil.example/u" }),
        ),
        (ada.clone(), json!({ "userinfo_endpoint": 7 })),
    ] {
        issuer.world().userinfo = userinfo.clone();
        issuer.world().document = document.clone();
        let account = signed_in(&issuer).await.account;
        assert_eq!(account.subject, "u-ada");
        let named = account.email.or(account.name);
        assert_eq!(named, None, "{userinfo} {document}");
    }

    // Not asked for what the app didn't want, or already has.
    issuer.world().document = json!({});
    issuer.world().userinfo = ada;
    let before = issuer.world().count("/userinfo");
    let no_names = ClientConfig::new(&issuer.url, common::CLIENT, "openid").unwrap();
    let bare = browser_sign_in(&issuer, &no_names).await.unwrap().account;
    assert_eq!(bare.email.or(bare.name), None);
    issuer.world().claims = json!({ "email": null });
    let named = signed_in(&issuer).await.account;
    assert_eq!(named.name.as_deref(), Some("Ada Example"));
    assert_eq!(issuer.world().count("/userinfo"), before);
}

#[tokio::test]
async fn a_browser_that_never_comes_back_is_not_waited_for() {
    let issuer = Issuer::start().await;
    let nobody = |_: &str| Ok(());
    let options = ListenerOptions::new(Pages::new("App")).with_timeout(Duration::from_millis(50));
    let ended = sign_in(&client(), &config(&issuer), &nobody, &options).await;
    let timeout = SignInError::Callback(CallbackError::Timeout(Duration::from_millis(50)));
    assert_eq!(ended.unwrap_err().to_string(), timeout.to_string());
    let no_browser = |_: &str| Err(std::io::Error::other("none"));
    let ended = sign_in(&client(), &config(&issuer), &no_browser, &options).await;
    assert!(matches!(ended, Err(SignInError::Opener(_))));
}

#[tokio::test]
async fn a_document_that_lies_is_refused_before_a_browser_opens() {
    let other = Issuer::start().await;
    let elsewhere = format!("{}/token", other.url);
    let moved = format!("{}/.well-known/openid-configuration", other.url);
    for (document, is_it) in [
        (json!({ "issuer": other.url }), "names issuer"),
        (json!({ "token_endpoint": elsewhere }), "token_endpoint"),
        (json!({ "token_endpoint": null }), "token_endpoint"),
        (
            json!({ "authorization_endpoint": "https://evil.example/a" }),
            "authorization_endpoint",
        ),
        (
            json!({ "code_challenge_methods_supported": ["plain"] }),
            "S256",
        ),
        (json!({ "token_endpoint": 7 }), "unreadable"),
        (json!({ "redirect": moved }), "another address"),
    ] {
        let issuer = Issuer::start().await;
        issuer.world().document = document.clone();
        let refused = begin_pasted(&client(), &config(&issuer)).await.unwrap_err();
        assert!(matches!(refused, SignInError::Discovery(_)));
        assert!(refused.to_string().contains(is_it), "{document}: {refused}");
    }
    let gone = ClientConfig::new("http://127.0.0.1:9", "app", "openid").unwrap();
    match begin_pasted(&client(), &gone).await.unwrap_err() {
        SignInError::Discovery(e @ DiscoveryError::Transport(TransportError::Connect(_))) => {
            assert!(e.is_transient());
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_id_token_that_is_not_this_sign_ins_is_refused() {
    let five_minutes = Duration::from_secs(300);
    for (claims, why) in [
        (json!({ "iss": "https://other.example" }), "issuer"),
        (json!({ "aud": "other" }), "client"),
        (json!({ "aud": [common::CLIENT, "api"] }), "client"),
        (json!({ "exp": 1 }), "expired"),
        (json!({ "nonce": "other" }), "another sign-in"),
        (json!({ "sub": null }), "read"),
        (json!({ "auth_time": null }), "password"),
    ] {
        let issuer = Issuer::start().await;
        issuer.world().claims = claims.clone();
        let config = config(&issuer).with_max_age(five_minutes);
        match browser_sign_in(&issuer, &config).await {
            Err(SignInError::IdToken { why: e, .. }) if e.contains(why) => {}
            other => panic!("{claims}: {other:?}"),
        }
    }
}

/// Sign in that way, against a provider whose answer is refused.
async fn refused(way: Way, issuer: &Issuer, config: &ClientConfig) -> SignInError {
    let done = match way {
        Way::Browser => browser_sign_in(issuer, config).await,
        Way::Paste => {
            let pending = begin_pasted(&client(), config).await.unwrap();
            let back = issuer.browse(pending.authorize_url().expose()).await;
            let code = pending.read_address(back.as_str()).unwrap();
            pending.exchange(code).await
        }
        Way::Code => {
            let pending = begin_device(&client(), config).await.unwrap();
            match pending.wait().await {
                Err(DeviceError::SignIn(why)) => Err(why),
                other => panic!("{other:?}"),
            }
        }
    };
    done.unwrap_err()
}

/// The provider has begun it by then, and the app never holds it: what becomes
/// of it was said before, and what did is in the error.
#[tokio::test]
async fn a_sign_in_that_is_refused_is_given_up_as_the_app_said() {
    let another = json!({ "sub": "u-\u{1b}[2J", "auth_time": null });
    let old = json!({ "auth_time": 1 });
    let mut cases = tokio::task::JoinSet::new();
    for way in [Way::Browser, Way::Paste, Way::Code] {
        for ending in [Some(Replaced::Revoke), Some(Replaced::Leave), None] {
            for claims in [another.clone(), old.clone()] {
                let aged = claims == old;
                // A code is asked for with no `max_age`.
                if aged && way == Way::Code {
                    continue;
                }
                cases.spawn(async move {
                    let case = format!("{way:?} {ending:?} {claims}");
                    let issuer = Issuer::start().await;
                    issuer.world().claims = claims;
                    let mut asking = config(&issuer).with_max_age(Duration::from_secs(300));
                    if let Some(ending) = ending {
                        asking = asking.with_ending(ending);
                    }
                    let refused = refused(way, &issuer, &asking).await;
                    let too_old = matches!(refused, SignInError::PasswordTooOld { .. });
                    let other = matches!(refused, SignInError::IdToken { .. });
                    assert_eq!((too_old, other), (aged, !aged), "{case}");
                    if ending == Some(Replaced::Revoke) {
                        assert_eq!(refused.not_revoked(), None, "{case}");
                        let token = issuer.world().last("/revoke").1["token"].clone();
                        assert!(token.starts_with("rt-canary"), "{case}");
                        assert!(!issuer.world().is_alive(&token), "{case}");
                    } else {
                        assert_eq!(refused.not_revoked(), Some(&NotRevoked::Left), "{case}");
                        assert_eq!(issuer.world().count("/revoke"), 0, "{case}");
                    }
                });
            }
        }
    }
    assert_eq!(cases.len(), 15);
    while let Some(case) = cases.join_next().await {
        case.unwrap();
    }

    // Nor is one lost that comes with no ID token at all.
    let issuer = Issuer::start().await;
    let ending = config(&issuer).with_ending(Replaced::Revoke);
    issuer.world().tokens = json!({ "id_token": null });
    let without = refused(Way::Paste, &issuer, &ending).await;
    assert!(matches!(without, SignInError::IdToken { .. }));
    assert_eq!(without.not_revoked(), None);
    let token = issuer.world().last("/revoke").1["token"].clone();
    assert!(token.starts_with("rt-canary") && !issuer.world().is_alive(&token));

    // Why it could not be ended is said.
    issuer.world().tokens = json!({});
    issuer.world().claims = another;
    issuer.world().document = json!({ "revocation_endpoint": null });
    let no_way = refused(Way::Paste, &issuer, &ending).await;
    assert_eq!(no_way.not_revoked(), Some(&NotRevoked::NoEndpoint));
    // There is nothing to end where nothing lasts.
    issuer.world().tokens = json!({ "refresh_token": null });
    let nothing = refused(Way::Paste, &issuer, &ending).await;
    assert!(matches!(nothing, SignInError::IdToken { .. }));
    assert_eq!(nothing.not_revoked(), None);
}

/// Nobody is kept waiting for more than 8 seconds to be told that it failed.
#[tokio::test]
async fn a_refusal_does_not_wait_for_a_provider_that_is_down() {
    let issuer = Issuer::start().await;
    issuer.world().claims = json!({ "nonce": "other" });
    issuer.world().slow = Duration::from_secs(60);
    let ending = config(&issuer).with_ending(Replaced::Revoke);
    let (refused, ()) = tokio::join!(
        browser_sign_in(&issuer, &ending),
        issuer.pause_at("/revoke")
    );
    let late = NotRevoked::Failed("the provider took too long".into());
    assert_eq!(refused.unwrap_err().not_revoked(), Some(&late));
}

#[tokio::test]
async fn an_exchange_that_fails_says_so_and_happens_once() {
    let elsewhere = Issuer::start().await;
    let away = format!("{}/token", elsewhere.url);
    for fault in [
        Fault::Answer(400, json!({ "error": "invalid_client" })),
        Fault::Answer(503, json!({})),
        Fault::Truncate,
        Fault::Redirect(away),
    ] {
        let issuer = Issuer::start().await;
        issuer.world().faults.push_back(fault.clone());
        match browser_sign_in(&issuer, &config(&issuer)).await {
            Err(SignInError::Exchange(_)) => {}
            other => panic!("{fault:?}: {other:?}"),
        }
        assert_eq!(issuer.world().count("/token"), 1);
        // The code did not follow the redirect.
        assert_eq!(elsewhere.world().count("/token"), 0);
    }
    let issuer = Issuer::start().await;
    issuer.world().tokens = json!({ "refresh_token": null });
    let none = browser_sign_in(&issuer, &config(&issuer)).await;
    assert!(matches!(none, Err(SignInError::NoRefreshToken)));
    issuer.world().tokens = json!({ "id_token": null });
    let none = browser_sign_in(&issuer, &config(&issuer)).await;
    assert!(matches!(none, Err(SignInError::IdToken { .. })));
}

/// Nothing a program is likely to print shows a token, a code, a verifier or
/// the state.
#[tokio::test]
async fn nothing_prints_a_secret() {
    let issuer = Issuer::start().await;
    let pending = begin_pasted(&client(), &config(&issuer)).await.unwrap();
    let url = pending.authorize_url().expose().to_owned();
    let back = issuer.browse(&url).await;
    let code = pending.read_address(back.as_str()).unwrap();
    let state = state_in(&url);
    let printed = format!("{pending:?} {code:?} {}", pending.authorize_url());
    assert!(!printed.contains(&state) && !printed.contains("canary"));

    let signed_in = signed_in(&issuer).await;
    let printed = format!("{signed_in:?}");
    assert!(!printed.contains("canary"), "{printed}");

    // The browser brings back a sentence that quotes the state.
    let quoting = begin_pasted(&client(), &config(&issuer)).await.unwrap();
    let mut said = issuer.browse(quoting.authorize_url().expose()).await;
    let query = said.query().unwrap().replace("code=", "error_description=");
    said.set_query(Some(&format!("error=server_error&{query}")));
    let failed = quoting.read_address(said.as_str()).unwrap_err();
    assert!(matches!(failed, CallbackError::Authorization { .. }));
    assert!(!format!("{failed} {failed:?}").contains("canary"));

    // The issuer's refusals quote a token.
    let refused = pending.exchange(code).await;
    assert!(refused.is_ok(), "the first use of the code");
    issuer.world().faults.push_back(Fault::Answer(
        400,
        json!({ "error": "rt-canary-1", "error_description": "rt-canary-1 is spent" }),
    ));
    match browser_sign_in(&issuer, &config(&issuer)).await {
        Err(e @ SignInError::Exchange(TokenError::Rejected { .. })) => {
            assert!(!format!("{e} {e:?}").contains("canary"));
        }
        other => panic!("{other:?}"),
    }
}
