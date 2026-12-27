//! Signing in through a browser: the loopback redirect and the paste, whole
//! and against each thing that must stop them.

#[path = "common/cli.rs"]
mod cli;
mod common;

use cli::{browser_sign_in, config, follows, signed_in};
use common::{client, Fault, Issuer, RESOURCE};
use serde_json::json;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stridelabs_login::cli::{
    begin_device, begin_device_or_stop, begin_pasted, begin_pasted_or_stop, sign_in,
    sign_in_or_stop, CallbackError, ClientConfig, DeviceError, ListenerOptions, NotRevoked, Pages,
    Replaced, SignInError, Way,
};
use stridelabs_login::{DiscoveryError, TokenError, TransportError};
use tokio::sync::Notify;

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

/// The answer to the code can have held a sign-in, and nobody holds that.
#[tokio::test]
async fn a_lost_answer_to_the_code_is_asked_for_again() {
    let away = || Fault::Answer(503, json!({}));
    let no = Fault::Answer(400, json!({ "error": "invalid_client" }));
    let busy = Fault::Answer(429, json!({}));
    let lost = Some(NotRevoked::Failed(
        "the answer that may have held it was lost".into(),
    ));
    let mut cases = tokio::task::JoinSet::new();
    for way in [Way::Browser, Way::Paste] {
        // What became of it, and how many sign-ins are left at the provider.
        for (faults, ends_in, living) in [
            (vec![Fault::Drop], None, 0),
            (vec![Fault::Truncate], None, 0),
            // Nothing tells, the second time either.
            (vec![Fault::Drop, away()], lost.clone(), 1),
            (vec![Fault::Drop, no.clone()], lost.clone(), 1),
            (vec![Fault::Drop, busy.clone()], lost.clone(), 1),
            // Two sign-ins can't come of one code.
            (vec![away(), Fault::Drop], lost.clone(), 1),
        ] {
            cases.spawn(async move {
                let case = format!("{way:?} {faults:?}");
                let issuer = Issuer::start().await;
                issuer.world().faults.extend(faults);
                let config = config(&issuer).with_ending(Replaced::Revoke);
                let why = refused(way, &issuer, &config).await;
                let is_it = matches!(why, SignInError::AnswerLost { .. });
                assert!(is_it, "{case}: {why:?}");
                assert_eq!(why.not_revoked().cloned(), ends_in, "{case}");
                let world = issuer.world();
                assert_eq!((world.count("/token"), world.living()), (2, living));
            });
        }
        // A code used twice ends something: not unless the app said so.
        for ending in [Some(Replaced::Leave), None] {
            let lost = lost.clone();
            cases.spawn(async move {
                let issuer = Issuer::start().await;
                issuer.world().faults.push_back(Fault::Drop);
                let mut config = config(&issuer);
                if let Some(ending) = ending {
                    config = config.with_ending(ending);
                }
                let why = refused(way, &issuer, &config).await;
                assert!(matches!(why, SignInError::AnswerLost { .. }));
                assert_eq!(why.not_revoked().cloned(), lost, "{ending:?}");
                let world = issuer.world();
                assert_eq!((world.count("/token"), world.living()), (1, 1));
            });
        }
    }
    assert_eq!(cases.len(), 16);
    while let Some(case) = cases.join_next().await {
        case.unwrap();
    }

    // A code can have run out by the second time. It is refused in the same
    // words then, and that ends nothing.
    for (minutes, ends_in) in [(9, None), (10, lost)] {
        let issuer = Issuer::start().await;
        let config = config(&issuer).with_ending(Replaced::Revoke);
        issuer.world().faults.push_back(Fault::Drop);
        let pending = begin_pasted(&client(), &config).await.unwrap();
        let back = issuer.browse(pending.authorize_url().expose()).await;
        let code = pending.read_address(back.as_str()).unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(minutes * 60)).await;
        tokio::time::resume();
        let why = pending.exchange(code).await.unwrap_err();
        assert!(matches!(why, SignInError::AnswerLost { .. }), "{why:?}");
        assert_eq!(why.not_revoked().cloned(), ends_in, "{minutes}");
    }

    // The first question was not acted on, and the second brings tokens. The
    // provider may still be at work on the first: they are not for the app.
    for (document, ends_in, living) in [
        (json!({}), None, 0),
        (
            json!({ "revocation_endpoint": null }),
            Some(NotRevoked::NoEndpoint),
            1,
        ),
    ] {
        let issuer = Issuer::start().await;
        issuer.world().document = document;
        issuer.world().faults.push_back(away());
        let config = config(&issuer).with_ending(Replaced::Revoke);
        let why = refused(Way::Paste, &issuer, &config).await;
        assert!(matches!(why, SignInError::AnswerLost { .. }), "{why:?}");
        assert_eq!(why.not_revoked().cloned(), ends_in);
        let world = issuer.world();
        assert_eq!((world.count("/token"), world.living()), (2, living));
    }

    // One that hangs has 8 seconds, by a clock that is paused once it has been
    // asked again.
    let issuer = Issuer::start().await;
    let hang = Fault::Hold(Duration::from_secs(3600));
    issuer.world().faults.extend([away(), hang]);
    let ending = config(&issuer).with_ending(Replaced::Revoke);
    let (why, waited) = tokio::join!(refused(Way::Paste, &issuer, &ending), async {
        let asked_again = async {
            while issuer.world().count("/token") < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let asked_again = tokio::time::timeout(Duration::from_secs(30), asked_again).await;
        asked_again.expect("nobody asked again");
        tokio::time::pause();
        tokio::time::Instant::now()
    });
    assert!(matches!(why, SignInError::AnswerLost { .. }), "{why:?}");
    assert!(why.not_revoked().is_some());
    let waited = waited.elapsed();
    assert!(waited < Duration::from_secs(8), "{waited:?}");
}

/// Ctrl-C while the browser is away ends nothing, as nothing has begun; once it
/// is back, what the exchange brings is ended.
#[tokio::test]
async fn a_browser_sign_in_can_be_stopped() {
    let options = ListenerOptions::new(Pages::new("Test App"));
    // Nobody signs in there.
    let issuer = Issuer::start().await;
    let revoking = config(&issuer).with_ending(Replaced::Revoke);
    let is_open = Arc::new(Notify::new());
    let opened = is_open.clone();
    let opener = move |_: &str| {
        opened.notify_one();
        Ok(())
    };
    let stop = is_open.notified();
    let stopped = sign_in_or_stop(&client(), &revoking, &opener, &options, stop).await;
    let why = stopped.unwrap_err();
    assert!(matches!(why, SignInError::Stopped { .. }), "{why:?}");
    assert_eq!(why.not_revoked(), None);
    assert_eq!(issuer.world().count("/token"), 0);

    for (ending, left, living) in [
        (Some(Replaced::Revoke), None, 0),
        (Some(Replaced::Leave), Some(NotRevoked::Left), 1),
        (None, Some(NotRevoked::Left), 1),
    ] {
        let issuer = Issuer::start().await;
        let mut config = config(&issuer);
        if let Some(ending) = ending {
            config = config.with_ending(ending);
        }
        // The answer can come only once the stop has.
        let (gate, stop) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        issuer.world().faults.push_back(Fault::Gate(gate.clone()));
        let (began, pressed) = (issuer.clone(), stop.clone());
        tokio::spawn(async move {
            while began.world().living() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            pressed.notify_one();
            gate.notify_one();
        });
        let (http, opener) = (client(), follows(&issuer));
        let stopped = sign_in_or_stop(&http, &config, &opener, &options, stop.notified()).await;
        let why = stopped.unwrap_err();
        assert!(matches!(why, SignInError::Stopped { .. }), "{why:?}");
        assert_eq!(why.not_revoked().cloned(), left, "{ending:?}");
        assert_eq!(issuer.world().living(), living, "{ending:?}");
    }

    // An exchange that brings none says why, whatever was pressed meanwhile.
    let issuer = Issuer::start().await;
    issuer.world().faults.push_back(Fault::Drop);
    let config = config(&issuer).with_ending(Replaced::Revoke);
    let stop = Arc::new(Notify::new());
    let (pressed, opener) = (stop.clone(), follows(&issuer));
    let begun = issuer.clone();
    tokio::spawn(async move {
        while begun.world().count("/token") == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        pressed.notify_one();
    });
    let stopped = sign_in_or_stop(&client(), &config, &opener, &options, stop.notified()).await;
    let why = stopped.unwrap_err();
    assert!(matches!(why, SignInError::AnswerLost { .. }), "{why:?}");
    assert_eq!((why.not_revoked(), issuer.world().living()), (None, 0));
}

/// Where nothing can have been begun, nothing more is asked, and there is
/// nothing to tell.
#[tokio::test]
async fn an_exchange_that_fails_says_so_and_happens_once() {
    let elsewhere = Issuer::start().await;
    let away = format!("{}/token", elsewhere.url);
    for fault in [
        Fault::Answer(400, json!({ "error": "invalid_client" })),
        Fault::Answer(400, json!({ "error": "invalid_grant" })),
        Fault::Answer(429, json!({})),
        Fault::Redirect(away),
    ] {
        let issuer = Issuer::start().await;
        issuer.world().faults.push_back(fault.clone());
        let config = config(&issuer).with_ending(Replaced::Revoke);
        match browser_sign_in(&issuer, &config).await {
            Err(why @ SignInError::Exchange(_)) => assert_eq!(why.not_revoked(), None),
            other => panic!("{fault:?}: {other:?}"),
        }
        assert_eq!(issuer.world().count("/token"), 1);
        // The code did not follow the redirect.
        assert_eq!(elsewhere.world().count("/token"), 0);
    }
    // Nor where nobody was there to ask.
    let issuer = Issuer::start().await;
    let ending = config(&issuer).with_ending(Replaced::Revoke);
    // From then on by a proxy that isn't there, and on no connection from before.
    let away = Arc::new(AtomicBool::new(false));
    let is_away = away.clone();
    let proxy = move |_: &url::Url| is_away.load(SeqCst).then_some("http://127.0.0.1:1");
    let http = reqwest::Client::builder().proxy(reqwest::Proxy::custom(proxy));
    let http = http.pool_max_idle_per_host(0).build().unwrap();
    let pending = begin_pasted(&http, &ending).await.unwrap();
    let back = issuer.browse(pending.authorize_url().expose()).await;
    let code = pending.read_address(back.as_str()).unwrap();
    away.store(true, SeqCst);
    let why = pending.exchange(code).await.unwrap_err();
    assert!(matches!(why, SignInError::Exchange(_)), "{why:?}");
    assert_eq!(issuer.world().count("/token"), 0);
    assert_eq!(why.not_revoked(), None);

    let issuer = Issuer::start().await;
    issuer.world().tokens = json!({ "refresh_token": null });
    let none = browser_sign_in(&issuer, &config(&issuer)).await;
    assert!(matches!(none, Err(SignInError::NoRefreshToken)));
    issuer.world().tokens = json!({ "id_token": null });
    let none = browser_sign_in(&issuer, &config(&issuer)).await;
    assert!(matches!(none, Err(SignInError::IdToken { .. })));
}

/// Ctrl-C while the provider is first asked, and has yet to answer.
#[tokio::test]
async fn a_slow_provider_does_not_hold_a_stop_up() {
    /// Whether that ended in `Stopped`.
    async fn stops(way: Way, issuer: &Issuer, stop: impl Future<Output = ()>) -> bool {
        let (http, config) = (client(), config(issuer));
        let options = ListenerOptions::new(Pages::new("Test App"));
        let browser = |_: &str| panic!("a browser was opened");
        let why = match way {
            Way::Browser => sign_in_or_stop(&http, &config, &browser, &options, stop)
                .await
                .unwrap_err(),
            Way::Paste => begin_pasted_or_stop(&http, &config, stop)
                .await
                .unwrap_err(),
            Way::Code => {
                let why = begin_device_or_stop(&http, &config, stop)
                    .await
                    .unwrap_err();
                assert_eq!(why.not_revoked(), None);
                return matches!(why, DeviceError::Stopped { .. });
            }
        };
        assert_eq!(why.not_revoked(), None);
        matches!(why, SignInError::Stopped { .. })
    }
    for (way, late) in [
        (Way::Browser, "/discovery"),
        (Way::Paste, "/discovery"),
        (Way::Code, "/discovery"),
        (Way::Code, "/device"),
    ] {
        let issuer = Issuer::start().await;
        issuer.world().late = Some(late);
        let start = Instant::now();
        let asked = async {
            while issuer.world().count(late) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        assert!(stops(way, &issuer, asked).await, "{way:?} {late}");
        // Not only when the question has run out of time, which is 10 seconds.
        let took = start.elapsed();
        assert!(took < Duration::from_secs(5), "{way:?} {late}: {took:?}");
    }

    // And without one they are what they are called after.
    let (issuer, http) = (Issuer::start().await, client());
    let (config, never) = (config(&issuer), std::future::pending);
    let begun = begin_pasted_or_stop(&http, &config, never()).await;
    begun.unwrap();
    let begun = begin_device_or_stop(&http, &config, never()).await;
    begun.unwrap();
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
