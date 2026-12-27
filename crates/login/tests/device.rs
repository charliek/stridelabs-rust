//! The device grant against the in-process issuer. The pace of the polls is
//! tested beside the code; here the shortest interval is used, one second.

#[path = "common/cli.rs"]
mod cli;
mod common;

use std::future::Future;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use cli::{config, session};
use common::{client, Fault, Issuer, RESOURCE};
use serde_json::json;
use stridelabs_login::cli::{
    begin_device, ClientConfig, DeviceError, Helps, NotRevoked, Replaced, SignInError,
};
use tokio::sync::Notify;

#[tokio::test]
async fn a_code_typed_elsewhere_signs_in() {
    let issuer = Issuer::start().await;
    issuer.world().pending_polls = 1;
    // A lost answer to a poll is asked for again, more slowly.
    let nothing = Fault::Answer(503, json!({}));
    issuer.world().faults.push_back(nothing);
    // `max_age` is no part of this grant, and nor is `auth_time`.
    issuer.world().claims = json!({ "auth_time": null });
    let config = config(&issuer).with_max_age(Duration::from_secs(300));
    let pending = begin_device(&client(), &config).await.unwrap();
    assert_eq!(pending.user_code(), "WDJB-MJHT");
    assert_eq!(
        pending.verification_uri(),
        format!("{}/device-page", issuer.url)
    );
    assert!((590..=600).contains(&pending.expires_in().as_secs()));
    let printed = format!("{pending:?}");
    assert!(!printed.contains("canary") && !printed.contains("WDJB"));

    let began = std::time::Instant::now();
    let signed_in = pending.wait().await.unwrap();
    // One second, then two, since the 503 doubled it, and one again.
    assert!(began.elapsed() >= Duration::from_secs(4));
    assert_eq!(signed_in.account.subject, "u-ada");
    {
        let world = issuer.world();
        let asked = &world.last("/device").1;
        assert_eq!(asked["resource"], RESOURCE);
        assert!(!asked.contains_key("max_age"));
        assert_eq!(world.count("/token"), 3);
        assert!(!world.overlapped);
    }

    // The same thing as any other sign-in from here on.
    let dir = tempfile::tempdir().unwrap();
    let session = session(dir.path());
    session.adopt(signed_in, Replaced::Revoke).await.unwrap();
    session.access_token().await.unwrap();
}

#[tokio::test]
async fn how_it_ends_without_a_sign_in() {
    type Is = fn(&DeviceError) -> bool;
    let cases: [(&str, Is); 6] = [
        ("access_denied", |e| matches!(e, DeviceError::Denied { .. })),
        ("expired_token", |e| matches!(e, DeviceError::Expired)),
        ("invalid_grant", |e| matches!(e, DeviceError::Refused(_))),
        ("invalid_target", |e| matches!(e, DeviceError::Refused(_))),
        // Said late, and the other ways may still do.
        ("unauthorized_client", |e| {
            matches!(e, DeviceError::ClientNotAllowed)
        }),
        ("invalid_scope", |e| {
            matches!(e, DeviceError::ClientNotAllowed)
        }),
    ];
    for (error, is_it) in cases {
        let issuer = Issuer::start().await;
        let answer = Fault::Answer(400, json!({ "error": error }));
        issuer.world().faults.push_back(answer);
        let pending = begin_device(&client(), &config(&issuer)).await.unwrap();
        let ended = pending.wait().await.unwrap_err();
        assert!(is_it(&ended), "{error}: {ended:?}");
        assert_eq!(issuer.world().count("/token"), 1);
    }
    // The code's own end, by this machine's timer.
    let issuer = Issuer::start().await;
    issuer.world().device = json!({ "expires_in": 1, "interval": 5 });
    let pending = begin_device(&client(), &config(&issuer)).await.unwrap();
    assert!(matches!(pending.wait().await, Err(DeviceError::Expired)));
    assert_eq!(issuer.world().count("/token"), 0);
}

/// Asked at two seconds, it would have no time for another before the end at
/// four: so it asks at three, and an approval until then counts.
#[tokio::test]
async fn the_last_time_it_asks_is_just_before_the_end() {
    let issuer = Issuer::start().await;
    issuer.world().device = json!({ "expires_in": 4, "interval": 2 });
    let began = std::time::Instant::now();
    let pending = begin_device(&client(), &config(&issuer)).await.unwrap();
    let _ = pending.wait().await.unwrap();
    assert!(began.elapsed() >= Duration::from_secs(3));
    assert_eq!(issuer.world().count("/token"), 1);
}

/// The provider signed them in, and a caller that had hung up would not know.
#[tokio::test]
async fn an_answer_that_takes_past_the_end_is_waited_for() {
    let issuer = Issuer::start().await;
    issuer.world().device = json!({ "expires_in": 4, "interval": 1 });
    let slow = Fault::Hold(Duration::from_millis(3_500));
    issuer.world().faults.push_back(slow);
    let pending = begin_device(&client(), &config(&issuer)).await.unwrap();
    let _ = pending.wait().await.unwrap();
}

fn revoking(issuer: &Issuer) -> ClientConfig {
    config(issuer).with_ending(Replaced::Revoke)
}

/// When the provider has been asked for the tokens this often, and its answer
/// has most likely come, or been lost. It is as good if it hasn't, and on a
/// machine that stands still this is ready before anything more is asked.
async fn asked(issuer: &Issuer, times: usize) {
    let over = || {
        let world = issuer.world();
        let since = world.asked_at.map(|at| at.elapsed());
        world.count("/token") >= times && since > Some(Duration::from_millis(100))
    };
    while !over() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn lost() -> Option<NotRevoked> {
    let why = "the answer that may have held it was lost";
    Some(NotRevoked::Failed(why.into()))
}

/// Sign in with a code, and stop when `stop` is ready. Why a sign-in lives on.
async fn stopped(config: &ClientConfig, stop: impl Future<Output = ()>) -> Option<NotRevoked> {
    let pending = begin_device(&client(), config).await.unwrap();
    match pending.wait_or_stop(stop).await {
        Err(err @ DeviceError::Stopped { .. }) => err.not_revoked().cloned(),
        other => panic!("{other:?}"),
    }
}

/// The provider signed them in, its answer never came, and they press Ctrl-C.
#[tokio::test]
async fn a_stop_after_a_lost_answer_ends_what_it_held() {
    for fault in [Fault::Drop, Fault::Truncate] {
        let issuer = Issuer::start().await;
        issuer.world().faults.push_back(fault);
        let left = stopped(&revoking(&issuer), asked(&issuer, 1)).await;
        assert_eq!(left, None);
        let world = issuer.world();
        assert_eq!((world.count("/token"), world.living()), (2, 0));
        assert!(!world.overlapped);
    }
}

/// What was lost was a proxy's answer, and so the last question brings the
/// tokens.
#[tokio::test]
async fn what_the_last_question_brings_is_ended() {
    let issuer = Issuer::start().await;
    let away = || Fault::Answer(503, json!({}));
    issuer.world().faults.push_back(away());
    let left = stopped(&revoking(&issuer), asked(&issuer, 1)).await;
    assert_eq!(left, None);
    {
        let world = issuer.world();
        assert_eq!((world.count("/token"), world.count("/revoke")), (2, 1));
        assert_eq!(world.living(), 0);
    }

    // Where that can't be ended it isn't begun, and nor is it without a word.
    for config in [
        config(&issuer).with_ending(Replaced::Leave),
        config(&issuer),
    ] {
        let issuer_was_asked = issuer.world().count("/token");
        issuer.world().faults.push_back(away());
        let left = stopped(&config, asked(&issuer, issuer_was_asked + 1)).await;
        assert_eq!(left, lost());
        let world = issuer.world();
        assert_eq!(world.count("/token"), issuer_was_asked + 1);
        assert_eq!(world.living(), 0);
    }
}

/// Else it could begin the sign-in that it is to prevent.
#[tokio::test]
async fn a_stop_asks_nothing_when_no_answer_is_missing() {
    let issuer = Issuer::start().await;
    let left = stopped(&revoking(&issuer), async {}).await;
    assert_eq!((left, issuer.world().count("/token")), (None, 0));
    // A lost one is no matter once the provider says that it still waits.
    let nothing = Fault::Answer(503, json!({}));
    issuer.world().faults.push_back(nothing);
    issuer.world().pending_polls = 1;
    let left = stopped(&revoking(&issuer), asked(&issuer, 2)).await;
    assert_eq!((left, issuer.world().count("/token")), (None, 2));
    assert_eq!(issuer.world().living(), 0);
}

#[tokio::test]
async fn a_question_on_its_way_is_heard_out() {
    for (ending, left, living) in [
        (Replaced::Revoke, None, 0),
        (Replaced::Leave, Some(NotRevoked::Left), 1),
    ] {
        let issuer = Issuer::start().await;
        let gate = Arc::new(Notify::new());
        issuer.world().faults.push_back(Fault::Gate(gate.clone()));
        let config = config(&issuer).with_ending(ending);
        // The answer can come only once the stop has.
        let stop = async {
            asked(&issuer, 1).await;
            gate.notify_one();
        };
        assert_eq!(stopped(&config, stop).await, left);
        let world = issuer.world();
        assert_eq!((world.count("/token"), world.living()), (1, living));
    }
}

/// The tokens are there, and whose they are is still being asked.
#[tokio::test]
async fn a_stop_as_the_sign_in_comes_ends_it() {
    let issuer = Issuer::start().await;
    issuer.world().claims = json!({ "email": null, "name": null });
    // Not woken by anything: so it is looked at when the wait goes on by
    // itself, and that is next when the sign-in is there.
    let stop = std::future::poll_fn(|_| match issuer.world().count("/userinfo") {
        0 => Poll::Pending,
        _ => Poll::Ready(()),
    });
    assert_eq!(stopped(&revoking(&issuer), stop).await, None);
    assert_eq!(issuer.world().living(), 0);
}

#[tokio::test]
async fn a_stop_says_when_nothing_could_be_learned() {
    // The last question is lost as well.
    let issuer = Issuer::start().await;
    let nothing = || Fault::Answer(503, json!({}));
    issuer.world().faults.extend([Fault::Drop, nothing()]);
    let left = stopped(&revoking(&issuer), asked(&issuer, 1)).await;
    assert_eq!((left, issuer.world().living()), (lost(), 1));

    // Or it brings nothing that tells: slauth says `slow_down` too while it is
    // still at work on the question before.
    let issuer = Issuer::start().await;
    let slow_down = Fault::Answer(400, json!({ "error": "slow_down" }));
    issuer.world().faults.extend([Fault::Drop, slow_down]);
    let left = stopped(&revoking(&issuer), asked(&issuer, 1)).await;
    assert_eq!((left, issuer.world().living()), (lost(), 1));

    // The provider is down: it has 8 seconds, by a clock that is paused once
    // the question is on its way.
    let issuer = Issuer::start().await;
    let hold = Fault::Hold(Duration::from_secs(60));
    issuer.world().faults.push_back(hold);
    let began = std::time::Instant::now();
    let config = revoking(&issuer);
    let pending = begin_device(&client(), &config).await.unwrap();
    let asked = tokio::sync::Mutex::new(None);
    let stop = async {
        issuer.pause_at("/token").await;
        *asked.lock().await = Some(tokio::time::Instant::now());
    };
    let ended = pending.wait_or_stop(stop).await.unwrap_err();
    assert_eq!(ended.not_revoked().cloned(), lost());
    let waited = asked.into_inner().unwrap().elapsed();
    assert!(waited < Duration::from_secs(9), "{waited:?}");
    assert!(began.elapsed() < Duration::from_secs(20));
}

/// The code is good only once, so the person begins again.
#[tokio::test]
async fn a_lost_answer_says_so_in_the_end() {
    // Asked again, the provider ends what it had begun.
    let issuer = Issuer::start().await;
    issuer.world().faults.push_back(Fault::Drop);
    let pending = begin_device(&client(), &config(&issuer)).await.unwrap();
    let ended = pending.wait().await.unwrap_err();
    assert!(matches!(ended, DeviceError::AnswerLost { .. }), "{ended:?}");
    assert_eq!(
        (ended.not_revoked(), ended.helps()),
        (None, Helps::SigningIn)
    );
    assert_eq!(issuer.world().living(), 0);

    // Whatever else it says then is not what matters.
    let issuer = Issuer::start().await;
    let refused = Fault::Answer(400, json!({ "error": "unauthorized_client" }));
    issuer.world().faults.extend([Fault::Drop, refused]);
    let pending = begin_device(&client(), &config(&issuer)).await.unwrap();
    let ended = pending.wait().await.unwrap_err();
    assert!(matches!(ended, DeviceError::AnswerLost { .. }), "{ended:?}");
    assert_eq!(ended.not_revoked().cloned(), lost());

    // The code ends before the provider says anything more.
    let issuer = Issuer::start().await;
    let pending = begin_device(&client(), &config(&issuer)).await.unwrap();
    let (ended, ()) = tokio::join!(pending.wait(), issuer.lose_every_answer());
    let ended = ended.unwrap_err();
    assert!(matches!(ended, DeviceError::AnswerLost { .. }), "{ended:?}");
    assert_eq!(ended.not_revoked().cloned(), lost());
}

#[tokio::test]
async fn where_it_is_not_to_be_had() {
    let issuer = Issuer::start().await;
    issuer.world().document = json!({ "device_authorization_endpoint": null });
    let none = begin_device(&client(), &config(&issuer)).await;
    assert!(matches!(none, Err(DeviceError::NotOffered)));
    issuer.world().document = json!({ "device_authorization_endpoint": "https://evil.example/d" });
    let lie = begin_device(&client(), &config(&issuer)).await;
    assert!(matches!(
        lie,
        Err(DeviceError::SignIn(SignInError::Discovery(_)))
    ));
    issuer.world().document = json!({});
    issuer.world().device = json!({ "error": "unauthorized_client" });
    let not_this_one = begin_device(&client(), &config(&issuer)).await;
    assert!(matches!(not_this_one, Err(DeviceError::ClientNotAllowed)));
    // Not for all it asks: a browser may still be allowed that.
    issuer.world().device = json!({ "error": "invalid_scope" });
    let not_as_much = begin_device(&client(), &config(&issuer)).await;
    assert!(matches!(not_as_much, Err(DeviceError::ClientNotAllowed)));
    issuer.world().device = json!({ "error": "invalid_target" });
    let refused = begin_device(&client(), &config(&issuer)).await.unwrap_err();
    assert!(matches!(refused, DeviceError::Refused(_)));
    assert!(!format!("{refused} {refused:?}").contains("canary"));
}

#[tokio::test]
async fn a_prompt_that_could_fool_somebody_is_not_shown() {
    let issuer = Issuer::start().await;
    for device in [
        json!({ "user_code": "A\u{1b}[2J" }),
        json!({ "verification_uri": "http://evil.example/device" }),
        json!({ "verification_uri": "https://auth.example@evil.example/" }),
    ] {
        issuer.world().device = device.clone();
        let refused = begin_device(&client(), &config(&issuer)).await;
        assert!(matches!(refused, Err(DeviceError::Prompt(_))), "{device}");
    }
}
