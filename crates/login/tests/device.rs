//! The device grant against the in-process issuer. The pace of the polls is
//! tested beside the code; here the shortest interval is used, one second.

#[path = "common/cli.rs"]
mod cli;
mod common;

use std::time::Duration;

use cli::{config, session};
use common::{client, Fault, Issuer, RESOURCE};
use serde_json::json;
use stridelabs_login::cli::{begin_device, DeviceError, Replaced, SignInError};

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
