//! A stored login: when it is refreshed, what a failure leaves behind, and
//! how it is replaced and ended.

#[path = "common/cli.rs"]
mod cli;
mod common;

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use cli::{file, on_disk, session, signed_in, stored};
use common::{Fault, Issuer, CLIENT, RESOURCE};
use serde_json::json;
use stridelabs_login::cli::{
    ClientConfig, Clock, Credential, NotKept, NotRevoked, Replaced, SessionError, StoreError,
};
use stridelabs_login::Secret;

/// More than the refresh waits for: it is due, and the token still works.
const DUE: u64 = 30;
const OVER: u64 = 0;

#[derive(Debug)]
struct Moved(Mutex<SystemTime>);

impl Clock for Moved {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

fn read_only(dir: &Path, yes: bool) {
    let mode = if yes { 0o500 } else { 0o700 };
    fs::set_permissions(dir, Permissions::from_mode(mode)).unwrap();
    // Root is let in all the same, and then the test would show nothing.
    assert_eq!(fs::write(dir.join("probe"), "").is_err(), yes);
    let _ = fs::remove_file(dir.join("probe"));
}

#[tokio::test]
async fn a_fresh_token_is_only_read() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let token = on_disk(dir.path(), "access_token");
    fs::remove_file(file(dir.path()).path().with_extension("lock")).unwrap();
    let asked = issuer.world().requests.len();
    read_only(dir.path(), true);
    assert_eq!(session.access_token().await.unwrap().expose(), token);
    let login = session.login().unwrap().unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "no lock file");
    read_only(dir.path(), false);
    assert_eq!(issuer.world().requests.len(), asked, "nothing was asked");

    assert_eq!(login.account.subject, "u-ada");
    assert_eq!(login.config.issuer(), issuer.url);
    assert_eq!(login.config.client_id(), CLIENT);
    assert_eq!(login.config.resource(), Some(RESOURCE));
    let left = login
        .access_token_expires_at
        .duration_since(SystemTime::now());
    assert!((800..=900).contains(&left.unwrap().as_secs()));
    assert!(!format!("{login:?} {session:?}").contains("canary"));
}

#[tokio::test]
async fn nobody_signed_in_leaves_no_trace() {
    let dir = tempfile::tempdir().unwrap();
    let session = session(&dir.path().join("logins"));
    let none = session.access_token().await;
    assert!(matches!(none, Err(SessionError::NotSignedIn)));
    assert!(session.sign_out().await.unwrap().is_none());
    assert!(session.login().unwrap().is_none());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_due_token_is_replaced_and_the_new_login_kept() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), DUE).await;
    let before = on_disk(dir.path(), "refresh_token");
    let token = session.access_token().await.unwrap();
    assert_eq!(token.expose(), on_disk(dir.path(), "access_token"));
    let after = on_disk(dir.path(), "refresh_token");
    assert_ne!(before, after);
    assert!(issuer.world().is_alive(&after));
    assert_eq!(session.access_token().await.unwrap(), token);
    assert_eq!(issuer.world().grants("refresh_token"), 1);
    let form = issuer.world().last("/token").1.clone();
    assert_eq!(form["client_id"], CLIENT);
}

#[tokio::test]
async fn a_provider_that_does_not_rotate_keeps_its_refresh_token() {
    let issuer = Issuer::start().await;
    issuer.world().no_rotation = true;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), OVER).await;
    let before = on_disk(dir.path(), "refresh_token");
    session.access_token().await.unwrap();
    assert_eq!(on_disk(dir.path(), "refresh_token"), before);
}

/// The token must not be spent for a login that can't be stored.
#[tokio::test]
async fn nothing_is_spent_when_the_new_login_could_not_be_stored() {
    let issuer = Issuer::start().await;
    for left in [DUE, OVER] {
        let dir = tempfile::tempdir().unwrap();
        let session = stored(&issuer, dir.path(), left).await;
        let present = on_disk(dir.path(), "access_token");
        let refresh_token = on_disk(dir.path(), "refresh_token");
        let spent = issuer.world().grants("refresh_token");
        read_only(dir.path(), true);
        let answer = session.access_token().await;
        read_only(dir.path(), false);
        match (left, answer) {
            (DUE, Ok(token)) => assert_eq!(token.expose(), present, "good for a moment"),
            (OVER, Err(SessionError::Store(StoreError::Io { .. }))) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(issuer.world().grants("refresh_token"), spent);
        assert!(issuer.world().is_alive(&refresh_token));
        session.access_token().await.unwrap();
    }
}

#[tokio::test]
async fn a_lost_answer_is_asked_for_once_more() {
    for fault in [Fault::Truncate, Fault::Answer(503, json!({}))] {
        let issuer = Issuer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let session = stored(&issuer, dir.path(), OVER).await;
        issuer.world().faults.push_back(fault);
        session.access_token().await.unwrap();
        assert_eq!(issuer.world().grants("refresh_token"), 2);
        let kept = on_disk(dir.path(), "refresh_token");
        assert!(issuer.world().is_alive(&kept));
    }
}

#[tokio::test]
async fn an_outage_keeps_the_login() {
    let issuer = Issuer::start().await;
    for left in [DUE, OVER] {
        let dir = tempfile::tempdir().unwrap();
        let session = stored(&issuer, dir.path(), left).await;
        let present = on_disk(dir.path(), "access_token");
        let before = issuer.world().grants("refresh_token");
        for _ in 0..2 {
            let fault = Fault::Answer(503, json!({ "error": "invalid_grant" }));
            issuer.world().faults.push_back(fault);
        }
        match (left, session.access_token().await) {
            (DUE, Ok(token)) => assert_eq!(token.expose(), present),
            (OVER, Err(SessionError::Unavailable(_))) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(issuer.world().grants("refresh_token"), before + 2);
        session.access_token().await.unwrap();
    }
}

/// While it restarts, a proxy answers in its place, with whatever it has.
#[tokio::test]
async fn a_proxys_answer_is_an_outage() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), OVER).await;
    let before = issuer.world().grants("refresh_token");
    for document in [
        json!({ "status": 404 }),
        json!({ "status": 403 }),
        json!({ "status": 200 }),
        json!({ "issuer": null }),
    ] {
        issuer.world().document = document.clone();
        let away = session.access_token().await;
        assert!(
            matches!(away, Err(SessionError::Unavailable(_))),
            "{document}: {away:?}"
        );
    }
    issuer.world().document = json!({});
    assert_eq!(issuer.world().grants("refresh_token"), before);
    for _ in 0..2 {
        let page = Fault::Answer(404, json!("a page"));
        issuer.world().faults.push_back(page);
    }
    let away = session.access_token().await;
    assert!(
        matches!(away, Err(SessionError::Unavailable(_))),
        "{away:?}"
    );
    assert_eq!(issuer.world().grants("refresh_token"), before + 2);
    session.access_token().await.unwrap();
}

/// Another process holds the lock for longer than anybody waits for it. The
/// clock of the wait is wound forward; the token's own stands still.
#[tokio::test]
async fn a_token_that_still_works_is_used_when_the_lock_is_not_to_be_had() {
    let issuer = Issuer::start().await;
    for left in [DUE, OVER] {
        let dir = tempfile::tempdir().unwrap();
        let session = stored(&issuer, dir.path(), left).await;
        // Stopped only now: before the sign-in, a token that has ended could
        // have a second left by this clock.
        let clock = Arc::new(Moved(Mutex::new(SystemTime::now())));
        let session = session.with_clock(clock);
        let present = on_disk(dir.path(), "access_token");
        let before = issuer.world().grants("refresh_token");
        let other = fs::File::open(file(dir.path()).path().with_extension("lock")).unwrap();
        other.lock().unwrap();
        tokio::time::pause();
        let answer = session.access_token().await;
        tokio::time::resume();
        match (left, answer) {
            (DUE, Ok(token)) => assert_eq!(token.expose(), present),
            (OVER, Err(SessionError::Store(StoreError::Locked(_)))) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(issuer.world().grants("refresh_token"), before);
        other.unlock().unwrap();
        session.access_token().await.unwrap();
    }
}

#[tokio::test]
async fn only_invalid_grant_ends_the_login() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), OVER).await;
    for error in [
        "invalid_client",
        "unauthorized_client",
        "invalid_\ngrant",
        "invalid_scope",
    ] {
        let fault = Fault::Answer(400, json!({ "error": error }));
        issuer.world().faults.push_back(fault);
        let Err(SessionError::Refused { why, oauth_error }) = session.access_token().await else {
            panic!("{error}");
        };
        // The app chooses its words by the code, not by searching the text.
        let known = if error.contains('\n') {
            "an unknown error"
        } else {
            error
        };
        assert_eq!(oauth_error.as_deref(), Some(known), "{why}");
        assert!(file(dir.path()).path().exists(), "{error}");
    }
    let before = issuer.world().grants("refresh_token");
    let fault = Fault::Answer(400, json!({ "error": "invalid_grant" }));
    issuer.world().faults.push_back(fault);
    let ended = session.access_token().await;
    assert!(matches!(ended, Err(SessionError::Ended)), "{ended:?}");
    assert_eq!(issuer.world().grants("refresh_token"), before + 1);
    assert!(!file(dir.path()).path().exists());
    let after = session.access_token().await;
    assert!(matches!(after, Err(SessionError::NotSignedIn)));
}

#[tokio::test]
async fn a_provider_that_turned_wrong_gets_no_token() {
    let other = Issuer::start().await;
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), OVER).await;
    let elsewhere = format!("{}/token", other.url);
    for document in [
        json!({ "issuer": other.url }),
        json!({ "token_endpoint": elsewhere }),
        json!({ "redirect": format!("{}/discovery", other.url) }),
    ] {
        issuer.world().document = document;
        let refused = session.access_token().await;
        assert!(
            matches!(refused, Err(SessionError::Refused { .. })),
            "{refused:?}"
        );
    }
    issuer.world().document = json!({});
    issuer.world().faults.push_back(Fault::Redirect(elsewhere));
    let refused = session.access_token().await;
    assert!(
        matches!(refused, Err(SessionError::Refused { .. })),
        "{refused:?}"
    );
    assert_eq!(other.world().count("/token"), 0);
    session.access_token().await.unwrap();
}

#[tokio::test]
async fn a_refused_token_is_never_handed_back() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let refused = session.access_token().await.unwrap();
    let next = session.access_token_after_refusal(&refused).await.unwrap();
    assert_ne!(next, refused);
    // Another command that held the old one finds the new one there.
    let again = session.access_token_after_refusal(&refused).await.unwrap();
    assert_eq!(again, next);
    assert_eq!(issuer.world().grants("refresh_token"), 1);

    for _ in 0..2 {
        let fault = Fault::Answer(503, json!({}));
        issuer.world().faults.push_back(fault);
    }
    let away = session.access_token_after_refusal(&next).await;
    assert!(matches!(away, Err(SessionError::Unavailable(_))));

    // A provider that gives the same one again, or one that is over.
    for tokens in [
        json!({ "access_token": next.expose() }),
        json!({ "expires_in": 0 }),
    ] {
        issuer.world().tokens = tokens;
        let same = session.access_token_after_refusal(&next).await;
        assert!(
            matches!(same, Err(SessionError::Refused { .. })),
            "{same:?}"
        );
        let kept = on_disk(dir.path(), "refresh_token");
        assert!(issuer.world().is_alive(&kept), "the login is kept");
    }
}

#[tokio::test]
async fn a_clock_that_was_put_back_does_not_keep_a_token_for_ever() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let clock = Arc::new(Moved(Mutex::new(SystemTime::now())));
    let session = session.with_clock(clock.clone());
    session.access_token().await.unwrap();
    assert_eq!(issuer.world().grants("refresh_token"), 0);
    let two_days = Duration::from_secs(48 * 60 * 60);
    *clock.0.lock().unwrap() -= two_days;
    for _ in 0..2 {
        let fault = Fault::Answer(400, json!({ "error": "invalid_scope" }));
        issuer.world().faults.push_back(fault);
        assert!(session.access_token().await.is_err(), "not good till then");
    }
    session.access_token().await.unwrap();
    assert_eq!(issuer.world().grants("refresh_token"), 3);
    *clock.0.lock().unwrap() += two_days;
    session.access_token().await.unwrap();
    assert_eq!(issuer.world().grants("refresh_token"), 4);
}

#[tokio::test]
async fn a_dropped_caller_does_not_lose_the_login() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), OVER).await;
    let before = on_disk(dir.path(), "refresh_token");
    let held = Fault::Hold(Duration::from_millis(300));
    issuer.world().faults.push_back(held);
    let caller = tokio::spawn(async move { session.access_token().await });
    while issuer.world().is_alive(&before) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled(), "it gave up");
    assert_eq!(on_disk(dir.path(), "refresh_token"), before, "too late");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while on_disk(dir.path(), "refresh_token") == before {
        assert!(tokio::time::Instant::now() < deadline, "it was lost");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(issuer
        .world()
        .is_alive(&on_disk(dir.path(), "refresh_token")));
}

#[tokio::test]
async fn a_new_sign_in_replaces_the_old_one() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let first = on_disk(dir.path(), "refresh_token");
    let next = signed_in(&issuer).await;
    session.adopt(next, Replaced::Revoke).await.unwrap();
    let second = on_disk(dir.path(), "refresh_token");
    assert!(!issuer.world().is_alive(&first));
    assert!(issuer.world().is_alive(&second));

    // One that nobody wanted to keep.
    let unwanted = signed_in(&issuer).await;
    session.discard(unwanted).await.unwrap();
    assert_eq!(issuer.world().last("/revoke").1["client_id"], CLIENT);
    assert!(issuer.world().is_alive(&second));
    assert_eq!(on_disk(dir.path(), "refresh_token"), second);

    // A file that can't be read doesn't stand in the way.
    fs::write(file(dir.path()).path(), "{").unwrap();
    assert!(session.access_token().await.is_err());
    let next = signed_in(&issuer).await;
    session.adopt(next, Replaced::Revoke).await.unwrap();
    session.access_token().await.unwrap();
}

/// Keycloak's way: every refresh token of the browser's session ends together.
#[tokio::test]
async fn where_revoking_ends_everything_the_old_one_is_left() {
    let issuer = Issuer::start().await;
    issuer.world().revokes_all = true;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let next = signed_in(&issuer).await;
    session.adopt(next, Replaced::Leave).await.unwrap();
    assert_eq!(issuer.world().count("/revoke"), 0);
    assert!(issuer
        .world()
        .is_alive(&on_disk(dir.path(), "refresh_token")));
}

#[tokio::test]
async fn a_sign_in_that_cannot_be_stored_is_revoked_and_the_old_one_kept() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let kept = on_disk(dir.path(), "refresh_token");
    let next = signed_in(&issuer).await;
    read_only(dir.path(), true);
    let failed = session.adopt(next, Replaced::Revoke).await;
    read_only(dir.path(), false);
    assert!(matches!(failed, Err(SessionError::Store(_))));
    let revoked = issuer.world().last("/revoke").1["token"].clone();
    assert_ne!(revoked, kept);
    assert!(!issuer.world().is_alive(&revoked));
    assert!(issuer.world().is_alive(&kept));
    assert_eq!(on_disk(dir.path(), "refresh_token"), kept);
}

/// What `adopt` only logs: who was signed in before, and whether that is over.
#[tokio::test]
async fn an_app_learns_what_became_of_the_one_before() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = session(dir.path());
    let revoke = |_: &ClientConfig| Replaced::Revoke;
    let first = signed_in(&issuer).await;
    let done = session.adopt_with(first, revoke).await.unwrap();
    assert!(done.replaced.is_none() && done.not_revoked.is_none());

    let old = on_disk(dir.path(), "refresh_token");
    issuer.world().subject = "bob".into();
    let next = signed_in(&issuer).await;
    let done = session.adopt_with(next, revoke).await.unwrap();
    assert_eq!(done.replaced.unwrap().account.subject, "u-ada");
    assert_eq!(done.not_revoked, None);
    assert!(!issuer.world().is_alive(&old));

    let next = signed_in(&issuer).await;
    issuer.world().document = json!({ "revocation_endpoint": null });
    let done = session.adopt_with(next, revoke).await.unwrap();
    assert_eq!(done.replaced.unwrap().account.subject, "u-bob");
    assert_eq!(done.not_revoked, Some(NotRevoked::NoEndpoint));
    issuer.world().document = json!({});

    let old = on_disk(dir.path(), "refresh_token");
    let next = signed_in(&issuer).await;
    let done = session.adopt_with(next, |_| Replaced::Leave).await.unwrap();
    assert_eq!(done.not_revoked, Some(NotRevoked::Left));
    assert!(issuer.world().is_alive(&old));

    fs::write(file(dir.path()).path(), "{").unwrap();
    let next = signed_in(&issuer).await;
    let done = session.adopt_with(next, revoke).await.unwrap();
    assert!(done.replaced.is_none());
    assert!(matches!(done.not_revoked, Some(NotRevoked::Unreadable(_))));
}

/// Another process stores its own while this one is signing in: the app is
/// asked about the login that is really replaced.
#[tokio::test]
async fn the_app_decides_by_the_login_that_is_replaced() {
    let (one, other) = (Issuer::start().await, Issuer::start().await);
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&one, dir.path(), 900).await;
    let new = signed_in(&one).await;
    let seen = session.login().unwrap().unwrap();
    assert_eq!(seen.config.issuer(), one.url);
    let theirs = signed_in(&other).await;
    session.adopt(theirs, Replaced::Leave).await.unwrap();
    let theirs = on_disk(dir.path(), "refresh_token");

    // Only at `one` does ending a sign-in end nothing else.
    let ending = |made: &ClientConfig| match made.issuer() == one.url {
        true => Replaced::Revoke,
        false => Replaced::Leave,
    };
    let done = session.adopt_with(new, ending).await.unwrap();
    assert_eq!(done.not_revoked, Some(NotRevoked::Left));
    assert_eq!(done.replaced.unwrap().config.issuer(), other.url);
    assert!(other.world().is_alive(&theirs));
    assert_eq!(other.world().count("/revoke"), 0);

    // One that can't be stored is given up as its own provider allows, not as
    // that of the login that stays.
    let theirs = signed_in(&other).await;
    session.adopt(theirs, Replaced::Revoke).await.unwrap();
    let new = signed_in(&one).await;
    let before = one.world().count("/revoke");
    read_only(dir.path(), true);
    let failed = session.adopt_with(new, ending).await;
    read_only(dir.path(), false);
    assert_eq!(failed.unwrap_err().not_revoked, None);
    assert_eq!(one.world().count("/revoke"), before + 1);
    assert_eq!(other.world().count("/revoke"), 0);
}

#[tokio::test]
async fn an_app_learns_what_became_of_one_that_was_not_stored() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let kept = on_disk(dir.path(), "refresh_token");
    for (how, document, want) in [
        (Replaced::Revoke, json!({}), None),
        (Replaced::Leave, json!({}), Some(NotRevoked::Left)),
        (
            Replaced::Revoke,
            json!({ "revocation_endpoint": null }),
            Some(NotRevoked::NoEndpoint),
        ),
    ] {
        issuer.world().document = document;
        let revoked = issuer.world().count("/revoke");
        let next = signed_in(&issuer).await;
        read_only(dir.path(), true);
        let failed = session.adopt_with(next, |_| how).await;
        read_only(dir.path(), false);
        let failed = failed.unwrap_err();
        assert!(matches!(failed.why, StoreError::Io { .. }));
        assert_eq!(failed.not_revoked, want);
        let told = usize::from(want.is_none());
        assert_eq!(issuer.world().count("/revoke"), revoked + told);
        assert_eq!(on_disk(dir.path(), "refresh_token"), kept);
    }
}

/// What the person and the app's server said is the caller's; what becomes of
/// the sign-in is decided here.
#[tokio::test]
async fn a_sign_in_that_was_agreed_to_is_kept_and_another_given_up() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let first = on_disk(dir.path(), "refresh_token");
    let revoke = |_: &ClientConfig| Replaced::Revoke;

    let next = signed_in(&issuer).await;
    let no = session.settle(next, revoke, Err::<(), _>("a no")).await;
    let Err(NotKept::Refused {
        why, not_revoked, ..
    }) = no
    else {
        panic!("{no:?}");
    };
    assert_eq!((why, not_revoked), ("a no", None));
    let revoked = issuer.world().last("/revoke").1["token"].clone();
    assert!(revoked != first && !issuer.world().is_alive(&revoked));
    assert_eq!(on_disk(dir.path(), "refresh_token"), first);
    assert!(issuer.world().is_alive(&first));

    let next = signed_in(&issuer).await;
    let yes = session.settle(next, revoke, Ok::<_, ()>("ada")).await;
    let yes = yes.unwrap();
    assert_eq!(yes.answer, "ada");
    assert_eq!(yes.adopted.replaced.unwrap().account.subject, "u-ada");
    assert_eq!(yes.adopted.not_revoked, None);
    assert!(!issuer.world().is_alive(&first));
    let second = on_disk(dir.path(), "refresh_token");
    assert!(issuer.world().is_alive(&second));

    let next = signed_in(&issuer).await;
    read_only(dir.path(), true);
    let failed = session.settle(next, revoke, Ok::<_, ()>("ada")).await;
    read_only(dir.path(), false);
    assert!(matches!(failed, Err(NotKept::NotStored(_))));
    assert_eq!(on_disk(dir.path(), "refresh_token"), second);
}

/// At Keycloak, ending a sign-in that was refused would end the person's other
/// ones: the app is asked about it, by its own provider, and it is let be.
#[tokio::test]
async fn a_refused_sign_in_is_left_where_ending_it_would_end_others() {
    let (all, one) = (Issuer::start().await, Issuer::start().await);
    all.world().revokes_all = true;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&all, dir.path(), 900).await;
    let kept = on_disk(dir.path(), "refresh_token");
    let ending = |made: &ClientConfig| match made.issuer() == all.url {
        true => Replaced::Leave,
        false => Replaced::Revoke,
    };

    let next = signed_in(&all).await;
    let no = session.settle(next, ending, Err::<(), _>("a no")).await;
    let Err(NotKept::Refused { not_revoked, .. }) = no else {
        panic!("{no:?}");
    };
    assert_eq!(not_revoked, Some(NotRevoked::Left));
    assert_eq!(all.world().count("/revoke"), 0);
    assert!(all.world().is_alive(&kept));

    // Not by the provider of the login that stays.
    let next = signed_in(&one).await;
    let no = session.settle(next, ending, Err::<(), _>("a no")).await;
    assert!(matches!(
        no,
        Err(NotKept::Refused {
            not_revoked: None,
            ..
        })
    ));
    assert_eq!(one.world().count("/revoke"), 1);
    assert_eq!(all.world().count("/revoke"), 0);
}

/// One limit for all of it, before the ten seconds that the revocation has.
#[tokio::test]
async fn a_provider_that_is_down_does_not_hold_up_a_sign_in() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let old = on_disk(dir.path(), "refresh_token");
    let next = signed_in(&issuer).await;
    issuer.world().slow = Duration::from_secs(60);
    let ending = |_: &ClientConfig| {
        // The app can say so now: they are signed in, and nobody is kept waiting.
        assert_ne!(on_disk(dir.path(), "refresh_token"), old);
        let lock = fs::File::open(file(dir.path()).path().with_extension("lock"));
        lock.unwrap().try_lock().unwrap();
        Replaced::Revoke
    };
    let (done, ()) = tokio::join!(session.adopt_with(next, ending), issuer.pause_at("/revoke"));
    let done = done.unwrap();
    let late = NotRevoked::Failed("the provider took too long".into());
    assert_eq!(done.not_revoked, Some(late));
    assert_eq!(done.replaced.unwrap().account.subject, "u-ada");
}

#[tokio::test]
async fn a_request_has_two_tokens_at_the_most() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let credential = Credential::stored(session(dir.path()));
    let nobody = credential.request().next().await;
    assert!(matches!(nobody, Err(SessionError::NotSignedIn)));

    let _ = stored(&issuer, dir.path(), 900).await;
    assert!(credential.session().unwrap().login().unwrap().is_some());
    let mut tokens = credential.request();
    let first = tokens.first().await.unwrap();
    assert_eq!(tokens.first().await.unwrap(), first, "it counts once");
    assert_eq!(first.expose(), on_disk(dir.path(), "access_token"));
    let second = tokens.next().await.unwrap().unwrap();
    assert_ne!(first, second);
    assert_eq!(second.expose(), on_disk(dir.path(), "access_token"));
    assert!(tokens.next().await.unwrap().is_none());
    assert_eq!(issuer.world().grants("refresh_token"), 1);

    // When there is no second, there is no third either.
    let mut tokens = credential.request();
    tokens.next().await.unwrap().unwrap();
    let ended = Fault::Answer(400, json!({ "error": "invalid_grant" }));
    issuer.world().faults.push_back(ended);
    assert!(matches!(tokens.next().await, Err(SessionError::Ended)));
    assert!(tokens.next().await.unwrap().is_none());

    let given = Credential::given(Secret::new("from-the-environment")).unwrap();
    assert!(given.session().is_none());
    for _ in 0..2 {
        let mut tokens = given.request();
        let token = tokens.next().await.unwrap().unwrap();
        assert_eq!(token.expose(), "from-the-environment");
        assert!(tokens.next().await.unwrap().is_none());
    }
}

/// For an app's own tests of what it says and does with one.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn a_sign_in_can_be_made_for_a_test() {
    use stridelabs_login::cli::{Account, SignedIn};
    let made = || {
        let config = ClientConfig::new("https://auth.example", CLIENT, "openid").unwrap();
        let account = Account {
            subject: "u-ada".into(),
            email: None,
            name: None,
        };
        SignedIn::for_test(config, account)
    };
    assert_eq!(made().access_token().expose(), "test-access-token");
    let dir = tempfile::tempdir().unwrap();
    let session = session(dir.path());
    let discarded = session.discard(made()).await;
    assert_eq!(discarded, Err(NotRevoked::NoEndpoint));
    session.adopt(made(), Replaced::Revoke).await.unwrap();
    let token = session.access_token().await.unwrap();
    assert_eq!(token.expose(), "test-access-token");
}

#[tokio::test]
async fn signing_out_revokes_and_forgets() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let refresh_token = on_disk(dir.path(), "refresh_token");
    let out = session.sign_out().await.unwrap().unwrap();
    assert_eq!(out.account.unwrap().subject, "u-ada");
    assert_eq!(out.not_revoked, None);
    let form = issuer.world().last("/revoke").1.clone();
    assert_eq!(form["token"], refresh_token);
    assert_eq!(form["token_type_hint"], "refresh_token");
    assert!(!issuer.world().is_alive(&refresh_token));
    assert!(!file(dir.path()).path().exists());
    // Nor does one that was killed as it stored the first login leave any.
    let left_over = file(dir.path()).path().with_extension("0123.tmp");
    fs::write(&left_over, "rt-canary").unwrap();
    assert!(session.sign_out().await.unwrap().is_none());
    assert!(!left_over.exists());

    let nowhere = dir.path().join("none");
    assert!(cli::session(&nowhere).sign_out().await.unwrap().is_none());
    assert!(!nowhere.exists(), "nothing is made to sign nobody out");
}

/// Not used, as anybody may hold it by now: which is why it has to end.
#[tokio::test]
async fn a_login_that_others_could_read_is_ended_too() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    let open_up = || {
        let path = file(dir.path()).path().to_owned();
        fs::set_permissions(path, Permissions::from_mode(0o644)).unwrap();
        on_disk(dir.path(), "refresh_token")
    };
    let first = open_up();
    let unusable = session.access_token().await;
    assert!(matches!(
        unusable,
        Err(SessionError::Store(StoreError::Unusable { .. }))
    ));
    let next = signed_in(&issuer).await;
    let revoke = |_: &ClientConfig| Replaced::Revoke;
    let done = session.adopt_with(next, revoke).await.unwrap();
    assert_eq!(done.not_revoked, None);
    assert_eq!(done.replaced.unwrap().account.subject, "u-ada");
    assert!(!issuer.world().is_alive(&first));

    // Where ending one ends others, the app is asked, as for any other.
    let second = open_up();
    let next = signed_in(&issuer).await;
    let done = session.adopt_with(next, |_| Replaced::Leave).await.unwrap();
    assert_eq!(done.not_revoked, Some(NotRevoked::Left));
    assert!(issuer.world().is_alive(&second));

    let last = open_up();
    let out = session.sign_out().await.unwrap().unwrap();
    assert_eq!(out.not_revoked, None);
    assert_eq!(out.account.unwrap().subject, "u-ada");
    assert!(!issuer.world().is_alive(&last));
    assert!(!file(dir.path()).path().exists());
}

#[tokio::test]
async fn signing_out_forgets_even_when_the_provider_was_not_told() {
    let issuer = Issuer::start().await;
    for (document, why) in [
        (
            json!({ "revocation_endpoint": null }),
            NotRevoked::NoEndpoint,
        ),
        (
            json!({ "revocation_endpoint": "https://evil.example/r" }),
            NotRevoked::Failed(String::new()),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let session = stored(&issuer, dir.path(), 900).await;
        issuer.world().document = document;
        let out = session.sign_out().await.unwrap().unwrap();
        let told = out.not_revoked.unwrap();
        assert_eq!(
            std::mem::discriminant(&told),
            std::mem::discriminant(&why),
            "{told}"
        );
        assert!(!file(dir.path()).path().exists());
        issuer.world().document = json!({});
    }
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 900).await;
    fs::write(file(dir.path()).path(), "rt-canary").unwrap();
    let out = session.sign_out().await.unwrap().unwrap();
    assert!(matches!(out.not_revoked, Some(NotRevoked::Unreadable(_))));
    assert!(!format!("{out:?}").contains("canary"));
    assert!(!file(dir.path()).path().exists());
}

/// falconer runs each call on a runtime of its own, on one thread.
#[test]
fn a_program_that_is_not_async_can_use_it() {
    let runtime = || {
        let mut builder = tokio::runtime::Builder::new_current_thread();
        builder.enable_all().build().unwrap()
    };
    let server = tokio::runtime::Runtime::new().unwrap();
    let issuer = server.block_on(Issuer::start());
    let dir = tempfile::tempdir().unwrap();
    let session = runtime().block_on(stored(&issuer, dir.path(), OVER));
    let token = runtime().block_on(session.access_token()).unwrap();
    assert_eq!(token.expose(), on_disk(dir.path(), "access_token"));
}
