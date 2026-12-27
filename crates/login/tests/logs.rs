//! What the crate logs. Alone in its file, and so in its process: `tracing`
//! remembers for every thread whether a line is wanted, and the other tests
//! want none.

#[path = "common/cli.rs"]
mod cli;
mod common;

use std::sync::{Arc, Mutex};

use cli::{browser_sign_in, signed_in, stored};
use common::{client, Fault, Issuer};
use serde_json::json;
use stridelabs_login::cli::{begin_device, Replaced};

/// Everything this crate logs, over a login's whole life and its accidents.
#[tokio::test]
async fn nothing_it_logs_holds_a_token() {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend(line);
            Ok(line.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored(&issuer, dir.path(), 30).await;
    let refusal = json!({ "error": "invalid_scope", "error_description": "rt-canary-1" });
    issuer.world().faults.push_back(Fault::Answer(400, refusal));
    session.access_token().await.unwrap();
    let elsewhere = json!({ "revocation_endpoint": "https://evil.example/r" });
    issuer.world().document = elsewhere;
    let next = signed_in(&issuer).await;
    session.adopt(next, Replaced::Revoke).await.unwrap();
    issuer.world().document = json!({});
    let refused = session.access_token().await.unwrap();
    let ended = Fault::Answer(400, json!({ "error": "invalid_grant" }));
    issuer.world().faults.push_back(ended);
    assert!(session.access_token_after_refusal(&refused).await.is_err());
    // One that a `?` drops, and two that somebody decided about.
    drop(signed_in(&issuer).await);
    signed_in(&issuer).await.leave();
    let unwanted = signed_in(&issuer).await;
    session.discard(unwanted).await.unwrap();
    // One that can't be stored, where ending it could end others.
    let no_dir = dir.path().join("file");
    std::fs::write(&no_dir, "").unwrap();
    let nowhere = cli::session(&no_dir);
    let next = signed_in(&issuer).await;
    assert!(nowhere.adopt(next, Replaced::Leave).await.is_err());

    // Refused before the app held them: nobody said what becomes of the first,
    // the second was to be left, and the last is ended.
    issuer.world().claims = json!({ "nonce": "other" });
    let config = cli::config(&issuer);
    assert!(browser_sign_in(&issuer, &config).await.is_err());
    for ending in [Replaced::Leave, Replaced::Revoke] {
        let config = config.clone().with_ending(ending);
        assert!(browser_sign_in(&issuer, &config).await.is_err());
    }

    // And two that a lost answer may have held.
    issuer.world().faults.push_back(Fault::Drop);
    assert!(browser_sign_in(&issuer, &config).await.is_err());
    let pending = begin_device(&client(), &config).await.unwrap();
    issuer.world().requests.clear();
    let (ended, ()) = tokio::join!(pending.wait(), issuer.lose_every_answer());
    assert!(ended.is_err());
    assert!(issuer.world().count("/token") > 0);

    let lines = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    let ours: Vec<&str> = lines
        .lines()
        .filter(|line| line.contains("stridelabs_login"))
        .collect();
    assert_eq!(ours.len(), 8, "one for each accident: {ours:#?}");
    assert!(ours[3].contains("neither kept nor ended"), "{ours:#?}");
    assert!(ours[4].contains("the new sign-in was not revoked"));
    assert!(ours[6..].iter().all(|line| line.contains("may live on")));
    assert!(ours[5].contains("nobody holds lives on"));
    assert!(ours[3..].iter().all(|line| line.contains("WARN")));
    assert!(
        ours.iter().all(|line| !line.contains("canary")),
        "{ours:#?}"
    );
}
