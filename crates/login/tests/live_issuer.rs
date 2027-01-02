//! Both halves against a live slauth of your own, or its reference server,
//! over plain HTTP.
//!
//! Every test is `#[ignore]`d and **panics** when its variables are missing.
//! Run them with
//! `cargo test -p stridelabs-login --features cli,web --test live_issuer -- --ignored --skip device --skip helper`.
//! Never against an environment that people use: they sign in, and sign out.
//!
//! - `STRIDELABS_TEST_ISSUER`: `http://…` (this workspace's reqwest has no
//!   TLS);
//! - `STRIDELABS_TEST_EMAIL` and `STRIDELABS_TEST_PASSWORD`: an account there,
//!   with a grant for both clients' apps;
//! - `STRIDELABS_TEST_CLI_CLIENT`, `…_CLI_SCOPE` and `…_CLI_RESOURCE`: a
//!   native client, such as `falconer-cli`;
//! - `STRIDELABS_TEST_WEB_CLIENT`, `…_WEB_REDIRECT` and `…_WEB_KEY` (the path
//!   of a PKCS#8 PEM, of any kind that the issuer has registered for it,
//!   ML-DSA-44 included): a client that signs, such as the `sltemplate-web` of
//!   slauth's fixtures. Its ID tokens may be signed with RS256 or ML-DSA-44.
//!
//! And one more, of its own:
//!
//! - `STRIDELABS_TEST_FORMS=1` for the reference server, whose pages are HTML
//!   forms. Its seed needs a `/callback` for the native client, and
//!   `device_scopes` that are all of `CLI_SCOPE` and not `profile`.
//!
//! `the_device_grant` waits for a person: run it by its name, with
//! `--nocapture`, against a slauth that has the grant. With
//! `STRIDELABS_TEST_FORMS` it is its own person: leave `--skip device` out.
//! `the_device_grant_when_the_answer_is_lost` is only for the reference server.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::stream;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use reqwest::redirect::Policy;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use stridelabs_auth::{AssertionSigner, SigningAlgorithm};
use stridelabs_login::cli::{
    begin_device, begin_pasted, sign_in, sign_in_or_stop, ClientConfig, Clock, DeviceError,
    ListenerOptions, LoginFile, Pages, PendingDevice, Replaced, Session, SessionError, SignInError,
};
use stridelabs_login::web::{ClientAuth, WebClient, WebSignIn};
use url::Url;

fn required(name: &str) -> String {
    let name = format!("STRIDELABS_TEST_{name}");
    match std::env::var(&name) {
        Ok(value) if !value.is_empty() => value,
        _ => panic!("{name} is not set: these tests need a live issuer (see the file's header)"),
    }
}

fn http() -> reqwest::Client {
    let client = reqwest::Client::builder().redirect(Policy::none());
    client.no_proxy().build().unwrap()
}

fn cli_config() -> ClientConfig {
    let (issuer, client) = (required("ISSUER"), required("CLI_CLIENT"));
    ClientConfig::new(issuer, client, required("CLI_SCOPE"))
        .unwrap()
        .with_resource(required("CLI_RESOURCE"))
        .unwrap()
}

/// Send it, or fail without the address, which can carry a code.
async fn answer(request: reqwest::RequestBuilder) -> reqwest::Response {
    let sent = request.send().await;
    sent.map_err(reqwest::Error::without_url).unwrap()
}

/// The reference server, whose pages a browser fills in.
fn has_forms() -> bool {
    std::env::var("STRIDELABS_TEST_FORMS").is_ok_and(|v| !v.is_empty())
}

/// What stands between the two, as many times as it does.
fn between<'a>(text: &'a str, before: &'a str, after: &'a str) -> impl Iterator<Item = &'a str> {
    let rest = text.split(before).skip(1);
    rest.filter_map(move |rest| rest.split_once(after).map(|(found, _)| found))
}

async fn json_of(answer: reqwest::Response) -> Value {
    serde_json::from_slice(&answer.bytes().await.unwrap()).unwrap_or_default()
}

/// A browser with somebody signed in to slauth, as its pages would do it. It
/// goes to the issuer's own origin and nowhere else.
#[derive(Clone)]
struct Browser {
    issuer: Url,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    async fn signed_in() -> Self {
        let issuer = Url::parse(&required("ISSUER")).unwrap();
        // Nor does the crate, which takes these from the issuer's word.
        let document = issuer.join("/.well-known/openid-configuration").unwrap();
        let document = json_of(answer(http().get(document)).await).await;
        for name in ["authorization", "token", "revocation"] {
            let endpoint = document[format!("{name}_endpoint")].as_str().unwrap();
            let endpoint = Url::parse(endpoint).unwrap();
            assert_eq!(endpoint.origin(), issuer.origin(), "{name}");
        }
        let cookies = BTreeMap::new();
        let mut browser = Self { issuer, cookies };
        if has_forms() {
            let who = [
                ("identifier", &*required("EMAIL")),
                ("password", &*required("PASSWORD")),
            ];
            let page = browser.issuer.join("/login").unwrap();
            let page = browser.open(&page).await;
            let answer = browser.fill_in(&page, &who).await;
            assert!(answer.status().is_redirection(), "{}", answer.status());
            return browser;
        }
        let who = json!({ "email": required("EMAIL"), "password": required("PASSWORD") });
        browser.post("/api/v1/account/login", &who).await;
        browser
    }

    async fn send(&mut self, method: Method, url: &Url, body: String) -> reqwest::Response {
        self.send_as("application/json", method, url, body).await
    }

    async fn open(&mut self, page: &Url) -> String {
        let answer = self.send(Method::GET, page, String::new()).await;
        assert!(answer.status().is_success(), "{}", answer.status());
        String::from_utf8(answer.bytes().await.unwrap().into()).unwrap()
    }

    /// Send the page's form with these fields, and the hidden ones it has.
    async fn fill_in(&mut self, page: &str, fields: &[(&str, &str)]) -> reqwest::Response {
        let to = between(page, r#"<form method="post" action=""#, r#"""#).next();
        let to = self.issuer.join(to.expect("a form")).unwrap();
        let hidden = between(page, r#"<input type="hidden" name=""#, r#"">"#);
        let hidden = hidden.map(|input| input.split_once(r#"" value=""#).unwrap());
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(hidden)
            .extend_pairs(fields)
            .finish();
        let kind = "application/x-www-form-urlencoded";
        self.send_as(kind, Method::POST, &to, body).await
    }

    /// Type the code, and press this button.
    async fn answer_device(&mut self, pending: &PendingDevice, decision: &str) {
        let page = Url::parse(pending.verification_uri()).unwrap();
        let page = self.open(&page).await;
        let code = [("user_code", pending.user_code())];
        let asked = self.fill_in(&page, &code).await.bytes().await.unwrap();
        let asked = String::from_utf8(asked.into()).unwrap();
        let done = self.fill_in(&asked, &[("decision", decision)]).await;
        assert!(done.status().is_success(), "{}", done.status());
    }

    async fn send_as(
        &mut self,
        kind: &str,
        method: Method,
        url: &Url,
        body: String,
    ) -> reqwest::Response {
        assert_eq!(url.origin(), self.issuer.origin(), "led away");
        let request = http()
            .request(method, url.clone())
            .header(ORIGIN, self.issuer.origin().ascii_serialization())
            .header("content-type", kind)
            .body(body);
        let pairs = self.cookies.iter().map(|(n, v)| format!("{n}={v}"));
        let line = pairs.collect::<Vec<_>>().join("; ");
        let answer = answer(request.header(COOKIE, line)).await;
        for cookie in answer.headers().get_all(SET_COOKIE) {
            let pair = cookie.to_str().unwrap().split(';').next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            self.cookies.insert(name.into(), value.into());
        }
        answer
    }

    async fn post(&mut self, path: &str, body: &Value) -> Value {
        let url = self.issuer.join(path).unwrap();
        let answer = self.send(Method::POST, &url, body.to_string()).await;
        assert!(answer.status().is_success(), "{path}: {}", answer.status());
        json_of(answer).await
    }

    /// Open the address, say yes on the consent page if it shows, and give
    /// back the address the app is called at: the one it asked for.
    async fn approve(mut self, address: &str) -> Url {
        let mut at = Url::parse(address).unwrap();
        let back = at.query_pairs().find(|(name, _)| name == "redirect_uri");
        let back = Url::parse(&back.unwrap().1).unwrap();
        for _ in 0..12 {
            let mut answer = self.send(Method::GET, &at, String::new()).await;
            // A consent that is still to be given: a page, not a redirect.
            if has_forms() && at.path() == "/consent" && answer.status().is_success() {
                let page = String::from_utf8(answer.bytes().await.unwrap().into()).unwrap();
                answer = self.fill_in(&page, &[("decision", "allow")]).await;
            }
            let status = answer.status();
            assert!(status.is_redirection(), "{}: {status}", at.path());
            at = at
                .join(answer.headers()[LOCATION].to_str().unwrap())
                .unwrap();
            if at.path() == "/consent" && !has_forms() {
                let flow = at.query_pairs().find(|(name, _)| name == "flow");
                let flow = json!({ "flow": flow.unwrap().1 });
                let next = self.post("/api/v1/oauth/consent/accept", &flow).await;
                at = Url::parse(next["redirect_to"].as_str().unwrap()).unwrap();
            }
            // The reference server passes everybody through there.
            let asked_again = at.path() == "/login" && !has_forms();
            assert!(!asked_again, "nobody is signed in");
            if (at.origin(), at.path()) == (back.origin(), back.path()) {
                return at;
            }
        }
        panic!("never sent back to the app");
    }
}

/// Has that browser say yes, and go back to the app.
fn opener(browser: &Browser) -> impl Fn(&str) -> std::io::Result<()> + Send + Sync {
    let browser = browser.clone();
    move |url: &str| {
        let (browser, url) = (browser.clone(), url.to_owned());
        tokio::spawn(async move {
            let back = browser.approve(&url).await;
            assert_eq!(back.host_str(), Some("127.0.0.1"));
            let page = answer(http().get(back)).await;
            assert!(page.status().is_success());
        });
        Ok(())
    }
}

/// A clock an hour on: the access token stored by the right one is over.
#[derive(Debug)]
struct Later;

impl Clock for Later {
    fn now(&self) -> SystemTime {
        SystemTime::now() + Duration::from_secs(3600)
    }
}

fn session(dir: &Path) -> Session {
    Session::new(http(), LoginFile::for_client(dir, &cli_config()))
}

fn fingerprint(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token))
}

fn on_disk(dir: &Path, name: &str) -> String {
    let file = LoginFile::for_client(dir, &cli_config());
    let login: Value = serde_json::from_slice(&std::fs::read(file.path()).unwrap()).unwrap();
    login[name].as_str().unwrap().to_owned()
}

/// Whether the provider takes a refresh token to be over. It may quote it.
async fn is_over(refresh_token: &str) -> bool {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &required("CLI_CLIENT"))
        .append_pair("refresh_token", refresh_token)
        .finish();
    let request = http()
        .post(format!("{}/oauth2/token", required("ISSUER")))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form);
    json_of(answer(request).await).await["error"] == "invalid_grant"
}

const DIR: &str = "STRIDELABS_LOGIN_LIVE_DIR";

/// One of the processes that [`a_command_line_signs_in`] starts. It says which
/// token it got, and not the token.
#[tokio::test]
#[ignore = "started by a_command_line_signs_in"]
async fn helper_process() {
    let dir = std::env::var(DIR).expect("only another test starts this one");
    let session = session(Path::new(&dir)).with_clock(Arc::new(Later));
    let token = session.access_token().await.unwrap();
    println!("\ngot={}", fingerprint(token.expose()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a live issuer"]
async fn a_command_line_signs_in() {
    let opener = opener(&Browser::signed_in().await);
    let options = ListenerOptions::new(Pages::new("Live test"));
    let options = options.with_timeout(Duration::from_secs(30));
    let config = cli_config().with_max_age(Duration::from_secs(300));
    let signed_in = sign_in(&http(), &config, &opener, &options).await.unwrap();
    assert_eq!(
        signed_in.account.email.as_deref(),
        Some(&*required("EMAIL"))
    );

    // The token is for the API that was asked for.
    let claims = signed_in.access_token().expose().split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
    let resource = json!(required("CLI_RESOURCE"));
    let aud = &claims["aud"];
    assert!(
        *aud == resource || aud.as_array().is_some_and(|a| a.contains(&resource)),
        "{aud}"
    );

    let dir = tempfile::tempdir().unwrap();
    let logins = dir.path().join("logins");
    let session = session(&logins);
    session.adopt(signed_in, Replaced::Revoke).await.unwrap();
    let (first, spent) = (
        on_disk(&logins, "access_token"),
        on_disk(&logins, "refresh_token"),
    );
    let token = session.access_token().await.unwrap();
    assert!(token.expose() == first, "the stored one is used");

    // Five processes at once, each finding the token over: one refresh.
    let processes: Vec<_> = (0..5)
        .map(|_| {
            Command::new(std::env::current_exe().unwrap())
                .args(["helper_process", "--exact", "--ignored", "--nocapture"])
                .env(DIR, &logins)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for process in processes {
        let said = String::from_utf8(process.wait_with_output().unwrap().stdout).unwrap();
        let got = said.lines().find_map(|line| line.strip_prefix("got="));
        let stored = fingerprint(&on_disk(&logins, "access_token"));
        assert_eq!(got, Some(&*stored), "one token for all");
    }
    let refreshed = on_disk(&logins, "refresh_token");
    assert!(
        refreshed != spent && on_disk(&logins, "access_token") != first,
        "both rotated"
    );

    let out = session.sign_out().await.unwrap().unwrap();
    assert!(out.not_revoked.is_none(), "{:?}", out.not_revoked);
    assert_eq!(out.account.unwrap().email, Some(required("EMAIL")));
    let gone = session.access_token().await;
    assert!(matches!(gone, Err(SessionError::NotSignedIn)));
    // The provider knows it too: a copy of the token is no good.
    assert!(is_over(&refreshed).await, "revoked at the provider");
}

#[tokio::test]
#[ignore = "needs a live issuer"]
async fn a_server_signs_a_browser_in() {
    let (issuer, client_id) = (required("ISSUER"), required("WEB_CLIENT"));
    let pem = std::fs::read_to_string(required("WEB_KEY")).unwrap();
    let key = AssertionSigner::from_pkcs8_pem(&client_id, &issuer, &pem).unwrap();
    let client = WebClient::new(issuer, client_id, required("WEB_REDIRECT"), "openid email")
        .unwrap()
        .with_auth(ClientAuth::Assertion(key))
        .unwrap()
        .with_id_token_algorithms([SigningAlgorithm::Rs256, SigningAlgorithm::MlDsa44])
        .unwrap()
        // The reference server leaves the email out of the ID token.
        .with_userinfo();
    let web = WebSignIn::new(client, http());
    let (address, pending) = web.begin((), None).await.unwrap();
    let back = Browser::signed_in().await.approve(address.expose()).await;
    let signed_in = web.finish(&pending, back.query().unwrap()).await.unwrap();
    assert_eq!(signed_in.identity.email, Some(required("EMAIL")));
    assert!(!signed_in.identity.subject.is_empty());
    let hint = Some(signed_in.id_token.expose());
    let away = web.end_session_url(hint, "https://app.example/").await;
    assert!(away.unwrap().is_some(), "slauth has a sign-out page");

    // The code is good once.
    assert!(web.finish(&pending, back.query().unwrap()).await.is_err());
}

#[tokio::test]
#[ignore = "waits for a person, at a slauth with the device grant"]
async fn the_device_grant() {
    let pending = begin_device(&http(), &cli_config()).await.unwrap();
    if has_forms() {
        let mut browser = Browser::signed_in().await;
        browser.answer_device(&pending, "approve").await;

        let refused = begin_device(&http(), &cli_config()).await.unwrap();
        browser.answer_device(&refused, "deny").await;
        assert!(matches!(
            refused.wait().await,
            Err(DeviceError::Denied { .. })
        ));

        // What this client may ask for with a browser, and not with a code.
        let more = format!("{} profile", required("CLI_SCOPE"));
        let more = ClientConfig::new(required("ISSUER"), required("CLI_CLIENT"), more);
        let more = more.unwrap().with_resource(required("CLI_RESOURCE"));
        let more = begin_device(&http(), &more.unwrap()).await;
        assert!(matches!(more, Err(DeviceError::ClientNotAllowed)));
    } else {
        let (address, code) = (pending.verification_uri(), pending.user_code());
        eprintln!("\nOpen {address} and type {code}\n");
    }
    let signed_in = pending.wait().await.unwrap();
    assert_eq!(signed_in.account.email, Some(required("EMAIL")));
    let dir = tempfile::tempdir().unwrap();
    let session = session(dir.path());
    session.adopt(signed_in, Replaced::Revoke).await.unwrap();
    let again = session.with_clock(Arc::new(Later));
    again.access_token().await.unwrap();
    let out = again.sign_out().await.unwrap().unwrap();
    assert!(out.not_revoked.is_none(), "{:?}", out.not_revoked);
}

/// A proxy that keeps the refresh token of the first answer that holds one, and
/// lets everything through but for the one thing it does.
#[derive(Clone, Default)]
struct Lossy {
    does: Does,
    kept: Arc<Mutex<Option<String>>>,
    turned_away: Arc<AtomicBool>,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Does {
    /// Break off half-way through that answer.
    #[default]
    Drop,
    /// Turn away the first question for tokens: the provider never sees it.
    TurnAway,
    /// Hold that answer back for a moment.
    Hold,
}

impl Lossy {
    /// A client that asks through it.
    async fn client(&self) -> reqwest::Client {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new()
            .fallback(Self::pass)
            .with_state(self.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder().redirect(Policy::none());
        let proxy = reqwest::Proxy::http(address).unwrap();
        client.proxy(proxy).build().unwrap()
    }

    async fn pass(State(lossy): State<Self>, asked: Request) -> Response {
        let (parts, body) = asked.into_parts();
        // Nowhere else, whatever the crate asks for.
        let issuer = required("ISSUER");
        let url = parts.uri.to_string();
        assert!(url.starts_with(&format!("{issuer}/")));
        let first = url.ends_with("/token") && lossy.does == Does::TurnAway;
        if first && !lossy.turned_away.swap(true, Ordering::SeqCst) {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        let mut request = http().request(parts.method, url).body(body);
        for name in [CONTENT_TYPE, ACCEPT, AUTHORIZATION] {
            if let Some(value) = parts.headers.get(&name) {
                request = request.header(name, value);
            }
        }
        let said = answer(request).await;
        let status = said.status();
        let body = said.bytes().await.unwrap();
        let held: Value = serde_json::from_slice(&body).unwrap_or_default();
        if let (Some(token), None) = (held["refresh_token"].as_str(), lossy.token()) {
            *lossy.kept.lock().unwrap() = Some(token.to_owned());
            if lossy.does == Does::Hold {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            if lossy.does == Does::Drop {
                let broken = Err(std::io::Error::other("dropped"));
                let half = stream::iter([Ok(body.slice(..body.len() / 2)), broken]);
                return Body::from_stream(half).into_response();
            }
        }
        (status, body).into_response()
    }

    fn token(&self) -> Option<String> {
        self.kept.lock().unwrap().clone()
    }

    /// When that answer has come from the provider.
    async fn has_it(&self) {
        while self.token().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A form for the client's own endpoint there. Never print the answer.
    async fn ask(&self, endpoint: &str, pairs: &[(&str, &str)]) -> (u16, Value) {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .append_pair("client_id", &required("CLI_CLIENT"))
            .finish();
        let request = http()
            .post(format!("{}/oauth2/{endpoint}", required("ISSUER")))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        let said = answer(request.body(form)).await;
        (said.status().as_u16(), json_of(said).await)
    }

    /// Whether the sign-in in it lived on: its refresh token still works. It is
    /// ended then.
    async fn lived_on(&self) -> bool {
        let token = self.token().unwrap();
        let pairs = [("grant_type", "refresh_token"), ("refresh_token", &token)];
        let (status, said) = self.ask("token", &pairs).await;
        if status == 400 && said["error"] == "invalid_grant" {
            return false;
        }
        assert_eq!(status, 200, "neither good nor over");
        let next = said["refresh_token"].as_str().unwrap();
        let (status, _) = self.ask("revoke", &[("token", next)]).await;
        assert_eq!(status, 200, "not ended");
        true
    }
}

/// The reference server only: it is its own person.
#[tokio::test]
#[ignore = "needs a live issuer"]
async fn the_device_grant_when_the_answer_is_lost() {
    assert!(has_forms(), "STRIDELABS_TEST_FORMS is not set");
    let mut browser = Browser::signed_in().await;
    let config = cli_config().with_ending(Replaced::Revoke);

    // Stopped after that: nothing is left.
    let lossy = Lossy::default();
    let pending = begin_device(&lossy.client().await, &config).await.unwrap();
    browser.answer_device(&pending, "approve").await;
    let stopped = pending.wait_or_stop(lossy.has_it()).await.unwrap_err();
    assert!(matches!(stopped, DeviceError::Stopped { .. }));
    assert_eq!(stopped.not_revoked(), None);
    assert!(!lossy.lived_on().await);

    // Only dropped, it would have lived on.
    let lossy = Lossy::default();
    let pending = begin_device(&lossy.client().await, &config).await.unwrap();
    browser.answer_device(&pending, "approve").await;
    tokio::select! {
        biased; // before it can ask again
        () = lossy.has_it() => {}
        ended = pending.wait() => panic!("{ended:?}"),
    }
    assert!(lossy.lived_on().await);
}

/// The same for the browser's code, brought back by pasting: the exchange is
/// one for both ways.
#[tokio::test]
#[ignore = "needs a live issuer"]
async fn a_browsers_code_when_the_answer_is_lost() {
    let browser = Browser::signed_in().await;
    let exchanged = |lossy: Lossy, ending| {
        let browser = browser.clone();
        async move {
            let config = cli_config().with_ending(ending);
            let pending = begin_pasted(&lossy.client().await, &config).await.unwrap();
            let back = browser.approve(pending.authorize_url().expose()).await;
            let code = pending.read_address(back.as_str()).unwrap();
            pending.exchange(code).await
        }
    };

    // Asked for twice, the provider ends what the code was used for.
    let lossy = Lossy::default();
    let lost = exchanged(lossy.clone(), Replaced::Revoke).await;
    // Before anything can fail, as it ends what it finds.
    assert!(!lossy.lived_on().await);
    let lost = lost.unwrap_err();
    assert!(matches!(lost, SignInError::AnswerLost { .. }), "{lost:?}");
    assert_eq!(lost.not_revoked(), None);

    // Not asked again, it lives on, and the app is told.
    let lossy = Lossy::default();
    let lost = exchanged(lossy.clone(), Replaced::Leave).await;
    assert!(lossy.lived_on().await);
    let lost = lost.unwrap_err();
    assert!(matches!(lost, SignInError::AnswerLost { .. }), "{lost:?}");
    assert!(lost.not_revoked().is_some());

    // A question that never got there: what the second one brings is ended.
    let lossy = Lossy {
        does: Does::TurnAway,
        ..Lossy::default()
    };
    let lost = exchanged(lossy.clone(), Replaced::Revoke).await;
    assert!(!lossy.lived_on().await);
    let lost = lost.unwrap_err();
    assert!(matches!(lost, SignInError::AnswerLost { .. }), "{lost:?}");
    assert_eq!(lost.not_revoked(), None);
}

/// Ctrl-C after the browser is back, while the tokens are on their way.
#[tokio::test]
#[ignore = "needs a live issuer"]
async fn a_browser_sign_in_stopped_at_the_last_moment() {
    let browser = Browser::signed_in().await;
    let options = ListenerOptions::new(Pages::new("Live test"));
    let options = options.with_timeout(Duration::from_secs(30));
    for (ending, lives_on) in [(Replaced::Revoke, false), (Replaced::Leave, true)] {
        let lossy = Lossy {
            does: Does::Hold,
            ..Lossy::default()
        };
        let http = lossy.client().await;
        let config = cli_config().with_ending(ending);
        let opener = opener(&browser);
        let stopped = sign_in_or_stop(&http, &config, &opener, &options, lossy.has_it()).await;
        assert_eq!(lossy.lived_on().await, lives_on);
        let stopped = stopped.unwrap_err();
        assert!(matches!(stopped, SignInError::Stopped { .. }));
        assert_eq!(stopped.not_revoked().is_some(), lives_on);
    }
}
