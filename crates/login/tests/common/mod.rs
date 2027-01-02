//! An OpenID provider in this process, for the tests: it answers over HTTP on
//! a loopback port, so other processes can use it too. It is as strict as
//! slauth where that matters here: a refresh token is good for one use, a spent
//! one is forgiven once within 30 seconds, and otherwise ends its sign-in.
#![allow(dead_code)] // each test file uses its own part

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{RawQuery, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::stream;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use stridelabs_auth::test_support::{MlDsaTestKey, TestKey};
use tokio::sync::Notify;
use url::{form_urlencoded, Url};

pub const CLIENT: &str = "app-cli";
pub const RESOURCE: &str = "https://app.example/api";
const GRACE: Duration = Duration::from_secs(30);

type Form = HashMap<String, String>;

/// What goes wrong with one answer of the token endpoint.
#[derive(Debug, Clone)]
pub enum Fault {
    /// Do the work, then send half an answer.
    Truncate,
    /// Do the work, then break the connection off half-way through the answer.
    Drop,
    /// Do the work, then answer only after this long.
    Hold(Duration),
    /// Do the work, then answer once this is notified.
    Gate(Arc<Notify>),
    /// Do nothing, and answer this.
    Answer(u16, Value),
    /// Send the caller to another address.
    Redirect(String),
}

#[derive(Debug, Default)]
struct Refresh {
    sign_in: usize,
    spent: Option<Instant>,
    forgiven: bool,
}

struct Code {
    challenge: String,
    redirect_uri: String,
    nonce: Option<String>,
    subject: String,
    /// The sign-in it was used for.
    redeemed: Option<usize>,
}

struct Device {
    challenge: Option<String>,
    /// The sign-in it was used for.
    redeemed: Option<usize>,
}

#[derive(Default)]
pub struct World {
    /// Laid over the discovery document; `null` takes a member away. With a
    /// `status`, a proxy answers in its place: that, and a page.
    pub document: Value,
    /// Laid over the claims of each ID token.
    pub claims: Value,
    /// Sign ID tokens with ML-DSA-44, not RS256. Both keys are published
    /// whichever it is, as slauth's are.
    pub ml_dsa: bool,
    /// Laid over each token answer.
    pub tokens: Value,
    /// Laid over each device authorization answer.
    pub device: Value,
    /// Added to the redirect back to the client, in place of the same names.
    pub redirect: Vec<(&'static str, Option<String>)>,
    /// The userinfo endpoint's answer. With a `status`: that and a page, and
    /// the `challenge`, if it has one.
    pub userinfo: Value,
    /// Who signs in at `/authorize`.
    pub subject: String,
    pub expires_in: u64,
    pub no_rotation: bool,
    /// How long a revocation takes to be answered.
    pub slow: Duration,
    /// As Keycloak: revoking one refresh token ends every sign-in.
    pub revokes_all: bool,
    pub faults: VecDeque<Fault>,
    /// What is asked here, at `/discovery` or `/device`, waits for an hour.
    pub late: Option<&'static str>,
    /// Polls that are answered `authorization_pending` before the approval.
    pub pending_polls: usize,
    /// Every request: its path, its form, and its Authorization header.
    pub requests: Vec<(String, Form, Option<String>)>,
    /// When the last of them came.
    pub asked_at: Option<Instant>,
    issued: usize,
    codes: HashMap<String, Code>,
    refresh: HashMap<String, Refresh>,
    dead: HashSet<usize>,
    sign_ins: usize,
    devices: HashMap<String, Device>,
    polling: bool,
    /// Two polls were open at once.
    pub overlapped: bool,
}

impl World {
    pub fn count(&self, path: &str) -> usize {
        self.requests.iter().filter(|(p, ..)| p == path).count()
    }

    /// How often a grant was asked for.
    pub fn grants(&self, grant: &str) -> usize {
        let is_it = |form: &Form| form.get("grant_type").is_some_and(|g| g == grant);
        self.requests.iter().filter(|(_, f, _)| is_it(f)).count()
    }

    pub fn last(&self, path: &str) -> &(String, Form, Option<String>) {
        let mut all = self.requests.iter().rev();
        all.find(|(p, ..)| p == path).expect("a request there")
    }

    /// Whether this refresh token still works.
    pub fn is_alive(&self, refresh_token: &str) -> bool {
        self.refresh
            .get(refresh_token)
            .is_some_and(|r| r.spent.is_none() && !self.dead.contains(&r.sign_in))
    }

    /// How many sign-ins the provider has that were not ended.
    pub fn living(&self) -> usize {
        let sign_ins = 1..=self.sign_ins;
        sign_ins.filter(|s| !self.dead.contains(s)).count()
    }

    fn new_refresh(&mut self, sign_in: usize) -> String {
        self.issued += 1;
        let token = format!("rt-canary-{}", self.issued);
        let refresh = Refresh {
            sign_in,
            ..Refresh::default()
        };
        self.refresh.insert(token.clone(), refresh);
        token
    }

    fn end(&mut self, sign_in: usize) {
        if self.revokes_all {
            self.dead.extend(0..=self.sign_ins);
        } else {
            self.dead.insert(sign_in);
        }
    }
}

#[derive(Clone)]
pub struct Issuer {
    pub url: String,
    world: Arc<Mutex<World>>,
}

impl Issuer {
    /// Pause the clock once `path` has been asked for, and not before: a paused
    /// clock runs on to the next timer while the network is waited for.
    pub async fn pause_at(&self, path: &str) {
        self.pause_after(path, 0).await;
    }

    /// The same, once it has been asked for more often than `before`.
    async fn pause_after(&self, path: &str, before: usize) {
        let asked = async {
            while self.world().count(path) <= before {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let asked = tokio::time::timeout(Duration::from_secs(30), asked).await;
        asked.unwrap_or_else(|_| panic!("nobody asked for {path}"));
        tokio::time::pause();
    }

    /// Lose every answer from now on, the first with the tokens in it. Beside
    /// a wait for a code: once that has asked, a paused clock runs on to the
    /// code's end, and no answer that it is too quick for is a found one.
    pub async fn lose_every_answer(&self) {
        let away = || Fault::Answer(503, json!({}));
        let faults = std::iter::once(Fault::Drop).chain((0..100).map(|_| away()));
        let before = {
            let mut world = self.world();
            world.faults.extend(faults);
            world.count("/token")
        };
        self.pause_after("/token", before).await;
    }

    pub async fn start() -> Issuer {
        Issuer::start_at("").await
    }

    /// With a path under the host, as Keycloak's realms have.
    pub async fn start_at(path: &str) -> Issuer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{path}", listener.local_addr().unwrap());
        let issuer = Issuer {
            url,
            world: Arc::new(Mutex::new(World {
                subject: "ada".into(),
                expires_in: 900,
                ..World::default()
            })),
        };
        let routes = Router::new()
            .route("/.well-known/openid-configuration", get(document))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/revoke", post(revoke))
            .route("/device", post(device))
            .route("/jwks", get(jwks))
            .route("/userinfo", get(userinfo))
            .with_state(issuer.clone());
        let app = match path {
            "" => routes,
            path => Router::new().nest(path, routes),
        };
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        issuer
    }

    pub fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }

    fn log(&self, path: &str, headers: &HeaderMap, body: &str) -> Form {
        let form: Form = form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        let auth = headers.get(header::AUTHORIZATION);
        let auth = auth.map(|value| value.to_str().unwrap().to_owned());
        let request = (path.to_owned(), form.clone(), auth);
        let mut world = self.world();
        world.requests.push(request);
        world.asked_at = Some(Instant::now());
        drop(world);
        form
    }

    async fn late(&self, path: &str) {
        if self.world().late == Some(path) {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    }

    /// Play the person with a browser: open the authorize URL, sign in, and
    /// say where the browser was sent back to.
    pub async fn browse(&self, authorize_url: &str) -> Url {
        let no_redirects = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let answer = no_redirects.get(authorize_url).send().await.unwrap();
        assert_eq!(answer.status(), 303, "{}", answer.text().await.unwrap());
        let location = answer.headers()[header::LOCATION].to_str().unwrap();
        Url::parse(location).unwrap()
    }

    fn id_token(&self, subject: &str, nonce: Option<&str>) -> String {
        let now = unix_now();
        let mut claims = json!({
            "iss": self.url, "aud": CLIENT, "sub": format!("u-{subject}"),
            "iat": now, "exp": now + 600, "auth_time": now,
            "email": format!("{subject}@example.test"), "name": "Ada Example",
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        let world = self.world();
        lay_over(&mut claims, &world.claims);
        if world.ml_dsa {
            MlDsaTestKey::primary().mint_with_typ(Some("JWT"), &claims)
        } else {
            TestKey::primary().mint(&claims)
        }
    }
}

pub fn unix_now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.unwrap().as_secs()
}

pub fn client() -> reqwest::Client {
    reqwest::Client::new()
}

/// Lay `over` on an object; `null` takes a member away.
fn lay_over(under: &mut Value, over: &Value) {
    for (name, value) in over.as_object().into_iter().flatten() {
        if value.is_null() {
            under.as_object_mut().unwrap().remove(name);
        } else {
            under[name] = value.clone();
        }
    }
}

fn refuse(error: &str) -> Response {
    let body = json!({ "error": error, "error_description": "no rt-canary-1 for you" });
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

async fn document(State(issuer): State<Issuer>, headers: HeaderMap) -> Response {
    issuer.log("/discovery", &headers, "");
    issuer.late("/discovery").await;
    let url = &issuer.url;
    let mut document = json!({
        "issuer": url,
        "authorization_endpoint": format!("{url}/authorize"),
        "token_endpoint": format!("{url}/token"),
        "revocation_endpoint": format!("{url}/revoke"),
        "device_authorization_endpoint": format!("{url}/device"),
        "jwks_uri": format!("{url}/jwks"),
        "userinfo_endpoint": format!("{url}/userinfo"),
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
    });
    lay_over(&mut document, &issuer.world().document);
    if let Some(status) = document.get("status").and_then(Value::as_u64) {
        let status = StatusCode::from_u16(status as u16).unwrap();
        return (status, "<html>canary</html>").into_response();
    }
    if let Some(elsewhere) = document.get("redirect").and_then(Value::as_str) {
        let to = [(header::LOCATION, elsewhere.to_owned())];
        return (StatusCode::FOUND, to).into_response();
    }
    Json(document).into_response()
}

async fn authorize(State(issuer): State<Issuer>, RawQuery(query): RawQuery) -> Response {
    let asked = issuer.log("/authorize", &HeaderMap::new(), &query.unwrap_or_default());
    let bad = |why: &str| (StatusCode::BAD_REQUEST, why.to_owned()).into_response();
    if asked.get("response_type").map(String::as_str) != Some("code") {
        return bad("response_type");
    }
    if asked.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return bad("PKCE");
    }
    let mut world = issuer.world();
    world.issued += 1;
    let code = format!("code-canary-{}", world.issued);
    let subject = world.subject.clone();
    world.codes.insert(
        code.clone(),
        Code {
            challenge: asked["code_challenge"].clone(),
            redirect_uri: asked["redirect_uri"].clone(),
            nonce: asked.get("nonce").cloned(),
            subject,
            redeemed: None,
        },
    );
    let mut back = Url::parse(&asked["redirect_uri"]).unwrap();
    let mut answer = vec![
        ("code", Some(code)),
        ("state", asked.get("state").cloned()),
        ("iss", Some(issuer.url.clone())),
    ];
    for (name, value) in &world.redirect {
        answer.retain(|(n, _)| n != name);
        answer.push((name, value.clone()));
    }
    for (name, value) in answer {
        if let Some(value) = value {
            back.query_pairs_mut().append_pair(name, &value);
        }
    }
    (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, back.to_string())],
    )
        .into_response()
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

async fn token(State(issuer): State<Issuer>, headers: HeaderMap, body: String) -> Response {
    let form = issuer.log("/token", &headers, &body);
    let fault = issuer.world().faults.pop_front();
    match &fault {
        Some(Fault::Answer(status, body)) => {
            let status = StatusCode::from_u16(*status).unwrap();
            return (status, Json(body.clone())).into_response();
        }
        Some(Fault::Redirect(to)) => {
            let to = [(header::LOCATION, to.clone())];
            return (StatusCode::TEMPORARY_REDIRECT, to).into_response();
        }
        _ => {}
    }
    let answer = match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => redeem(&issuer, &form),
        Some("refresh_token") => refresh(&issuer, &form),
        Some("urn:ietf:params:oauth:grant-type:device_code") => poll(&issuer, &form).await,
        _ => Err("unsupported_grant_type"),
    };
    let answer = match answer {
        Ok(tokens) => tokens,
        Err(error) => return refuse(error),
    };
    match fault {
        Some(Fault::Truncate) => {
            let whole = answer.to_string();
            whole[..whole.len() / 2].to_owned().into_response()
        }
        Some(Fault::Drop) => {
            let whole = answer.to_string();
            let half = whole[..whole.len() / 2].to_owned();
            let broken = Err(std::io::Error::other("dropped"));
            Body::from_stream(stream::iter([Ok(half), broken])).into_response()
        }
        Some(Fault::Gate(gate)) => {
            gate.notified().await;
            Json(answer).into_response()
        }
        Some(Fault::Hold(time)) => {
            tokio::time::sleep(time).await;
            Json(answer).into_response()
        }
        _ => Json(answer).into_response(),
    }
}

/// The tokens of a new sign-in.
fn signed_in(issuer: &Issuer, subject: &str, nonce: Option<&str>) -> Value {
    let id_token = issuer.id_token(subject, nonce);
    let mut world = issuer.world();
    world.sign_ins += 1;
    let sign_in = world.sign_ins;
    let refresh_token = world.new_refresh(sign_in);
    let mut tokens = json!({
        "access_token": format!("at-canary-{}", world.issued),
        "token_type": "Bearer", "expires_in": world.expires_in,
        "refresh_token": refresh_token, "id_token": id_token,
    });
    lay_over(&mut tokens, &world.tokens);
    tokens
}

fn redeem(issuer: &Issuer, form: &Form) -> Result<Value, &'static str> {
    let presented = form.get("code").ok_or("invalid_request")?;
    let mut world = issuer.world();
    let mut code = world.codes.remove(presented).ok_or("invalid_grant")?;
    // As slauth: a code that is used twice ends what it was used for.
    if let Some(sign_in) = code.redeemed {
        world.end(sign_in);
        return Err("invalid_grant");
    }
    drop(world);
    let verified =
        form.get("code_verifier").map(|v| challenge(v)).as_ref() == Some(&code.challenge);
    if !verified || form.get("redirect_uri") != Some(&code.redirect_uri) {
        return Err("invalid_grant");
    }
    let tokens = signed_in(issuer, &code.subject, code.nonce.as_deref());
    let mut world = issuer.world();
    code.redeemed = Some(world.sign_ins);
    world.codes.insert(presented.clone(), code);
    Ok(tokens)
}

fn refresh(issuer: &Issuer, form: &Form) -> Result<Value, &'static str> {
    let mut world = issuer.world();
    let presented = form.get("refresh_token").ok_or("invalid_request")?;
    let no_rotation = world.no_rotation;
    let found = world.refresh.get_mut(presented).ok_or("invalid_grant")?;
    let sign_in = found.sign_in;
    let good = match found.spent {
        _ if no_rotation => true,
        None => {
            found.spent = Some(Instant::now());
            true
        }
        Some(at) if at.elapsed() < GRACE && !found.forgiven => {
            found.forgiven = true;
            true
        }
        Some(_) => false,
    };
    if !good {
        world.end(sign_in);
    }
    if world.dead.contains(&sign_in) {
        return Err("invalid_grant");
    }
    let next = (!no_rotation).then(|| world.new_refresh(sign_in));
    world.issued += 1;
    let mut tokens = json!({
        "access_token": format!("at-canary-{}", world.issued),
        "token_type": "Bearer", "expires_in": world.expires_in, "refresh_token": next,
    });
    lay_over(&mut tokens, &world.tokens);
    Ok(tokens)
}

async fn revoke(State(issuer): State<Issuer>, headers: HeaderMap, body: String) -> Response {
    let form = issuer.log("/revoke", &headers, &body);
    let slow = issuer.world().slow;
    tokio::time::sleep(slow).await;
    let mut world = issuer.world();
    if let Some(found) = form.get("token").and_then(|t| world.refresh.get(t)) {
        let sign_in = found.sign_in;
        world.end(sign_in);
    }
    StatusCode::OK.into_response()
}

async fn device(State(issuer): State<Issuer>, headers: HeaderMap, body: String) -> Response {
    let form = issuer.log("/device", &headers, &body);
    issuer.late("/device").await;
    let mut world = issuer.world();
    if let Some(error) = world.device.get("error").and_then(Value::as_str) {
        return refuse(error);
    }
    world.issued += 1;
    let code = format!("device-canary-{}", world.issued);
    let device = Device {
        challenge: form.get("code_challenge").cloned(),
        redeemed: None,
    };
    world.devices.insert(code.clone(), device);
    let mut answer = json!({
        "device_code": code, "user_code": "WDJB-MJHT",
        "verification_uri": format!("{}/device-page", issuer.url),
        "verification_uri_complete": format!("{}/device-page?user_code=WDJB-MJHT", issuer.url),
        "expires_in": 600, "interval": 1,
    });
    lay_over(&mut answer, &world.device);
    Json(answer).into_response()
}

async fn poll(issuer: &Issuer, form: &Form) -> Result<Value, &'static str> {
    {
        let mut world = issuer.world();
        world.overlapped |= std::mem::replace(&mut world.polling, true);
    }
    // Long enough for a second poll to be seen beside this one.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut world = issuer.world();
    world.polling = false;
    if world.pending_polls > 0 {
        world.pending_polls -= 1;
        return Err("authorization_pending");
    }
    let code = form.get("device_code").ok_or("invalid_request")?;
    let found = world.devices.get_mut(code).ok_or("invalid_grant")?;
    let verified = form.get("code_verifier").map(|v| challenge(v)) == found.challenge;
    if !verified {
        return Err("invalid_grant");
    }
    // As slauth: a code that is used twice ends what it was used for.
    if let Some(sign_in) = found.redeemed {
        world.end(sign_in);
        return Err("invalid_grant");
    }
    let subject = world.subject.clone();
    drop(world);
    let tokens = signed_in(issuer, &subject, None);
    let mut world = issuer.world();
    let sign_in = world.sign_ins;
    world.devices.get_mut(code).unwrap().redeemed = Some(sign_in);
    Ok(tokens)
}

async fn jwks(State(issuer): State<Issuer>, headers: HeaderMap) -> Response {
    issuer.log("/jwks", &headers, "");
    let json = [(header::CONTENT_TYPE, "application/json")];
    let keys = MlDsaTestKey::primary().jwks_json_with(TestKey::primary());
    (json, keys).into_response()
}

async fn userinfo(State(issuer): State<Issuer>, request: Request) -> Response {
    issuer.log("/userinfo", request.headers(), "");
    let answer = issuer.world().userinfo.clone();
    if let Some(status) = answer.get("status").and_then(Value::as_u64) {
        let status = StatusCode::from_u16(status as u16).unwrap();
        let mut page = (status, "<html>canary</html>").into_response();
        if let Some(challenge) = answer.get("challenge").and_then(Value::as_str) {
            let headers = page.headers_mut();
            headers.insert(header::WWW_AUTHENTICATE, challenge.parse().unwrap());
        }
        return page;
    }
    Json(answer).into_response()
}
