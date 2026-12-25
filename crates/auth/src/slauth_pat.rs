//! slauth personal access tokens, validated by asking slauth.
//!
//! slauth issues `slp_live_…` PATs and resolves them at its validate endpoint:
//! `POST /api/v1/pat/validate` with `Authorization: Bearer <pat>`,
//! `Content-Length: 0` and an empty body (the length stated, as httpx states
//! it, because an HTTP/1.1 front end such as Google's answers a `POST`
//! without one with a 411), answered — once the header is acceptable — with
//! a 200 carrying
//! `{"valid": bool, "identity_id": uuid | null, "reason": string | null}`
//! (slauth `backend-rs/src/http/pat.rs`). [`PatValidator`] is that call and
//! nothing more: the Rust twin of stridelabs-python's `PATValidator`
//! (`stridelabs/auth/pat.py`), whose outcomes and messages it reproduces.
//! Caching is the consumer's to layer on top, since a cache's store and TTL
//! are app-specific, and so is what a PAT may do: slauth's answer carries an
//! identity and no scopes.
//!
//! **That endpoint says whose PAT it is, not whether its holder may use this
//! app.** A validator built with `PatValidator::introspecting` (feature
//! `introspection`) asks slauth's `/oauth2/introspect` instead, as this app,
//! and refuses a PAT whose holder may not use it. The rest of these module
//! docs describe the validate endpoint; the `introspection` module has the
//! other's outcomes.
//!
//! Not to be confused with [`crate::pat`], which deals in tokens a service
//! issues for itself and looks up in its own database.
//!
//! # Outcomes
//!
//! | What happened | Result |
//! |---|---|
//! | not `slp_live_` + 43 characters ([`is_slauth_pat`]) | `Rejected("Invalid PAT format")`, without calling slauth |
//! | the answer came from anywhere but the validate URL (a redirect was followed elsewhere) | `Unavailable("Authentication service error")` |
//! | no complete answer within [`PAT_VALIDATION_TIMEOUT`] | `Unavailable("Authentication service timeout")` |
//! | any other transport failure | `Unavailable("Authentication service unavailable")` |
//! | a body over [`MAX_ANSWER_BYTES`] | `Unavailable("Authentication service error")` |
//! | HTTP 401 | `Rejected("Invalid or expired PAT")` |
//! | any other status but 200, a 3xx included | `Unavailable("Authentication service error")` |
//! | a body that is not a JSON object, or names a member twice | `Unavailable("Authentication service error")` |
//! | `valid` anything but `true` | `Rejected(<reason>)` for one of slauth's four reason codes, else `Rejected("Invalid token")` |
//! | `identity_id` not a UUID | `Unavailable("Authentication service error")` |
//! | otherwise | `Ok(identity_id)` |
//!
//! [`PatValidationError::Rejected`] is the caller's credential failing (a
//! 401). [`PatValidationError::Unavailable`] is slauth's outage, or this
//! service's misconfiguration, and never a verdict on the token (a 503).
//!
//! # Where this parts from Python, and why
//!
//! Python's behaviour is kept wherever it is defined. Where it is not — an
//! unhandled exception, or a case the type system here cannot express —
//! the answer is the nearest defined one:
//!
//! - A token that cannot travel in an HTTP header (a control character in
//!   it) is `Rejected("Invalid PAT format")`, without a call. httpx raises
//!   on it — for some characters an error Python maps to a 503, for others
//!   an unhandled exception — and no slauth PAT is shaped like that.
//! - JSON that is not an object is `Unavailable("Authentication service
//!   error")`; Python's `data.get` raised an unhandled `AttributeError`.
//! - So is an object that names a member twice, `valid` or any other;
//!   Python's `json` kept the last copy.
//! - `reason` passes through only as one of slauth's own codes
//!   (`invalid_format`, `not_found`, `revoked`, `expired`: the whole of
//!   slauth's vocabulary); anything else — another string, `null`, a
//!   non-string, an absent one — is `"Invalid token"`. Python passed any
//!   value through, which lets an endpoint that echoes its request put the
//!   token, or the URL, into an error.
//! - `identity_id` is parsed by `uuid` (hyphenated, simple, braced or URN);
//!   Python's `UUID()` also tolerates stray hyphens. slauth sends the
//!   hyphenated form.
//! - The 5 s timeout is one deadline for the whole exchange (reqwest's),
//!   where httpx's 5 s applied to each phase separately.
//! - **The client must follow no redirects.** httpx followed none, so a 3xx
//!   was a service error; reqwest follows them by the injected client's
//!   policy, and the client is the consumer's (its TLS stack and roots are
//!   their choice). So **build it with `reqwest::redirect::Policy::none()`**:
//!   then every 3xx is the service error Python made of it, and no
//!   redirect's answer is ever read as slauth's verdict.
//!
//!   With a following client, a check remains as defence in depth, and it is
//!   only that: an answer whose final URL is not the one requested — a
//!   redirect to another origin, or another path — is a service error,
//!   whatever it says. It **cannot see** a redirect that ends where it
//!   started: `POST /validate` → `303` → `GET /validate` has the requested
//!   URL as its final one, so whatever that `GET` is answered with — a
//!   `valid: true`, a 401 where slauth was really unavailable — decides
//!   (`a_redirect_back_to_the_validate_url_is_invisible_to_a_following_client`
//!   pins it). (reqwest drops `Authorization` from a redirect that leaves
//!   the origin, so the PAT itself does not follow one there.)
//! - The body is read to at most [`MAX_ANSWER_BYTES`]; Python read any size.
//!
//! # Never the token, never the URL
//!
//! A [`PatValidationError`] holds one of the fixed messages above, or one
//! of slauth's four reason codes, and nothing else. The `warn` line each
//! `Unavailable` outcome logs (as Python logs one) names the failure and
//! never the token or the URL: a `reqwest::Error` is rendered
//! `without_url()`, because the validate URL is configuration, and
//! configuration can carry a credential. [`PatValidator`]'s `Debug` prints
//! the URL as `scheme://host[:port]/path`, like [`crate::SlauthConfig`]'s,
//! and the request's `Authorization` value is marked sensitive.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderValue, AUTHORIZATION, CONTENT_LENGTH, USER_AGENT};
use reqwest::StatusCode;
use uuid::Uuid;

use crate::answer;
use crate::app_name::AppName;
#[cfg(feature = "introspection")]
use crate::config::redact_issuer;
use crate::config::{redact_url, SlauthConfig};
#[cfg(feature = "introspection")]
use crate::introspection::Introspector;
use crate::json::Json;

/// The prefix of every slauth-issued PAT.
pub const SLAUTH_PAT_PREFIX: &str = "slp_live_";

/// Characters after [`SLAUTH_PAT_PREFIX`]: slauth's body is 32 random bytes
/// as base64url without padding (`secrets.token_urlsafe(32)`).
const SLAUTH_PAT_BODY_CHARS: usize = 43;

/// The bound on one validation, connect to last body byte. Python's default
/// (`SlauthConfig.pat_timeout_seconds`).
pub const PAT_VALIDATION_TIMEOUT: Duration = Duration::from_secs(5);

/// The most of an answer's body that is read. slauth's answer is under 100
/// bytes; anything this large is not slauth answering, and reading it
/// unbounded would hand whatever does answer the process's memory.
pub const MAX_ANSWER_BYTES: usize = 16 * 1024;

/// The longest an introspected answer may be cached, whatever TTL an app
/// configures: how long a revoked PAT, a person who lost the app, or a
/// disabled account can keep working in it.
pub const INTROSPECTION_CACHE_MAX_TTL: Duration = Duration::from_secs(300);

/// Every `reason` slauth gives with `valid: false` (`classify` in slauth's
/// `backend-rs/src/http/pat.rs`). Only these pass through to an error.
const SLAUTH_REASONS: [&str; 4] = ["invalid_format", "not_found", "revoked", "expired"];

const INVALID_FORMAT: &str = "Invalid PAT format";
pub(crate) const INVALID_OR_EXPIRED: &str = "Invalid or expired PAT";
const DEFAULT_REASON: &str = "Invalid token";
pub(crate) const SERVICE_ERROR: &str = "Authentication service error";
pub(crate) const SERVICE_TIMEOUT: &str = "Authentication service timeout";
pub(crate) const SERVICE_UNAVAILABLE: &str = "Authentication service unavailable";

/// Whether `token` has the shape of a slauth PAT: [`SLAUTH_PAT_PREFIX`] and
/// then exactly 43 characters.
///
/// Python's `is_pat_token`, to the letter: characters are Unicode scalar
/// values (Python's `len`), and their alphabet is not checked. A `true` says
/// nothing about validity — only slauth knows that.
///
/// To route a bearer token, test the prefix alone
/// (`token.starts_with(SLAUTH_PAT_PREFIX)`) and let
/// [`PatValidator::validate`] refuse a wrong shape, as the Python MCP
/// verifier does: a mangled slauth PAT is then refused as a PAT rather than
/// tried as a JWT.
pub fn is_slauth_pat(token: &str) -> bool {
    token
        .strip_prefix(SLAUTH_PAT_PREFIX)
        .is_some_and(|body| body.chars().count() == SLAUTH_PAT_BODY_CHARS)
}

/// Why a PAT was not resolved to an identity.
///
/// `Display` is the reason alone, as Python's `str(PATValidationError)` is,
/// so a consumer can put it in a response body unchanged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatValidationError {
    /// Not a valid slauth PAT: malformed, unknown, revoked or expired. The
    /// caller's credential failing — a 401. `reason` is a fixed message here
    /// or one of slauth's codes (`invalid_format`, `not_found`, `revoked`,
    /// `expired`).
    #[error("{reason}")]
    Rejected { reason: String },
    /// slauth gave no usable answer: down, slow, or answering something
    /// this client does not understand. Not a verdict on the token — a 503.
    #[error("{reason}")]
    Unavailable { reason: String },
}

impl PatValidationError {
    pub(crate) fn rejected(reason: &str) -> PatValidationError {
        PatValidationError::Rejected {
            reason: reason.to_owned(),
        }
    }

    pub(crate) fn unavailable(reason: &str) -> PatValidationError {
        PatValidationError::Unavailable {
            reason: reason.to_owned(),
        }
    }
}

/// What slauth said about a valid PAT: [`PatValidator::resolve`]'s answer.
///
/// The validate endpoint names only an identity, so there `expires_at` and
/// `scope` are always `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidatedPat {
    /// The slauth identity the PAT belongs to.
    pub identity: Uuid,
    /// When the PAT expires, in Unix seconds; `None` when slauth named no
    /// expiry.
    pub expires_at: Option<u64>,
    /// The scopes slauth granted, which **narrow** the app's own ceiling and
    /// never widen it: `None` leaves the ceiling as it is, and an empty set
    /// grants nothing. slauth's PATs carry none today.
    pub scope: Option<BTreeSet<String>>,
}

impl ValidatedPat {
    /// Until when (Unix seconds) an app may serve this **introspected**
    /// answer from its own cache: `asked_at` plus `ttl`, `ttl` cut to
    /// [`INTROSPECTION_CACHE_MAX_TTL`], and never past
    /// [`expires_at`](ValidatedPat::expires_at).
    ///
    /// `asked_at` is the time read *before* slauth was asked. Store the
    /// deadline with the answer and treat a read at or after it as a miss;
    /// one that is not in the future is an answer not to cache. A
    /// [`PatValidationError`] is never cached. `stridelabs-mcp`'s
    /// `SlauthPatCredential` does all of this itself.
    pub fn cache_deadline(&self, asked_at: u64, ttl: Duration) -> u64 {
        let ttl = ttl.min(INTROSPECTION_CACHE_MAX_TTL).as_secs();
        let deadline = asked_at.saturating_add(ttl);
        self.expires_at
            .map_or(deadline, |expires_at| deadline.min(expires_at))
    }
}

/// How a [`PatValidator`] asks slauth.
#[derive(Clone)]
enum Method {
    /// `POST /api/v1/pat/validate`: whose PAT is this?
    Validate {
        url: Arc<str>,
        http: reqwest::Client,
        timeout: Duration,
        app_name: Option<AppName>,
    },
    /// `POST /oauth2/introspect`, as this app: may its holder use me?
    #[cfg(feature = "introspection")]
    Introspect {
        introspector: Introspector,
        audience: Arc<str>,
    },
}

/// Validates slauth PATs by asking slauth: at its validate endpoint
/// ([`PatValidator::new`]), or by introspection as this app
/// (`PatValidator::introspecting`, feature `introspection`). Stateless:
/// every call is one request. Neither falls back to the other.
///
/// Cheap to clone (the URL is shared, and a `reqwest::Client` is an `Arc`
/// already). Build it once with a client of the service's, so validations
/// reuse its connection pool and its TLS stack — which, as everywhere in
/// this crate, is the consumer's choice.
///
/// **That client must not follow redirects**: build it with
/// `reqwest::redirect::Policy::none()` (a client of its own if the service's
/// shared one follows them). With a following client, a redirect back to the
/// validate URL itself is indistinguishable from slauth answering, so its
/// answer would be taken as the verdict; the final-URL check catches only a
/// redirect that ends somewhere else (module docs).
#[derive(Clone)]
pub struct PatValidator {
    method: Method,
}

impl fmt::Debug for PatValidator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("PatValidator");
        match &self.method {
            Method::Validate {
                url,
                http: _,
                timeout,
                app_name,
            } => debug
                .field("validate_url", &redact_url(url))
                // Never the client itself: reqwest::Client's Debug prints its
                // default headers, and an injected client may carry credentials.
                .field("http", &format_args!("reqwest::Client {{ .. }}"))
                .field("timeout", timeout)
                .field("app_name", app_name),
            #[cfg(feature = "introspection")]
            Method::Introspect {
                introspector,
                audience,
            } => debug
                .field("introspector", introspector)
                // An audience can be a URL, printed as an issuer is.
                .field("audience", &redact_issuer(audience)),
        };
        debug.finish()
    }
}

impl PatValidator {
    /// A validator calling `validate_url` — slauth's
    /// `…/api/v1/pat/validate` — with `http`, which **must not follow
    /// redirects** (`reqwest::redirect::Policy::none()`; see the type docs).
    ///
    /// The URL is not checked here: one that cannot be requested makes
    /// every validation `Unavailable("Authentication service
    /// unavailable")`, a misconfiguration that shows up as an outage rather
    /// than as a wave of rejected tokens.
    pub fn new(validate_url: impl Into<String>, http: reqwest::Client) -> PatValidator {
        PatValidator {
            method: Method::Validate {
                url: Arc::from(validate_url.into()),
                http,
                timeout: PAT_VALIDATION_TIMEOUT,
                app_name: None,
            },
        }
    }

    /// A validator that introspects each PAT as this app, and accepts only
    /// an answer naming `audience`: the name the surface it guards goes by
    /// at slauth (the app's API audience for REST, the resource URL for
    /// MCP). One introspector serves several validators.
    ///
    /// The outcomes are the `introspection` module's. It never calls
    /// `/api/v1/pat/validate`, whatever introspection answers.
    #[cfg(feature = "introspection")]
    pub fn introspecting(introspector: Introspector, audience: impl Into<String>) -> PatValidator {
        PatValidator {
            method: Method::Introspect {
                introspector,
                audience: Arc::from(audience.into()),
            },
        }
    }

    /// A validator for `config.pat_validate_url`, or `None` when the config
    /// names none — a service that takes no slauth PATs. An empty URL is
    /// none, as Python's `if not config.pat_validate_url` has it.
    ///
    /// The same precondition as [`PatValidator::new`]: `http` **must not
    /// follow redirects** (`reqwest::redirect::Policy::none()`). Handed a
    /// redirect-following client (e.g. `reqwest::Client::new()`), a redirect
    /// back to the validate URL is followed invisibly and its answer trusted;
    /// see the [module docs](self) for why the final-URL check cannot catch it.
    pub fn from_config(config: &SlauthConfig, http: reqwest::Client) -> Option<PatValidator> {
        config
            .pat_validate_url
            .as_deref()
            .filter(|url| !url.is_empty())
            .map(|url| PatValidator::new(url, http))
    }

    /// Replace the timeout ([`PAT_VALIDATION_TIMEOUT`] by default).
    ///
    /// For tests, so a slow slauth can be simulated without a 5 s wait; the
    /// default is the contract. An introspecting validator's can only be
    /// shortened.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> PatValidator {
        match &mut self.method {
            Method::Validate { timeout: held, .. } => *held = timeout,
            #[cfg(feature = "introspection")]
            Method::Introspect { introspector, .. } => {
                *introspector = introspector.clone().with_timeout(timeout);
            }
        }
        self
    }

    /// Name the app in each validation's `User-Agent`:
    /// `stridelabs-auth/<version> (<app>)`, set on the request, so it
    /// replaces whatever the client sets for this request only. None by
    /// default, and without one the request is built as it always was.
    #[must_use]
    pub fn with_app_name(mut self, app: &AppName) -> PatValidator {
        match &mut self.method {
            Method::Validate { app_name, .. } => *app_name = Some(app.clone()),
            #[cfg(feature = "introspection")]
            Method::Introspect { introspector, .. } => {
                *introspector = introspector.clone().with_app_name(app);
            }
        }
        self
    }

    /// The app this validator names in its requests
    /// ([`PatValidator::with_app_name`]).
    pub fn app_name(&self) -> Option<&AppName> {
        match &self.method {
            Method::Validate { app_name, .. } => app_name.as_ref(),
            #[cfg(feature = "introspection")]
            Method::Introspect { introspector, .. } => introspector.app_name(),
        }
    }

    /// The audience an introspecting validator requires, or `None` for one
    /// that asks the validate endpoint. `Some` means each answer is about
    /// this app, and its caching is bounded
    /// ([`ValidatedPat::cache_deadline`]).
    pub fn expected_audience(&self) -> Option<&str> {
        match &self.method {
            Method::Validate { .. } => None,
            #[cfg(feature = "introspection")]
            Method::Introspect { audience, .. } => Some(audience),
        }
    }

    /// Resolve `pat` to the slauth identity it belongs to:
    /// [`PatValidator::resolve`]'s, without the rest.
    ///
    /// See the module docs for every outcome.
    pub async fn validate(&self, pat: &str) -> Result<Uuid, PatValidationError> {
        self.resolve(pat).await.map(|pat| pat.identity)
    }

    /// Resolve `pat` to everything slauth says about it: the identity, and
    /// from an introspecting validator its expiry and scope.
    ///
    /// The outcomes are [`PatValidator::validate`]'s.
    pub async fn resolve(&self, pat: &str) -> Result<ValidatedPat, PatValidationError> {
        if !is_slauth_pat(pat) {
            return Err(PatValidationError::rejected(INVALID_FORMAT));
        }
        match &self.method {
            Method::Validate {
                url,
                http,
                timeout,
                app_name,
            } => ask_validate(url, http, *timeout, app_name.as_ref(), pat)
                .await
                .map(|identity| ValidatedPat {
                    identity,
                    expires_at: None,
                    scope: None,
                }),
            #[cfg(feature = "introspection")]
            Method::Introspect {
                introspector,
                audience,
            } => introspector.introspect(pat, audience).await,
        }
    }
}

/// One call of slauth's validate endpoint, for a `pat` already known to be
/// shaped like one.
async fn ask_validate(
    validate_url: &str,
    http: &reqwest::Client,
    timeout: Duration,
    app_name: Option<&AppName>,
    pat: &str,
) -> Result<Uuid, PatValidationError> {
    // Built here rather than with `bearer_auth`, which defers a value
    // that is not a legal header to `send()` as a builder error — read
    // below as slauth being unavailable, when the fault is the token's.
    // Sensitive, so hyper and reqwest never print it in a `Debug`.
    let mut authorization = HeaderValue::try_from(format!("Bearer {pat}"))
        .map_err(|_| PatValidationError::rejected(INVALID_FORMAT))?;
    authorization.set_sensitive(true);

    // reqwest::Client has no default timeout, and the injected one may
    // not set one, so every request carries its own. Built first so the
    // URL compared below is the one reqwest actually requested (it moves
    // any userinfo out into a header).
    //
    // The length is stated by hand, as httpx states it: hyper writes no
    // `Content-Length` for an empty body (an empty `.body(..)` makes no
    // difference), and over HTTP/1.1 a front end that requires one —
    // Google's, in front of slauth on Cloud Run — answers a `POST`
    // without it with a 411, which made every PAT a 503. hyper keeps
    // a length set here and adds none of its own, so exactly one is sent.
    let mut request = http
        .post(validate_url)
        .header(AUTHORIZATION, authorization)
        .header(CONTENT_LENGTH, HeaderValue::from_static("0"))
        .timeout(timeout);
    if let Some(app) = app_name {
        request = request.header(USER_AGENT, app.user_agent().clone());
    }
    let request = request.build().map_err(transport_failure)?;
    let requested = request.url().clone();
    let mut response = http.execute(request).await.map_err(transport_failure)?;

    // Before anything the answer says, 401 included: a response from
    // wherever a redirect led is not slauth's validate endpoint
    // speaking, so neither its verdict nor its identity is trusted.
    if response.url() != &requested {
        tracing::warn!("slauth PAT validation was redirected; the answer is not trusted");
        return Err(PatValidationError::unavailable(SERVICE_ERROR));
    }

    let status = response.status();
    // Read in full before the status is looked at, as httpx's `post`
    // does: a body that times out or breaks off is the same transport
    // failure whatever status came before it. Chunk by chunk, so no
    // more than `MAX_ANSWER_BYTES` (plus one chunk) is ever held.
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_failure)? {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            tracing::warn!(
                limit = MAX_ANSWER_BYTES,
                "slauth PAT validation answer exceeded the size limit"
            );
            return Err(PatValidationError::unavailable(SERVICE_ERROR));
        }
        body.extend_from_slice(&chunk);
    }

    if status == StatusCode::UNAUTHORIZED {
        return Err(PatValidationError::rejected(INVALID_OR_EXPIRED));
    }
    if status != StatusCode::OK {
        tracing::warn!(%status, "unexpected slauth PAT validation status");
        return Err(PatValidationError::unavailable(SERVICE_ERROR));
    }

    let Some(answer) = answer::members(&body) else {
        tracing::warn!(
            "slauth PAT validation answered with something other than a JSON object, or one that \
             names a member twice"
        );
        return Err(PatValidationError::unavailable(SERVICE_ERROR));
    };

    // Python's `data.get("valid") is not True`: only the JSON literal
    // `true` validates — not `"true"`, not `1`, and not an absent
    // `valid` next to an `identity_id`.
    if answer.get("valid") != Some(&Json::Bool(true)) {
        // Only slauth's own vocabulary passes through: anything else is
        // text from an endpoint answering unlike slauth, and it could be
        // an echo of the request.
        let reason = answer
            .get("reason")
            .and_then(Json::as_str)
            .filter(|reason| SLAUTH_REASONS.contains(reason))
            .unwrap_or(DEFAULT_REASON);
        return Err(PatValidationError::rejected(reason));
    }

    answer
        .get("identity_id")
        .and_then(Json::as_str)
        .and_then(|identity| Uuid::parse_str(identity).ok())
        .ok_or_else(|| {
            // The value itself stays out of the log: it is whatever the
            // endpoint said, and it said something unexpected.
            tracing::warn!("slauth PAT validation answered valid without a UUID identity_id");
            PatValidationError::unavailable(SERVICE_ERROR)
        })
}

/// A request that produced no complete response: a timeout, or any other
/// transport failure (refused, reset, DNS, TLS, a body that broke off).
fn transport_failure(err: reqwest::Error) -> PatValidationError {
    // `without_url()`: a `reqwest::Error`'s `Display` otherwise ends
    // "for url (…)", query string included, and the validate URL is
    // configuration that can carry a credential.
    let timed_out = err.is_timeout();
    let err = err.without_url();
    if timed_out {
        tracing::warn!(error = %err, "slauth PAT validation timed out");
        PatValidationError::unavailable(SERVICE_TIMEOUT)
    } else {
        tracing::warn!(error = %err, "slauth PAT validation request failed");
        PatValidationError::unavailable(SERVICE_UNAVAILABLE)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use serde_json::{json, Value};
    use tracing_subscriber::fmt::MakeWriter;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    /// A well-formed PAT: the prefix and 43 base64url characters.
    const PAT: &str = "slp_live_Zq3-xY_7bN0pLmK2vR9sT4wU8aC1dE5fG6hJ0kMnOpQ";
    const VALIDATE_PATH: &str = "/api/v1/pat/validate";
    const IDENTITY: &str = "550e8400-e29b-41d4-a716-446655440000";

    fn identity() -> Uuid {
        Uuid::parse_str(IDENTITY).expect("a UUID")
    }

    /// A mock slauth answering `response` to a validation of [`PAT`],
    /// expecting exactly `calls` of them (asserted when it drops). A request
    /// with any other method, path or `Authorization` gets wiremock's 404 —
    /// a service error here — and misses the count, so it fails loudly too.
    async fn slauth(response: ResponseTemplate, calls: u64) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(VALIDATE_PATH))
            .and(header("authorization", format!("Bearer {PAT}").as_str()))
            .respond_with(response)
            .expect(calls)
            .mount(&server)
            .await;
        server
    }

    fn validate_url(server: &MockServer) -> String {
        format!("{}{VALIDATE_PATH}", server.uri())
    }

    fn validator(server: &MockServer) -> PatValidator {
        PatValidator::new(validate_url(server), reqwest::Client::new())
    }

    fn answer(body: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(body)
    }

    /// What validating [`PAT`] against a slauth answering `response` gives.
    async fn outcome(response: ResponseTemplate) -> Result<Uuid, PatValidationError> {
        let server = slauth(response, 1).await;
        validator(&server).validate(PAT).await
    }

    /// The error validating [`PAT`] against a slauth answering `response`.
    async fn failure(response: ResponseTemplate) -> PatValidationError {
        let server = slauth(response, 1).await;
        validator(&server)
            .validate(PAT)
            .await
            .expect_err("this answer must not validate")
    }

    fn rejected(reason: &str) -> PatValidationError {
        PatValidationError::Rejected {
            reason: reason.into(),
        }
    }

    fn unavailable(reason: &str) -> PatValidationError {
        PatValidationError::Unavailable {
            reason: reason.into(),
        }
    }

    #[test]
    fn is_slauth_pat_is_pythons_rule() {
        assert!(is_slauth_pat(PAT), "the fixture is well formed");
        let pat_of = |body: String| format!("{SLAUTH_PAT_PREFIX}{body}");

        assert!(is_slauth_pat(&pat_of("a".repeat(43))));
        // Characters, not bytes, and any characters at all.
        assert!(is_slauth_pat(&pat_of("é".repeat(43))));
        assert!(is_slauth_pat(&pat_of("!".repeat(43))));

        for not_a_pat in [
            String::new(),
            SLAUTH_PAT_PREFIX.to_owned(),
            pat_of("a".repeat(42)),
            pat_of("a".repeat(44)),
            // 43 bytes, 22 characters.
            pat_of(format!("{}a", "é".repeat(21))),
            format!("slp_test_{}", "a".repeat(43)),
            format!("SLP_LIVE_{}", "a".repeat(43)),
            format!(" {}", pat_of("a".repeat(42))),
            "eyJhbGciOiJSUzI1NiJ9.e30.sig".to_owned(),
        ] {
            assert!(!is_slauth_pat(&not_a_pat), "{not_a_pat:?}");
        }
    }

    #[tokio::test]
    async fn a_valid_pat_resolves_to_its_identity() {
        let server = slauth(
            answer(json!({ "valid": true, "identity_id": IDENTITY, "reason": null })),
            1,
        )
        .await;

        let identity_id = validator(&server).validate(PAT).await.expect("valid");

        assert_eq!(identity_id, identity());
        // The request itself: one POST, the PAT as a bearer token (the
        // mock's matchers), and no body.
        let requests = server.received_requests().await.expect("recording is on");
        assert_eq!(requests.len(), 1);
        assert!(requests[0].body.is_empty(), "the validation has no body");
    }

    #[tokio::test]
    async fn every_uuid_form_slauth_might_send_is_accepted() {
        for form in [
            IDENTITY.to_owned(),
            IDENTITY.to_uppercase(),
            IDENTITY.replace('-', ""),
            format!("{{{IDENTITY}}}"),
            format!("urn:uuid:{IDENTITY}"),
        ] {
            let server = slauth(answer(json!({ "valid": true, "identity_id": form })), 1).await;

            let identity_id = validator(&server).validate(PAT).await;

            assert_eq!(identity_id, Ok(identity()), "{form}");
        }
    }

    #[tokio::test]
    async fn slauths_verdict_is_a_rejection_with_its_reason() {
        for reason in ["invalid_format", "not_found", "revoked", "expired"] {
            let err = failure(answer(json!({
                "valid": false,
                "identity_id": null,
                "reason": reason,
            })))
            .await;

            assert_eq!(err, rejected(reason));
        }
    }

    #[tokio::test]
    async fn a_verdict_without_a_string_reason_is_the_fallback() {
        for body in [
            json!({ "valid": false }),
            json!({ "valid": false, "reason": null }),
            json!({ "valid": false, "reason": 5 }),
            json!({ "valid": false, "reason": ["revoked"] }),
        ] {
            let err = failure(answer(body.clone())).await;

            assert_eq!(err, rejected("Invalid token"), "{body}");
        }
    }

    #[tokio::test]
    async fn anything_but_valid_true_is_a_rejection() {
        // Each carries a good identity, so only `valid` decides.
        for valid in [json!("true"), json!(1), Value::Null, json!({})] {
            let err = failure(answer(json!({ "valid": valid, "identity_id": IDENTITY }))).await;

            assert_eq!(err, rejected("Invalid token"), "valid {valid}");
        }
        let err = failure(answer(json!({ "identity_id": IDENTITY }))).await;
        assert_eq!(err, rejected("Invalid token"), "no valid at all");
    }

    #[tokio::test]
    async fn a_401_is_a_rejection() {
        let err = failure(ResponseTemplate::new(401)).await;

        assert_eq!(err, rejected("Invalid or expired PAT"));
    }

    #[tokio::test]
    async fn any_other_status_is_a_service_error() {
        for status in [201, 204, 302, 400, 403, 404, 429, 500, 502, 503] {
            let body = json!({ "valid": true, "identity_id": IDENTITY });

            let err = failure(ResponseTemplate::new(status).set_body_json(body)).await;

            assert_eq!(err, unavailable("Authentication service error"), "{status}");
        }
    }

    #[tokio::test]
    async fn a_slow_slauth_is_a_timeout() {
        let server = slauth(
            answer(json!({ "valid": true, "identity_id": IDENTITY }))
                .set_delay(Duration::from_secs(5)),
            1,
        )
        .await;
        let validator = validator(&server).with_timeout(Duration::from_millis(100));

        let started = Instant::now();
        let err = validator.validate(PAT).await.unwrap_err();

        assert_eq!(err, unavailable("Authentication service timeout"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the injected timeout, not the answer, ended the call: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn the_default_timeout_is_five_seconds() {
        let validator = PatValidator::new("http://slauth.test/v", reqwest::Client::new());

        let debug = format!("{validator:?}");
        assert!(debug.contains("timeout: 5s"), "{debug}");
        assert_eq!(PAT_VALIDATION_TIMEOUT, Duration::from_secs(5));
    }

    #[tokio::test]
    async fn an_unreachable_slauth_is_unavailable() {
        // Nothing listens on port 1.
        let validator = PatValidator::new(
            format!("http://127.0.0.1:1{VALIDATE_PATH}"),
            reqwest::Client::new(),
        );

        let err = validator.validate(PAT).await.unwrap_err();

        assert_eq!(err, unavailable("Authentication service unavailable"));
    }

    #[tokio::test]
    async fn a_body_that_is_not_a_json_object_is_a_service_error() {
        for body in ["not json", "", "{", "[]", "\"valid\"", "null", "true", "5"] {
            let err = failure(ResponseTemplate::new(200).set_body_string(body)).await;

            assert_eq!(err, unavailable("Authentication service error"), "{body:?}");
        }
    }

    /// No verdict, whichever copy comes last: neither the identity nor a
    /// rejection.
    #[tokio::test]
    async fn an_answer_that_names_a_member_twice_is_a_service_error() {
        const OTHER: &str = "6f1c1b7e-2d4f-4c55-9a51-0d7e2b1f3a10";
        for members in [
            format!(r#""valid":false,"valid":true,"identity_id":"{IDENTITY}""#),
            format!(r#""valid":true,"valid":false,"identity_id":"{IDENTITY}""#),
            format!(r#""valid":true,"valid":true,"identity_id":"{IDENTITY}""#),
            format!(r#""valid":true,"identity_id":"{IDENTITY}","identity_id":"{OTHER}""#),
            format!(r#""valid":true,"identity_id":null,"identity_id":"{IDENTITY}""#),
            r#""valid":false,"reason":"revoked","reason":"expired""#.to_owned(),
        ] {
            let body = format!("{{{members}}}");
            let outcome = outcome(ResponseTemplate::new(200).set_body_string(body.as_str())).await;

            assert_eq!(
                outcome,
                Err(unavailable("Authentication service error")),
                "{body}"
            );
        }
    }

    /// serde_json's private raw-value marker, which a `Value` reads as the
    /// JSON in its string when `raw_value` is on (axum, a dev-dependency,
    /// turns it on here), is an object like any other: not `true`, not a
    /// UUID and not a reason.
    #[tokio::test]
    async fn a_marker_object_is_read_as_any_object_is() {
        let marker =
            |json: &str| format!(r#"{{"$serde_json::private::RawValue":{}}}"#, json!(json));
        let object = |json: &str| format!(r#"{{"x":{json}}}"#);
        assert_eq!(
            serde_json::from_str::<Value>(&marker("true")).expect("parses"),
            json!(true),
            "serde_json's raw_value is on in this build"
        );
        for wrap in [&marker as &dyn Fn(&str) -> String, &object] {
            for (members, expected) in [
                (
                    format!(r#""valid":{},"identity_id":"{IDENTITY}""#, wrap("true")),
                    rejected("Invalid token"),
                ),
                (
                    format!(
                        r#""valid":true,"identity_id":{}"#,
                        wrap(&format!("\"{IDENTITY}\""))
                    ),
                    unavailable("Authentication service error"),
                ),
                (
                    format!(r#""valid":false,"reason":{}"#, wrap("\"revoked\"")),
                    rejected("Invalid token"),
                ),
            ] {
                let body = format!("{{{members}}}");
                let outcome =
                    outcome(ResponseTemplate::new(200).set_body_string(body.as_str())).await;
                assert_eq!(outcome, Err(expected), "{body}");
            }
        }
    }

    #[tokio::test]
    async fn a_valid_answer_without_a_uuid_is_a_service_error() {
        for identity_id in [
            json!("not-a-uuid"),
            json!(""),
            json!("550e8400-e29b-41d4-a716-44665544000"),
            json!(5),
            Value::Null,
        ] {
            let err = failure(answer(json!({ "valid": true, "identity_id": identity_id }))).await;

            assert_eq!(
                err,
                unavailable("Authentication service error"),
                "{identity_id}"
            );
        }
        let err = failure(answer(json!({ "valid": true }))).await;
        assert_eq!(err, unavailable("Authentication service error"));
    }

    #[tokio::test]
    async fn a_malformed_pat_never_reaches_slauth() {
        // Any request at all is the bug: zero expected, whatever it carries.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(answer(json!({ "valid": true, "identity_id": IDENTITY })))
            .expect(0)
            .mount(&server)
            .await;
        let validator = validator(&server);
        let body = |tail: &str| format!("{SLAUTH_PAT_PREFIX}{}{tail}", "a".repeat(42));

        for not_a_pat in [
            String::new(),
            "not-a-pat".to_owned(),
            SLAUTH_PAT_PREFIX.to_owned(),
            body(""),
            body("aa"),
            format!("slp_test_{}", "a".repeat(43)),
            // Shaped like a PAT, but no HTTP header can carry it.
            body("\n"),
            body("\r"),
            body("\0"),
            body("\u{7f}"),
        ] {
            let err = validator.validate(&not_a_pat).await.unwrap_err();

            assert_eq!(err, rejected("Invalid PAT format"), "{not_a_pat:?}");
        }
    }

    #[test]
    fn from_config_reads_pat_validate_url() {
        let config = |pat_validate_url: Option<&str>| SlauthConfig {
            issuer: "https://auth.test".into(),
            jwks_url: "https://auth.test/jwks".into(),
            audience: "svc".into(),
            pat_validate_url: pat_validate_url.map(str::to_owned),
        };

        for none in [None, Some("")] {
            assert!(
                PatValidator::from_config(&config(none), reqwest::Client::new()).is_none(),
                "{none:?}"
            );
        }

        let validator = PatValidator::from_config(
            &config(Some("https://auth.test/api/v1/pat/validate")),
            reqwest::Client::new(),
        )
        .expect("a URL is configured");
        let debug = format!("{validator:?}");
        assert!(
            debug.contains(r#"validate_url: "https://auth.test/api/v1/pat/validate""#),
            "{debug}"
        );
        assert!(
            debug.contains(&format!("timeout: {PAT_VALIDATION_TIMEOUT:?}")),
            "{debug}"
        );
    }

    #[tokio::test]
    async fn a_reason_outside_slauths_vocabulary_is_the_fallback() {
        let server = MockServer::start().await;
        let url = validate_url(&server);
        let body = &PAT[SLAUTH_PAT_PREFIX.len()..];
        assert_eq!(body.chars().count(), 43, "the PAT body itself");

        for reason in [
            body.to_owned(),
            PAT.to_owned(),
            format!("not_found: Bearer {PAT}"),
            url.clone(),
            format!("POST {url}"),
            String::new(),
            "REVOKED".to_owned(),
            " revoked".to_owned(),
            "revoked ".to_owned(),
            "Invalid or expired PAT".to_owned(),
        ] {
            let mock = Mock::given(method("POST"))
                .and(path(VALIDATE_PATH))
                .respond_with(answer(json!({ "valid": false, "reason": reason })))
                .expect(1)
                .mount_as_scoped(&server)
                .await;

            let err = validator(&server).validate(PAT).await.unwrap_err();

            assert_eq!(err, rejected("Invalid token"), "reason {reason:?}");
            drop(mock);
        }
    }

    // --- redirects and the size cap -------------------------------------------

    /// A slauth that answers every validation with `status` and a
    /// `Location` of `location`, `calls` times. The 3xx carries a body that
    /// would validate, so when no redirect is followed, only its status can
    /// refuse it.
    async fn redirecting(status: u16, location: &str, calls: u64) -> MockServer {
        slauth(
            ResponseTemplate::new(status)
                .set_body_json(json!({ "valid": true, "identity_id": IDENTITY }))
                .insert_header("location", location),
            calls,
        )
        .await
    }

    #[tokio::test]
    async fn a_redirect_to_another_origin_is_not_trusted() {
        // A second origin, answering whatever arrives — any method, any
        // headers — with a verdict that would validate (or reject).
        for (status, verdict) in [
            (
                302,
                answer(json!({ "valid": true, "identity_id": IDENTITY })),
            ),
            (
                307,
                answer(json!({ "valid": true, "identity_id": IDENTITY })),
            ),
            (308, ResponseTemplate::new(401)),
        ] {
            let elsewhere = MockServer::start().await;
            Mock::given(path(VALIDATE_PATH))
                .respond_with(verdict)
                .expect(1)
                .mount(&elsewhere)
                .await;
            let server = redirecting(status, &validate_url(&elsewhere), 1).await;

            let err = validator(&server).validate(PAT).await.unwrap_err();

            // The redirect really was followed and answered (`expect(1)`),
            // and the answer still decided nothing.
            assert_eq!(err, unavailable("Authentication service error"), "{status}");
            let followed = elsewhere
                .received_requests()
                .await
                .expect("recording is on");
            assert!(
                followed[0].headers.get("authorization").is_none(),
                "{status}: reqwest must not carry the PAT to another origin"
            );
        }
    }

    #[tokio::test]
    async fn a_redirect_to_another_path_on_slauth_is_not_trusted_either() {
        let server = redirecting(302, "/elsewhere", 1).await;
        Mock::given(path("/elsewhere"))
            .respond_with(answer(json!({ "valid": true, "identity_id": IDENTITY })))
            .expect(1)
            .mount(&server)
            .await;

        let err = validator(&server).validate(PAT).await.unwrap_err();

        assert_eq!(err, unavailable("Authentication service error"));
    }

    #[tokio::test]
    async fn with_redirects_off_a_3xx_is_a_service_error() {
        let elsewhere = MockServer::start().await;
        Mock::given(path(VALIDATE_PATH))
            .respond_with(answer(json!({ "valid": true, "identity_id": IDENTITY })))
            .expect(0)
            .mount(&elsewhere)
            .await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("a plain client builds");

        for status in [301, 302, 303, 307, 308] {
            let server = redirecting(status, &validate_url(&elsewhere), 1).await;
            let validator = PatValidator::new(validate_url(&server), client.clone());

            let err = validator.validate(PAT).await.unwrap_err();

            assert_eq!(err, unavailable("Authentication service error"), "{status}");
        }
    }

    /// The final-URL check's limit, pinned so the docs stay honest: a
    /// following client redirected back to the validate URL itself (`POST`
    /// → `303` → `GET` of the same URL) ends where it started, so the check
    /// cannot see the redirect and the `GET`'s answer decides — a
    /// `valid: true` is trusted, an outage can turn into a rejection. A
    /// client that follows no redirects, as the docs require, refuses both.
    #[tokio::test]
    async fn a_redirect_back_to_the_validate_url_is_invisible_to_a_following_client() {
        let strict = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("a plain client builds");
        for (verdict, with_a_following_client) in [
            (
                answer(json!({ "valid": true, "identity_id": IDENTITY })),
                Ok(identity()),
            ),
            (
                ResponseTemplate::new(401),
                Err(rejected("Invalid or expired PAT")),
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(VALIDATE_PATH))
                .respond_with(
                    ResponseTemplate::new(303).insert_header("location", validate_url(&server)),
                )
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(VALIDATE_PATH))
                .respond_with(verdict)
                .mount(&server)
                .await;

            // The documented limitation: reqwest's default policy follows
            // the 303, and the GET's answer is taken as the verdict.
            assert_eq!(
                validator(&server).validate(PAT).await,
                with_a_following_client
            );
            // The requirement: with redirects off, the 303 is a service error.
            assert_eq!(
                PatValidator::new(validate_url(&server), strict.clone())
                    .validate(PAT)
                    .await,
                Err(unavailable("Authentication service error"))
            );
        }
    }

    /// A valid answer for [`IDENTITY`], padded with whitespace to exactly
    /// `len` bytes — still JSON, so only its size can refuse it.
    fn valid_answer_of_len(len: usize) -> ResponseTemplate {
        let mut body = json!({ "valid": true, "identity_id": IDENTITY }).to_string();
        assert!(body.len() <= len, "the answer itself fits");
        body.push_str(&" ".repeat(len - body.len()));
        ResponseTemplate::new(200).set_body_raw(body, "application/json")
    }

    #[tokio::test]
    async fn an_answer_at_the_size_cap_is_read() {
        let server = slauth(valid_answer_of_len(MAX_ANSWER_BYTES), 1).await;

        assert_eq!(validator(&server).validate(PAT).await, Ok(identity()));
    }

    #[tokio::test]
    async fn an_answer_over_the_size_cap_is_a_service_error() {
        for len in [MAX_ANSWER_BYTES + 1, 4 * 1024 * 1024] {
            let err = failure(valid_answer_of_len(len)).await;

            assert_eq!(
                err,
                unavailable("Authentication service error"),
                "{len} bytes"
            );
        }
    }

    // --- the request on the wire ----------------------------------------------

    /// The most [`raw_slauth`] waits for its whole exchange: the connection,
    /// the request, its answer and the client hanging up. One on loopback
    /// takes milliseconds.
    const EXCHANGE_BOUND: Duration = Duration::from_secs(5);

    /// A slauth on a raw socket, for what wiremock cannot show: the request
    /// as sent rather than as parsed. It reads one HTTP/1.1 request's head,
    /// answers it valid for [`IDENTITY`] with `connection: close`, then keeps
    /// reading until the client hangs up, so anything sent after the head —
    /// a body, whatever the head declared — is caught too. Resolves to every
    /// byte the client sent, and only to a complete exchange: one that is
    /// not done within [`EXCHANGE_BOUND`] (no connection at all included) or
    /// breaks off fails the task, and so the test joining it.
    async fn raw_slauth() -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port");
        let url = format!(
            "http://{}{VALIDATE_PATH}",
            listener.local_addr().expect("a bound address")
        );
        let sent = tokio::spawn(async move {
            let mut sent = Vec::new();
            let exchange = async {
                let (mut socket, _) = listener.accept().await.expect("one connection");
                let mut chunk = [0u8; 4096];
                while !sent.windows(4).any(|window| window == b"\r\n\r\n") {
                    let read = socket.read(&mut chunk).await.expect("the request");
                    assert!(
                        read > 0,
                        "the client hung up mid-head: {:?}",
                        String::from_utf8_lossy(&sent)
                    );
                    sent.extend_from_slice(&chunk[..read]);
                }
                let body = json!({ "valid": true, "identity_id": IDENTITY }).to_string();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket
                    .write_all(answer.as_bytes())
                    .await
                    .expect("the answer");
                loop {
                    let read = socket
                        .read(&mut chunk)
                        .await
                        .expect("the rest of the request");
                    if read == 0 {
                        break;
                    }
                    sent.extend_from_slice(&chunk[..read]);
                }
            };
            if tokio::time::timeout(EXCHANGE_BOUND, exchange)
                .await
                .is_err()
            {
                panic!(
                    "no complete exchange within {EXCHANGE_BOUND:?}: the validation \
                     never connected, or never hung up; received {:?}",
                    String::from_utf8_lossy(&sent)
                );
            }
            sent
        });
        (url, sent)
    }

    /// The validation states its empty body's length, `Content-Length: 0`,
    /// as httpx does. hyper writes no length at all for an empty body (an
    /// empty `.body(..)` included), and Google's front end, in front of
    /// slauth on Cloud Run, answers an HTTP/1.1 `POST` without one with a
    /// 411 — read here as slauth being unavailable, so every PAT was a 503.
    /// Over HTTP/1.1 explicitly: a reqwest built without `http2` speaks
    /// nothing else, and HTTP/2 frames its end of stream without a length.
    #[tokio::test]
    async fn the_validation_states_a_zero_content_length() {
        let (url, sent) = raw_slauth().await;
        let http1 = reqwest::Client::builder()
            .http1_only()
            .build()
            .expect("a plain client builds");

        let identity_id = PatValidator::new(url, http1).validate(PAT).await;

        let sent = sent.await.expect("the raw slauth");
        let head_end = sent
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("a whole head")
            + 4;
        let head = std::str::from_utf8(&sent[..head_end]).expect("an ASCII head");
        let mut lines = head.split("\r\n");
        assert_eq!(
            lines.next(),
            Some("POST /api/v1/pat/validate HTTP/1.1"),
            "{head:?}"
        );
        let values = |name: &str| -> Vec<&str> {
            head.split("\r\n")
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .filter(|(field, _)| field.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.trim())
                .collect()
        };
        assert_eq!(values("content-length"), ["0"], "exactly one: {head:?}");
        assert!(values("transfer-encoding").is_empty(), "{head:?}");
        assert!(
            sent[head_end..].is_empty(),
            "no body: {:?}",
            String::from_utf8_lossy(&sent[head_end..])
        );
        assert_eq!(identity_id, Ok(identity()));
    }

    // --- the token and URL canary --------------------------------------------

    const CANARY_MARKERS: &[&str] = &["CANARY-user", "CANARY-pass", "CANARY-token"];

    /// The validate URL at `authority`, carrying a credential in each place
    /// a URL can: userinfo, and a token in the query.
    fn canary_url(authority: impl fmt::Display) -> String {
        format!("http://CANARY-user:CANARY-pass@{authority}{VALIDATE_PATH}?token=CANARY-token")
    }

    #[track_caller]
    fn assert_clean(haystack: &str, what: &str) {
        let body = &PAT[SLAUTH_PAT_PREFIX.len()..];
        assert!(
            !haystack.contains(body),
            "{what} leaked the PAT: {haystack}"
        );
        for marker in CANARY_MARKERS {
            assert!(
                !haystack.contains(marker),
                "{what} leaked URL material ({marker:?}): {haystack}"
            );
        }
    }

    /// Every byte a fmt subscriber writes, for asserting on log lines.
    #[derive(Clone, Default)]
    struct LogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log sink").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for LogSink {
        type Writer = LogSink;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl LogSink {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("log sink").clone()).expect("utf-8 logs")
        }
    }

    /// `err` from validating [`PAT`] with `validator`, and every line
    /// logged meanwhile. The subscriber is thread-local, and the tests run
    /// on a current-thread runtime, so the capture sees every line
    /// `validate` logs.
    async fn validate_captured(validator: &PatValidator) -> (PatValidationError, String) {
        let sink = LogSink::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let err = validator.validate(PAT).await.unwrap_err();
        (err, sink.text())
    }

    /// One failure per arm of `validate` that talks to slauth, each against
    /// a URL full of credentials: each ends in its own verdict and logs its
    /// own warning (or none), and the error, its `Debug`, and every line
    /// logged on the way stay clean.
    #[tokio::test]
    async fn no_failure_renders_the_token_or_the_url() {
        // Mounted on path alone: reqwest turns the URL's userinfo into a
        // second `Authorization` header, which is not this test's subject.
        // Two requests each, one per pass below.
        let server = MockServer::start().await;
        let error = unavailable("Authentication service error");
        // (route, response, the verdict, the one warning it logs)
        let routes = [
            (
                "/status",
                ResponseTemplate::new(503),
                error.clone(),
                Some("unexpected slauth PAT validation status"),
            ),
            (
                "/unauthorized",
                ResponseTemplate::new(401),
                rejected("Invalid or expired PAT"),
                None,
            ),
            (
                "/garbage",
                ResponseTemplate::new(200).set_body_string("<html>"),
                error.clone(),
                Some("answered with something other than a JSON object"),
            ),
            (
                "/verdict",
                answer(json!({ "valid": false, "reason": format!("echo {PAT}") })),
                rejected("Invalid token"),
                None,
            ),
            (
                "/identity",
                answer(json!({ "valid": true, "identity_id": "nope" })),
                error.clone(),
                Some("answered valid without a UUID identity_id"),
            ),
            (
                "/oversize",
                valid_answer_of_len(MAX_ANSWER_BYTES + 1),
                error.clone(),
                Some("answer exceeded the size limit"),
            ),
            (
                "/redirect",
                ResponseTemplate::new(307)
                    .insert_header("location", format!("/target{VALIDATE_PATH}").as_str()),
                error.clone(),
                Some("was redirected; the answer is not trusted"),
            ),
            (
                "/slow",
                ResponseTemplate::new(200).set_delay(Duration::from_secs(5)),
                unavailable("Authentication service timeout"),
                Some("slauth PAT validation timed out"),
            ),
        ];
        // Where /redirect leads: a verdict that would validate.
        Mock::given(path(format!("/target{VALIDATE_PATH}")))
            .respond_with(answer(json!({ "valid": true, "identity_id": IDENTITY })))
            .expect(2)
            .mount(&server)
            .await;
        let mut cases = Vec::new();
        for (route, response, verdict, warning) in routes {
            Mock::given(path(format!("{route}{VALIDATE_PATH}")))
                .respond_with(response)
                .expect(2)
                .mount(&server)
                .await;
            let url = canary_url(format_args!("{}{route}", server.address()));
            cases.push((route, url, verdict, warning));
        }
        cases.push((
            "unreachable",
            canary_url("127.0.0.1:1"),
            unavailable("Authentication service unavailable"),
            Some("slauth PAT validation request failed"),
        ));

        // Twice, asserting on the second pass only. tracing caches each
        // callsite's interest globally, and while one scoped subscriber is
        // all that was ever registered, a `warn!` callsite that another
        // test's thread reaches first is cached as "never" — dropping this
        // test's line there. Installing a subscriber recomputes the interest
        // of every callsite already registered, so the second pass, whose
        // callsites the first registered, captures every line it logs.
        for assert in [false, true] {
            for (name, url, verdict, warning) in &cases {
                let validator = PatValidator::new(url.clone(), reqwest::Client::new())
                    .with_timeout(Duration::from_millis(200));

                let (err, logs) = validate_captured(&validator).await;
                if !assert {
                    continue;
                }

                // The intended branch, not merely some failure: its verdict,
                // and its own warning as the only one logged.
                assert_eq!(&err, verdict, "{name}");
                let warnings = logs.matches(" WARN ").count();
                match warning {
                    Some(text) => {
                        assert!(logs.contains(text), "{name}: not {text:?}: {logs:?}");
                        assert_eq!(warnings, 1, "{name}: {logs:?}");
                    }
                    None => assert_eq!(warnings, 0, "{name}: {logs:?}"),
                }

                assert_clean(&format!("{validator:?}"), &format!("{name}: Debug"));
                assert_clean(&format!("{err} / {err:?}"), name);
                assert_clean(&logs, &format!("{name}: logs"));
            }
        }
    }

    #[test]
    fn debug_names_the_endpoint_redacted() {
        let validator =
            PatValidator::new(canary_url("slauth.example:8443"), reqwest::Client::new());

        let debug = format!("{validator:?}");

        assert_clean(&debug, "Debug");
        assert!(
            debug.contains(r#""http://slauth.example:8443/api/v1/pat/validate""#),
            "Debug no longer names the endpoint: {debug}"
        );
    }

    #[tokio::test]
    async fn an_app_name_sets_the_user_agent_and_none_leaves_the_request_alone() {
        let ok = || answer(json!({ "valid": true, "identity_id": IDENTITY }));
        let app = AppName::new("cadence-server").expect("a name");
        let ours = format!(
            "stridelabs-auth/{} (cadence-server)",
            env!("CARGO_PKG_VERSION")
        );
        let with_default = reqwest::Client::builder()
            .user_agent("the-apps-own/1.0")
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("a client");

        // (client, app name, the User-Agent slauth sees)
        for (http, app_name, expected) in [
            (reqwest::Client::new(), None, None),
            (with_default.clone(), None, Some("the-apps-own/1.0")),
            (reqwest::Client::new(), Some(&app), Some(ours.as_str())),
            (with_default, Some(&app), Some(ours.as_str())),
        ] {
            let server = slauth(ok(), 1).await;
            let mut validator = PatValidator::new(validate_url(&server), http);
            if let Some(app) = app_name {
                validator = validator.with_app_name(app);
            }
            assert_eq!(validator.app_name(), app_name);
            validator.validate(PAT).await.expect("valid");
            let requests = server.received_requests().await.expect("recording is on");
            // Every value, so a duplicated header shows.
            let seen: Vec<Vec<&str>> = requests
                .iter()
                .map(|request| {
                    request
                        .headers
                        .get_all("user-agent")
                        .iter()
                        .map(|value| value.to_str().expect("ASCII"))
                        .collect()
                })
                .collect();
            assert_eq!(
                seen,
                vec![Vec::from_iter(expected)],
                "app name {app_name:?}"
            );
        }
    }
}
