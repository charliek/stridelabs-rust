//! Asking slauth about a token as this app: RFC 7662 introspection, feature
//! `introspection`.
//!
//! [`Introspector`] sends one `POST /oauth2/introspect` per call,
//! authenticated by a fresh assertion from an [`AssertionSigner`]. slauth
//! answers for the app that asks: a PAT whose holder may not use this app is
//! inactive here, whatever other apps would hear. Most apps don't call it
//! directly: they build a [`PatValidator`](crate::PatValidator) over it
//! ([`PatValidator::introspecting`](crate::PatValidator::introspecting)), one
//! per audience, all sharing one introspector.
//!
//! # Outcomes
//!
//! | slauth answers | Result |
//! |---|---|
//! | 200, `active` is `true`, a UUID `sub`, the signer's issuer as `iss`, the expected audience in `aud` | `Ok(`[`ValidatedPat`]`)` |
//! | 200, `active` is `false` | `Rejected("Invalid or expired PAT")`, whatever the cause |
//! | 200 with anything else: `active` not a boolean, a wrong `iss` or `aud`, a malformed `sub`, `exp` or `scope` | `Unavailable("Authentication service error")`, and an `error` line |
//! | any other status, a redirect, an oversized or unparseable body, an object that names a member twice (any member, `active: false` or not) | `Unavailable("Authentication service error")` |
//! | no complete answer within [`INTROSPECTION_TIMEOUT`] | `Unavailable("Authentication service timeout")` |
//! | any other transport failure | `Unavailable("Authentication service unavailable")` |
//!
//! `Unavailable` is "couldn't tell", never a verdict on the token: answer
//! the app's outage status, not a 401. A 400 or 401 from slauth is this
//! app's own authentication failing, so it is `Unavailable` too, and logs an
//! `error` line with the key's thumbprint and what to check.
//!
//! **There is no fallback to `/api/v1/pat/validate`.** That route answers
//! for any valid PAT, whoever may use this app, so falling back to it would
//! undo the check exactly when introspection fails.
//!
//! An `active` answer whose `exp` has already passed by this host's clock is
//! still `Ok`: slauth judged the token by its own clock.
//! [`ValidatedPat::cache_deadline`] is then in the past, so it is not cached.
//!
//! # The token and the assertion are sent once
//!
//! The request's body can't be replayed, so nothing in the injected client
//! sends it again: not a retry policy (slauth would refuse the spent
//! assertion), and not a 307 or 308 it follows.
//!
//! **Still build the client with `reqwest::redirect::Policy::none()`.** A
//! following client turns a 301, 302 or 303 into a `GET` without the body. An
//! answer from any URL but the one asked is refused, but a redirect that ends
//! where it began can't be seen ([`crate::slauth_pat`] says more). Nor may
//! the client set a default `Authorization` header: slauth refuses an
//! assertion sent beside one.
//!
//! # Never the token, never the URL
//!
//! No error and no log line holds the token, the assertion, the body slauth
//! answered with or the endpoint's URL, and `Debug` redacts the URL.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderValue, CONTENT_TYPE, USER_AGENT};
use reqwest::StatusCode;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::answer;
use crate::app_name::AppName;
use crate::client_assertion::AssertionSigner;
use crate::config::redact_url;
use crate::slauth_pat::{
    PatValidationError, ValidatedPat, INVALID_OR_EXPIRED, MAX_ANSWER_BYTES, SERVICE_ERROR,
    SERVICE_TIMEOUT, SERVICE_UNAVAILABLE,
};

/// The bound on one introspection, connect to last body byte.
pub const INTROSPECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// Asks slauth's introspection endpoint about tokens, as the app its signer
/// names ([module docs](self)). Stateless: every call is one request with an
/// assertion of its own. Cheap to clone.
#[derive(Clone)]
pub struct Introspector {
    endpoint: Arc<str>,
    http: reqwest::Client,
    signer: AssertionSigner,
    timeout: Duration,
    app_name: Option<AppName>,
}

impl fmt::Debug for Introspector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Introspector")
            .field("endpoint", &redact_url(&self.endpoint))
            // Never the client itself: its Debug prints its default headers.
            .field("http", &format_args!("reqwest::Client {{ .. }}"))
            .field("signer", &self.signer)
            .field("timeout", &self.timeout)
            .field("app_name", &self.app_name)
            .finish()
    }
}

impl Introspector {
    /// An introspector calling `endpoint` (slauth's `…/oauth2/introspect`)
    /// with `http`, which **must not follow redirects**
    /// (`reqwest::redirect::Policy::none()`; see the [module docs](self)).
    ///
    /// The answers' `iss` must be `signer`'s issuer. The URL is not checked
    /// here: one that cannot be requested makes every call `Unavailable`.
    pub fn new(
        endpoint: impl Into<String>,
        http: reqwest::Client,
        signer: AssertionSigner,
    ) -> Introspector {
        Introspector {
            endpoint: Arc::from(endpoint.into()),
            http,
            signer,
            timeout: INTROSPECTION_TIMEOUT,
            app_name: None,
        }
    }

    /// Name the app in each request's `User-Agent`:
    /// `stridelabs-auth/<version> (<app>)`, in place of the client's own.
    #[must_use]
    pub fn with_app_name(mut self, app: &AppName) -> Introspector {
        self.app_name = Some(app.clone());
        self
    }

    /// Shorten the timeout. One longer than [`INTROSPECTION_TIMEOUT`], the
    /// default, is cut to it. For tests, so a slow slauth can be simulated
    /// without a 5 s wait.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Introspector {
        self.timeout = timeout.min(INTROSPECTION_TIMEOUT);
        self
    }

    /// The signer that authenticates each request: its
    /// [`thumbprint`](AssertionSigner::thumbprint) is what to log at boot.
    pub fn signer(&self) -> &AssertionSigner {
        &self.signer
    }

    /// The app named in each request ([`Introspector::with_app_name`]).
    pub fn app_name(&self) -> Option<&AppName> {
        self.app_name.as_ref()
    }

    /// Ask slauth whether `token` is active for this app, and require its
    /// answer to name `audience`. See the [module docs](self) for every
    /// outcome.
    ///
    /// `token` is sent as it is, whatever its shape;
    /// [`PatValidator`](crate::PatValidator) refuses one that is not shaped
    /// like a PAT without a call.
    pub async fn introspect(
        &self,
        token: &str,
        audience: &str,
    ) -> Result<ValidatedPat, PatValidationError> {
        let assertion = self.signer.sign().map_err(|err| {
            tracing::error!(error = %err, "signing the slauth client assertion failed");
            PatValidationError::unavailable(SERVICE_ERROR)
        })?;
        let [assertion_type, assertion] = assertion.form_params();
        let form = serde_urlencoded::to_string([("token", token), assertion_type, assertion])
            .map_err(|_| {
                tracing::error!("encoding the slauth introspection request failed");
                PatValidationError::unavailable(SERVICE_ERROR)
            })?;
        // `Body::wrap`, not `.form(..)` or a plain string: reqwest can't clone
        // a wrapped body, so the client's retry and redirect policies can't
        // send this one twice. One deadline for the whole exchange, body
        // included: the injected client may set none.
        let mut request = self
            .http
            .post(&*self.endpoint)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            )
            .body(reqwest::Body::wrap(form))
            .timeout(self.timeout);
        if let Some(app) = &self.app_name {
            request = request.header(USER_AGENT, app.user_agent().clone());
        }
        let request = request.build().map_err(transport_failure)?;
        let requested = request.url().clone();
        let mut response = self
            .http
            .execute(request)
            .await
            .map_err(transport_failure)?;

        if response.url() != &requested {
            tracing::warn!("slauth introspection was redirected; the answer is not trusted");
            return Err(PatValidationError::unavailable(SERVICE_ERROR));
        }
        // Before the body: no other status's body is read as an answer.
        let status = response.status();
        if status != StatusCode::OK {
            self.log_refused(status);
            return Err(PatValidationError::unavailable(SERVICE_ERROR));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport_failure)? {
            if body.len() + chunk.len() > MAX_ANSWER_BYTES {
                tracing::warn!(
                    limit = MAX_ANSWER_BYTES,
                    "slauth introspection answer exceeded the size limit"
                );
                return Err(PatValidationError::unavailable(SERVICE_ERROR));
            }
            body.extend_from_slice(&chunk);
        }
        let Some(answer) = answer::members(&body) else {
            tracing::warn!(
                "slauth introspection answered with something other than a JSON object, or one that \
                 names a member twice"
            );
            return Err(PatValidationError::unavailable(SERVICE_ERROR));
        };

        match read_answer(&answer, self.signer.issuer(), audience) {
            Ok(Some(pat)) => Ok(pat),
            Ok(None) => Err(PatValidationError::rejected(INVALID_OR_EXPIRED)),
            Err(member) => {
                // The member's name, never its value. A wrong `aud` is most
                // likely an app holding another app's key.
                tracing::error!(
                    member,
                    client_id = self.signer.client_id(),
                    thumbprint = self.signer.thumbprint(),
                    "slauth introspection answered 200 with an unexpected member; \
                     the answer is not trusted"
                );
                Err(PatValidationError::unavailable(SERVICE_ERROR))
            }
        }
    }

    fn log_refused(&self, status: StatusCode) {
        if matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED) {
            tracing::error!(
                %status,
                client_id = self.signer.client_id(),
                thumbprint = self.signer.thumbprint(),
                "slauth refused this app's introspection request: check that its registry holds \
                 this thumbprint as a kid of this client id in this environment, that the issuer \
                 is spelled as discovery spells it, and this host's clock"
            );
        } else {
            tracing::warn!(%status, "unexpected slauth introspection status");
        }
    }
}

/// The verdict in a 200's JSON object: `Some` for an active token, `None`
/// for an inactive one, and the first unacceptable member's name for an
/// answer that is neither.
fn read_answer(
    answer: &Map<String, Value>,
    issuer: &str,
    audience: &str,
) -> Result<Option<ValidatedPat>, &'static str> {
    match answer.get("active") {
        Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => return Ok(None),
        _ => return Err("active"),
    }
    if answer.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err("iss");
    }
    // An array from slauth; RFC 7662 also allows one string.
    let names_audience = match answer.get("aud") {
        Some(Value::String(aud)) => aud == audience,
        Some(Value::Array(auds)) => {
            auds.iter().all(Value::is_string) && auds.iter().any(|aud| aud == audience)
        }
        _ => false,
    };
    if !names_audience {
        return Err("aud");
    }
    let identity = answer
        .get("sub")
        .and_then(Value::as_str)
        .and_then(|sub| Uuid::parse_str(sub).ok())
        .ok_or("sub")?;
    // Absent is "none"; present and not of its type is a malformed answer,
    // `null` included.
    let expires_at = answer
        .get("exp")
        .map(|exp| exp.as_u64().ok_or("exp"))
        .transpose()?;
    let scope = answer
        .get("scope")
        .map(|scope| scope.as_str().ok_or("scope"))
        .transpose()?
        .map(|scope| {
            scope
                .split_ascii_whitespace()
                .map(str::to_owned)
                .collect::<BTreeSet<_>>()
        });
    Ok(Some(ValidatedPat {
        identity,
        expires_at,
        scope,
    }))
}

/// A request that produced no complete response. `without_url()`: the URL is
/// configuration, which can carry a credential.
fn transport_failure(err: reqwest::Error) -> PatValidationError {
    let timed_out = err.is_timeout();
    let err = err.without_url();
    if timed_out {
        tracing::warn!(error = %err, "slauth introspection timed out");
        PatValidationError::unavailable(SERVICE_TIMEOUT)
    } else {
        tracing::warn!(error = %err, "slauth introspection request failed");
        PatValidationError::unavailable(SERVICE_UNAVAILABLE)
    }
}

#[cfg(test)]
mod tests;
