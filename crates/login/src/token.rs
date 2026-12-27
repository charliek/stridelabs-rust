//! The token endpoint's answers.

use std::time::Duration;

use reqwest::RequestBuilder;
use serde::Deserialize;
use url::Url;

use crate::http::{form, is_passing, send, Answer, TransportError};
use crate::text::{error_code, is_token_text};
use crate::Secret;

/// The longest life believed: an access token that claims more is asked for
/// again after a day, and no `expires_in` can overflow a clock.
pub(crate) const LONGEST_LIFE: u64 = 24 * 60 * 60;

/// What the token endpoint answered. `Debug` shows no token.
#[derive(Debug, Clone)]
pub(crate) struct Tokens {
    pub access_token: Secret,
    #[cfg_attr(not(feature = "cli"), allow(dead_code))]
    pub expires_in: Option<Duration>,
    #[cfg_attr(not(feature = "cli"), allow(dead_code))]
    pub refresh_token: Option<Secret>,
    pub id_token: Option<Secret>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    /// The provider refused the request with an RFC 6749 5.2 error. Its
    /// `error_description` is dropped: it is text from the other side of a
    /// request that held a token, and can quote it.
    #[error("the provider refused: {error} (HTTP {status})")]
    Rejected { status: u16, error: String },
    /// A 5xx, a 429, or an answer that is not an OAuth error.
    #[error("the provider answered HTTP {status}")]
    Server { status: u16 },
    /// No whole answer. The request may or may not have been acted on.
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("the provider's answer is not a token response: {0}")]
    Malformed(String),
}

impl TokenError {
    /// The OAuth error code, when the provider sent one.
    pub fn oauth_error(&self) -> Option<&str> {
        match self {
            Self::Rejected { error, .. } => Some(error),
            _ => None,
        }
    }

    /// Worth trying again: the answer may have been lost, or it is not the
    /// token endpoint's, which refuses with an OAuth error. A proxy answers in
    /// its place while it restarts, with a 404 or a page as well as a 5xx.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Transport(TransportError::Redirected(_)) | Self::Rejected { .. } => false,
            Self::Transport(_) | Self::Malformed(_) | Self::Server { .. } => true,
        }
    }

    /// Whether this may stand in the place of an answer with tokens in it: the
    /// provider can have begun a sign-in then, and nobody holds it. Not where
    /// the question never got there, or was turned away unread (RFC 6585, 4).
    #[cfg(feature = "cli")]
    pub(crate) fn lost_an_answer(&self) -> bool {
        match self {
            Self::Transport(TransportError::Connect(_)) | Self::Server { status: 429 } => false,
            _ => self.is_transient(),
        }
    }
}

#[derive(Deserialize)]
struct RawTokens {
    access_token: String,
    token_type: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct RawError {
    error: String,
}

/// One request to the token endpoint.
pub(crate) async fn request(
    request: RequestBuilder,
    endpoint: &Url,
    pairs: &[(&str, &str)],
    deadline: Duration,
) -> Result<Tokens, TokenError> {
    let answer = send(form(request, pairs), endpoint, deadline).await?;
    if !answer.is_success() {
        return Err(refusal(&answer));
    }
    read(&answer).map_err(TokenError::Malformed)
}

/// What a non-2xx answer says.
pub(crate) fn refusal(answer: &Answer) -> TokenError {
    let status = answer.status;
    if is_passing(status) {
        return TokenError::Server { status };
    }
    match answer.json::<RawError>() {
        Ok(raw) => TokenError::Rejected {
            status,
            error: error_code(&raw.error).into(),
        },
        Err(_) => TokenError::Server { status },
    }
}

fn read(answer: &Answer) -> Result<Tokens, String> {
    let raw: RawTokens = answer.json()?;
    if !raw.token_type.eq_ignore_ascii_case("bearer") {
        return Err("its token_type is not Bearer".into());
    }
    // Each goes into a header or a form, and into the login file.
    if !is_token_text(&raw.access_token) {
        return Err("its access_token is not a token".into());
    }
    let refresh_token = raw.refresh_token.filter(|token| !token.is_empty());
    if refresh_token.as_deref().is_some_and(|t| !is_token_text(t)) {
        return Err("its refresh_token is not a token".into());
    }
    Ok(Tokens {
        access_token: Secret::new(raw.access_token),
        expires_in: raw
            .expires_in
            .map(|seconds| Duration::from_secs(seconds.min(LONGEST_LIFE))),
        refresh_token: refresh_token.map(Secret::new),
        id_token: raw.id_token.map(Secret::new),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, body: &str) -> Answer {
        Answer {
            status,
            challenges: false,
            body: Some(body.into()),
        }
    }

    #[test]
    fn a_token_response_is_read_and_never_printed() {
        let body = r#"{"access_token":"at-1","token_type":"bearer","expires_in":900,
            "refresh_token":"rt-1","id_token":"it-1","scope":"openid"}"#;
        let tokens = read(&answer(200, body)).unwrap();
        assert_eq!(tokens.access_token.expose(), "at-1");
        assert_eq!(tokens.refresh_token.as_ref().unwrap().expose(), "rt-1");
        assert_eq!(tokens.expires_in, Some(Duration::from_secs(900)));
        assert_eq!(tokens.id_token.as_ref().unwrap().expose(), "it-1");
        let printed = format!("{tokens:?}");
        assert!(!printed.contains("t-1"), "{printed}");
    }

    #[test]
    fn an_answer_without_usable_tokens_is_malformed_and_not_echoed() {
        for body in [
            r#"{"access_token":"canary","token_type":"mac"}"#,
            r#"{"access_token":"","token_type":"Bearer"}"#,
            r#"{"access_token":"canary\n","token_type":"Bearer"}"#,
            r#"{"access_token":"a","refresh_token":"canary x","token_type":"Bearer"}"#,
            r#"{"access_token":"a","token_type":"Bearer","expires_in":"canary"}"#,
            r#"{"access_token":"canary","token_type":"Bearer""#,
            "<html>canary",
        ] {
            let why = read(&answer(200, body)).unwrap_err();
            assert!(!why.contains("canary"), "{why}");
        }
    }

    #[test]
    fn an_endless_life_is_a_day() {
        let body = format!(
            r#"{{"access_token":"a","token_type":"Bearer","expires_in":{}}}"#,
            u64::MAX
        );
        let tokens = read(&answer(200, &body)).unwrap();
        assert_eq!(tokens.expires_in, Some(Duration::from_secs(LONGEST_LIFE)));
    }

    #[test]
    fn a_refusal_is_told_from_an_outage() {
        let refused = refusal(&answer(
            400,
            r#"{"error":"invalid_grant","error_description":"rt-canary is spent"}"#,
        ));
        assert_eq!(refused.oauth_error(), Some("invalid_grant"));
        assert!(!format!("{refused} {refused:?}").contains("canary"));
        let near = refusal(&answer(400, r#"{"error":"invalid_\ngrant"}"#));
        assert_ne!(near.oauth_error(), Some("invalid_grant"));
        for (status, body) in [
            (503, r#"{"error":"invalid_grant"}"#),
            (429, ""),
            (400, "<html>"),
        ] {
            assert_eq!(
                refusal(&answer(status, body)),
                TokenError::Server { status }
            );
        }
    }
}
