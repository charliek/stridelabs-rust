//! What a request to the app's own server is sent with.

use super::{Session, SessionError};
use crate::text::is_token_text;
use crate::Secret;

/// Where a request's token comes from: a stored login, or a token that was
/// given, as in an environment variable or by a sign-in that isn't stored yet.
#[derive(Debug, Clone)]
pub struct Credential(Source);

#[derive(Debug, Clone)]
enum Source {
    Given(Secret),
    Stored(Session),
}

/// A header can't carry it. It says no more, since the text may be a token
/// with something around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("that is not a token")]
pub struct NotAToken;

impl Credential {
    /// A token that is sent as it is, and never replaced by another.
    pub fn given(token: Secret) -> Result<Self, NotAToken> {
        if is_token_text(token.expose()) {
            Ok(Self(Source::Given(token)))
        } else {
            Err(NotAToken)
        }
    }

    /// The login of a [`Session`], refreshed when it is due.
    pub fn stored(session: Session) -> Self {
        Self(Source::Stored(session))
    }

    /// The session behind it, if it is a stored login.
    pub fn session(&self) -> Option<&Session> {
        match &self.0 {
            Source::Given(_) => None,
            Source::Stored(session) => Some(session),
        }
    }

    /// The tokens for one request. Begin anew for each: a program may outlive
    /// a token.
    pub fn request(&self) -> Tokens<'_> {
        Tokens {
            source: &self.0,
            sent: None,
            over: false,
        }
    }
}

/// At most two tokens for one request.
#[derive(Debug)]
pub struct Tokens<'a> {
    source: &'a Source,
    sent: Option<Secret>,
    over: bool,
}

impl Tokens<'_> {
    /// The first token: there always is one, or an error. Asked again, the one
    /// that was given last.
    ///
    /// With nobody signed in that is [`SessionError::NotSignedIn`]: an app with
    /// public pages may then send the request without a token.
    /// [`SessionError::Ended`] is another matter, for the person to know about.
    pub async fn first(&mut self) -> Result<Secret, SessionError> {
        if let Some(sent) = &self.sent {
            return Ok(sent.clone());
        }
        let token = match self.source {
            Source::Given(token) => token.clone(),
            Source::Stored(session) => session.access_token().await?,
        };
        self.sent = Some(token.clone());
        Ok(token)
    }

    /// The [`first`](Self::first) token, and after a 401 to it another one,
    /// once, if there can be one. `None`: there is no other, so believe the
    /// 401. It is never `None` at the start.
    pub async fn next(&mut self) -> Result<Option<Secret>, SessionError> {
        let Some(refused) = &self.sent else {
            return self.first().await.map(Some);
        };
        let session = match self.source {
            Source::Stored(session) if !self.over => session,
            _ => return Ok(None),
        };
        // Whatever comes of it, there is no third.
        self.over = true;
        let token = session.access_token_after_refusal(refused).await?;
        self.sent = Some(token.clone());
        Ok(Some(token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_what_a_header_can_carry() {
        assert!(Credential::given(Secret::new("a.b-c_d~e+f/g=")).is_ok());
        for bad in ["", " ", "a b", "Bearer a", "a\n", "caf\u{e9}"] {
            let refused = Credential::given(Secret::new(bad)).unwrap_err();
            assert_eq!(refused.to_string(), "that is not a token");
        }
    }
}
