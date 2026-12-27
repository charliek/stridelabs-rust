//! The device grant (RFC 8628): signing in with a browser anywhere, by typing
//! a short code there, and with nothing to paste back here.
//!
//! Its weak point is a person who approves a code that somebody else's machine
//! asked for. So the link with the code already in it
//! (`verification_uri_complete`) is not passed on: it is what a phisher sends.
//! Show the address and the code, and never open the address.

use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use tokio::time::Instant;

use super::clock::unix_now;
use super::id_token::Asked;
use super::sign_in::{SignInError, SignedIn};
use super::ClientConfig;
use crate::discovery::{fetch, Document, Rule};
use crate::http::{form, provider_url, send, DEADLINE};
use crate::pkce::challenge;
use crate::text::is_token_text;
use crate::token::{self, refusal, TokenError};
use crate::{random_token, Secret};

const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// RFC 8628's own, when the provider names none.
const INTERVAL: Duration = Duration::from_secs(5);

/// What `slow_down` adds, for good.
const SLOWER: Duration = Duration::from_secs(5);

/// How far a provider that does not answer is backed away from, unless it
/// asked for more itself.
const BACK_OFF: Duration = Duration::from_secs(60);

/// The last time it is asked is this long before the code ends.
const LAST: Duration = Duration::from_secs(1);

/// The longest a code is waited for, whatever the provider says.
const LONGEST: u64 = 60 * 60;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceError {
    /// The provider has no device grant: sign in another way.
    #[error("the provider does not offer signing in with a code")]
    NotOffered,
    /// The provider has it, and this client may not use it, or not for all of
    /// its [`scope`](ClientConfig::scope): sign in another way.
    #[error("this client may not sign in with a code")]
    ClientNotAllowed,
    /// The provider's answer can't be shown to a person.
    #[error("the provider's code cannot be used: {0}")]
    Prompt(&'static str),
    /// The person said no, or the provider did: they may have no access to
    /// this app. The provider's code for both is `access_denied`. Its sentence
    /// is not kept: it answers a request that held a secret, and can quote it.
    #[error("the sign-in was declined, or this account may not use the app")]
    #[non_exhaustive]
    Denied {},
    #[error("the code expired before it was used")]
    Expired,
    #[error("the sign-in was not completed: {0}")]
    Refused(TokenError),
    #[error(transparent)]
    SignIn(#[from] SignInError),
}

/// A sign-in that waits for a person to type its code into a browser. Its
/// `Debug` shows neither code.
pub struct PendingDevice {
    http: reqwest::Client,
    config: ClientConfig,
    document: Document,
    device_code: Secret,
    verifier: Secret,
    user_code: String,
    verification_uri: String,
    interval: Duration,
    deadline: Instant,
}

impl fmt::Debug for PendingDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingDevice")
            .field("issuer", &self.config.issuer())
            .field("client_id", &self.config.client_id())
            .field("verification_uri", &self.verification_uri)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Prompt {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: Option<u64>,
}

/// Ask the provider for a code. [`max_age`](ClientConfig::with_max_age) is not
/// part of this grant: how fresh the approval must be is the provider's rule.
pub async fn begin_device(
    http: &reqwest::Client,
    config: &ClientConfig,
) -> Result<PendingDevice, DeviceError> {
    let discovered = fetch(http, config.issuer(), DEADLINE).await;
    let document = discovered.map_err(SignInError::from)?;
    let offered = document.device_authorization();
    let endpoint = offered
        .map_err(SignInError::from)?
        .ok_or(DeviceError::NotOffered)?;
    // Before a person is asked for anything.
    let token = document.token(Rule::OnTheIssuersOrigin);
    token.map_err(SignInError::from)?;
    // The grant doesn't ask for PKCE. Some providers do, of a client that must
    // use it to sign in with a browser; the others ignore it.
    let verifier = random_token();
    let challenge = challenge(&verifier);
    let mut pairs = vec![
        ("client_id", config.client_id()),
        ("scope", config.scope()),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ];
    pairs.extend(config.resource().map(|resource| ("resource", resource)));
    let asked_at = Instant::now();
    let request = form(http.post(endpoint.clone()), &pairs);
    let answer = send(request, &endpoint, DEADLINE).await;
    let answer = answer.map_err(|err| DeviceError::Refused(err.into()))?;
    if !answer.is_success() {
        return Err(match refusal(&answer) {
            // A provider can let a client have less with a code than with a
            // browser: the other ways may still work.
            err if matches!(
                err.oauth_error(),
                Some("unauthorized_client" | "invalid_scope")
            ) =>
            {
                DeviceError::ClientNotAllowed
            }
            err => DeviceError::Refused(err),
        });
    }
    let prompt: Prompt = answer
        .json()
        .map_err(|why| DeviceError::Refused(TokenError::Malformed(why)))?;
    prompt.check()?;
    Ok(PendingDevice {
        http: http.clone(),
        config: config.clone(),
        document,
        device_code: Secret::new(prompt.device_code),
        verifier,
        user_code: prompt.user_code,
        verification_uri: prompt.verification_uri,
        interval: prompt.interval.map_or(INTERVAL, |seconds| {
            Duration::from_secs(seconds.clamp(1, LONGEST))
        }),
        deadline: asked_at + Duration::from_secs(prompt.expires_in.min(LONGEST)),
    })
}

impl Prompt {
    /// What is shown to the person must be plain: an address of the web and
    /// a code that can be typed.
    fn check(&self) -> Result<(), DeviceError> {
        let typed = |b: u8| b.is_ascii_graphic() || b == b' ';
        if self.user_code.trim().is_empty()
            || self.user_code.len() > 40
            || !self.user_code.bytes().all(typed)
        {
            return Err(DeviceError::Prompt("it is not one to type"));
        }
        let plain = is_token_text(&self.verification_uri) && self.verification_uri.len() <= 200;
        if !plain || provider_url(&self.verification_uri).is_err() {
            return Err(DeviceError::Prompt("its address is not an https one"));
        }
        if !is_token_text(&self.device_code) {
            return Err(DeviceError::Prompt("it is damaged"));
        }
        Ok(())
    }
}

impl PendingDevice {
    /// What the person types.
    pub fn user_code(&self) -> &str {
        &self.user_code
    }

    /// Where they type it, in any browser. Show it; don't open it.
    pub fn verification_uri(&self) -> &str {
        &self.verification_uri
    }

    /// How long the code is still good for.
    pub fn expires_in(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Wait until the person has approved it, asking the provider no more
    /// often than it wants, and a last time just before the code ends if that
    /// leaves time for it.
    /// Dropping this gives the sign-in up.
    pub async fn wait(self) -> Result<SignedIn, DeviceError> {
        let endpoint = self.document.token(Rule::OnTheIssuersOrigin);
        let endpoint = endpoint.map_err(SignInError::from)?;
        let form = [
            ("grant_type", GRANT),
            ("device_code", self.device_code.expose()),
            ("client_id", self.config.client_id()),
            ("code_verifier", self.verifier.expose()),
        ];
        let mut pace = Pace::new(self.interval);
        loop {
            let left = self.expires_in();
            tokio::time::sleep(pace.pause(left).min(left)).await;
            if self.expires_in().is_zero() {
                return Err(DeviceError::Expired);
            }
            let now = unix_now();
            let request = self.http.post(endpoint.clone());
            // The whole deadline, past the code's end too: an answer that is
            // cut off can hold a sign-in, and then nobody holds that.
            match token::request(request, &endpoint, &form, DEADLINE).await {
                Ok(tokens) => {
                    let asked = Asked {
                        config: &self.config,
                        nonce: None,
                        max_age: None,
                        now,
                    };
                    let signed_in =
                        SignedIn::from_tokens(&self.http, tokens, self.document, &asked);
                    return Ok(signed_in.await?);
                }
                Err(err) => pace = pace.after(err)?,
            }
        }
    }
}

/// How often the provider is asked (RFC 8628, 3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pace {
    /// What the provider wants at the least.
    least: Duration,
    /// What is kept to now: longer than that while the provider is away.
    now: Duration,
}

impl Pace {
    fn new(least: Duration) -> Self {
        Self { least, now: least }
    }

    /// The pace after an answer that is no sign-in, or how it ended.
    fn after(self, err: TokenError) -> Result<Self, DeviceError> {
        match err.oauth_error() {
            Some("authorization_pending") => Ok(Self::new(self.least)),
            Some("slow_down") => Ok(Self::new(self.least + SLOWER)),
            Some("access_denied") => Err(DeviceError::Denied {}),
            Some("expired_token") => Err(DeviceError::Expired),
            None if err.is_transient() => Ok(Self {
                now: self.now.max((self.now * 2).min(BACK_OFF)),
                ..self
            }),
            _ => Err(DeviceError::Refused(err)),
        }
    }

    /// How long until it is asked again, with `left` until the code ends. The
    /// last time is to be just before that, for an approval in the last
    /// moments, and never sooner than the pace allows, which a provider that
    /// is away has slowed: so when there is no room for one more in between,
    /// that one is left out.
    fn pause(self, left: Duration) -> Duration {
        let last = left.saturating_sub(LAST);
        if self.now + self.least <= last {
            self.now
        } else {
            self.now.max(last)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TransportError;

    const fn secs(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn after(seconds: u64, err: TokenError) -> Result<u64, String> {
        let next = Pace::new(secs(seconds)).after(err);
        next.map(|p| p.now.as_secs()).map_err(|e| e.to_string())
    }

    fn rejected(error: &str) -> TokenError {
        TokenError::Rejected {
            status: 400,
            error: error.into(),
        }
    }

    #[test]
    fn the_provider_sets_the_pace() {
        assert_eq!(after(5, rejected("authorization_pending")), Ok(5));
        assert_eq!(after(5, rejected("slow_down")), Ok(10));
        assert_eq!(after(70, rejected("slow_down")), Ok(75));
        for lost in [
            TokenError::Server { status: 503 },
            TokenError::Server { status: 429 },
            TokenError::Server { status: 404 },
            TransportError::TimedOut("a".into()).into(),
        ] {
            assert_eq!(after(5, lost.clone()), Ok(10));
            assert_eq!(after(40, lost.clone()), Ok(60));
            assert_eq!(after(90, lost), Ok(90), "never faster than asked");
        }
    }

    #[test]
    fn a_provider_that_is_back_is_asked_as_often_as_before() {
        let away = || TokenError::Server { status: 503 };
        let slow = Pace::new(secs(5)).after(away()).unwrap();
        let slower = slow.after(away()).unwrap();
        assert_eq!((slower.now, slower.least), (secs(20), secs(5)));
        let back = slower.after(rejected("authorization_pending")).unwrap();
        assert_eq!(back, Pace::new(secs(5)));
        let slowed = slower.after(rejected("slow_down")).unwrap();
        assert_eq!(slowed, Pace::new(secs(10)));
    }

    #[test]
    fn the_last_time_is_just_before_the_end_and_never_too_soon() {
        for (least, life) in [
            (5, 600),
            (5, 11),
            (5, 12),
            (3, 5),
            (1, 3),
            (7, 8),
            (60, 100),
        ] {
            let (pace, mut at, mut asked) = (Pace::new(secs(least)), 0, Vec::new());
            while at < life {
                let pause = pace.pause(secs(life - at)).as_secs();
                assert!(pause >= least, "{least} of {life}: too soon");
                at += pause;
                asked.push(at);
            }
            asked.retain(|at| *at < life);
            assert_eq!(
                asked.last(),
                Some(&(life - 1)),
                "{least} of {life}: {asked:?}"
            );
        }
        // Slowed by an outage: the last time waits for that too, and is left
        // out when it can't.
        let away = Pace {
            least: secs(5),
            now: secs(40),
        };
        assert_eq!(away.pause(secs(100)), secs(40));
        assert_eq!(away.pause(secs(45)), secs(44));
        assert_eq!(away.pause(secs(10)), secs(40));
    }

    #[test]
    fn everything_else_ends_it() {
        assert!(after(5, rejected("access_denied"))
            .unwrap_err()
            .contains("declined"));
        assert!(after(5, rejected("expired_token"))
            .unwrap_err()
            .contains("expired"));
        assert!(after(5, rejected("invalid_grant"))
            .unwrap_err()
            .contains("invalid_grant"));
        let moved = TransportError::Redirected("a".into());
        assert!(after(5, moved.into()).is_err());
    }

    #[test]
    fn only_a_plain_prompt_is_shown() {
        let check = |code: &str, uri: &str| {
            let prompt = Prompt {
                device_code: "dc".into(),
                user_code: code.into(),
                verification_uri: uri.into(),
                expires_in: 600,
                interval: None,
            };
            prompt.check().is_ok()
        };
        assert!(check("WDJB-MJHT", "https://auth.example/device"));
        assert!(check("123 456", "http://localhost:8100/device"));
        for code in ["", " ", "A\u{1b}[2J", "ÄB", "A\nB", &"A".repeat(41)] {
            assert!(!check(code, "https://auth.example/device"), "{code:?}");
        }
        for uri in [
            "http://auth.example/device",
            "https://auth.example@evil.example/device",
            "https://auth.example/\u{1b}[2J",
            "javascript:alert(1)",
            "auth.example/device",
        ] {
            assert!(!check("WDJB-MJHT", uri), "{uri:?}");
        }
    }
}
