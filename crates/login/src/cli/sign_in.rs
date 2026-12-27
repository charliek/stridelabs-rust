//! Signing in with a browser: discovery, PKCE, the authorize URL, the
//! redirect back (to the loopback listener, or pasted) and the code exchange.

use std::fmt;
use std::future::{ready, Future};
use std::io;
use std::pin::pin;
use std::time::Duration;

use serde::Deserialize;
use tokio::time::{timeout, Instant};
use url::Url;

use super::clock::unix_now;
use super::id_token::{self, Account, Asked, Doubt};
use super::loopback::{free_port, redirect_uri, ListenerOptions, LoopbackListener};
use super::opener::BrowserOpener;
use super::session::{in_time, revoke, NotRevoked, Replaced, ENDING};
use super::ClientConfig;
use crate::discovery::{fetch, DiscoveryError, Document, Rule};
use crate::http::DEADLINE;
use crate::pkce::challenge;
use crate::redirect::{Expected, Redirect};
use crate::text::{error_code, prose};
use crate::token::{self, TokenError, Tokens};
use crate::{random_token, userinfo, Secret};

/// Before a code is exchanged once more: time for a provider that restarts.
const AGAIN: Duration = Duration::from_secs(1);

/// How long a code is good for at slauth, and the most that RFC 6749 (4.1.2)
/// recommends. How long this one is, nobody says.
const CODE_LIFE: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignInError {
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    #[error("could not listen on 127.0.0.1: {0}")]
    Bind(io::Error),
    #[error("could not open the browser: {0}")]
    Opener(io::Error),
    #[error(transparent)]
    Callback(#[from] CallbackError),
    /// No sign-in was begun, or none that lasts.
    #[error("the code could not be exchanged: {0}")]
    Exchange(TokenError),
    /// The provider's answer to the code was lost, and it may have held the
    /// tokens. The code is good only once, and of no more use. Sign in again.
    #[error("an answer of the provider's was lost ({why}), and the code can't be used any more")]
    #[non_exhaustive]
    AnswerLost {
        why: TokenError,
        /// Why a sign-in lives on at the provider, or may. `None` when it was
        /// asked again, and what came was ended; or when it refused the code
        /// then, within ten minutes of the sign-in's start: one like slauth,
        /// whose codes last that long, ends what a code was used for when it is
        /// used again, as RFC 6749 (4.1.2) wants.
        not_revoked: Option<NotRevoked>,
    },
    /// The app stopped it ([`sign_in_or_stop`], [`begin_pasted_or_stop`]).
    #[error("the sign-in was stopped")]
    #[non_exhaustive]
    Stopped {
        /// Why a sign-in that had just begun lives on at the provider. `None`
        /// when none does.
        not_revoked: Option<NotRevoked>,
    },
    /// The provider signed somebody in, and its ID token can't be believed.
    #[error("the ID token was refused: {why}")]
    #[non_exhaustive]
    IdToken {
        why: &'static str,
        /// Why the sign-in lives on at the provider, when it does. What was to
        /// become of it is [`ClientConfig::with_ending`]'s.
        not_revoked: Option<NotRevoked>,
    },
    /// The provider let an earlier sign-in of the browser through, one older
    /// than [`ClientConfig::with_max_age`] allows. It should have asked for the
    /// password itself: to sign in again may only help after signing out there.
    #[error("the provider did not ask for the password, which was given too long ago")]
    #[non_exhaustive]
    PasswordTooOld {
        /// As in [`IdToken`](Self::IdToken).
        not_revoked: Option<NotRevoked>,
    },
    /// Nothing lives on after this but an access token, for its few minutes.
    #[error("the provider issued no refresh token, so the sign-in cannot be kept")]
    NoRefreshToken,
}

impl SignInError {
    /// Why a sign-in that the provider had begun lives on there, or may: the
    /// app says so, as nobody holds it any more. `None` when none does, or as
    /// in [`AnswerLost`](Self::AnswerLost).
    pub fn not_revoked(&self) -> Option<&NotRevoked> {
        match self {
            Self::IdToken { not_revoked, .. }
            | Self::PasswordTooOld { not_revoked }
            | Self::AnswerLost { not_revoked, .. }
            | Self::Stopped { not_revoked } => not_revoked.as_ref(),
            _ => None,
        }
    }
}

/// How the browser came back without a code.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CallbackError {
    #[error("no sign-in arrived within {} minutes", .0.as_secs() / 60)]
    Timeout(Duration),
    /// The person said no, or the provider did: they may have no access to
    /// this app. The provider's code for both is `access_denied`, so its own
    /// sentence may be all that tells them apart. `description` is that, as in
    /// [`Authorization`](Self::Authorization); the browser's page shows it.
    #[error("the sign-in was declined, or this account may not use the app")]
    #[non_exhaustive]
    Denied { description: Option<Secret> },
    /// Another OAuth error. `description` is the provider's own sentence,
    /// cleaned for a terminal; whether to repeat it is the app's choice.
    #[error("the sign-in was not completed: {error}")]
    Authorization {
        error: String,
        /// A [`Secret`] only so that no log line quotes the provider: its
        /// sentence is for the person.
        description: Option<Secret>,
    },
    #[error("the provider sent the browser back with neither a code nor an error")]
    MissingCode,
    /// RFC 9207: another provider answered, or the answer hides which one did.
    #[error("the answer came from another issuer")]
    OtherIssuer,
    /// A pasted text that isn't the address: ask again.
    #[error("that is not the address the browser was sent to, which starts with {0}")]
    NotTheAddress(String),
    /// The address of an earlier sign-in, most likely: ask again.
    #[error("that address belongs to another sign-in")]
    OtherSignIn,
    #[error("listening for the browser: {0}")]
    Io(io::Error),
}

impl From<io::Error> for CallbackError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// A sign-in whose address is made, waiting for the redirect back. Its
/// `Debug` hides the address, the verifier and the state.
pub struct PendingSignIn {
    http: reqwest::Client,
    config: ClientConfig,
    document: Document,
    expected: Expected,
    redirect_uri: String,
    verifier: Secret,
    nonce: Secret,
    authorize_url: Secret,
    began: Instant,
}

impl fmt::Debug for PendingSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSignIn")
            .field("issuer", &self.config.issuer())
            .field("client_id", &self.config.client_id())
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

/// The code from a pasted address that belongs to this sign-in: only
/// [`PendingSignIn::read_address`] makes one, so none is exchanged unchecked.
#[derive(Debug)]
pub struct PastedCode {
    code: Secret,
    /// Whose it is.
    state: Secret,
}

/// A completed sign-in, not yet stored. All three ways to sign in end here:
/// say whose [`Account`] it is, ask, then
/// [`Session::settle`](crate::cli::Session::settle) it. One that is simply
/// dropped, as by a `?` in between, lives on at the provider with nobody
/// holding it, and a warning is logged. It can't be copied, so that it can't
/// be kept and ended both.
#[derive(Debug)]
#[must_use = "a sign-in is kept or given up with `Session::settle`"]
pub struct SignedIn {
    pub account: Account,
    pub(crate) config: ClientConfig,
    pub(crate) document: Document,
    pub(crate) access_token: Secret,
    /// When the tokens were asked for, in Unix seconds: their life starts no
    /// later than that.
    pub(crate) asked_at: u64,
    pub(crate) expires_in: Option<Duration>,
    pub(crate) refresh_token: Secret,
    pub(crate) fate: Fate,
}

/// Whether anybody has decided what becomes of a sign-in. Not a `Drop` of
/// [`SignedIn`] itself: an app could then not move the account out of it.
#[derive(Debug, Default)]
pub(crate) struct Fate {
    decided: bool,
}

impl Fate {
    pub fn decide(&mut self) {
        self.decided = true;
    }
}

impl Drop for Fate {
    fn drop(&mut self) {
        if !self.decided {
            tracing::warn!(
                "a new sign-in was neither kept nor ended: it lives on at the provider until it \
                 runs out"
            );
        }
    }
}

impl SignedIn {
    /// Give it up and leave it to run out at the provider: where ending one
    /// ends others ([`Replaced::Leave`](crate::cli::Replaced::Leave)).
    /// Anywhere else, [`Session::discard`](crate::cli::Session::discard) it.
    pub fn leave(mut self) {
        self.fate.decide();
    }

    /// For asking the app's own server whether it takes this person, before
    /// anything is stored or replaced. Once adopted, ask the
    /// [`Session`](crate::cli::Session) for a token instead.
    pub fn access_token(&self) -> &Secret {
        &self.access_token
    }

    /// One that no provider gave, for an app's own tests: its tokens are
    /// `test-access-token` and `test-refresh-token`, and its provider has no
    /// way to be told that it ends
    /// ([`NotRevoked::NoEndpoint`](crate::cli::NotRevoked::NoEndpoint)). It
    /// asks nobody anything. Give it an issuer that the app's `ending` knows,
    /// or a test of [`Replaced::Leave`](crate::cli::Replaced::Leave) may pass
    /// only because it doesn't.
    #[cfg(feature = "test-support")]
    pub fn for_test(config: ClientConfig, account: Account) -> Self {
        Self {
            document: Document::bare(config.issuer()),
            account,
            config,
            access_token: Secret::new("test-access-token"),
            asked_at: unix_now(),
            expires_in: Some(Duration::from_secs(900)),
            refresh_token: Secret::new("test-refresh-token"),
            fate: Fate::default(),
        }
    }

    /// From a token answer, once its ID token has been read. `asked` says
    /// what that must hold.
    pub(crate) async fn from_tokens(
        http: &reqwest::Client,
        tokens: Tokens,
        document: Document,
        asked: &Asked<'_>,
    ) -> Result<Self, SignInError> {
        let id_token = tokens.id_token.ok_or(Doubt::Other("there is none"));
        let account = match id_token.and_then(|token| id_token::account(&token, asked)) {
            Ok(account) => account,
            Err(doubt) => {
                let refresh_token = tokens.refresh_token.as_ref();
                let not_revoked = give_up(http, &document, asked.config, refresh_token).await;
                return Err(match doubt {
                    Doubt::OldPassword => SignInError::PasswordTooOld { not_revoked },
                    Doubt::Other(why) => SignInError::IdToken { why, not_revoked },
                });
            }
        };
        let mut signed_in = Self {
            account,
            config: asked.config.clone(),
            document,
            access_token: tokens.access_token,
            asked_at: asked.now,
            expires_in: tokens.expires_in,
            refresh_token: tokens.refresh_token.ok_or(SignInError::NoRefreshToken)?,
            fate: Fate::default(),
        };
        signed_in.name(http).await;
        Ok(signed_in)
    }

    /// An ID token may leave out the email and the name, for the app to ask
    /// for at the userinfo endpoint (OpenID Connect Core, 5.4). "Is this the
    /// right account?" can't be answered by an id alone. It can by most people
    /// without this, so whatever goes wrong here ends nothing.
    async fn name(&mut self, http: &reqwest::Client) {
        #[derive(Deserialize)]
        struct About {
            email: Option<String>,
            name: Option<String>,
        }
        let wanted = |name| matches!(name, "email" | "profile");
        let nameless = self.account.email.is_none() && self.account.name.is_none();
        if !nameless || !self.config.scope().split(' ').any(wanted) {
            return;
        }
        let Ok(Some(endpoint)) = self.document.userinfo(Rule::OnTheIssuersOrigin) else {
            return;
        };
        let subject = &self.account.subject;
        match userinfo::fetch(http, &endpoint, &self.access_token, subject).await {
            Ok(About { email, name }) => self.account.describe(email, name),
            Err(failed) => tracing::debug!("the account has no name: {}", failed.why),
        }
    }
}

/// Give up a sign-in that the app never holds; or why it lives on.
pub(super) async fn give_up(
    http: &reqwest::Client,
    document: &Document,
    config: &ClientConfig,
    refresh_token: Option<&Secret>,
) -> Option<NotRevoked> {
    // Without one it was over with the access token anyway.
    let refresh_token = refresh_token?;
    let not_revoked = match config.ending() {
        Some(Replaced::Revoke) => {
            let ended = revoke(http, document, config.client_id(), refresh_token);
            in_time(ended).await.err()?
        }
        Some(Replaced::Leave) => return Some(NotRevoked::Left),
        None => NotRevoked::Left,
    };
    tracing::warn!("a sign-in that nobody holds lives on at the provider: {not_revoked}");
    Some(not_revoked)
}

/// An answer was lost, and nothing has told since what was in it.
pub(super) fn may_live_on(end: &str) -> NotRevoked {
    tracing::warn!("a sign-in may live on at the provider, as an answer was lost: {end}");
    NotRevoked::Failed("the answer that may have held it was lost".into())
}

/// Check discovery and make the address to open, for a redirect to
/// `redirect_uri`. Nothing is opened, and nothing listens there yet.
async fn begin(
    http: &reqwest::Client,
    config: &ClientConfig,
    redirect_uri: &str,
) -> Result<PendingSignIn, SignInError> {
    let document = fetch(http, config.issuer(), DEADLINE).await?;
    let (state, nonce, verifier) = (random_token(), random_token(), random_token());
    let mut url = document.authorization(Rule::OnTheIssuersOrigin)?;
    // Before a person is asked for anything.
    document.token(Rule::OnTheIssuersOrigin)?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", config.client_id())
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", config.scope())
        .extend_pairs(config.resource().map(|resource| ("resource", resource)))
        .append_pair("state", state.expose())
        .append_pair("nonce", nonce.expose())
        .append_pair("code_challenge", &challenge(&verifier))
        .append_pair("code_challenge_method", "S256")
        .extend_pairs(
            config
                .max_age()
                .map(|age| ("max_age", age.as_secs().to_string())),
        );
    Ok(PendingSignIn {
        http: http.clone(),
        config: config.clone(),
        expected: Expected {
            state,
            issuer: document.issuer.clone(),
            names_itself: document.authorization_response_iss_parameter_supported,
        },
        document,
        redirect_uri: redirect_uri.to_string(),
        verifier,
        nonce,
        authorize_url: Secret::new(url),
        began: Instant::now(),
    })
}

/// Sign in with a browser on this machine (RFC 8252): listen on a free
/// loopback port, open the browser, wait for its redirect and exchange the
/// code ([`PendingSignIn::exchange`] says what a lost answer does).
///
/// Dropped once the browser is back, it can leave a sign-in that nobody holds:
/// [`sign_in_or_stop`] is for that.
pub async fn sign_in(
    http: &reqwest::Client,
    config: &ClientConfig,
    opener: &dyn BrowserOpener,
    options: &ListenerOptions,
) -> Result<SignedIn, SignInError> {
    sign_in_or_stop(http, config, opener, options, std::future::pending()).await
}

/// [`sign_in`], until `stop` is ready: [`ctrl_c`](super::ctrl_c), say.
/// While the browser is waited for, it then ends in [`SignInError::Stopped`] at
/// once, as nothing has begun. After that the exchange is finished, and only
/// then is `stop` looked at again: a sign-in that came is given up as
/// [`ClientConfig::with_ending`] says, and where none did, the error is what the
/// exchange ended in, [`SignInError::AnswerLost`] say.
pub async fn sign_in_or_stop(
    http: &reqwest::Client,
    config: &ClientConfig,
    opener: &dyn BrowserOpener,
    options: &ListenerOptions,
    stop: impl Future<Output = ()>,
) -> Result<SignedIn, SignInError> {
    let mut stop = pin!(stop);
    let back = async {
        let listener = LoopbackListener::bind(config.redirect_port()).await;
        let listener = listener.map_err(SignInError::Bind)?;
        let pending = begin(http, config, listener.redirect_uri()).await?;
        opener
            .open(pending.authorize_url().expose())
            .map_err(SignInError::Opener)?;
        let code = listener.wait(&pending.expected, options).await?;
        Ok::<_, SignInError>((pending, code))
    };
    let (pending, code) = tokio::select! {
        biased;
        () = &mut stop => return Err(SignInError::Stopped { not_revoked: None }),
        back = back => back?,
    };
    let signed_in = pending.finish(code).await?;
    tokio::select! {
        biased;
        () = &mut stop => {}
        () = ready(()) => return Ok(signed_in),
    }
    let (document, refresh_token) = (&signed_in.document, &signed_in.refresh_token);
    let not_revoked = give_up(http, document, config, Some(refresh_token)).await;
    signed_in.leave();
    Err(SignInError::Stopped { not_revoked })
}

/// Sign in with a browser on another machine. The person opens
/// [`PendingSignIn::authorize_url`] there; the redirect goes to a loopback
/// address where nothing listens, and they bring that address back
/// ([`PendingSignIn::read_address`]).
///
/// It hears of no Ctrl-C: [`begin_pasted_or_stop`] is for that. To drop it
/// leaves nothing behind.
pub async fn begin_pasted(
    http: &reqwest::Client,
    config: &ClientConfig,
) -> Result<PendingSignIn, SignInError> {
    // A port that is free here, so that most likely nothing listens on it over
    // there either, and the browser fails with the address in view.
    let port = match config.redirect_port() {
        0 => free_port().await.map_err(SignInError::Bind)?,
        chosen => chosen,
    };
    begin(http, config, &redirect_uri(port)).await
}

/// [`begin_pasted`], until `stop` is ready: [`ctrl_c`](super::ctrl_c), say. It
/// then ends in [`SignInError::Stopped`] at once, as no sign-in has begun.
pub async fn begin_pasted_or_stop(
    http: &reqwest::Client,
    config: &ClientConfig,
    stop: impl Future<Output = ()>,
) -> Result<PendingSignIn, SignInError> {
    tokio::select! {
        biased;
        () = stop => Err(SignInError::Stopped { not_revoked: None }),
        begun = begin_pasted(http, config) => begun,
    }
}

impl PendingSignIn {
    /// The address to open in the browser. It carries `state`: never log it.
    pub fn authorize_url(&self) -> &Secret {
        &self.authorize_url
    }

    /// The code in the address the browser was sent to, as a person pastes
    /// it. A wrong paste spends nothing: on
    /// [`NotTheAddress`](CallbackError::NotTheAddress) and
    /// [`OtherSignIn`](CallbackError::OtherSignIn), ask again.
    pub fn read_address(&self, pasted: &str) -> Result<PastedCode, CallbackError> {
        let not_it = || CallbackError::NotTheAddress(self.redirect_uri.clone());
        let mut address = Url::parse(pasted.trim()).map_err(|_| not_it())?;
        let query = address.query().map(str::to_string).ok_or_else(not_it)?;
        address.set_query(None);
        address.set_fragment(None);
        if address.as_str() != self.redirect_uri {
            return Err(not_it());
        }
        received(&self.expected, &query)
            .unwrap_or(Err(CallbackError::OtherSignIn))
            .map(|code| PastedCode {
                code,
                state: self.expected.state.clone(),
            })
    }

    /// Exchange the code, and read whose account it was for. Run it to the
    /// end: an exchange dropped half-way can leave a sign-in nobody holds.
    ///
    /// So don't drop it when the person presses Ctrl-C: hear of that
    /// afterwards, and give the sign-in up.
    ///
    /// When the answer is lost, it ends in [`SignInError::AnswerLost`]. If
    /// [`ClientConfig::with_ending`] says [`Replaced::Revoke`], the provider is
    /// asked once more with the same code before that, to end what the first
    /// question may have begun: 8 seconds, and 8 more to end what comes.
    pub async fn exchange(self, code: PastedCode) -> Result<SignedIn, SignInError> {
        // One sign-in's code is no business of another's provider.
        if code.state != self.expected.state {
            return Err(CallbackError::OtherSignIn.into());
        }
        self.finish(code.code).await
    }

    async fn finish(self, code: Secret) -> Result<SignedIn, SignInError> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", &self.redirect_uri),
            ("client_id", self.config.client_id()),
            ("code_verifier", self.verifier.expose()),
        ];
        let endpoint = self.document.token(Rule::OnTheIssuersOrigin)?;
        let ask = || token::request(self.http.post(endpoint.clone()), &endpoint, &form, DEADLINE);
        let now = unix_now();
        let tokens = match ask().await {
            Err(why) if why.lost_an_answer() => {
                let last = async {
                    tokio::time::sleep(AGAIN).await;
                    ask().await
                };
                let not_revoked = self.lost(&why, last).await;
                return Err(SignInError::AnswerLost { why, not_revoked });
            }
            answer => answer.map_err(SignInError::Exchange)?,
        };
        let asked = Asked {
            config: &self.config,
            nonce: Some(&self.nonce),
            max_age: self.config.max_age().map(|age| (age, self.began.elapsed())),
            now,
        };
        SignedIn::from_tokens(&self.http, tokens, self.document, &asked).await
    }

    /// End what a lost answer may have held; or why it may live on. `last` asks
    /// for the tokens once more.
    async fn lost(
        &self,
        why: &TokenError,
        last: impl Future<Output = Result<Tokens, TokenError>>,
    ) -> Option<NotRevoked> {
        // To use a code twice ends a sign-in, or at some providers all of the
        // browser's: only where the app said that it may.
        if self.config.ending() != Some(Replaced::Revoke) {
            return Some(may_live_on(&why.to_string()));
        }
        match timeout(ENDING, last).await {
            // Not for the app: a provider that is still at work on the lost
            // question takes that one for the second use, and ends this.
            Ok(Ok(tokens)) => {
                let refresh_token = tokens.refresh_token.as_ref();
                give_up(&self.http, &self.document, &self.config, refresh_token).await
            }
            // One that has run out is refused in the same words, and ends
            // nothing. No code is older than its sign-in.
            Ok(Err(last))
                if last.oauth_error() == Some("invalid_grant")
                    && self.began.elapsed() < CODE_LIFE =>
            {
                None
            }
            Ok(Err(last)) => Some(may_live_on(&last.to_string())),
            Err(_) => Some(may_live_on("the provider took too long")),
        }
    }
}

/// The code in a redirect's query, or how the sign-in ended without one;
/// `None` when the redirect is another sign-in's.
pub(crate) fn received(expected: &Expected, query: &str) -> Option<Result<Secret, CallbackError>> {
    Some(match expected.read(query) {
        Redirect::NotOurs => return None,
        Redirect::OtherIssuer => Err(CallbackError::OtherIssuer),
        Redirect::Error { error, description } if error == "access_denied" => {
            Err(CallbackError::Denied {
                description: sentence(description),
            })
        }
        Redirect::Error { error, description } => Err(CallbackError::Authorization {
            error: error_code(&error).into(),
            description: sentence(description),
        }),
        Redirect::NoCode => Err(CallbackError::MissingCode),
        Redirect::Code(code) => Ok(code),
    })
}

fn sentence(description: Option<String>) -> Option<Secret> {
    let text = description.map(|text| prose(&text));
    text.filter(|text| !text.is_empty()).map(Secret::new)
}
