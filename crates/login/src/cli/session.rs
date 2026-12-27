//! A login used by many processes at once: the refresh rules that keep a
//! rotating sign-in alive.
//!
//! A provider that rotates gives a new refresh token on each use, and takes a
//! spent one that comes again for a thief's: it ends the whole sign-in. slauth
//! forgives that once, within 30 seconds, for an answer that got lost. So:
//!
//! - one refresh at a time on this machine: it happens under the login file's
//!   lock, after reading the file again, and only if it is still due;
//! - there is room for the new login on the disk before the token is spent,
//!   and the new login is stored before its access token is handed out;
//! - a refresh whose answer was lost or settled nothing
//!   ([`TokenError::is_transient`](crate::TokenError::is_transient)) is
//!   repeated once with the same token, inside those 30 seconds, and then
//!   given up;
//! - it happens ahead of the expiry, so one that is slow or fails still leaves
//!   a token that works.
//!
//! The lock is for one change (a refresh, a new sign-in, a sign-out), never
//! for the life of a process.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::time::timeout;

use super::clock::{from_unix, unix_seconds, Clock, SystemClock};
use super::id_token::Account;
use super::sign_in::SignedIn;
use super::store::{LoginFile, StoreError, StoredLogin};
use super::ClientConfig;
use crate::discovery::{fetch, DiscoveryError, Document, Rule};
use crate::http::{form, send, DEADLINE};
use crate::token::{self, refusal, Tokens, LONGEST_LIFE};
use crate::Secret;

// The refresh's timing. None of it is a setting: the numbers depend on each
// other. With the lock held there is one discovery and at most two attempts,
// 25 seconds of requests in all, which is under what others wait for the
// lock; and the second attempt starts well inside slauth's 30 seconds. When
// both answers are lost, the next process presents the token again: it is
// either not spent yet, or nobody holds what it was spent for.

/// Refresh once the access token has no more than this left.
const AHEAD: Duration = Duration::from_secs(60);

/// Discovery's deadline, and each attempt's.
const ATTEMPT: Duration = Duration::from_secs(8);

/// Between the two attempts.
const PAUSE: Duration = Duration::from_secs(1);

/// How long the lock is waited for.
const LOCK: Duration = Duration::from_secs(45);

/// How long a provider has to end a sign-in while the person waits for nothing
/// else: they are signed in with another by then, or this one was refused.
pub(super) const ENDING: Duration = Duration::from_secs(8);

/// The access token's life when the provider does not say.
const LIFE: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// Nobody is signed in here.
    #[error("not signed in")]
    NotSignedIn,
    /// The sign-in is over, and the login file is gone: sign in again.
    #[error("the sign-in has ended")]
    Ended,
    /// The provider could not be reached, or something that is not it answered
    /// in its place, as a proxy does while it restarts. The login is kept: try
    /// again later.
    #[error("could not refresh the sign-in: {0}")]
    Unavailable(String),
    /// The provider is there and something about it, or about this client's
    /// registration, is wrong. The login is kept: trying again won't help
    /// until that is put right. Also when the new access token had already
    /// ended as it came (`expires_in` 0): the login has it all the same.
    #[error("could not refresh the sign-in: {why}")]
    Refused {
        why: String,
        /// The OAuth error, when that is what the provider answered with.
        /// `invalid_client` and `unauthorized_client` are about the client's
        /// registration.
        oauth_error: Option<String>,
    },
    /// The provider renewed the sign-in and it could not be stored. The stored
    /// one is spent: a command in the next seconds may still save it,
    /// otherwise sign in again.
    #[error("the sign-in was renewed but could not be stored: {0}")]
    NotStored(StoreError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What is known about the login in a file, without its tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoginDetails {
    pub account: Account,
    /// Where it was made and what it asked for.
    pub config: ClientConfig,
    /// When the access token on disk ends. The sign-in outlives it.
    pub access_token_expires_at: SystemTime,
}

impl LoginDetails {
    fn of(login: StoredLogin) -> Self {
        Self {
            access_token_expires_at: from_unix(login.expires_at).expect("checked when read"),
            account: login.account,
            config: login.config,
        }
    }
}

/// What to do with the sign-in that a new one replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replaced {
    /// Revoke it: nobody holds it any more. Right where revoking a refresh
    /// token ends that sign-in alone, as at slauth.
    Revoke,
    /// Leave it to expire. For a provider where revoking a refresh token ends
    /// the browser's whole session with this client, the new sign-in with it;
    /// Keycloak is one. For the same reason the new one isn't revoked either
    /// when it can't be stored.
    Leave,
}

/// Why the provider still knows a sign-in that is forgotten here.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NotRevoked {
    #[error("the provider has no way to be told")]
    NoEndpoint,
    #[error("the login file could not be read: {0}")]
    Unreadable(String),
    /// The app chose [`Replaced::Leave`], or said nothing in
    /// [`ClientConfig::with_ending`].
    #[error("it was left to run out")]
    Left,
    #[error("{0}")]
    Failed(String),
}

/// What storing a new sign-in did to the one it replaced.
#[derive(Debug)]
#[non_exhaustive]
pub struct Adopted {
    /// The login that was there; `None` when there was none, or none that
    /// could be read.
    pub replaced: Option<LoginDetails>,
    /// Why that one lives on at the provider, when it does.
    pub not_revoked: Option<NotRevoked>,
}

/// A new sign-in could not be stored. What was there before stays.
#[derive(Debug, thiserror::Error)]
#[error("the sign-in could not be stored: {why}")]
#[non_exhaustive]
pub struct NotAdopted {
    pub why: StoreError,
    /// Why the new sign-in lives on at the provider, when it does.
    pub not_revoked: Option<NotRevoked>,
}

/// A new sign-in that the person and the app's server agreed to, stored.
#[derive(Debug)]
#[non_exhaustive]
pub struct Kept<T> {
    /// What they agreed with.
    pub answer: T,
    pub adopted: Adopted,
}

/// A new sign-in that wasn't stored. What was there before stays. There are
/// these two reasons and no more: a match needs no arm that couldn't say what
/// became of a sign-in.
#[derive(Debug)]
pub enum NotKept<E> {
    /// The person or the app's server said no.
    #[non_exhaustive]
    Refused {
        why: E,
        /// Why the sign-in lives on at the provider, when it does.
        not_revoked: Option<NotRevoked>,
    },
    NotStored(NotAdopted),
}

/// What signing out did.
#[derive(Debug)]
#[non_exhaustive]
pub struct SignedOut {
    /// Whose sign-in it was; `None` when the file did not say.
    pub account: Option<Account>,
    /// Why the provider was not told, when it wasn't: the sign-in is forgotten
    /// here, and lives on there until it expires.
    pub not_revoked: Option<NotRevoked>,
}

/// The login in one [`LoginFile`]. Cheap to make: it reads nothing until it
/// is asked, so any number of processes may each have one.
#[derive(Debug, Clone)]
pub struct Session {
    http: reqwest::Client,
    file: LoginFile,
    clock: Arc<dyn Clock>,
}

impl Session {
    pub fn new(http: reqwest::Client, file: LoginFile) -> Self {
        Self {
            http,
            file,
            clock: Arc::new(SystemClock),
        }
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Whose login is stored, and what it is for; `None` when there is none.
    /// Reads the file and does nothing else.
    pub fn login(&self) -> Result<Option<LoginDetails>, StoreError> {
        Ok(self.file.read()?.map(LoginDetails::of))
    }

    /// A usable access token: the stored one, or a new one when that is about
    /// to end. Ask for each request, not once per process: a command may
    /// outlive its first token.
    ///
    /// The refresh runs on a task of its own, so it is finished and stored
    /// even if this future is dropped, for as long as its runtime runs. On a
    /// current-thread runtime that is only while something is being awaited:
    /// there, and in a program about to exit, let a call that has begun come
    /// back, or the sign-in can be lost.
    pub async fn access_token(&self) -> Result<Secret, SessionError> {
        self.token(None).await
    }

    /// Another access token, after the API answered 401 to `refused`: the one
    /// that a different process has stored since, or else a new one. This is
    /// for a token that only this machine's clock takes for a good one. Ask
    /// once per request, and believe a second 401.
    pub async fn access_token_after_refusal(
        &self,
        refused: &Secret,
    ) -> Result<Secret, SessionError> {
        self.token(Some(refused)).await
    }

    async fn token(&self, refused: Option<&Secret>) -> Result<Secret, SessionError> {
        let login = self.file.read()?.ok_or(SessionError::NotSignedIn)?;
        if self.will_do(&login, refused, AHEAD) {
            return Ok(login.access_token);
        }
        let refresh = tokio::spawn({
            let (session, refused) = (self.clone(), refused.cloned());
            async move { session.refresh(refused.as_ref()).await }
        });
        let refreshed = refresh
            .await
            .unwrap_or_else(|err| match err.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(_) => Err(SessionError::Unavailable("the program is ending".into())),
            });
        let why = match refreshed {
            Err(
                why @ (SessionError::Unavailable(_)
                | SessionError::Refused { .. }
                | SessionError::Store(_)),
            ) => why,
            done => return done,
        };
        // Nothing was spent, or nothing came of it. The stored token may still
        // work for a moment, if the login is still there.
        match self.file.read() {
            Ok(Some(login)) if self.will_do(&login, refused, Duration::ZERO) => {
                tracing::debug!("using the present access token to its end: {why}");
                Ok(login.access_token)
            }
            _ => Err(why),
        }
    }

    fn now(&self) -> u64 {
        unix_seconds(self.clock.now())
    }

    /// Whether the access token can be used, with more than `ahead` left.
    fn will_do(&self, login: &StoredLogin, refused: Option<&Secret>, ahead: Duration) -> bool {
        let left = login.expires_at.saturating_sub(self.now());
        // More left than any token is given: the clock has been put back.
        left > ahead.as_secs() && left <= LONGEST_LIFE && refused != Some(&login.access_token)
    }

    /// Replace the access token, unless another process just did.
    async fn refresh(&self, refused: Option<&Secret>) -> Result<Secret, SessionError> {
        let locked = self.file.lock(LOCK).await?;
        // It may have been refreshed, signed out or found ended meanwhile.
        let login = locked.read()?.ok_or(SessionError::Ended)?;
        if self.will_do(&login, refused, AHEAD) {
            return Ok(login.access_token);
        }
        let reserved = locked.reserve()?;
        let (tokens, asked_at) = match self.rotate(&login).await {
            Err(SessionError::Ended) => {
                locked.delete()?;
                return Err(SessionError::Ended);
            }
            rotated => rotated?,
        };
        let refreshed = StoredLogin {
            expires_at: expiry(asked_at, tokens.expires_in),
            access_token: tokens.access_token,
            // A provider that does not rotate keeps the old one.
            refresh_token: tokens.refresh_token.unwrap_or(login.refresh_token),
            ..login
        };
        let stored = reserved.commit(&refreshed);
        stored.map_err(SessionError::NotStored)?;
        // Stored all the same: the refresh token in it is the good one.
        if !self.will_do(&refreshed, refused, Duration::ZERO) {
            return Err(SessionError::Refused {
                why: "the new access token is the refused one, or has already ended".into(),
                oauth_error: None,
            });
        }
        Ok(refreshed.access_token)
    }

    /// Present the refresh token, a second time if the first got no whole
    /// answer. Also says when the answered attempt was sent.
    async fn rotate(&self, login: &StoredLogin) -> Result<(Tokens, u64), SessionError> {
        let endpoint = self.document(login).await;
        let endpoint = endpoint.and_then(|found| found.token(Rule::OnTheIssuersOrigin));
        let endpoint = endpoint.map_err(|err| {
            if err.is_transient() {
                SessionError::Unavailable(err.to_string())
            } else {
                SessionError::Refused {
                    why: err.to_string(),
                    oauth_error: None,
                }
            }
        })?;
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", login.refresh_token.expose()),
            ("client_id", login.config.client_id()),
        ];
        let mut again = true;
        loop {
            let asked_at = self.now();
            let request = self.http.post(endpoint.clone());
            let answer = token::request(request, &endpoint, &form, ATTEMPT);
            let err = match answer.await {
                Ok(tokens) => return Ok((tokens, asked_at)),
                Err(err) => err,
            };
            // The one error that says this sign-in is over. Another, such as
            // `invalid_client`, is about the client's registration: a mistake
            // there must not sign every machine out.
            if err.oauth_error() == Some("invalid_grant") {
                tracing::info!("the provider has ended the sign-in");
                return Err(SessionError::Ended);
            }
            if !err.is_transient() {
                return Err(SessionError::Refused {
                    why: err.to_string(),
                    oauth_error: err.oauth_error().map(str::to_owned),
                });
            }
            if !std::mem::take(&mut again) {
                return Err(SessionError::Unavailable(err.to_string()));
            }
            tokio::time::sleep(PAUSE).await;
        }
    }

    async fn document(&self, login: &StoredLogin) -> Result<Document, DiscoveryError> {
        fetch(&self.http, login.config.issuer(), ATTEMPT).await
    }

    /// Store a new sign-in in the place of the one there was, if any. If it
    /// can't be stored, it is revoked (but see [`Replaced::Leave`]).
    ///
    /// A sign-in that lives on at the provider is only logged here, and an old
    /// one that the app chose to leave not even that:
    /// [`adopt_with`](Self::adopt_with) says so to the app.
    pub async fn adopt(&self, signed_in: SignedIn, replaced: Replaced) -> Result<(), SessionError> {
        let (which, not_revoked, adopted) = match self.adopt_with(signed_in, |_| replaced).await {
            // To leave the old one is what the app asked for.
            Ok(done) => {
                let not_revoked = done.not_revoked.filter(|why| *why != NotRevoked::Left);
                ("replaced", not_revoked, Ok(()))
            }
            Err(failed) => ("new", failed.not_revoked, Err(failed.why.into())),
        };
        if let Some(why) = not_revoked {
            tracing::warn!("the {which} sign-in was not revoked: {why}");
        }
        adopted
    }

    /// [`adopt`](Self::adopt), for an app that tells the person what became of
    /// the login before, or that has more than one provider.
    ///
    /// `ending` is asked how a sign-in made with that configuration may be
    /// given up: the one that was replaced, which another process may have
    /// stored a moment ago, or the new one when it could not be stored. It is
    /// asked just before that is done, with the new one stored already if it
    /// can be. So an app can tell the person from there: the provider of a
    /// replaced login has 8 seconds to end it.
    pub async fn adopt_with(
        &self,
        mut signed_in: SignedIn,
        ending: impl Fn(&ClientConfig) -> Replaced,
    ) -> Result<Adopted, NotAdopted> {
        let before = match self.store(&signed_in).await {
            Ok(before) => before,
            Err(why) => {
                let not_revoked = self.give_up(signed_in, ending).await;
                return Err(NotAdopted { why, not_revoked });
            }
        };
        signed_in.fate.decide();
        // With the lock released: nobody waits for this.
        let (replaced, not_revoked) = match before {
            Ok(None) => (None, None),
            Err(err) => (None, Some(NotRevoked::Unreadable(err.to_string()))),
            Ok(Some(login)) => {
                let not_revoked = match ending(&login.config) {
                    Replaced::Revoke => in_time(self.revoke_stored(&login)).await.err(),
                    Replaced::Leave => Some(NotRevoked::Left),
                };
                (Some(LoginDetails::of(login)), not_revoked)
            }
        };
        Ok(Adopted {
            replaced,
            not_revoked,
        })
    }

    /// The end of signing in, whatever the person and the app's server said:
    /// store the sign-in if `agreed` is `Ok`, as
    /// [`adopt_with`](Self::adopt_with) does, and give it up if not.
    ///
    /// Ask them first, in a function that only borrows the [`SignedIn`]: then a
    /// `?` in there can't drop it. Asking happens outside, and not in a closure
    /// given to this, because a blocking HTTP client can't be used inside a
    /// runtime.
    ///
    /// `ending` is also asked about a sign-in that was refused: where ending
    /// one ends others, this one may take the login that stays with it.
    pub async fn settle<T, E>(
        &self,
        signed_in: SignedIn,
        ending: impl Fn(&ClientConfig) -> Replaced,
        agreed: Result<T, E>,
    ) -> Result<Kept<T>, NotKept<E>> {
        match agreed {
            Ok(answer) => match self.adopt_with(signed_in, ending).await {
                Ok(adopted) => Ok(Kept { answer, adopted }),
                Err(err) => Err(NotKept::NotStored(err)),
            },
            Err(why) => {
                let not_revoked = self.give_up(signed_in, ending).await;
                Err(NotKept::Refused { why, not_revoked })
            }
        }
    }

    /// Give up one that isn't stored, as `ending` says; or why it lives on.
    async fn give_up(
        &self,
        signed_in: SignedIn,
        ending: impl Fn(&ClientConfig) -> Replaced,
    ) -> Option<NotRevoked> {
        match ending(&signed_in.config) {
            Replaced::Revoke => self.discard(signed_in).await.err(),
            Replaced::Leave => {
                signed_in.leave();
                Some(NotRevoked::Left)
            }
        }
    }

    /// Store it, and give back what it replaced. One that can't be read is
    /// replaced all the same.
    async fn store(
        &self,
        signed_in: &SignedIn,
    ) -> Result<Result<Option<StoredLogin>, StoreError>, StoreError> {
        let locked = self.file.lock(LOCK).await?;
        let before = locked.read_to_end_it();
        locked.reserve()?.commit(&StoredLogin {
            config: signed_in.config.clone(),
            account: signed_in.account.clone(),
            expires_at: expiry(signed_in.asked_at, signed_in.expires_in),
            access_token: signed_in.access_token.clone(),
            refresh_token: signed_in.refresh_token.clone(),
        })?;
        Ok(before)
    }

    /// Give up a sign-in that was never stored.
    pub async fn discard(&self, mut signed_in: SignedIn) -> Result<(), NotRevoked> {
        let client_id = signed_in.config.client_id();
        let (document, token) = (&signed_in.document, &signed_in.refresh_token);
        let ended = revoke(&self.http, document, client_id, token).await;
        // Ended, or the caller is told that it isn't.
        signed_in.fate.decide();
        ended
    }

    /// Revoke the sign-in at the provider and forget it here, whether or not
    /// the provider answers. `None` when nobody was signed in.
    pub async fn sign_out(&self) -> Result<Option<SignedOut>, SessionError> {
        // Nothing to lock for, or to make a directory for.
        if !self.file.has_directory() {
            return Ok(None);
        }
        // Even with no login there: a sign-in that was killed as it was stored
        // can have left its tokens, and whoever takes the lock sweeps them.
        let locked = self.file.lock(LOCK).await?;
        let outcome = match locked.read_to_end_it() {
            Ok(None) => return Ok(None),
            Ok(Some(login)) => SignedOut {
                not_revoked: self.revoke_stored(&login).await.err(),
                account: Some(login.account),
            },
            Err(err) => SignedOut {
                account: None,
                not_revoked: Some(NotRevoked::Unreadable(err.to_string())),
            },
        };
        locked.delete()?;
        Ok(Some(outcome))
    }

    async fn revoke_stored(&self, login: &StoredLogin) -> Result<(), NotRevoked> {
        let document = self.document(login).await;
        let document = document.map_err(|err| NotRevoked::Failed(err.to_string()))?;
        let client_id = login.config.client_id();
        revoke(&self.http, &document, client_id, &login.refresh_token).await
    }
}

/// RFC 7009, on the refresh token: that ends the sign-in. An access token
/// already handed out works to its end.
pub(super) async fn revoke(
    http: &reqwest::Client,
    document: &Document,
    client_id: &str,
    refresh_token: &Secret,
) -> Result<(), NotRevoked> {
    let failed = |why: String| NotRevoked::Failed(why);
    let endpoint = document
        .revocation()
        .map_err(|err| failed(err.to_string()))?
        .ok_or(NotRevoked::NoEndpoint)?;
    let pairs = [
        ("token", refresh_token.expose()),
        ("token_type_hint", "refresh_token"),
        ("client_id", client_id),
    ];
    let request = form(http.post(endpoint.clone()), &pairs);
    let answer = send(request, &endpoint, DEADLINE).await;
    let answer = answer.map_err(|err| failed(err.to_string()))?;
    if answer.is_success() {
        Ok(())
    } else {
        Err(failed(refusal(&answer).to_string()))
    }
}

/// `ended`, if it comes to that within [`ENDING`].
pub(super) async fn in_time(
    ended: impl Future<Output = Result<(), NotRevoked>>,
) -> Result<(), NotRevoked> {
    let late = |_| Err(NotRevoked::Failed("the provider took too long".into()));
    timeout(ENDING, ended).await.unwrap_or_else(late)
}

fn expiry(asked_at: u64, life: Option<Duration>) -> u64 {
    asked_at + life.unwrap_or(LIFE).as_secs()
}
