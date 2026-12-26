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
//! - a refresh that got no whole answer is repeated once with the same token,
//!   inside those 30 seconds, and then given up;
//! - it happens ahead of the expiry, so one that is slow or fails still leaves
//!   a token that works.
//!
//! The lock is for one change (a refresh, a new sign-in, a sign-out), never
//! for the life of a process.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::clock::{from_unix, unix_seconds, Clock, SystemClock};
use super::id_token::Account;
use super::sign_in::{SignedIn, DEADLINE};
use super::store::{LoginFile, StoreError, StoredLogin};
use super::ClientConfig;
use crate::discovery::{fetch, DiscoveryError, Document, Rule};
use crate::http::{form, send, TransportError};
use crate::token::{self, refusal, TokenError, Tokens, LONGEST_LIFE};
use crate::Secret;

/// The refresh's timing. It is not a setting: the numbers depend on each
/// other. With the lock held there is one discovery and at most two attempts,
/// 25 seconds of requests in all, which is under what others wait for the
/// lock; and the second attempt starts well inside slauth's 30 seconds. When
/// both answers are lost, the next process presents the token again: it is
/// either not spent yet, or nobody holds what it was spent for.
#[derive(Debug, Clone)]
struct Policy {
    /// Refresh once the access token has no more than this left.
    ahead: Duration,
    /// Discovery's deadline, and each attempt's.
    attempt: Duration,
    pause: Duration,
    lock: Duration,
    /// The access token's life when the provider does not say.
    life: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            ahead: Duration::from_secs(60),
            attempt: Duration::from_secs(8),
            pause: Duration::from_secs(1),
            lock: Duration::from_secs(45),
            life: Duration::from_secs(5 * 60),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// Nobody is signed in here.
    #[error("not signed in")]
    NotSignedIn,
    /// The sign-in is over, and the login file is gone: sign in again.
    #[error("the sign-in has ended")]
    Ended,
    /// The provider could not be reached, or could not answer. The login is
    /// kept: try again later.
    #[error("could not refresh the sign-in: {0}")]
    Unavailable(String),
    /// The provider is there and something about it, or about this client's
    /// registration, is wrong. The login is kept: trying again won't help
    /// until that is put right.
    #[error("could not refresh the sign-in: {0}")]
    Refused(String),
    /// The provider renewed the sign-in and it could not be stored. The stored
    /// one is spent: a command in the next seconds may still save it,
    /// otherwise sign in again.
    #[error("the sign-in was renewed but could not be stored: {0}")]
    NotStored(#[source] StoreError),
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
    #[error("{0}")]
    Failed(String),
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
    policy: Policy,
}

impl Session {
    pub fn new(http: reqwest::Client, file: LoginFile) -> Self {
        Self {
            http,
            file,
            clock: Arc::new(SystemClock),
            policy: Policy::default(),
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
        let login = self.file.read()?;
        Ok(login.map(|login| LoginDetails {
            access_token_expires_at: from_unix(login.expires_at).expect("checked when read"),
            account: login.account,
            config: login.config,
        }))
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
        if self.will_do(&login, refused, self.policy.ahead) {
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
                | SessionError::Refused(_)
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
        let locked = self.file.lock(self.policy.lock).await?;
        // It may have been refreshed, signed out or found ended meanwhile.
        let login = locked.read()?.ok_or(SessionError::Ended)?;
        if self.will_do(&login, refused, self.policy.ahead) {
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
            expires_at: self.expiry(asked_at, tokens.expires_in),
            access_token: tokens.access_token,
            // A provider that does not rotate keeps the old one.
            refresh_token: tokens.refresh_token.unwrap_or(login.refresh_token),
            ..login
        };
        let stored = reserved.commit(&refreshed);
        stored.map_err(SessionError::NotStored)?;
        // Stored all the same: the refresh token in it is the good one.
        if !self.will_do(&refreshed, refused, Duration::ZERO) {
            let why = "the provider's new access token is no better than the last";
            return Err(SessionError::Refused(why.into()));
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
                SessionError::Refused(err.to_string())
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
            let answer = token::request(request, &endpoint, &form, self.policy.attempt);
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
            if !may_be_lost(&err) {
                return Err(SessionError::Refused(err.to_string()));
            }
            if !std::mem::take(&mut again) {
                return Err(SessionError::Unavailable(err.to_string()));
            }
            tokio::time::sleep(self.policy.pause).await;
        }
    }

    async fn document(&self, login: &StoredLogin) -> Result<Document, DiscoveryError> {
        fetch(&self.http, login.config.issuer(), self.policy.attempt).await
    }

    fn expiry(&self, asked_at: u64, life: Option<Duration>) -> u64 {
        asked_at + life.unwrap_or(self.policy.life).as_secs()
    }

    /// Store a new sign-in in the place of the one there was, if any. If it
    /// can't be stored, it is revoked (but see [`Replaced::Leave`]).
    pub async fn adopt(&self, signed_in: SignedIn, replaced: Replaced) -> Result<(), SessionError> {
        let previous = match self.store(&signed_in).await {
            Ok(previous) => previous,
            Err(err) => {
                if replaced == Replaced::Revoke {
                    if let Err(why) = self.discard(signed_in).await {
                        tracing::warn!("a sign-in that was not stored was not revoked: {why}");
                    }
                }
                return Err(err.into());
            }
        };
        // With the lock released: nobody waits for this.
        if let (Some(previous), Replaced::Revoke) = (previous, replaced) {
            if let Err(why) = self.revoke_stored(&previous).await {
                tracing::info!("the replaced sign-in was not revoked: {why}");
            }
        }
        Ok(())
    }

    async fn store(&self, signed_in: &SignedIn) -> Result<Option<StoredLogin>, StoreError> {
        let locked = self.file.lock(self.policy.lock).await?;
        // One that can't be read is replaced all the same.
        let previous = locked.read().ok().flatten();
        locked.reserve()?.commit(&StoredLogin {
            config: signed_in.config.clone(),
            account: signed_in.account.clone(),
            expires_at: self.expiry(signed_in.asked_at, signed_in.expires_in),
            access_token: signed_in.access_token.clone(),
            refresh_token: signed_in.refresh_token.clone(),
        })?;
        Ok(previous)
    }

    /// Give up a sign-in that was never stored.
    pub async fn discard(&self, signed_in: SignedIn) -> Result<(), NotRevoked> {
        let client_id = signed_in.config.client_id();
        self.revoke(&signed_in.document, client_id, &signed_in.refresh_token)
            .await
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
        let locked = self.file.lock(self.policy.lock).await?;
        let outcome = match locked.read() {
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
        self.revoke(&document, login.config.client_id(), &login.refresh_token)
            .await
    }

    /// RFC 7009, on the refresh token: that ends the sign-in. An access token
    /// already handed out works to its end.
    async fn revoke(
        &self,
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
        let request = form(self.http.post(endpoint.clone()), &pairs);
        let answer = send(request, &endpoint, DEADLINE).await;
        let answer = answer.map_err(|err| failed(err.to_string()))?;
        if answer.is_success() {
            Ok(())
        } else {
            Err(failed(refusal(&answer).to_string()))
        }
    }
}

/// Whether the answer may have been lost on its way, or the provider can't
/// give one for now: the two cases where the same token is presented again.
pub(super) fn may_be_lost(err: &TokenError) -> bool {
    match err {
        TokenError::Transport(TransportError::Redirected(_)) => false,
        TokenError::Transport(_) | TokenError::Malformed(_) => true,
        TokenError::Server { status } => crate::http::is_passing(*status),
        TokenError::Rejected { .. } => false,
    }
}
