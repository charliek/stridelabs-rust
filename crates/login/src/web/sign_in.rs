//! The code flow of an app's server: out to the provider, and back.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use stridelabs_auth::{Audience as Aud, AuthError, ClaimChecks, JwksCache, Verifier};
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::client::{Proof, WebClient};
use crate::audience::Audience;
use crate::discovery::{fetch, DiscoveryError, Document, Rule};
use crate::http::{TransportError, DEADLINE};
use crate::pkce::challenge;
use crate::redirect::{Expected, Redirect};
use crate::text::error_code;
use crate::token::{self, TokenError, Tokens};
use crate::{random_token, userinfo, Secret};

/// How long a discovery document is used for.
const DISCOVERY_LIFE: Duration = Duration::from_secs(60 * 60);

/// How long a discovery that failed answers for the next ones: a provider
/// that is away is then not asked by everybody in turn, each waiting for the
/// one before. Short, so that signing in works again soon after it does.
const FAILURE_LIFE: Duration = Duration::from_secs(5);

/// Why a sign-in did not happen. For the app's log: no token, code or text of
/// the provider's is in it. What to tell the person is the app's choice, by
/// the variant.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WebError {
    /// The provider can't be reached, or is not what it is configured as.
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    /// The callback is not for the sign-in this browser began.
    #[error("the callback belongs to another sign-in")]
    NotThisSignIn,
    /// The sign-in took longer than [`PendingLogin::LIFE`].
    #[error("the sign-in took too long")]
    Expired,
    /// Another provider answered, or the answer hides which one did (RFC
    /// 9207).
    #[error("the callback came from another issuer")]
    OtherIssuer,
    /// The person said no, or the provider did: they may have no access to
    /// this app. The provider's code for both is `access_denied`.
    #[error("the sign-in was declined, or this account may not use the app")]
    Denied,
    /// The provider sent the browser back with this OAuth error.
    #[error("the provider refused the sign-in: {0}")]
    Refused(String),
    #[error("the callback has neither a code nor an error")]
    NoCode,
    /// The provider doesn't take this client; the text says what to check.
    #[error("the provider refused this client: {0}")]
    ClientRefused(String),
    #[error("the code could not be exchanged: {0}")]
    Exchange(TokenError),
    #[error("the client's key could not sign: {0}")]
    ClientKey(String),
    /// The provider's signing keys could not be had, or not yet the one that
    /// the ID token names.
    #[error("the ID token could not be checked: {0}")]
    Keys(AuthError),
    #[error("the ID token was refused: {0}")]
    IdToken(String),
    #[error("userinfo gave no answer to use: {why}")]
    Userinfo { why: String, transient: bool },
    /// The app's value can't travel in a [`PendingLogin`]: a mistake in the
    /// app.
    #[error("the pending sign-in cannot hold this value: {0}")]
    Data(String),
}

impl WebError {
    /// The provider is away, or is not answering for itself: tell the person
    /// to try again later. With any other error that would not help.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Discovery(err) => err.is_transient(),
            Self::Exchange(err) => err.is_transient(),
            // It doesn't say why: an address that has moved looks the same.
            Self::Keys(_) => true,
            Self::Userinfo { transient, .. } => *transient,
            // What a redirect says in place of a 500 and a 503 (RFC 6749,
            // 4.1.2.1).
            Self::Refused(code) => {
                matches!(code.as_str(), "server_error" | "temporarily_unavailable")
            }
            _ => false,
        }
    }
}

/// A sign-in while the browser is at the provider, with a value of the app's
/// (`T`: where to land, which provider). Keep it where only this browser
/// brings it back: a cookie sealed with [`CookieKey`](super::CookieKey), sent
/// on the way out and cleared on the way in.
///
/// As JSON it is one flat object: `s`, `n`, `v`, `x` and `i` are its own, and
/// the members of `T` stand beside them. So `T` is a struct (or `()`) without
/// those five; [`WebSignIn::begin`] refuses another.
///
/// Its `Debug` shows when it expires, and nothing else.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingLogin<T> {
    #[serde(rename = "s", with = "exposed")]
    state: Secret,
    #[serde(rename = "n", with = "exposed")]
    nonce: Secret,
    #[serde(rename = "v", with = "exposed")]
    verifier: Secret,
    #[serde(rename = "x")]
    expires_at: u64,
    /// The provider it went to. Absent in one begun before this crate was
    /// used, whose app told the provider in its own value.
    #[serde(rename = "i", default, skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(flatten)]
    data: T,
}

/// The one place where these secrets are written out: into the app's cookie.
mod exposed {
    use super::{Deserialize, Secret};

    pub fn serialize<S: serde::Serializer>(value: &Secret, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(value.expose())
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Secret, D::Error> {
        String::deserialize(from).map(Secret::new)
    }
}

impl<T> PendingLogin<T> {
    /// How long a person may take at the provider: the life to give the
    /// cookie that holds this.
    pub const LIFE: Duration = Duration::from_secs(10 * 60);

    /// The app's own value. What it says is only as good as where it was
    /// kept.
    pub fn data(&self) -> &T {
        &self.data
    }
}

impl<T> fmt::Debug for PendingLogin<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogin")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Who signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Identity {
    /// The person's id at this provider. It tells people apart together with
    /// the issuer; an email doesn't.
    pub subject: String,
    /// As the provider wrote it, without the space around it.
    pub email: Option<String>,
    /// The provider says the person owns that address. `false` when it says
    /// nothing.
    pub email_verified: bool,
    pub name: Option<String>,
}

/// A completed sign-in.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct WebSignedIn {
    pub identity: Identity,
    /// The raw ID token, already checked. Its one use is as the hint of
    /// [`WebSignIn::end_session_url`].
    pub id_token: Secret,
}

/// Sign-in at one provider. Make one for each when the app starts: it keeps
/// the provider's discovery document for an hour, and its keys. It asks for
/// nothing before the first sign-in.
pub struct WebSignIn {
    client: WebClient,
    http: reqwest::Client,
    known: Mutex<Known>,
}

#[derive(Default)]
struct Known {
    found: Option<Found>,
    failed: Option<(tokio::time::Instant, DiscoveryError)>,
}

#[derive(Clone)]
struct Found {
    at: Instant,
    document: Arc<Document>,
    verifier: Arc<Verifier>,
    keys_at: String,
}

impl fmt::Debug for WebSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSignIn")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl WebSignIn {
    pub fn new(client: WebClient, http: reqwest::Client) -> Self {
        Self {
            client,
            http,
            known: Mutex::default(),
        }
    }

    pub fn client(&self) -> &WebClient {
        &self.client
    }

    /// Where to send the browser, and what to remember until it comes back.
    /// `data` is a struct of the app's, or `()`: not a string, a number or a
    /// list by itself (see [`PendingLogin`]).
    /// `login_hint` is the address the person typed, if any.
    pub async fn begin<T: Serialize + DeserializeOwned>(
        &self,
        data: T,
        login_hint: Option<&str>,
    ) -> Result<(Secret, PendingLogin<T>), WebError> {
        let found = self.provider().await?;
        let mut url = found.document.authorization(Rule::AsSecureAsTheIssuer)?;
        let pending = PendingLogin {
            state: random_token(),
            nonce: random_token(),
            verifier: random_token(),
            expires_at: unix_now() + PendingLogin::<T>::LIFE.as_secs(),
            issuer: Some(self.client.issuer.clone()),
            data,
        };
        pending.can_come_back()?;
        let client = &self.client;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &client.client_id)
            .append_pair("redirect_uri", &client.redirect_uri)
            .append_pair("scope", &client.scope)
            .append_pair("state", pending.state.expose())
            .append_pair("nonce", pending.nonce.expose())
            .append_pair("code_challenge", &challenge(&pending.verifier))
            .append_pair("code_challenge_method", "S256")
            .extend_pairs(client.resource.iter().map(|r| ("resource", r)))
            .extend_pairs(login_hint.map(|hint| ("login_hint", hint)));
        Ok((Secret::new(url), pending))
    }

    /// The person behind the callback. `raw_query` is the callback's query as
    /// it came, without the `?`.
    ///
    /// Whether they may use the app (an email the provider vouches for, a
    /// domain, an account that is not disabled) is the app's to decide.
    pub async fn finish<T>(
        &self,
        pending: &PendingLogin<T>,
        raw_query: &str,
    ) -> Result<WebSignedIn, WebError> {
        // Another provider's sign-in must not have its code sent here.
        let elsewhere = |issuer: &String| *issuer != self.client.issuer;
        if pending.issuer.as_ref().is_some_and(elsewhere) {
            return Err(WebError::NotThisSignIn);
        }
        // The callback first, by what is known here: one that anybody can make
        // up asks nothing of the provider.
        let mut expected = Expected {
            state: pending.state.clone(),
            issuer: self.client.issuer.clone(),
            names_itself: false,
        };
        if matches!(expected.read(raw_query), Redirect::NotOurs) {
            return Err(WebError::NotThisSignIn);
        }
        if unix_now() >= pending.expires_at {
            return Err(WebError::Expired);
        }
        let found = self.provider().await?;
        let says_so = found
            .document
            .authorization_response_iss_parameter_supported;
        expected.names_itself = says_so;
        let answer = expected.read(raw_query);
        let code = match answer {
            Redirect::Code(code) => code,
            Redirect::NotOurs => return Err(WebError::NotThisSignIn),
            Redirect::OtherIssuer => return Err(WebError::OtherIssuer),
            Redirect::NoCode => return Err(WebError::NoCode),
            Redirect::Error { error, .. } if error == "access_denied" => {
                return Err(WebError::Denied);
            }
            Redirect::Error { error, .. } => {
                return Err(WebError::Refused(error_code(&error).into()))
            }
        };
        let tokens = self
            .exchange(&found.document, &code, &pending.verifier)
            .await?;
        let missing = || WebError::IdToken("the provider sent none".into());
        let id_token = tokens.id_token.clone().ok_or_else(missing)?;
        let claims = self.verify(&found.verifier, &id_token, &pending.nonce);
        let claims = claims.await?;
        let mut profile = claims.profile;
        if self.client.userinfo && profile.email().is_none() {
            if let Some(answer) = self.userinfo(&found.document, &tokens, &claims.sub).await? {
                // Whole, so that an email and whether it is verified are
                // always the same answer's.
                profile = answer;
            }
        }
        Ok(WebSignedIn {
            identity: Identity {
                email: profile.email(),
                email_verified: profile.email().is_some() && profile.is_verified(),
                name: profile.name(),
                subject: claims.sub,
            },
            id_token,
        })
    }

    /// The provider's sign-out page, or `None` when it has none. `back_to` is
    /// where it sends the browser afterwards, as registered there. With the ID
    /// token as the hint, most providers don't ask the person again.
    pub async fn end_session_url(
        &self,
        id_token_hint: Option<&str>,
        back_to: &str,
    ) -> Result<Option<Secret>, WebError> {
        let found = self.provider().await?;
        let Some(mut url) = found.document.end_session()? else {
            return Ok(None);
        };
        url.query_pairs_mut()
            .append_pair("client_id", &self.client.client_id)
            .append_pair("post_logout_redirect_uri", back_to)
            .extend_pairs(id_token_hint.map(|hint| ("id_token_hint", hint)));
        Ok(Some(Secret::new(url)))
    }

    /// Where the provider publishes its keys, for an API that checks the same
    /// provider's access tokens
    /// ([`Verifier::for_issuer`](stridelabs_auth::Verifier::for_issuer)).
    pub async fn jwks_uri(&self) -> Result<String, WebError> {
        Ok(self.provider().await?.keys_at)
    }

    /// The provider's document and keys, fetched when there are none or they
    /// are an hour old: by one request, while the others wait for it and take
    /// its result, a failure too. One that is given up lets the next one fetch.
    async fn provider(&self) -> Result<Found, WebError> {
        let Ok(mut known) = timeout(DEADLINE, self.known.lock()).await else {
            let late = TransportError::TimedOut(self.client.issuer.clone());
            return Err(DiscoveryError::Transport(late).into());
        };
        if let Some(found) = &known.found {
            if found.at.elapsed() < DISCOVERY_LIFE {
                return Ok(found.clone());
            }
        }
        if let Some((at, err)) = &known.failed {
            if at.elapsed() < FAILURE_LIFE {
                return Err(err.clone().into());
            }
        }
        let fetched = fetch(&self.http, &self.client.issuer, DEADLINE).await;
        let fetched = fetched.and_then(Document::whole);
        let fetched = fetched.and_then(|document| Ok((document.jwks()?.to_string(), document)));
        let (keys_at, document) = fetched.inspect_err(|err| {
            known.failed = Some((tokio::time::Instant::now(), err.clone()));
        })?;
        // The keys already held are kept, unless they have moved.
        let verifier = match known.found.take() {
            Some(old) if old.keys_at == keys_at => old.verifier,
            _ => Arc::new(self.verifier(&keys_at)),
        };
        let found = Found {
            at: Instant::now(),
            document: Arc::new(document),
            verifier,
            keys_at,
        };
        known.found = Some(found.clone());
        Ok(found)
    }

    fn verifier(&self, keys_at: &str) -> Verifier {
        let mut keys = JwksCache::new(keys_at, self.http.clone());
        if let Some(name) = &self.client.app_name {
            keys = keys.with_app_name(name);
        }
        let audience = Aud::Required(self.client.client_id.clone());
        let checks = ClaimChecks::new(&self.client.issuer, audience)
            .with_string_issuer(true)
            .with_algorithms(self.client.id_token_algorithms.iter().copied());
        Verifier::with_cache(checks, keys)
    }

    async fn exchange(
        &self,
        document: &Document,
        code: &Secret,
        verifier: &Secret,
    ) -> Result<Tokens, WebError> {
        let client = &self.client;
        let endpoint = document.token(Rule::AsSecureAsTheIssuer)?;
        let methods = document.token_endpoint_auth_methods_supported.as_deref();
        let proof = Proof::new(&client.auth, methods).map_err(WebError::ClientKey)?;
        let mut pairs = vec![
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", &client.redirect_uri),
            ("code_verifier", verifier.expose()),
        ];
        pairs.extend(proof.pairs(&client.client_id));
        let request = proof.header(self.http.post(endpoint.clone()), &client.client_id);
        let answer = token::request(request, &endpoint, &pairs, DEADLINE).await;
        answer.map_err(|err| match err.oauth_error() {
            Some("invalid_client") => WebError::ClientRefused(client.refused()),
            _ => WebError::Exchange(err),
        })
    }

    async fn verify(
        &self,
        verifier: &Verifier,
        id_token: &Secret,
        nonce: &Secret,
    ) -> Result<IdClaims, WebError> {
        let claims = verifier.verify_bearer_claims::<IdClaims>(id_token.expose());
        let claims = claims.await.map_err(|err| match err {
            err if err.is_unavailable() => WebError::Keys(err),
            refused => WebError::IdToken(refused.to_string()),
        })?;
        let refuse = |why: &str| Err(WebError::IdToken(why.into()));
        let client = &self.client.client_id;
        if !claims.aud.is_for(client, claims.azp.as_deref()) {
            return refuse("it is for another client");
        }
        if !claims.nonce.as_deref().is_some_and(|n| nonce.matches(n)) {
            return refuse("it belongs to another sign-in");
        }
        if claims.sub.trim().is_empty() {
            return refuse("it names nobody");
        }
        Ok(claims)
    }

    /// `None` when the provider has no such endpoint, or gave no access token
    /// to ask it with.
    async fn userinfo(
        &self,
        document: &Document,
        tokens: &Tokens,
        subject: &str,
    ) -> Result<Option<Profile>, WebError> {
        let Some(endpoint) = document.userinfo(Rule::AsSecureAsTheIssuer)? else {
            return Ok(None);
        };
        let said = userinfo::fetch(&self.http, &endpoint, &tokens.access_token, subject);
        said.await.map(Some).map_err(|failed| WebError::Userinfo {
            why: failed.why,
            transient: failed.transient,
        })
    }
}

impl<T: Serialize + DeserializeOwned> PendingLogin<T> {
    /// Whether it reads back from what it is written as. A `T` that isn't an
    /// object, or has a member of this type's own name, does not; better found
    /// on the way out, at every sign-in, than as "expired" on the way in.
    fn can_come_back(&self) -> Result<(), WebError> {
        let whole = |err: serde_json::Error| WebError::Data(crate::text::json_error(&err));
        let text =
            serde_json::to_string(self).map_err(|_| WebError::Data("it is not a struct".into()))?;
        let back: Self = serde_json::from_str(&text).map_err(whole)?;
        let same = back.state == self.state
            && back.nonce == self.nonce
            && back.verifier == self.verifier
            && back.expires_at == self.expires_at
            && back.issuer == self.issuer;
        if same {
            Ok(())
        } else {
            Err(WebError::Data("it uses a name that is taken".into()))
        }
    }
}

#[derive(Deserialize)]
struct IdClaims {
    sub: String,
    aud: Audience,
    azp: Option<String>,
    nonce: Option<String>,
    /// Required of every ID token (OpenID Connect Core, 2); its value decides
    /// nothing here.
    #[serde(rename = "iat")]
    _iat: f64,
    #[serde(flatten)]
    profile: Profile,
}

/// The claims about the person, from the ID token or from userinfo.
#[derive(Deserialize)]
struct Profile {
    email: Option<String>,
    /// A boolean, or from some providers its text.
    email_verified: Option<Value>,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    preferred_username: Option<String>,
}

fn filled(text: &Option<String>) -> Option<String> {
    let text = text.as_deref().map(str::trim);
    text.filter(|text| !text.is_empty()).map(str::to_string)
}

impl Profile {
    fn email(&self) -> Option<String> {
        filled(&self.email)
    }

    fn is_verified(&self) -> bool {
        match &self.email_verified {
            Some(Value::Bool(yes)) => *yes,
            Some(Value::String(text)) => text.eq_ignore_ascii_case("true"),
            _ => false,
        }
    }

    fn name(&self) -> Option<String> {
        let parts = [&self.given_name, &self.family_name];
        let parts: Vec<String> = parts.into_iter().filter_map(filled).collect();
        filled(&self.name)
            .or_else(|| (!parts.is_empty()).then(|| parts.join(" ")))
            .or_else(|| filled(&self.preferred_username))
    }
}

fn unix_now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn profile(claims: Value) -> Profile {
        serde_json::from_value(claims).unwrap()
    }

    #[test]
    fn an_email_is_verified_only_when_the_provider_says_so() {
        for (value, verified) in [
            (json!(true), true),
            (json!("true"), true),
            (json!("TRUE"), true),
            (json!(false), false),
            (json!("false"), false),
            (json!("yes"), false),
            (json!(1), false),
            (json!(null), false),
        ] {
            let claims = json!({ "email": "a@b.test", "email_verified": value });
            assert_eq!(profile(claims).is_verified(), verified, "{value}");
        }
        assert!(!profile(json!({})).is_verified());
    }

    #[test]
    fn a_name_is_put_together_from_what_there_is() {
        let name = |claims| profile(claims).name();
        let some = |text: &str| Some(text.to_string());
        let all = json!({ "name": " Ada L ", "given_name": "Ada", "preferred_username": "al" });
        assert_eq!(name(all), some("Ada L"));
        let parts = json!({ "name": "", "given_name": "Ada", "family_name": "Lovelace" });
        assert_eq!(name(parts), some("Ada Lovelace"));
        assert_eq!(name(json!({ "family_name": "Lovelace" })), some("Lovelace"));
        assert_eq!(name(json!({ "preferred_username": "al" })), some("al"));
        assert_eq!(name(json!({})), None);
    }
}
