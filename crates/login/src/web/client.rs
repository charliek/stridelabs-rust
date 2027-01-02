//! Who the app is at one provider.

use reqwest::RequestBuilder;
use stridelabs_auth::{AppName, AssertionSigner, ClientAssertion, SigningAlgorithm};
use url::{form_urlencoded, Url};

use crate::config::{self, ConfigError};
use crate::Secret;

/// How the app shows the token endpoint that it is itself. One way, by the
/// shape of this type: a provider refuses a request that uses two.
#[derive(Clone, Default)]
#[non_exhaustive]
pub enum ClientAuth {
    /// It doesn't: a public client, held by PKCE alone.
    #[default]
    Public,
    /// A shared secret, in a header or in the form, as the provider's
    /// discovery document asks. slauth takes none.
    Secret(Secret),
    /// An assertion signed for each request (`private_key_jwt`, RFC 7523).
    /// The signer names the issuer as the audience, which is what slauth
    /// wants; a provider that wants its token address there, as Okta does,
    /// refuses it.
    Assertion(AssertionSigner),
}

impl std::fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Public => "Public",
            Self::Secret(_) => "Secret([redacted])",
            Self::Assertion(_) => "Assertion(..)",
        })
    }
}

/// The app's registration at one provider.
#[derive(Debug, Clone)]
pub struct WebClient {
    pub(super) issuer: String,
    pub(super) client_id: String,
    pub(super) redirect_uri: String,
    pub(super) scope: String,
    pub(super) resource: Option<String>,
    pub(super) auth: ClientAuth,
    pub(super) userinfo: bool,
    pub(super) app_name: Option<AppName>,
    pub(super) id_token_algorithms: Vec<SigningAlgorithm>,
}

impl WebClient {
    /// `issuer` is kept exactly as given: discovery must echo it byte for
    /// byte. `redirect_uri` is the app's callback address, as registered at
    /// the provider. `scope` is a space-separated list and needs `openid`.
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        scope: impl Into<String>,
    ) -> Result<Self, ConfigError> {
        let client = Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            scope: scope.into(),
            resource: None,
            auth: ClientAuth::Public,
            userinfo: false,
            app_name: None,
            id_token_algorithms: vec![SigningAlgorithm::Rs256],
        };
        config::issuer(&client.issuer)?;
        config::client_id(&client.client_id)?;
        config::scope(&client.scope)?;
        let back = Url::parse(&client.redirect_uri).map_err(|_| ConfigError::RedirectUri)?;
        if !matches!(back.scheme(), "http" | "https") || back.fragment().is_some() {
            return Err(ConfigError::RedirectUri);
        }
        Ok(client)
    }

    /// Name the API the access token is for (RFC 8707). Leave it out for a
    /// provider that doesn't know the parameter.
    pub fn with_resource(mut self, resource: impl Into<String>) -> Result<Self, ConfigError> {
        let resource = resource.into();
        config::resource(&resource)?;
        self.resource = Some(resource);
        Ok(self)
    }

    /// Show who the app is at the token endpoint. A key that was made for
    /// another client or issuer is refused here, not by the provider later.
    pub fn with_auth(mut self, auth: ClientAuth) -> Result<Self, ConfigError> {
        match &auth {
            ClientAuth::Assertion(key)
                if key.client_id() != self.client_id || key.issuer() != self.issuer =>
            {
                return Err(ConfigError::ClientKey {
                    client_id: key.client_id().into(),
                    issuer: key.issuer().into(),
                });
            }
            ClientAuth::Secret(secret) if secret.expose().is_empty() => {
                return Err(ConfigError::ClientSecret);
            }
            _ => {}
        }
        self.auth = auth;
        Ok(self)
    }

    /// Ask the provider's userinfo endpoint when the ID token has no email:
    /// some providers put it only there.
    #[must_use]
    pub fn with_userinfo(mut self) -> Self {
        self.userinfo = true;
        self
    }

    /// Name the app in the requests for the provider's keys, as
    /// [`JwksCache::with_app_name`](stridelabs_auth::JwksCache::with_app_name)
    /// does.
    #[must_use]
    pub fn with_app_name(mut self, name: &AppName) -> Self {
        self.app_name = Some(name.clone());
        self
    }

    /// The algorithms the provider may sign this client's ID tokens with, in
    /// place of RS256 alone, the default. An empty list, which would refuse
    /// every sign-in, is refused here.
    ///
    /// The provider's published key says which algorithm it is for, never the
    /// token: each is checked under a key of its own kind
    /// ([`ClaimChecks::with_algorithms`](stridelabs_auth::ClaimChecks::with_algorithms)).
    /// Every other check is the same for all of them.
    ///
    /// Name a new algorithm here, and release it, **before** the provider
    /// signs this client's ID tokens with it: one in an algorithm that isn't
    /// named fails the sign-in. The provider's discovery document is not
    /// asked which it uses.
    pub fn with_id_token_algorithms(
        mut self,
        algorithms: impl IntoIterator<Item = SigningAlgorithm>,
    ) -> Result<Self, ConfigError> {
        self.id_token_algorithms = algorithms.into_iter().collect();
        if self.id_token_algorithms.is_empty() {
            return Err(ConfigError::IdTokenAlgorithms);
        }
        Ok(self)
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// What to look at when the provider refuses this client. Its answer
    /// never says which it was.
    pub(super) fn refused(&self) -> String {
        let (client, issuer) = (&self.client_id, &self.issuer);
        match &self.auth {
            ClientAuth::Public => format!(
                "client {client:?} is unknown at {issuer}, or must show who it is and has no key \
                 or secret here"
            ),
            ClientAuth::Secret(_) => format!("check the secret of client {client:?} at {issuer}"),
            ClientAuth::Assertion(key) => format!(
                "its key {} must be registered for client {client:?} at {issuer}; then check this \
                 machine's clock",
                key.thumbprint()
            ),
        }
    }
}

/// One request's proof of who the app is.
pub(super) enum Proof<'a> {
    None,
    Basic(&'a Secret),
    Form(&'a Secret),
    /// Signed for this one request: the provider takes it once.
    Assertion(ClientAssertion),
}

impl<'a> Proof<'a> {
    /// `methods` is discovery's `token_endpoint_auth_methods_supported`.
    pub fn new(auth: &'a ClientAuth, methods: Option<&[String]>) -> Result<Self, String> {
        Ok(match auth {
            ClientAuth::Public => Self::None,
            ClientAuth::Assertion(key) => {
                Self::Assertion(key.sign().map_err(|err| err.to_string())?)
            }
            // A provider that lists no methods takes the header (OpenID
            // Connect Discovery, 3), and so does one that lists it.
            ClientAuth::Secret(secret) => {
                let lists = |name: &str| methods.is_some_and(|m| m.iter().any(|m| m == name));
                if lists("client_secret_post") && !lists("client_secret_basic") {
                    Self::Form(secret)
                } else {
                    Self::Basic(secret)
                }
            }
        })
    }

    /// The form's part of it. The client is named in the form in every case
    /// but the header's.
    pub fn pairs(&'a self, client_id: &'a str) -> Vec<(&'a str, &'a str)> {
        let named = ("client_id", client_id);
        match self {
            Self::None => vec![named],
            Self::Basic(_) => vec![],
            Self::Form(secret) => vec![named, ("client_secret", secret.expose())],
            Self::Assertion(assertion) => {
                let [kind, value] = assertion.form_params();
                vec![named, kind, value]
            }
        }
    }

    /// The header's part of it, each half form-encoded first (RFC 6749,
    /// 2.3.1).
    pub fn header(&self, request: RequestBuilder, client_id: &str) -> RequestBuilder {
        let Self::Basic(secret) = self else {
            return request;
        };
        let encode =
            |text: &str| -> String { form_urlencoded::byte_serialize(text.as_bytes()).collect() };
        request.basic_auth(encode(client_id), Some(encode(secret.expose())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_goes_where_the_provider_says() {
        let auth = ClientAuth::Secret(Secret::new("s"));
        let in_the_header = |methods: Option<&[&str]>| {
            let methods: Option<Vec<String>> =
                methods.map(|m| m.iter().map(|m| m.to_string()).collect());
            matches!(Proof::new(&auth, methods.as_deref()), Ok(Proof::Basic(_)))
        };
        assert!(in_the_header(None));
        assert!(in_the_header(Some(&[
            "client_secret_post",
            "client_secret_basic"
        ])));
        assert!(in_the_header(Some(&["private_key_jwt"])));
        assert!(!in_the_header(Some(&["client_secret_post"])));
    }

    #[test]
    fn a_client_that_cannot_be_right_is_refused() {
        let new = |redirect: &str, scope: &str| {
            WebClient::new("https://auth.example", "app", redirect, scope).map(|_| ())
        };
        assert_eq!(new("https://app.example/auth/callback", "openid"), Ok(()));
        assert_eq!(new("http://localhost:8080/cb", "openid"), Ok(()));
        for redirect in ["/auth/callback", "app:/cb", "https://app.example/#a"] {
            assert_eq!(new(redirect, "openid"), Err(ConfigError::RedirectUri));
        }
        let app = "https://app.example/cb";
        assert_eq!(new(app, "email"), Err(ConfigError::Scope));
        let client = WebClient::new("https://auth.example", "app", app, "openid").unwrap();
        let empty = client
            .clone()
            .with_auth(ClientAuth::Secret(Secret::new("")));
        assert_eq!(empty.map(|_| ()), Err(ConfigError::ClientSecret));
        let none = client.with_id_token_algorithms([]);
        assert_eq!(none.map(|_| ()), Err(ConfigError::IdTokenAlgorithms));
    }
}
