//! Who signs in where: the issuer, the client and what it asks for.

use std::time::Duration;

use crate::config::{self, ConfigError};

/// The client's registration as the app knows it. Every value is the
/// consumer's policy; the crate only checks that each is well formed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    issuer: String,
    client_id: String,
    scope: String,
    resource: Option<String>,
    max_age: Option<Duration>,
    redirect_port: u16,
}

impl ClientConfig {
    /// `issuer` is kept exactly as given: discovery must echo it byte for
    /// byte. `scope` is a space-separated list and needs `openid`, to learn
    /// whose account it is. Most providers want `offline_access` in it too
    /// before they give the refresh token that a sign-in is kept by; without
    /// one, signing in ends in [`crate::cli::SignInError::NoRefreshToken`].
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        scope: impl Into<String>,
    ) -> Result<Self, ConfigError> {
        let (issuer, client_id, scope) = (issuer.into(), client_id.into(), scope.into());
        config::issuer(&issuer)?;
        config::client_id(&client_id)?;
        config::scope(&scope)?;
        Ok(Self {
            issuer,
            client_id,
            scope,
            resource: None,
            max_age: None,
            redirect_port: 0,
        })
    }

    /// Name the API the access token is for (RFC 8707). Leave it out for a
    /// provider that doesn't know the parameter.
    pub fn with_resource(mut self, resource: impl Into<String>) -> Result<Self, ConfigError> {
        let resource = resource.into();
        config::resource(&resource)?;
        self.resource = Some(resource);
        Ok(self)
    }

    /// Have the provider ask for the password again unless it was given
    /// within `age` (OpenID Connect `max_age`): a sign-in that lasts should
    /// start from one. The ID token's `auth_time` is then checked. The device
    /// grant has no such parameter, and there it changes nothing.
    #[must_use]
    pub fn with_max_age(mut self, age: Duration) -> Self {
        self.max_age = Some(age);
        self
    }

    /// Have the browser come back to this port of 127.0.0.1 rather than to
    /// any free one. Only for a provider that takes no loopback address with a
    /// port of the client's choosing, against RFC 8252 (7.3): two sign-ins at
    /// once then fail on the port.
    #[must_use]
    pub fn with_redirect_port(mut self, port: u16) -> Self {
        self.redirect_port = port;
        self
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn scope(&self) -> &str {
        &self.scope
    }

    pub fn resource(&self) -> Option<&str> {
        self.resource.as_deref()
    }

    pub fn max_age(&self) -> Option<Duration> {
        self.max_age
    }

    /// 0 for any free one.
    pub(crate) fn redirect_port(&self) -> u16 {
        self.redirect_port
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_issuer_is_kept_exactly_and_may_have_a_path() {
        for issuer in [
            "https://auth.example.com",
            "https://auth.example.com/",
            "https://id.example.com/realms/a",
            "http://127.0.0.1:8100",
        ] {
            let config = ClientConfig::new(issuer, "app-cli", "openid").unwrap();
            assert_eq!(config.issuer(), issuer);
        }
        for issuer in [
            "auth.example.com",
            "http://auth.example.com",
            "https://auth.example.com/?a=b",
            "https://auth.example.com/#a",
            "https://user@auth.example.com",
            " https://auth.example.com",
        ] {
            assert_eq!(
                ClientConfig::new(issuer, "app-cli", "openid"),
                Err(ConfigError::Issuer(issuer.into())),
            );
        }
    }

    #[test]
    fn ids_scope_and_resource_are_checked() {
        let new = |client: &str, scope: &str| ClientConfig::new("https://a.example", client, scope);
        assert_eq!(new("", "openid"), Err(ConfigError::ClientId));
        assert!(new("a b", "openid").is_ok(), "RFC 6749, A.1");
        for bad in ["a\nb", "a\u{7f}", "caf\u{e9}"] {
            assert_eq!(new(bad, "openid"), Err(ConfigError::ClientId), "{bad:?}");
        }
        for scope in ["", "email", "openid2", "openid\nemail openid"] {
            assert_eq!(new("app", scope), Err(ConfigError::Scope), "{scope}");
        }
        let plain = new("app", "email openid").unwrap();
        assert_eq!(plain.resource(), None);
        for bad in ["", "api", "https://app.example/#api", "https://a b"] {
            let refused = plain.clone().with_resource(bad);
            assert_eq!(refused, Err(ConfigError::Resource), "{bad}");
        }
        assert!(plain.clone().with_resource("urn:example:api").is_ok());
        let named = plain.with_resource("https://app.example/api").unwrap();
        assert_eq!(named.resource(), Some("https://app.example/api"));
    }
}
