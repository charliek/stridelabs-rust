//! Who signs in where: the issuer, the client and what it asks for.

use std::time::Duration;

use url::{Host, Url};

use super::Replaced;
use crate::config::{self, ConfigError};
use crate::text::prose;

/// Whether the names of this machine are one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalNames {
    /// They are not: every scheme, host and port is a server of its own.
    Distinct,
    /// They are: `localhost`, `127.0.0.0/8` and `::1`, on any port and with
    /// either scheme. For an app whose server people run on their own machine,
    /// where the browser may use another name or port than the command line.
    One,
}

/// Why a token isn't asked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ResourceError {
    /// None was named, or an empty one. The provider would then choose for
    /// itself what the token is good for: refuse, or name one at the address
    /// the person typed.
    #[error("no resource was named")]
    NotNamed,
    /// It is not at the server, or no address at all. Cleaned for a terminal,
    /// since it is the server's word.
    #[error("the resource {resource} is not at this server")]
    Elsewhere { resource: String },
    #[error(transparent)]
    Malformed(#[from] ConfigError),
}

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
    ending: Option<Replaced>,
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
            ending: None,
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

    /// [`with_resource`](Self::with_resource), for a `resource` that a server
    /// named: only one at `server`, the address the person chose. A hostile
    /// server could otherwise have a token issued for another one, and be
    /// handed it.
    ///
    /// Scheme, host and port are compared, and not the path: two apps under
    /// one address are not told apart. Only an `http` or `https` address is at
    /// a server.
    pub fn with_resource_at(
        self,
        server: &str,
        resource: Option<&str>,
        local: LocalNames,
    ) -> Result<Self, ResourceError> {
        let named = resource.filter(|named| !named.is_empty());
        let named = named.ok_or(ResourceError::NotNamed)?;
        let one_place = match (Url::parse(named), Url::parse(server)) {
            // A `blob:` URL has the origin of the one inside it.
            (Ok(named), Ok(server)) if is_web(&named) && is_web(&server) => {
                named.origin() == server.origin()
                    || (local == LocalNames::One && is_local(&named) && is_local(&server))
            }
            _ => false,
        };
        if !one_place {
            return Err(ResourceError::Elsewhere {
                resource: prose(named),
            });
        }
        Ok(self.with_resource(named)?)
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

    /// What becomes of a sign-in that the app never holds: one that the crate
    /// refuses, as when its ID token is another client's, or one that comes
    /// when the app has stopped it. The provider has begun it
    /// by then, and the app can't be asked afterwards. The same answer as
    /// [`Session::settle`](crate::cli::Session::settle)'s `ending` gives for
    /// this provider. Until this says [`Replaced::Revoke`], it is left to run
    /// out, and unless this says [`Replaced::Leave`], a warning is logged.
    ///
    /// Only with [`Replaced::Revoke`] is the provider asked again when its
    /// answer to a browser's code was lost: a code used twice ends a sign-in.
    #[must_use]
    pub fn with_ending(mut self, ending: Replaced) -> Self {
        self.ending = Some(ending);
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

    pub(crate) fn ending(&self) -> Option<Replaced> {
        self.ending
    }

    /// 0 for any free one.
    pub(crate) fn redirect_port(&self) -> u16 {
        self.redirect_port
    }
}

fn is_web(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
}

fn is_local(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(server: &str, named: &str, local: LocalNames) -> Result<String, ResourceError> {
        let config = ClientConfig::new("https://auth.example", "app", "openid").unwrap();
        let config = config.with_resource_at(server, Some(named), local)?;
        Ok(config.resource().unwrap().to_owned())
    }

    #[test]
    fn a_server_may_only_ask_for_its_own_token() {
        use LocalNames::{Distinct, One};
        for local in [Distinct, One] {
            for own in ["https://a.example/api", "https://A.example:443/"] {
                assert_eq!(at("https://a.example", own, local), Ok(own.into()));
            }
            for other in [
                "https://b.example/api",
                "http://a.example/api",
                "https://a.example:8443/api",
                "https://a.example.evil.example/api",
                "https://a.example@evil.example/api",
                "http://127.0.0.1/api",
                "blob:https://a.example/api",
                "ftp://a.example/api",
                "urn:api",
                "api",
            ] {
                let said = at("https://a.example", other, local).unwrap_err();
                let resource = other.into();
                assert_eq!(said, ResourceError::Elsewhere { resource });
            }
            // An address of nowhere is not even its own.
            assert!(at("urn:api", "urn:api", local).is_err());
            assert_eq!(
                at("https://a.example", "https://a.example/#x", local),
                Err(ResourceError::Malformed(ConfigError::Resource))
            );
            assert_eq!(
                at("https://a.example", "", local),
                Err(ResourceError::NotNamed)
            );
        }
        let config = ClientConfig::new("https://auth.example", "app", "openid").unwrap();
        let none = config.with_resource_at("https://a.example", None, Distinct);
        assert_eq!(none, Err(ResourceError::NotNamed));
    }

    #[test]
    fn the_names_of_this_machine_are_one_place_if_the_app_says_so() {
        use LocalNames::{Distinct, One};
        for (server, named) in [
            ("http://127.0.0.1:8116", "http://localhost:8116/api"),
            ("http://[::1]:8116", "http://localhost:5181/api"),
            ("http://localhost:1", "https://127.8.8.8:2/api"),
        ] {
            assert_eq!(at(server, named, One), Ok(named.into()));
            assert!(at(server, named, Distinct).is_err(), "{server} {named}");
        }
        for elsewhere in [
            "http://localhost.evil.example/api",
            "http://10.0.0.1:8116/api",
            "ftp://127.0.0.1:8116/api",
            "https://a.example/api",
        ] {
            assert!(at("http://127.0.0.1:8116", elsewhere, One).is_err());
        }
    }

    #[test]
    fn a_servers_word_is_cleaned_before_it_is_printed() {
        let evil = "https://evil.example/\u{1b}[2J";
        let said = at("https://a.example", evil, LocalNames::One).unwrap_err();
        let said = said.to_string();
        assert!(said.contains("evil.example") && !said.contains('\u{1b}'));
    }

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
