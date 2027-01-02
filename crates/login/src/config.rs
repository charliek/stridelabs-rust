//! The checks both halves make on how the app is set up.

use url::Url;

use crate::discovery::document_url;
use crate::http::provider_url;
use crate::text::is_token_text;

/// A setting that can't be right, found before anything is sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("issuer {0:?} must be an https URL (or http on this machine), with no query, fragment or user name")]
    Issuer(String),
    #[error("a client id is printable ASCII")]
    ClientId,
    #[error("the scope must include openid")]
    Scope,
    #[error("a resource is an absolute URI without a fragment (RFC 8707)")]
    Resource,
    #[error("a redirect address is an http or https URL without a fragment")]
    RedirectUri,
    /// The signing key was made for another client or issuer.
    #[error("the client's key is for client {client_id:?} at {issuer:?}")]
    ClientKey { client_id: String, issuer: String },
    #[error("the client secret is empty")]
    ClientSecret,
    /// No ID token could be accepted.
    #[error("the list of ID token algorithms is empty")]
    IdTokenAlgorithms,
}

pub(crate) fn issuer(issuer: &str) -> Result<(), ConfigError> {
    // The document's address too, so that an issuer nothing can be fetched
    // from is refused here.
    let usable = provider_url(issuer).is_ok_and(|url| url.query().is_none())
        && provider_url(&document_url(issuer)).is_ok();
    if usable && is_token_text(issuer) {
        Ok(())
    } else {
        Err(ConfigError::Issuer(issuer.to_string()))
    }
}

pub(crate) fn client_id(client_id: &str) -> Result<(), ConfigError> {
    // The space too (RFC 6749, appendix A.1). It is only ever sent encoded.
    if !client_id.is_empty() && client_id.bytes().all(|b| matches!(b, b' '..=b'~')) {
        Ok(())
    } else {
        Err(ConfigError::ClientId)
    }
}

pub(crate) fn scope(scope: &str) -> Result<(), ConfigError> {
    if scope.split(' ').any(|name| name == "openid") && !scope.contains(char::is_control) {
        Ok(())
    } else {
        Err(ConfigError::Scope)
    }
}

pub(crate) fn resource(resource: &str) -> Result<(), ConfigError> {
    let absolute = Url::parse(resource).is_ok_and(|uri| uri.fragment().is_none());
    if absolute && is_token_text(resource) {
        Ok(())
    } else {
        Err(ConfigError::Resource)
    }
}
