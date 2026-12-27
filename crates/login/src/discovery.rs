//! OpenID Provider discovery, checked against the configured issuer.

use std::time::Duration;

use serde::Deserialize;
use url::Url;

use crate::http::{provider_url, send, TransportError};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DiscoveryError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("discovery answered HTTP {0}")]
    Status(u16),
    #[error("the discovery document is unreadable: {0}")]
    Body(String),
    #[error("discovery names issuer {found:?}, not the configured {expected:?}")]
    IssuerMismatch { expected: String, found: String },
    #[error("discovery's {field} is not one a code or a token may be sent to")]
    Endpoint { field: &'static str },
    #[error("the provider does not support the S256 PKCE method")]
    NoS256,
}

impl DiscoveryError {
    /// Worth trying again: the provider could not be reached, or what answered
    /// was no discovery document, as from a proxy while the provider restarts.
    /// An issuer that is written wrong looks the same.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Transport(TransportError::Redirected(_)) => false,
            Self::Transport(_) | Self::Status(_) | Self::Body(_) => true,
            Self::IssuerMismatch { .. } | Self::Endpoint { .. } | Self::NoS256 => false,
        }
    }
}

/// The parts of `/.well-known/openid-configuration` this crate uses.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Document {
    pub issuer: String,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    #[cfg(feature = "cli")]
    revocation_endpoint: Option<String>,
    #[cfg(feature = "cli")]
    device_authorization_endpoint: Option<String>,
    #[cfg(feature = "web")]
    jwks_uri: Option<String>,
    /// Read as text only when it is asked for: a command line can do without
    /// it, and must not lose a login over it.
    userinfo_endpoint: Option<serde_json::Value>,
    #[cfg(feature = "web")]
    end_session_endpoint: Option<String>,
    #[cfg(feature = "web")]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    code_challenge_methods_supported: Option<Vec<String>>,
    /// The provider names itself on every redirect (RFC 9207), so one without
    /// `iss` did not come from it.
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
}

/// `<issuer>/.well-known/openid-configuration`, one slash between them. The
/// issuer may have a path.
pub(crate) fn document_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// Fetch the document and require its `issuer` to equal the configured one
/// exactly (OpenID Connect Discovery, 4.3). Each endpoint is checked when it
/// is asked for: what is wrong with one must not stop what needs another.
pub(crate) async fn fetch(
    http: &reqwest::Client,
    issuer: &str,
    deadline: Duration,
) -> Result<Document, DiscoveryError> {
    let url = provider_url(&document_url(issuer))
        .map_err(|_| DiscoveryError::Endpoint { field: "issuer" })?;
    let answer = send(http.get(url.clone()), &url, deadline).await?;
    if answer.status != 200 {
        return Err(DiscoveryError::Status(answer.status));
    }
    let document: Document = answer.json().map_err(DiscoveryError::Body)?;
    document.check(issuer)?;
    Ok(document)
}

impl Document {
    fn check(&self, issuer: &str) -> Result<(), DiscoveryError> {
        if self.issuer != issuer {
            return Err(DiscoveryError::IssuerMismatch {
                expected: issuer.to_string(),
                found: crate::text::prose(&self.issuer),
            });
        }
        Ok(())
    }

    /// Of a provider that names itself and offers nothing.
    #[cfg(all(feature = "cli", feature = "test-support"))]
    pub fn bare(issuer: &str) -> Self {
        let bare = serde_json::json!({ "issuer": issuer });
        serde_json::from_value(bare).expect("all else is optional")
    }

    /// A server holds a document for an hour, so one that is broken anywhere is
    /// no document: it is asked for again soon.
    #[cfg(feature = "web")]
    pub fn whole(self) -> Result<Self, DiscoveryError> {
        match &self.userinfo_endpoint {
            Some(odd) if !odd.is_string() => Err(DiscoveryError::Body(
                "its userinfo_endpoint is no text".into(),
            )),
            _ => Ok(self),
        }
    }

    /// An endpoint as a URL, if the document has it. It must be https, or
    /// http on this machine when the issuer is that too.
    fn endpoint(
        &self,
        field: &'static str,
        value: &Option<String>,
        rule: Rule,
    ) -> Result<Option<Url>, DiscoveryError> {
        let Some(value) = value else {
            return Ok(None);
        };
        let wrong = DiscoveryError::Endpoint { field };
        let (Ok(url), Ok(issuer)) = (provider_url(value), provider_url(&self.issuer)) else {
            return Err(wrong);
        };
        let allowed = match rule {
            #[cfg(feature = "cli")]
            Rule::OnTheIssuersOrigin => url.origin() == issuer.origin(),
            #[cfg(feature = "web")]
            Rule::AsSecureAsTheIssuer => url.scheme() == "https" || issuer.scheme() == "http",
        };
        if allowed {
            Ok(Some(url))
        } else {
            Err(wrong)
        }
    }

    fn required(
        &self,
        field: &'static str,
        value: &Option<String>,
        rule: Rule,
    ) -> Result<Url, DiscoveryError> {
        self.endpoint(field, value, rule)?
            .ok_or(DiscoveryError::Endpoint { field })
    }

    /// Where the browser is sent, with PKCE: a provider that lists its
    /// challenge methods must have S256 among them.
    pub fn authorization(&self, rule: Rule) -> Result<Url, DiscoveryError> {
        if let Some(methods) = &self.code_challenge_methods_supported {
            if !methods.iter().any(|method| method == "S256") {
                return Err(DiscoveryError::NoS256);
            }
        }
        self.required("authorization_endpoint", &self.authorization_endpoint, rule)
    }

    pub fn token(&self, rule: Rule) -> Result<Url, DiscoveryError> {
        self.required("token_endpoint", &self.token_endpoint, rule)
    }

    #[cfg(feature = "cli")]
    pub fn revocation(&self) -> Result<Option<Url>, DiscoveryError> {
        self.endpoint(
            "revocation_endpoint",
            &self.revocation_endpoint,
            Rule::OnTheIssuersOrigin,
        )
    }

    #[cfg(feature = "cli")]
    pub fn device_authorization(&self) -> Result<Option<Url>, DiscoveryError> {
        self.endpoint(
            "device_authorization_endpoint",
            &self.device_authorization_endpoint,
            Rule::OnTheIssuersOrigin,
        )
    }

    #[cfg(feature = "web")]
    pub fn jwks(&self) -> Result<Url, DiscoveryError> {
        self.required("jwks_uri", &self.jwks_uri, Rule::AsSecureAsTheIssuer)
    }

    pub fn userinfo(&self, rule: Rule) -> Result<Option<Url>, DiscoveryError> {
        let field = "userinfo_endpoint";
        let Some(value) = &self.userinfo_endpoint else {
            return Ok(None);
        };
        let text = value.as_str().ok_or(DiscoveryError::Endpoint { field })?;
        self.endpoint(field, &Some(text.to_owned()), rule)
    }

    #[cfg(feature = "web")]
    pub fn end_session(&self) -> Result<Option<Url>, DiscoveryError> {
        self.endpoint(
            "end_session_endpoint",
            &self.end_session_endpoint,
            Rule::AsSecureAsTheIssuer,
        )
    }
}

/// Where an endpoint may be.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Rule {
    /// The command line's: a refresh token that lasts for months goes there,
    /// so a wrong document must not be able to send it elsewhere.
    #[cfg(feature = "cli")]
    OnTheIssuersOrigin,
    /// The web's: some providers (Google) spread their endpoints over hosts,
    /// and nothing that lasts is sent to them.
    #[cfg(feature = "web")]
    AsSecureAsTheIssuer,
}

#[cfg(all(test, feature = "cli", feature = "web"))]
mod tests {
    use super::*;
    use serde_json::json;

    fn document(over: serde_json::Value) -> Document {
        let mut all = json!({
            "issuer": "https://auth.example/realms/a",
            "authorization_endpoint": "https://auth.example/realms/a/auth",
            "token_endpoint": "https://auth.example/realms/a/token",
            "jwks_uri": "https://keys.example/a",
            "code_challenge_methods_supported": ["plain", "S256"],
        });
        for (name, value) in over.as_object().unwrap() {
            all[name] = value.clone();
        }
        serde_json::from_value(all).unwrap()
    }

    const ISSUER: &str = "https://auth.example/realms/a";

    #[test]
    fn the_issuer_must_match_byte_for_byte() {
        assert_eq!(document(json!({})).check(ISSUER), Ok(()));
        for other in ["https://auth.example/realms/a/", "https://auth.example"] {
            assert!(matches!(
                document(json!({ "issuer": other })).check(ISSUER),
                Err(DiscoveryError::IssuerMismatch { .. })
            ));
        }
    }

    #[test]
    fn the_document_is_beside_the_issuers_path() {
        let want = "https://auth.example/realms/a/.well-known/openid-configuration";
        assert_eq!(document_url(ISSUER), want);
        assert_eq!(document_url(&format!("{ISSUER}/")), want);
    }

    #[test]
    fn a_provider_without_s256_is_refused_and_a_silent_one_is_not() {
        let plain = document(json!({ "code_challenge_methods_supported": ["plain"] }));
        let rule = Rule::OnTheIssuersOrigin;
        assert_eq!(plain.authorization(rule), Err(DiscoveryError::NoS256));
        assert!(plain.token(rule).is_ok(), "a refresh needs no PKCE");
        let silent = document(json!({ "code_challenge_methods_supported": null }));
        assert!(silent.authorization(rule).is_ok());
    }

    #[test]
    fn the_command_line_sends_tokens_to_the_issuers_origin_alone() {
        let token =
            |url: &str| document(json!({ "token_endpoint": url })).token(Rule::OnTheIssuersOrigin);
        assert!(token("https://auth.example/t?x=1").is_ok());
        for elsewhere in [
            "https://auth.example.evil.example/t",
            "https://auth.example:8443/t",
            "http://auth.example/t",
            "http://127.0.0.1/t",
            "https://user@auth.example/t",
            "t",
        ] {
            let refused = Err(DiscoveryError::Endpoint {
                field: "token_endpoint",
            });
            assert_eq!(token(elsewhere), refused, "{elsewhere}");
        }
        assert!(document(json!({ "token_endpoint": null }))
            .token(Rule::OnTheIssuersOrigin)
            .is_err());
        assert_eq!(document(json!({})).revocation(), Ok(None));
    }

    #[test]
    fn an_https_issuer_never_sends_the_web_to_plain_http() {
        assert!(document(json!({})).jwks().is_ok(), "another https host");
        for bad in ["http://127.0.0.1/k", "http://auth.example/k", "k"] {
            assert!(
                document(json!({ "jwks_uri": bad })).jwks().is_err(),
                "{bad}"
            );
        }
        let local = document(json!({
            "issuer": "http://localhost:8100", "jwks_uri": "http://localhost:8100/k",
        }));
        assert!(local.jwks().is_ok());
    }
}
