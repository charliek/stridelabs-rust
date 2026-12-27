//! One bounded request to the provider, on the consumer's client.

use std::time::Duration;

use reqwest::header::{HeaderValue, ACCEPT, CONTENT_TYPE};
use reqwest::RequestBuilder;
use url::{form_urlencoded, Host, Url};

/// The most of an answer that is read: a discovery document or three tokens
/// are a few KiB.
const BODY_LIMIT: usize = 256 * 1024;

/// One request's deadline while a person is waiting.
pub(crate) const DEADLINE: Duration = Duration::from_secs(10);

/// Why there is no answer. The text is all this crate's own: a transport
/// error's can quote what the other side sent, and its URL can carry a code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    #[error("{0} did not answer in time")]
    TimedOut(String),
    #[error("could not connect to {0}")]
    Connect(String),
    #[error("the connection to {0} failed")]
    Broken(String),
    /// A code, a token or a discovery document is asked of one address, and
    /// taken from no other.
    #[error("{0} sent the request on to another address")]
    Redirected(String),
}

pub(crate) struct Answer {
    pub status: u16,
    /// It has a `WWW-Authenticate` header, as a refusal of an access token does
    /// (RFC 6750, 3).
    pub challenges: bool,
    /// `None` when it is larger than [`BODY_LIMIT`].
    pub body: Option<Vec<u8>>,
}

impl Answer {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The body as `T`, or why not, quoting nothing.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        let body = self
            .body
            .as_deref()
            .ok_or_else(|| format!("larger than {BODY_LIMIT} bytes"))?;
        serde_json::from_slice(body).map_err(|err| crate::text::json_error(&err))
    }
}

/// The provider can't answer for now.
pub(crate) fn is_passing(status: u16) -> bool {
    status >= 500 || status == 429
}

/// Send `request` to `url` and read its answer, all within `deadline`.
pub(crate) async fn send(
    request: RequestBuilder,
    url: &Url,
    deadline: Duration,
) -> Result<Answer, TransportError> {
    let failed = |err: reqwest::Error| {
        let host = host(url);
        if err.is_timeout() {
            TransportError::TimedOut(host)
        } else if err.is_connect() {
            TransportError::Connect(host)
        } else if err.is_redirect() {
            TransportError::Redirected(host)
        } else {
            TransportError::Broken(host)
        }
    };
    let mut response = request
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .timeout(deadline)
        .send()
        .await
        .map_err(failed)?;
    // A client that follows redirects ended up somewhere else; one that does
    // not has the redirect itself.
    if response.url() != url || response.status().is_redirection() {
        return Err(TransportError::Redirected(host(url)));
    }
    let mut answer = Answer {
        status: response.status().as_u16(),
        challenges: response
            .headers()
            .contains_key(reqwest::header::WWW_AUTHENTICATE),
        body: None,
    };
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        if body.len() + chunk.len() > BODY_LIMIT {
            return Ok(answer);
        }
        body.extend_from_slice(&chunk);
    }
    answer.body = Some(body);
    Ok(answer)
}

/// A form that is sent once. `Body::wrap`, not a plain string: reqwest can't
/// clone a wrapped body, so neither the client's retry policy nor a 307 it
/// follows can present a code or a refresh token a second time.
pub(crate) fn form(request: RequestBuilder, pairs: &[(&str, &str)]) -> RequestBuilder {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    request
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .body(reqwest::Body::wrap(body))
}

/// With the port, when the address names one: two providers on one machine
/// differ in nothing else.
fn host(url: &Url) -> String {
    let host = url.host_str().unwrap_or("the provider");
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlFault {
    NotUrl,
    Insecure,
}

/// A provider's address: https, or http to this machine only (a local test
/// issuer). Anything else would send codes and tokens in clear text.
pub(crate) fn provider_url(value: &str) -> Result<Url, UrlFault> {
    let url = Url::parse(value).map_err(|_| UrlFault::NotUrl)?;
    let plain = url.fragment().is_none() && url.username().is_empty() && url.password().is_none();
    match url.scheme() {
        "https" if plain => Ok(url),
        "http" if plain && is_this_machine(&url) => Ok(url),
        _ => Err(UrlFault::Insecure),
    }
}

fn is_this_machine(url: &Url) -> bool {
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

    #[test]
    fn a_host_is_named_with_its_port() {
        let named = |url: &str| host(&Url::parse(url).unwrap());
        assert_eq!(named("http://localhost:8100/token"), "localhost:8100");
        assert_eq!(named("https://auth.example/token"), "auth.example");
    }

    #[test]
    fn plain_http_is_for_this_machine_only() {
        for ok in [
            "https://auth.example.com",
            "https://auth.example.com/realms/a?p=b",
            "http://localhost:8100",
            "http://LOCALHOST:8100",
            "http://127.0.0.1:8100",
            "http://[::1]:8100",
        ] {
            assert!(provider_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://auth.example.com",
            "http://localhost.evil.example",
            "http://10.0.0.1",
            "ftp://localhost",
            "https://auth.example.com/#f",
            "https://user@auth.example.com",
            "https://:pw@auth.example.com",
        ] {
            assert_eq!(provider_url(bad), Err(UrlFault::Insecure), "{bad}");
        }
        assert_eq!(provider_url("auth"), Err(UrlFault::NotUrl));
    }
}
