//! The app's cookies: their names and attributes, and values that only the
//! app can have written.

use std::fmt;
use std::time::Duration;

use aws_lc_rs::hmac;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http::header::{HeaderMap, HeaderValue, COOKIE};
use serde::de::DeserializeOwned;
use serde::Serialize;
use url::Url;

/// What every browser keeps. A longer cookie is dropped without a word, and
/// the one it was to replace stays.
const MAX_COOKIE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CookieError {
    #[error("the app's address must be an http or https URL")]
    Origin,
    #[error("a cookie's name is letters, digits, '-' and '_', without a `__` prefix")]
    Name,
    #[error("a cookie's path starts with '/' and holds no space or ';'")]
    Path,
    #[error("the value cannot be in a cookie")]
    Value,
    #[error("the cookie would be {0} bytes, and browsers drop one over {MAX_COOKIE}")]
    TooLarge(usize),
    #[error("a cookie key is at least 32 bytes")]
    Key,
    #[error("the value cannot be written as JSON")]
    Json,
}

/// One of the app's cookies. Scripts can't read it (`HttpOnly`), and it is
/// not sent with another site's requests, except when one opens the app
/// (`SameSite=Lax`): a sign-in ends in just such a visit.
///
/// Served over https it is `Secure` and its name has a prefix that holds the
/// browser to that. Served over plain http, for local work, neither can be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    name: String,
    path: String,
    secure: bool,
}

impl Cookie {
    /// A cookie of the whole app at `app_url`: `__Host-<name>`, with the path
    /// `/`. The browser takes it from this host alone. The one for a sign-in
    /// and for a session: a neighbouring subdomain could otherwise plant its
    /// own, and so finish its own sign-in in somebody's browser.
    pub fn host(app_url: &str, name: &str) -> Result<Self, CookieError> {
        Self::new(app_url, name, "/", "__Host-")
    }

    /// One that the browser sends under `path` alone: `__Secure-<name>`. A
    /// neighbouring subdomain can plant one, sealed or not (it can be a copy of
    /// a good one), so believe nothing by it.
    pub fn at_path(app_url: &str, name: &str, path: &str) -> Result<Self, CookieError> {
        Self::new(app_url, name, path, "__Secure-")
    }

    fn new(app_url: &str, name: &str, path: &str, prefix: &str) -> Result<Self, CookieError> {
        let secure = match Url::parse(app_url).as_ref().map(Url::scheme) {
            Ok("https") => true,
            Ok("http") => false,
            _ => return Err(CookieError::Origin),
        };
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        if name.is_empty() || name.starts_with("__") || !name.bytes().all(plain) {
            return Err(CookieError::Name);
        }
        if !path.starts_with('/') || !path.bytes().all(|b| b.is_ascii_graphic() && b != b';') {
            return Err(CookieError::Path);
        }
        let cookie = Self {
            name: format!("{}{name}", if secure { prefix } else { "" }),
            path: path.into(),
            secure,
        };
        // So that `clear` can't fail.
        cookie.header("", 0)?;
        Ok(cookie)
    }

    /// Its name in the browser, prefix and all.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its value, if the request brought one.
    pub fn read<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|line| line.to_str().ok())
            .flat_map(|line| line.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find(|(name, _)| *name == self.name)
            .map(|(_, value)| value)
            .filter(|value| !value.is_empty())
    }

    /// The `Set-Cookie` header that keeps `value` for `life`.
    pub fn set(&self, value: &str, life: Duration) -> Result<HeaderValue, CookieError> {
        // RFC 6265's cookie-octet: nothing that could end the value and begin
        // an attribute.
        let octet = |b: u8| b.is_ascii_graphic() && !matches!(b, b'"' | b',' | b';' | b'\\');
        if value.is_empty() || !value.bytes().all(octet) {
            return Err(CookieError::Value);
        }
        self.header(value, life.as_secs())
    }

    /// The `Set-Cookie` header that removes it.
    pub fn clear(&self) -> HeaderValue {
        self.header("", 0).expect("made once in `new`")
    }

    fn header(&self, value: &str, seconds: u64) -> Result<HeaderValue, CookieError> {
        let line = format!(
            "{}={value}; Path={}; Max-Age={seconds}; HttpOnly; SameSite=Lax{}",
            self.name,
            self.path,
            if self.secure { "; Secure" } else { "" }
        );
        if line.len() > MAX_COOKIE {
            return Err(CookieError::TooLarge(line.len()));
        }
        let mut header = HeaderValue::try_from(line).map_err(|_| CookieError::Value)?;
        // Its `Debug`, and that of a response it is in, then hides the value.
        header.set_sensitive(true);
        Ok(header)
    }
}

/// The key that values are sealed with: whoever holds a sealed value can read
/// it, and only the app can have written it.
///
/// Use one for each purpose, so that a value sealed for one never opens as
/// another. An app with one secret derives them from it, with a label.
pub struct CookieKey(hmac::Key);

impl fmt::Debug for CookieKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CookieKey([redacted])")
    }
}

impl CookieKey {
    /// At least 32 random bytes.
    pub fn new(key: &[u8]) -> Result<Self, CookieError> {
        if key.len() < 32 {
            return Err(CookieError::Key);
        }
        Ok(Self(hmac::Key::new(hmac::HMAC_SHA256, key)))
    }

    /// `value` as `base64url(json).base64url(HMAC-SHA256(key, json))`.
    pub fn seal<T: Serialize>(&self, value: &T) -> Result<String, CookieError> {
        let json = serde_json::to_vec(value).map_err(|_| CookieError::Json)?;
        let tag = hmac::sign(&self.0, &json);
        Ok(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&json),
            URL_SAFE_NO_PAD.encode(tag)
        ))
    }

    /// The value that was sealed with this key, or `None` for anything else.
    ///
    /// **How old it is, is not checked**: a sealed value is good for ever. Put
    /// an expiry in it and compare that yourself, as the cookie's own life is
    /// only a request to the browser. (A [`PendingLogin`](super::PendingLogin)
    /// has one, and [`finish`](super::WebSignIn::finish) looks at it.)
    pub fn open<T: DeserializeOwned>(&self, sealed: &str) -> Option<T> {
        let (json, tag) = sealed.split_once('.')?;
        let json = URL_SAFE_NO_PAD.decode(json).ok()?;
        let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
        // Before a byte of it is read.
        hmac::verify(&self.0, &json, &tag).ok()?;
        serde_json::from_slice(&json).ok()
    }
}
