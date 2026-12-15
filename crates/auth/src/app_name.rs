//! Naming the app in the requests this crate makes to the issuer.
//!
//! [`JwksCache::with_app_name`](crate::JwksCache::with_app_name) and
//! [`PatValidator::with_app_name`](crate::PatValidator::with_app_name) send
//! `User-Agent: stridelabs-auth/<version> (<app>)` on each request, so the
//! issuer's log shows which app made it: slauth reads it to watch each app
//! move off a deprecated shape. Without one, the request is built exactly as
//! before, and carries whatever `User-Agent` the consumer's client sets.

use std::fmt;

use reqwest::header::HeaderValue;

/// The longest app name, in bytes.
pub const MAX_APP_NAME_BYTES: usize = 64;

/// An app's name for the `User-Agent` this crate sends: 1 to
/// [`MAX_APP_NAME_BYTES`] bytes of ASCII letters, digits, `.`, `_` and `-`
/// (`slaudio`, `cadence-server`), so it can never break the header's
/// comment. Build it once at startup and hand it to each client.
#[derive(Clone, PartialEq, Eq)]
pub struct AppName {
    name: String,
    user_agent: HeaderValue,
}

/// Why [`AppName::new`] refused a name: a startup configuration error, whose
/// message never quotes the value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AppNameError {
    /// Empty, or longer than [`MAX_APP_NAME_BYTES`].
    #[error("an app name is 1 to {MAX_APP_NAME_BYTES} bytes")]
    Length,
    /// A character other than an ASCII letter, a digit, `.`, `_` or `-`.
    #[error("an app name holds only ASCII letters, digits, '.', '_' and '-'")]
    Character,
}

impl AppName {
    /// `name`, if it is one ([`AppName`] says what is).
    pub fn new(name: impl Into<String>) -> Result<AppName, AppNameError> {
        let name = name.into();
        if name.is_empty() || name.len() > MAX_APP_NAME_BYTES {
            return Err(AppNameError::Length);
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(AppNameError::Character);
        }
        let user_agent = format!("stridelabs-auth/{} ({name})", env!("CARGO_PKG_VERSION"));
        let user_agent =
            HeaderValue::try_from(user_agent).expect("an app name is a legal header value");
        Ok(AppName { name, user_agent })
    }

    /// The name, as given.
    pub fn as_str(&self) -> &str {
        &self.name
    }

    /// The whole `User-Agent` value: `stridelabs-auth/<version> (<app>)`.
    pub fn user_agent(&self) -> &HeaderValue {
        &self.user_agent
    }
}

impl fmt::Debug for AppName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AppName").field(&self.name).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_makes_the_user_agent() {
        let app = AppName::new("cadence-server").expect("a name");
        assert_eq!(app.as_str(), "cadence-server");
        assert_eq!(
            app.user_agent(),
            &format!(
                "stridelabs-auth/{} (cadence-server)",
                env!("CARGO_PKG_VERSION")
            )
        );
        assert_eq!(format!("{app:?}"), r#"AppName("cadence-server")"#);
    }

    #[test]
    fn a_name_is_bounded_and_kept_to_its_characters() {
        let longest = "a".repeat(MAX_APP_NAME_BYTES);
        assert!(AppName::new(longest.clone()).is_ok());
        assert_eq!(AppName::new(longest + "a"), Err(AppNameError::Length));
        assert_eq!(AppName::new(""), Err(AppNameError::Length));
        for bad in ["my app", "app)", "app(", "app\n", "äpp", "a/b", "a;b"] {
            let err = AppName::new(bad).expect_err(bad);
            assert_eq!(err, AppNameError::Character, "{bad:?}");
            assert!(!err.to_string().contains(bad), "{bad:?} quoted");
        }
        assert!(AppName::new("Slaudio_2.web-1").is_ok());
    }
}
