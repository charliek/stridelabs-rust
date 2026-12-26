//! What an app prints of an error.
#![cfg(any(feature = "cli", feature = "web"))]

use std::error::Error;

use stridelabs_login::{DiscoveryError, TokenError, TransportError};

/// Each cause once, whether an app prints the error alone (`{err}`) or with
/// everything under it (anyhow's `{err:#}`).
#[test]
fn an_error_says_its_cause_once() {
    let transport = || TransportError::Connect("the-cause".into());
    let mut all: Vec<Box<dyn Error>> = vec![
        Box::new(DiscoveryError::from(transport())),
        Box::new(TokenError::from(transport())),
    ];
    #[cfg(feature = "cli")]
    {
        use stridelabs_login::cli::{
            CallbackError, DeviceError, SessionError, SignInError, StoreError,
        };
        let io = || std::io::Error::other("the-cause");
        let store = || StoreError::Io {
            path: "/f".into(),
            error: io(),
        };
        let exchange = || SignInError::Exchange(transport().into());
        all.extend([
            Box::new(store()) as Box<dyn Error>,
            Box::new(SessionError::from(store())),
            Box::new(SessionError::NotStored(store())),
            Box::new(CallbackError::from(io())),
            Box::new(SignInError::Bind(io())),
            Box::new(SignInError::Opener(io())),
            Box::new(SignInError::from(CallbackError::from(io()))),
            Box::new(SignInError::from(DiscoveryError::from(transport()))),
            Box::new(exchange()),
            Box::new(DeviceError::Refused(transport().into())),
            Box::new(DeviceError::from(exchange())),
        ]);
    }
    #[cfg(feature = "web")]
    {
        use stridelabs_auth::AuthError;
        use stridelabs_login::web::WebError;
        all.extend([
            Box::new(WebError::from(DiscoveryError::from(transport()))) as Box<dyn Error>,
            Box::new(WebError::Exchange(transport().into())),
            Box::new(WebError::Keys(AuthError::Jwks("the-cause".into()))),
        ]);
    }
    for err in all {
        let mut said = err.to_string();
        assert_eq!(said.matches("the-cause").count(), 1, "alone: {said}");
        let mut under = err.source();
        while let Some(cause) = under {
            said = format!("{said}: {cause}");
            under = cause.source();
        }
        assert_eq!(said.matches("the-cause").count(), 1, "whole: {said}");
    }
}
