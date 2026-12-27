//! What helps against an error: the part of an exit code, or of the words
//! about it, that is the same for every app.

use super::{CallbackError, DeviceError, SessionError, SignInError, StoreError};
use crate::TokenError;

/// What helps against an error. The words, and the exit code if there is one,
/// are the app's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Helps {
    /// The person signs in, or tries that once more.
    SigningIn,
    /// The same again later: nothing is known to be wrong.
    Waiting,
    /// Whoever runs the app registered the client or the resource wrong at the
    /// provider. The person can only tell them.
    TheOperator,
    /// None of these: the error's own text is all there is to go by.
    Nothing,
}

fn oauth(code: Option<&str>) -> Helps {
    match code {
        Some("invalid_client" | "unauthorized_client" | "invalid_target" | "invalid_scope") => {
            Helps::TheOperator
        }
        // While signing in: the code was used up, or too old.
        Some("invalid_grant") => Helps::SigningIn,
        Some("server_error" | "temporarily_unavailable") => Helps::Waiting,
        _ => Helps::Nothing,
    }
}

fn token(err: &TokenError) -> Helps {
    match err.is_transient() {
        true => Helps::Waiting,
        false => oauth(err.oauth_error()),
    }
}

impl SessionError {
    /// What helps against it.
    pub fn helps(&self) -> Helps {
        match self {
            Self::NotSignedIn | Self::Ended | Self::Store(StoreError::Unusable { .. }) => {
                Helps::SigningIn
            }
            Self::Unavailable(_) | Self::Store(StoreError::Locked(_)) => Helps::Waiting,
            Self::Refused { oauth_error, .. } => oauth(oauth_error.as_deref()),
            // What stands in the way is on this machine, a full disk say.
            Self::NotStored(_) | Self::Store(StoreError::Io { .. }) => Helps::Nothing,
        }
    }
}

impl SignInError {
    /// What helps against it. [`instead`](Self::instead) comes first: another
    /// way may do.
    pub fn helps(&self) -> Helps {
        match self {
            Self::Discovery(err) if err.is_transient() => Helps::Waiting,
            Self::Callback(
                CallbackError::Denied { .. }
                | CallbackError::Timeout(_)
                | CallbackError::NotTheAddress(_)
                | CallbackError::OtherSignIn,
            )
            | Self::PasswordTooOld { .. }
            | Self::AnswerLost { .. }
            | Self::Stopped { .. } => Helps::SigningIn,
            Self::Callback(CallbackError::Authorization { error, .. }) => oauth(Some(error)),
            Self::Exchange(err) => token(err),
            // The client may not have `offline_access`.
            Self::NoRefreshToken => Helps::TheOperator,
            Self::Discovery(_)
            | Self::Callback(
                CallbackError::MissingCode | CallbackError::OtherIssuer | CallbackError::Io(_),
            )
            | Self::Bind(_)
            | Self::Opener(_)
            | Self::IdToken { .. } => Helps::Nothing,
        }
    }
}

impl DeviceError {
    /// What helps against it. [`instead`](Self::instead) comes first: another
    /// way may do.
    pub fn helps(&self) -> Helps {
        match self {
            Self::Denied {} | Self::Expired | Self::AnswerLost { .. } | Self::Stopped { .. } => {
                Helps::SigningIn
            }
            Self::ClientNotAllowed => Helps::TheOperator,
            Self::Refused(err) => token(err),
            Self::SignIn(err) => err.helps(),
            Self::NotOffered | Self::Prompt(_) => Helps::Nothing,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use super::*;
    use crate::{DiscoveryError, TransportError};

    fn rejected(error: &str) -> TokenError {
        TokenError::Rejected {
            status: 400,
            error: error.into(),
        }
    }

    fn away() -> TransportError {
        TransportError::TimedOut("a.example".into())
    }

    const CODES: [(&str, Helps); 8] = [
        ("invalid_client", Helps::TheOperator),
        ("unauthorized_client", Helps::TheOperator),
        ("invalid_target", Helps::TheOperator),
        ("invalid_scope", Helps::TheOperator),
        ("invalid_grant", Helps::SigningIn),
        ("server_error", Helps::Waiting),
        ("temporarily_unavailable", Helps::Waiting),
        ("invalid_request", Helps::Nothing),
    ];

    #[test]
    fn a_stored_login() {
        let io = || StoreError::Io {
            path: "/f".into(),
            error: io::ErrorKind::StorageFull.into(),
        };
        let unusable = StoreError::Unusable {
            path: "/f".into(),
            why: "is not a login".into(),
        };
        let refused = |oauth_error: Option<&str>| SessionError::Refused {
            why: "x".into(),
            oauth_error: oauth_error.map(str::to_owned),
        };
        for (err, helps) in [
            (SessionError::NotSignedIn, Helps::SigningIn),
            (SessionError::Ended, Helps::SigningIn),
            (unusable.into(), Helps::SigningIn),
            (SessionError::Unavailable("x".into()), Helps::Waiting),
            (StoreError::Locked("/f".into()).into(), Helps::Waiting),
            (io().into(), Helps::Nothing),
            (SessionError::NotStored(io()), Helps::Nothing),
            (refused(None), Helps::Nothing),
        ] {
            assert_eq!(err.helps(), helps, "{err:?}");
        }
        for (code, helps) in CODES {
            assert_eq!(refused(Some(code)).helps(), helps, "{code}");
        }
    }

    #[test]
    fn a_sign_in() {
        let authorization = |error: &str| CallbackError::Authorization {
            error: error.into(),
            description: None,
        };
        let denied = CallbackError::Denied { description: None };
        let cases: Vec<(SignInError, Helps)> = vec![
            (denied.into(), Helps::SigningIn),
            (
                CallbackError::Timeout(Duration::ZERO).into(),
                Helps::SigningIn,
            ),
            (CallbackError::OtherSignIn.into(), Helps::SigningIn),
            (
                CallbackError::NotTheAddress("x".into()).into(),
                Helps::SigningIn,
            ),
            (CallbackError::OtherIssuer.into(), Helps::Nothing),
            (CallbackError::MissingCode.into(), Helps::Nothing),
            (DiscoveryError::from(away()).into(), Helps::Waiting),
            (DiscoveryError::NoS256.into(), Helps::Nothing),
            (SignInError::Exchange(away().into()), Helps::Waiting),
            (SignInError::NoRefreshToken, Helps::TheOperator),
            (
                SignInError::IdToken {
                    why: "x",
                    not_revoked: None,
                },
                Helps::Nothing,
            ),
            (
                SignInError::PasswordTooOld { not_revoked: None },
                Helps::SigningIn,
            ),
            (
                SignInError::AnswerLost {
                    why: away().into(),
                    not_revoked: None,
                },
                Helps::SigningIn,
            ),
            (SignInError::Stopped { not_revoked: None }, Helps::SigningIn),
            (
                SignInError::Opener(io::ErrorKind::NotFound.into()),
                Helps::Nothing,
            ),
        ];
        for (err, helps) in cases {
            assert_eq!(err.helps(), helps, "{err:?}");
            // The same where a code was asked for.
            assert_eq!(DeviceError::from(err).helps(), helps);
        }
        for (code, helps) in CODES {
            let in_the_browser = SignInError::from(authorization(code));
            assert_eq!(in_the_browser.helps(), helps, "{code}");
            let exchange = SignInError::Exchange(rejected(code));
            assert_eq!(exchange.helps(), helps, "{code}");
            assert_eq!(DeviceError::Refused(rejected(code)).helps(), helps);
        }
        for (err, helps) in [
            (DeviceError::Denied {}, Helps::SigningIn),
            (DeviceError::Expired, Helps::SigningIn),
            (
                DeviceError::AnswerLost { not_revoked: None },
                Helps::SigningIn,
            ),
            (DeviceError::Stopped { not_revoked: None }, Helps::SigningIn),
            (DeviceError::ClientNotAllowed, Helps::TheOperator),
            (DeviceError::Refused(away().into()), Helps::Waiting),
            (DeviceError::NotOffered, Helps::Nothing),
            (DeviceError::Prompt("x"), Helps::Nothing),
        ] {
            assert_eq!(err.helps(), helps, "{err:?}");
        }
    }
}
