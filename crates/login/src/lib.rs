//! OpenID Connect sign-in for StrideLabs apps.

#[cfg(all(feature = "cli", not(unix)))]
compile_error!("stridelabs-login's `cli` feature is for macOS and Linux");

#[cfg(feature = "_flow")]
mod audience;
#[cfg(feature = "_flow")]
mod discovery;
#[cfg(feature = "_flow")]
mod http;
#[cfg(feature = "_flow")]
mod pkce;
#[cfg(feature = "_flow")]
mod redirect;
mod secret;
#[cfg(feature = "_flow")]
mod text;
#[cfg(feature = "_flow")]
mod token;

#[cfg(feature = "cli")]
pub mod cli;

#[cfg(feature = "_flow")]
pub use discovery::DiscoveryError;
#[cfg(feature = "_flow")]
pub use http::TransportError;
pub use secret::{random_token, Secret};
#[cfg(feature = "_flow")]
pub use token::TokenError;
