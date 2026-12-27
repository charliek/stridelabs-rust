#![cfg_attr(not(doctest), doc = include_str!("../README.md"))]

/// The README's examples, compiled where both halves they show are there.
#[cfg(all(doctest, feature = "cli", feature = "web"))]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(all(feature = "cli", not(unix)))]
compile_error!("stridelabs-login's `cli` feature is for macOS and Linux");

#[cfg(feature = "_flow")]
mod audience;
#[cfg(feature = "_flow")]
mod config;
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
#[cfg(feature = "_flow")]
mod userinfo;

#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "web")]
pub mod web;

#[cfg(feature = "_flow")]
pub use config::ConfigError;
#[cfg(feature = "_flow")]
pub use discovery::DiscoveryError;
#[cfg(feature = "_flow")]
pub use http::TransportError;
pub use secret::{random_token, Secret};
#[cfg(feature = "_flow")]
pub use token::TokenError;
