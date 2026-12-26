//! Signing a browser in on an app's own server (feature `web`).
//!
//! [`WebSignIn`] sends the browser to the provider and reads what it brings
//! back; [`Cookie`] and [`CookieKey`] keep the sign-in on its way, and the
//! session after it. The routes, the users and what a session holds are the
//! app's.

mod client;
mod cookie;
mod guard;
mod sign_in;

pub use client::{ClientAuth, WebClient};
pub use cookie::{Cookie, CookieError, CookieKey};
pub use guard::{local_path, same_origin};
pub use sign_in::{Identity, PendingLogin, WebError, WebSignIn, WebSignedIn};
