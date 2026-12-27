//! Signing a command line in, and keeping it signed in (feature `cli`).
//!
//! Three ways to sign in, and one result:
//!
//! - [`sign_in`]: a browser on this machine, through a loopback redirect
//!   (RFC 8252).
//! - [`begin_pasted`]: a browser on another machine; the person pastes back
//!   the address it ended on.
//! - [`begin_device`]: a browser anywhere, where the person types a short code
//!   (RFC 8628).
//!
//! Each ends in a [`SignedIn`] that is not stored yet: the app says whose
//! [`Account`] it is and asks, then
//! hands it to a [`Session`], which many short-lived processes can share.

mod clock;
mod config;
mod device;
mod id_token;
mod loopback;
mod opener;
mod pages;
mod session;
mod sign_in;
mod store;

pub use clock::{Clock, SystemClock};
pub use config::ClientConfig;
pub use device::{begin_device, DeviceError, PendingDevice};
pub use id_token::Account;
pub use loopback::ListenerOptions;
pub use opener::{local_browser, BrowserOpener, SystemOpener};
pub use pages::Pages;
pub use session::{
    Adopted, LoginDetails, NotAdopted, NotRevoked, Replaced, Session, SessionError, SignedOut,
};
pub use sign_in::{
    begin_pasted, sign_in, CallbackError, PastedCode, PendingSignIn, SignInError, SignedIn,
};
pub use store::{LoginFile, StoreError};
