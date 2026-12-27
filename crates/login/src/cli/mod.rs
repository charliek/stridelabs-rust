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
//! [`Way`] says which to begin with, and which to try when one won't do.

mod clock;
mod config;
mod credential;
mod device;
mod helps;
mod id_token;
mod interrupt;
mod loopback;
mod opener;
mod pages;
mod session;
mod sign_in;
mod store;
mod way;

pub use clock::{Clock, SystemClock};
pub use config::{ClientConfig, LocalNames, ResourceError};
pub use credential::{Credential, NotAToken, Tokens};
pub use device::{begin_device, begin_device_or_stop, DeviceError, PendingDevice};
pub use helps::Helps;
pub use id_token::Account;
pub use interrupt::{ctrl_c, listen_for_ctrl_c};
pub use loopback::ListenerOptions;
pub use opener::{local_browser, BrowserOpener, SystemOpener};
pub use pages::Pages;
pub use session::{
    Adopted, Kept, LoginDetails, NotAdopted, NotKept, NotRevoked, Replaced, Session, SessionError,
    SignedOut,
};
pub use sign_in::{
    begin_pasted, begin_pasted_or_stop, sign_in, sign_in_or_stop, CallbackError, PastedCode,
    PendingSignIn, SignInError, SignedIn,
};
pub use store::{LoginFile, StoreError};
pub use way::{NobodyHere, Place, Way, Wishes};
