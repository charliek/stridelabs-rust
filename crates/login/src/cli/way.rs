//! Which of the three ways to sign in, and which to try when one won't do.

use std::io::{self, IsTerminal};

use super::{local_browser, DeviceError, SignInError};

/// A way to sign in. Each ends in the same
/// [`SignedIn`](crate::cli::SignedIn).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// The browser on this machine: [`sign_in`](crate::cli::sign_in).
    Browser,
    /// A short code, typed into a browser anywhere:
    /// [`begin_device`](crate::cli::begin_device).
    Code,
    /// A browser anywhere, and the address it ends on pasted here:
    /// [`begin_pasted`](crate::cli::begin_pasted).
    Paste,
}

/// What the person asked for, as an app's flags say it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Wishes {
    /// `--device`: a code.
    pub device: bool,
    /// `--no-browser`: paste. It wins over `device`.
    pub no_browser: bool,
    /// `--yes`: no question about whose account it is.
    pub yes: bool,
}

/// Where the command runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// Somebody reads what is printed, and can answer.
    pub terminal: bool,
    /// A browser that is opened here is one they see.
    pub browser: bool,
}

/// It takes somebody to answer, and nobody is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not on a terminal, so nobody could answer")]
pub struct NobodyHere;

impl Place {
    /// This process's own: a terminal is stdin and stderr both, as for
    /// [`SystemOpener`](crate::cli::SystemOpener), and the browser is
    /// [`local_browser`]'s guess.
    pub fn look() -> Self {
        Self {
            terminal: io::stdin().is_terminal() && io::stderr().is_terminal(),
            browser: local_browser(|name| std::env::var(name).ok()),
        }
    }
}

impl Way {
    /// The way to begin with. Off a terminal nothing starts unless both a way
    /// and the lack of a question were asked for: a script must never open a
    /// browser, nor wait for an answer that nobody gives.
    pub fn choose(wishes: &Wishes, place: &Place) -> Result<Self, NobodyHere> {
        let named = wishes.device || wishes.no_browser;
        if !place.terminal && !(named && wishes.yes) {
            return Err(NobodyHere);
        }
        Ok(if wishes.no_browser {
            Self::Paste
        } else if wishes.device || !place.browser {
            Self::Code
        } else {
            Self::Browser
        })
    }
}

impl SignInError {
    /// The way to try next, or `None` when it ends here. A code needs nobody
    /// at this terminal, so there is no asking who is.
    pub fn instead(&self) -> Option<Way> {
        matches!(self, Self::Opener(_)).then_some(Way::Code)
    }
}

impl DeviceError {
    /// The way to try next, or `None` when it ends here. [`NobodyHere`]: there
    /// is one, pasting, and nobody to do it. An agent's stdin can stay open
    /// for ever, so say what helps instead of waiting on it.
    pub fn instead(&self, place: &Place) -> Result<Option<Way>, NobodyHere> {
        match self {
            Self::NotOffered | Self::ClientNotAllowed if place.terminal => Ok(Some(Way::Paste)),
            Self::NotOffered | Self::ClientNotAllowed => Err(NobodyHere),
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_way_follows_the_flags_and_the_place() {
        let choose = |device, no_browser, yes, terminal, browser| {
            let wishes = Wishes {
                device,
                no_browser,
                yes,
            };
            Way::choose(&wishes, &Place { terminal, browser }).ok()
        };
        for yes in [false, true] {
            for (device, no_browser, browser, way) in [
                (false, false, true, Way::Browser),
                (false, false, false, Way::Code),
                (true, false, true, Way::Code),
                (true, false, false, Way::Code),
                (false, true, true, Way::Paste),
                (false, true, false, Way::Paste),
                (true, true, true, Way::Paste),
            ] {
                let chosen = choose(device, no_browser, yes, true, browser);
                assert_eq!(chosen, Some(way), "{device} {no_browser} {yes} {browser}");
            }
        }
        // A display is no terminal.
        for browser in [false, true] {
            for (device, no_browser, yes) in [
                (false, false, false),
                (false, false, true),
                (true, false, false),
                (false, true, false),
            ] {
                let chosen = choose(device, no_browser, yes, false, browser);
                assert_eq!(chosen, None, "{device} {no_browser} {yes}");
            }
            assert_eq!(choose(true, false, true, false, browser), Some(Way::Code));
            assert_eq!(choose(false, true, true, false, browser), Some(Way::Paste));
        }
    }

    #[test]
    fn what_to_try_next() {
        let opener = SignInError::Opener(io::ErrorKind::NotFound.into());
        assert_eq!(opener.instead(), Some(Way::Code));
        let bind = SignInError::Bind(io::ErrorKind::AddrInUse.into());
        assert_eq!(bind.instead(), None);

        let at = |terminal| Place {
            terminal,
            browser: true,
        };
        for no_code in [DeviceError::NotOffered, DeviceError::ClientNotAllowed] {
            assert_eq!(no_code.instead(&at(true)), Ok(Some(Way::Paste)));
            assert_eq!(no_code.instead(&at(false)), Err(NobodyHere));
        }
        for over in [DeviceError::Denied {}, DeviceError::Expired, opener.into()] {
            for terminal in [false, true] {
                assert_eq!(over.instead(&at(terminal)), Ok(None), "{over:?}");
            }
        }
    }
}
