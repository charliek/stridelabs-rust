//! Opening the authorize URL in the person's browser, injectable.

use std::io::{self, IsTerminal};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

/// Opens a URL for the person. An app with links of its own passes the opener
/// it uses for them; a test passes one that hands the URL over.
///
/// The URL carries `state`, so an implementation must not log it.
pub trait BrowserOpener: Send + Sync {
    fn open(&self, url: &str) -> io::Result<()>;
}

impl<F> BrowserOpener for F
where
    F: Fn(&str) -> io::Result<()> + Send + Sync,
{
    fn open(&self, url: &str) -> io::Result<()> {
        self(url)
    }
}

/// The system's browser, from a terminal only: `open` on macOS, `xdg-open`
/// elsewhere, found on `PATH`.
///
/// It refuses when stdin or stderr is not a terminal: a script, or an agent's
/// tool call, must never open a browser, and there is nobody to answer it. A
/// program that has no terminal by nature, such as a desktop app, passes an
/// opener of its own.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemOpener;

impl BrowserOpener for SystemOpener {
    fn open(&self, url: &str) -> io::Result<()> {
        if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "not on a terminal, so no browser is opened",
            ));
        }
        let program = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        let mut child = Command::new(program)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // A group of its own: Ctrl-C here must not close the browser.
            .process_group(0)
            .spawn()?;
        // Some handlers stay until the browser exits. Reaped in the
        // background, so the sign-in never waits and leaves no zombie.
        std::thread::spawn(move || child.wait());
        Ok(())
    }
}

/// Whether a browser on this machine is one the person can see: not over ssh,
/// and with a display where the system needs one. A hint for choosing between
/// [`sign_in`](crate::cli::sign_in) and the ways that need no browser here;
/// the app decides.
///
/// `get` reads an environment variable, such as `|name| std::env::var(name).ok()`.
pub fn local_browser(get: impl Fn(&str) -> Option<String>) -> bool {
    let set = |name| get(name).is_some_and(|value| !value.is_empty());
    let remote = set("SSH_CONNECTION") || set("SSH_TTY");
    let display = cfg!(target_os = "macos") || set("DISPLAY") || set("WAYLAND_DISPLAY");
    !remote && display
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_browser_is_local_with_a_display_and_no_ssh() {
        let with =
            |names: &[&str]| local_browser(|name| names.contains(&name).then(|| String::from("x")));
        assert!(with(&["DISPLAY"]));
        assert!(with(&["WAYLAND_DISPLAY"]));
        assert!(!with(&["DISPLAY", "SSH_CONNECTION"]));
        assert!(!with(&["WAYLAND_DISPLAY", "SSH_TTY"]));
        assert_eq!(with(&[]), cfg!(target_os = "macos"));
        assert!(local_browser(|name| Some(
            if name.starts_with("SSH") { "" } else { ":0" }.into()
        )));
    }
}
