//! Opening the authorize URL in the person's browser, injectable.

use std::io::{self, IsTerminal};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long a browser is watched for not starting. `xdg-open` says so at once
/// on a machine that has none, and may stay for as long as one is open.
const WATCHED: Duration = Duration::from_secs(1);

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
///
/// It takes up to a second, to notice a browser that doesn't start. One that
/// starts and shows nothing isn't noticed: print the address too, as
/// [`telling`](Self::telling) does.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemOpener;

impl SystemOpener {
    /// The same, and `tell` is given the address first, for the person to open
    /// it by hand if no browser shows. Not when it refuses to open one at all.
    /// If it then fails, nobody listens at that address any more: say so.
    pub fn telling(tell: impl Fn(&str) + Send + Sync) -> impl BrowserOpener {
        move |url: &str| open(on_a_terminal(), browser(), url, &tell)
    }
}

impl BrowserOpener for SystemOpener {
    fn open(&self, url: &str) -> io::Result<()> {
        open(on_a_terminal(), browser(), url, |_| ())
    }
}

fn on_a_terminal() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

fn browser() -> Command {
    Command::new(if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    })
}

fn open(terminal: bool, mut browser: Command, url: &str, tell: impl Fn(&str)) -> io::Result<()> {
    if !terminal {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "not on a terminal, so no browser is opened",
        ));
    }
    tell(url);
    start(browser.arg(url), WATCHED)
}

/// Start it, and see it through its first moments: it is an error that it
/// ends with one in that time.
fn start(command: &mut Command, watched: Duration) -> io::Result<()> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // A group of its own: Ctrl-C here must not close the browser.
        .process_group(0)
        .spawn()?;
    let until = Instant::now() + watched;
    loop {
        // Before the time is looked at, so that the last moments count too.
        if let Some(status) = child.try_wait()? {
            let program = command.get_program().to_string_lossy();
            return match status.success() {
                true => Ok(()),
                false => Err(io::Error::other(format!("{program} failed ({status})"))),
            };
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(Duration::from_millis(20)));
    }
    // Some handlers stay until the browser exits. Reaped in the background,
    // so the sign-in doesn't wait for that and leaves no zombie.
    std::thread::spawn(move || child.wait());
    Ok(())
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
    fn a_browser_that_does_not_start_is_noticed() {
        let run = |script: &str, watched: u64| {
            let began = Instant::now();
            let watched = Duration::from_millis(watched);
            let started = start(Command::new("sh").args(["-c", script, "sh"]), watched);
            (started.map_err(|err| err.to_string()), began.elapsed())
        };
        let (failed, _) = run("sleep 0.1; exit 3", 10_000);
        let failed = failed.unwrap_err();
        assert!(
            failed.contains("sh failed") && failed.contains('3'),
            "{failed}"
        );
        // Also in the last moments, after a time too short for a second look.
        let mut late = Command::new("sh");
        late.args(["-c", "exit 3"]);
        assert!((0..50).any(|_| start(&mut late, Duration::from_millis(15)).is_err()));
        // One that hands the address over and ends is not waited for.
        let (handed_over, took) = run("exit 0", 10_000);
        assert!(handed_over.is_ok() && took < Duration::from_secs(5));
        // Nor is one that stays, whatever it ends with.
        let (stays, took) = run("sleep 10; exit 3", 200);
        assert!(stays.is_ok() && took < Duration::from_secs(8), "{took:?}");
    }

    #[test]
    fn the_address_is_told_before_the_browser_starts() {
        let dir = tempfile::tempdir().unwrap();
        let started = dir.path().join("started");
        let told = std::cell::RefCell::new(Vec::new());
        let browser = || {
            let mut browser = Command::new("sh");
            browser
                .args(["-c", r#"echo "$1" > "$0.new" && mv "$0.new" "$0""#])
                .arg(&started);
            browser
        };
        let tell = |url: &str| {
            assert!(!started.exists(), "not yet");
            told.borrow_mut().push(url.to_owned());
        };
        let refused = open(false, browser(), "https://a.example/?a=b", tell);
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(told.borrow().is_empty() && !started.exists());

        open(true, browser(), "https://a.example/?a=b", tell).unwrap();
        assert_eq!(*told.borrow(), ["https://a.example/?a=b"]);
        // On a busy machine it may outlast the time it is watched for.
        let until = Instant::now() + Duration::from_secs(30);
        while !started.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        let opened = std::fs::read_to_string(&started).unwrap();
        assert_eq!(opened, "https://a.example/?a=b\n");
    }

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
