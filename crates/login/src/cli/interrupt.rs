//! Ctrl-C while signing in, where to end at once could leave a sign-in at the
//! provider that nobody holds.

use std::io::{self, stderr, IsTerminal, Write};
use std::sync::{mpsc, LazyLock, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{getpid, kill_process, Signal};
use tokio::sync::watch;

/// How long the first press has before another one ends the program. It also
/// takes in a second one that nobody pressed: whoever started us may pass on
/// the signal that the terminal has sent us already.
const MOMENT: Duration = Duration::from_secs(1);

/// Whether the key was pressed.
static PRESSED: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::Sender::new(false));

/// Listen for Ctrl-C from now on, for [`ctrl_c`]. Call it before the person is
/// told of something that the key is to stop.
///
/// Until then the key ends the program by itself, and afterwards never again:
/// nothing gives it back. So the first press is kept until somebody asks, and
/// from a second after it, another one ends the program with `exit_code`. If the
/// program still runs by then, `note` is written to stderr to say so. (Where
/// that end is held up, as by a stdout that has stalled, it is by SIGKILL.)
///
/// So every step after this has to ask [`ctrl_c`], the first question to the
/// provider too: [`begin_device`](super::begin_device) and
/// [`begin_pasted`](super::begin_pasted) hear of no key,
/// [`begin_device_or_stop`](super::begin_device_or_stop) and
/// [`begin_pasted_or_stop`](super::begin_pasted_or_stop) do.
///
/// Only the first call counts. Nothing is listened for, and [`ctrl_c`] never
/// ready, if the program was started with the key ignored, as a script does with
/// what it runs in the background (`&`): the key is then meant for the script.
/// The same goes for a program that listens in a way of its own already, as with
/// `tokio::signal`.
///
/// # Errors
///
/// The system refused what it takes, a thread say. The key may do nothing at
/// all from then on, so don't go on to sign in.
pub fn listen_for_ctrl_c(note: &'static str, exit_code: i32) -> io::Result<()> {
    static LISTENS: OnceLock<Result<(), io::ErrorKind>> = OnceLock::new();
    let listens = LISTENS.get_or_init(|| {
        let mut first = None;
        // On a thread of its own, which nothing here may hold up.
        let heard = move || match press(&mut first, Instant::now()) {
            Press::First => {
                if stderr().is_terminal() {
                    // It has shown `^C` where the cursor was.
                    let written = write_aside(Duration::ZERO, "");
                    let _ = written.recv_timeout(Duration::from_millis(100));
                }
                PRESSED.send_replace(true);
                write_aside(MOMENT, note);
            }
            Press::Echo => {}
            Press::Again => {
                // `exit` writes what stdout still holds, and a terminal that has
                // stalled holds that up.
                let kill = || kill_process(getpid(), Signal::KILL);
                let later = thread::Builder::new().spawn(move || {
                    thread::sleep(MOMENT);
                    kill()
                });
                if later.is_err() {
                    let _ = kill();
                }
                std::process::exit(exit_code)
            }
        };
        match ctrlc::try_set_handler(heard) {
            // Of a key that is ignored, too: it is put back as it was.
            Ok(()) | Err(ctrlc::Error::MultipleHandlers) => Ok(()),
            Err(ctrlc::Error::System(why)) => Err(why.kind()),
            Err(ctrlc::Error::NoSuchSignal(_)) => Err(io::ErrorKind::Unsupported),
        }
    });
    listens.map_err(io::Error::from)
}

/// Ready once the person has pressed Ctrl-C, also if that was before this was
/// called. Only [`listen_for_ctrl_c`] hears it.
pub async fn ctrl_c() {
    let mut pressed = PRESSED.subscribe();
    if pressed.wait_for(|pressed| *pressed).await.is_err() {
        std::future::pending().await
    }
}

#[derive(Debug, PartialEq)]
enum Press {
    First,
    /// So soon after the first that it is the same one.
    Echo,
    Again,
}

fn press(first: &mut Option<Instant>, now: Instant) -> Press {
    match *first {
        None => {
            *first = Some(now);
            Press::First
        }
        Some(first) if now.duration_since(first) < MOMENT => Press::Echo,
        Some(_) => Press::Again,
    }
}

/// Write a line to stderr, later. A terminal that has stalled holds up only the
/// thread that this takes. What it returns is ready, or broken off, at the end.
fn write_aside(later: Duration, line: &'static str) -> mpsc::Receiver<()> {
    let (done, is_done) = mpsc::channel();
    // Without a thread to spare the line is not worth more.
    let _ = thread::Builder::new().spawn(move || {
        thread::sleep(later);
        // Not `eprintln!`, which panics when the terminal has gone.
        let _ = writeln!(stderr(), "{line}");
        let _ = done.send(());
    });
    is_done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_press_counts_once_the_first_has_had_its_moment() {
        let start = Instant::now();
        let after = |millis| start + Duration::from_millis(millis);
        let mut first = None;
        for (at, is) in [
            (0, Press::First),
            (1, Press::Echo),
            // It doesn't begin anew with each.
            (999, Press::Echo),
            (1000, Press::Again),
            (1001, Press::Again),
        ] {
            assert_eq!(press(&mut first, after(at)), is, "{at} ms");
        }
    }
}
