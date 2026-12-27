//! Ctrl-C, sent to a real process: this test program starts itself again
//! ([`one_that_listens`]), since a process listens once and for all.

use std::fs::{File, OpenOptions};
use std::future::ready;
use std::io::{self, stdin, BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use rustix::fs::{fcntl_setfl, OFlags};
use rustix::pipe::pipe;
use rustix::process::{getrlimit, kill_process, setrlimit, Pid, Resource, Rlimit, Signal};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::stdio::dup2_stdout;
use stridelabs_login::cli::{ctrl_c, listen_for_ctrl_c};

const LISTENS: &str = "STRIDELABS_LOGIN_TEST_LISTENS";
const NOTE: &str = "note: again to end this at once";
const EXIT: i32 = 42;
/// Has it stall its stdout instead.
const STALL: &str = "stall";
const STALL_WITHOUT_THREADS: &str = "stall without threads";

/// Not a test of its own: the process the tests below start. It listens, and
/// for every line it is sent it tells whether the key has been pressed.
#[tokio::test]
#[ignore = "started by the other tests"]
async fn one_that_listens() {
    if std::env::var_os(LISTENS).is_none() {
        return;
    }
    listen_for_ctrl_c(NOTE, EXIT).unwrap();
    // Only the first call counts.
    listen_for_ctrl_c("another note", EXIT + 1).unwrap();
    println!("\nlistens");
    for line in stdin().lines() {
        let line = line.unwrap();
        if line.starts_with(STALL) {
            stall();
            print!("the beginning of a line");
            if line == STALL_WITHOUT_THREADS {
                no_more_threads();
            }
            eprintln!("stalled");
            continue;
        }
        let pressed = tokio::select! {
            biased;
            () = ctrl_c() => true,
            () = ready(()) => false,
        };
        println!("pressed={pressed}");
    }
}

/// Have a stdout that nobody reads, and that holds no more.
fn stall() {
    let (read, write) = pipe().unwrap();
    fcntl_setfl(&write, OFlags::NONBLOCK).unwrap();
    let mut write = File::from(write);
    fill(&mut write);
    fcntl_setfl(&write, OFlags::empty()).unwrap();
    dup2_stdout(&write).unwrap();
    // Closed, it would refuse instead.
    std::mem::forget(read);
}

/// The system refuses another, unless this is root.
fn no_more_threads() {
    let limit = getrlimit(Resource::Nproc);
    let current = Some(1);
    setrlimit(Resource::Nproc, Rlimit { current, ..limit }).unwrap();
}

/// Until it stays full: a terminal passes on what it was given a little later.
fn fill(file: &mut File) {
    let mut last = Instant::now();
    loop {
        match file.write_all(b".") {
            Ok(()) => last = Instant::now(),
            Err(full) => {
                assert_eq!(full.kind(), io::ErrorKind::WouldBlock);
                if last.elapsed() > Duration::from_millis(200) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

struct Listener {
    process: Child,
    /// What it writes, line by line.
    stdout: Receiver<String>,
}

impl Listener {
    /// Started by `sh`, which does this first.
    fn start(first: &str, stderr: impl Into<Stdio>) -> Self {
        let mut process = Command::new("sh")
            .args(["-c", &format!("{first} exec \"$@\""), "sh"])
            .arg(std::env::current_exe().unwrap())
            .args(["one_that_listens", "--exact", "--ignored", "--nocapture"])
            .env(LISTENS, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let stdout = lines(process.stdout.take().unwrap());
        let listener = Self { process, stdout };
        until(&listener.stdout, "listens");
        listener
    }

    fn press(&self) {
        kill_process(Pid::from_child(&self.process), Signal::INT).unwrap();
    }

    fn tell(&mut self, line: &str) {
        writeln!(self.process.stdin.as_mut().unwrap(), "{line}").unwrap();
    }

    fn is_pressed(&mut self) -> bool {
        self.tell("?");
        until(&self.stdout, "pressed=") == "pressed=true"
    }

    /// Another press from now on ends it.
    fn pressed_a_moment_ago(&mut self) {
        let deadline = Instant::now() + PATIENCE;
        while !self.is_pressed() {
            assert!(Instant::now() < deadline, "it never heard");
        }
        after_the_moment();
    }

    fn end(&mut self) -> ExitStatus {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "it never ended");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

const PATIENCE: Duration = Duration::from_secs(30);

/// So that nothing here waits for ever for a line that never comes.
fn lines(from: impl Read + Send + 'static) -> Receiver<String> {
    let (line, lines) = channel();
    std::thread::spawn(move || {
        let read = BufReader::new(from).lines().map_while(Result::ok);
        read.for_each(|said| drop(line.send(said)));
    });
    lines
}

/// The next line that begins like this.
fn until(lines: &Receiver<String>, begins: &str) -> String {
    loop {
        let line = lines.recv_timeout(PATIENCE);
        let line = line.unwrap_or_else(|_| panic!("it never said {begins}"));
        if line.starts_with(begins) {
            return line;
        }
    }
}

fn after_the_moment() {
    std::thread::sleep(Duration::from_millis(1100));
}

#[test]
fn a_press_is_kept_and_a_later_one_ends_the_program() {
    let mut listener = Listener::start("", Stdio::piped());
    let stderr = lines(listener.process.stderr.take().unwrap());
    assert!(!listener.is_pressed());
    // While nobody asks.
    listener.press();
    until(&stderr, NOTE);
    // Whoever asks, and however often.
    assert!(listener.is_pressed());
    assert!(listener.is_pressed());
    listener.press();
    assert_eq!(listener.end().code(), Some(EXIT));
    assert!(!stderr.iter().any(|line| line.contains("note")));
}

/// What a script runs in the background: the key is meant for the script.
#[test]
fn a_key_that_was_ignored_stays_ignored() {
    let mut listener = Listener::start("trap '' INT;", Stdio::inherit());
    listener.press();
    after_the_moment();
    listener.press();
    assert!(!listener.is_pressed());
    drop(listener.process.stdin.take());
    assert_eq!(listener.end().code(), Some(0));
}

/// Stopped with Ctrl-S, or at the other end of a connection that hangs.
#[test]
fn a_terminal_that_has_stalled_holds_nothing_up() {
    let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&ours).unwrap();
    unlockpt(&ours).unwrap();
    let name = ptsname(&ours, Vec::new()).unwrap();
    let open = |flags: OFlags| -> io::Result<File> {
        let flags = (flags | OFlags::NOCTTY).bits();
        let mut options = OpenOptions::new();
        let options = options.read(true).write(true);
        options
            .custom_flags(flags.try_into().unwrap())
            .open(name.to_str().unwrap())
    };
    // Fill it, as nobody reads the other end.
    let terminal = open(OFlags::empty()).unwrap();
    let mut filler = open(OFlags::NONBLOCK).unwrap();
    fill(&mut filler);

    let mut listener = Listener::start("", terminal);
    listener.press();
    listener.pressed_a_moment_ago();
    listener.press();
    assert_eq!(listener.end().code(), Some(EXIT));
}

/// To end in order takes a stdout that can be written to; and to end it later in
/// any case, a thread.
#[test]
fn a_stdout_that_has_stalled_does_not_either() {
    for stall in [STALL, STALL_WITHOUT_THREADS] {
        let mut listener = Listener::start("", Stdio::piped());
        let stderr = lines(listener.process.stderr.take().unwrap());
        listener.press();
        listener.pressed_a_moment_ago();
        listener.tell(stall);
        until(&stderr, "stalled");
        listener.press();
        let ended = listener.end().signal();
        assert_eq!(ended, Some(Signal::KILL.as_raw()), "{stall}");
    }
}
