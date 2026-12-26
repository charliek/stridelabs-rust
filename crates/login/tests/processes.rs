//! One login, many processes. The processes are real: this test program starts
//! itself again as each of them ([`one_of_many`]), because a lock that works
//! between tasks may not between processes.

#[path = "common/cli.rs"]
mod cli;
mod common;

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cli::{on_disk, session, stored};
use common::{Fault, Issuer};
use stridelabs_login::cli::{BrowserOpener, SystemOpener};
use stridelabs_login::Secret;

const DIR: &str = "STRIDELABS_LOGIN_TEST_DIR";
const REFUSED: &str = "STRIDELABS_LOGIN_TEST_REFUSED";

/// Enough that some always meet at the lock.
const MANY: usize = 12;

/// Not a test of its own: one of the processes the tests below start. It says
/// it is ready, waits for the others, asks for a token and prints it.
#[tokio::test]
#[ignore = "started by the other tests"]
async fn one_of_many() {
    let Ok(dir) = std::env::var(DIR) else {
        return;
    };
    let dir = Path::new(&dir);
    std::fs::write(dir.join(format!("ready-{}", std::process::id())), "").unwrap();
    while !dir.join("go").exists() {
        std::thread::sleep(Duration::from_millis(1));
    }
    let session = session(&dir.join("logins"));
    let token = match std::env::var(REFUSED) {
        Ok(refused) => {
            let refused = Secret::new(refused);
            session.access_token_after_refusal(&refused).await
        }
        Err(_) => session.access_token().await,
    };
    match token {
        Ok(token) => println!("\ntoken={}", token.expose()),
        Err(err) => println!("\nerror={err}"),
    }
}

fn start(dir: &Path, refused: Option<&str>) -> Child {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["one_of_many", "--exact", "--ignored", "--nocapture"])
        .env(DIR, dir)
        .stdout(Stdio::piped());
    if let Some(refused) = refused {
        command.env(REFUSED, refused);
    }
    command.spawn().unwrap()
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "never {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Start them all, let them go at once, and collect what each printed.
async fn race(dir: &Path, refused: Option<&str>) -> Vec<String> {
    let children: Vec<Child> = (0..MANY).map(|_| start(dir, refused)).collect();
    let ready = || {
        let entries = std::fs::read_dir(dir).unwrap();
        let names = entries.map(|e| e.unwrap().file_name().into_string().unwrap());
        names.filter(|name| name.starts_with("ready-")).count()
    };
    until("ready", || ready() == MANY).await;
    std::fs::write(dir.join("go"), "").unwrap();
    let mut said = Vec::new();
    for child in children {
        let output = tokio::task::spawn_blocking(|| child.wait_with_output());
        let output = String::from_utf8(output.await.unwrap().unwrap().stdout).unwrap();
        let line = output
            .lines()
            .find(|line| line.starts_with("token=") || line.starts_with("error="));
        said.push(line.unwrap_or(&output).to_owned());
    }
    said
}

/// Not a test of its own either: open a browser as a command would.
#[test]
#[ignore = "started by the test below"]
fn one_that_opens_a_browser() {
    if std::env::var_os(DIR).is_some() {
        let opened = SystemOpener.open("https://auth.example/authorize?state=canary");
        println!("\nopened={opened:?}");
    }
}

/// A script, or an agent's tool call: no terminal, so no browser, whatever is
/// on the `PATH`.
#[cfg(target_os = "linux")]
#[test]
fn no_browser_opens_without_a_terminal() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let browser = dir.path().join("xdg-open");
    let opened = dir.path().join("opened");
    let script = format!("#!/bin/sh\necho \"$1\" > '{}'\n", opened.display());
    std::fs::write(&browser, script).unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "one_that_opens_a_browser",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env(DIR, dir.path())
        .env("PATH", dir.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(said.contains("opened=Err"), "{said}");
    assert!(said.contains("not on a terminal"), "{said}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(!opened.exists());
}

/// The issuer runs beside the test, on threads of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_processes_make_one_refresh() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let logins = dir.path().join("logins");
    stored(&issuer, &logins, 0).await;
    // Slow enough that all of them are there while it happens.
    let slow = Fault::Hold(Duration::from_millis(300));
    issuer.world().faults.push_back(slow);
    let said = race(dir.path(), None).await;
    let token = format!("token={}", on_disk(&logins, "access_token"));
    assert_eq!(said, vec![token; MANY]);
    assert_eq!(issuer.world().grants("refresh_token"), 1);
    let kept = on_disk(&logins, "refresh_token");
    assert!(issuer.world().is_alive(&kept));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_processes_with_a_refused_token_make_one_refresh() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let logins = dir.path().join("logins");
    stored(&issuer, &logins, 900).await;
    let refused = on_disk(&logins, "access_token");
    let slow = Fault::Hold(Duration::from_millis(300));
    issuer.world().faults.push_back(slow);
    let said = race(dir.path(), Some(&refused)).await;
    let token = on_disk(&logins, "access_token");
    assert_ne!(token, refused);
    assert_eq!(said, vec![format!("token={token}"); MANY]);
    assert_eq!(issuer.world().grants("refresh_token"), 1);
}

/// A disk with room for the login as it is and not for the next one: found out
/// before the token is spent. The shell's limit on a file's size stands in for
/// the full disk (4 KiB, or 8 where its blocks are larger).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_disk_spends_nothing() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let logins = dir.path().join("logins");
    stored(&issuer, &logins, 0).await;
    let refresh_token = on_disk(&logins, "refresh_token");
    std::fs::write(dir.path().join("go"), "").unwrap();
    // Signal 25 is the one a process gets for going over it.
    let limited = "trap '' 25; ulimit -f 8; exec \"$0\" one_of_many --exact --ignored --nocapture";
    let output = Command::new("sh")
        .args(["-c", limited])
        .arg(std::env::current_exe().unwrap())
        .env(DIR, dir.path())
        .output();
    let said = String::from_utf8(output.unwrap().stdout).unwrap();
    assert!(said.contains("error="), "{said}");
    assert_eq!(issuer.world().grants("refresh_token"), 0);
    assert!(issuer.world().is_alive(&refresh_token));
    let left = std::fs::read_dir(&logins).unwrap().count();
    assert_eq!(left, 2, "the login and its lock");
}

/// Killed after the provider has rotated the token and before the new one is
/// stored: the next command presents the spent one, which is forgiven once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_process_killed_in_the_middle_is_recovered_from() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let logins = dir.path().join("logins");
    let session = stored(&issuer, &logins, 0).await;
    let spent = on_disk(&logins, "refresh_token");
    let held = Fault::Hold(Duration::from_secs(30));
    issuer.world().faults.push_back(held);
    std::fs::write(dir.path().join("go"), "").unwrap();
    let mut child = start(dir.path(), None);
    until("spent", || !issuer.world().is_alive(&spent)).await;
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(on_disk(&logins, "refresh_token"), spent);
    let names = |suffix: &str| {
        let entries = std::fs::read_dir(&logins).unwrap();
        let names = entries.map(|e| e.unwrap().file_name().into_string().unwrap());
        names.filter(|name| name.ends_with(suffix)).count()
    };
    assert_eq!(names(".tmp"), 1, "what it had reserved");

    session.access_token().await.unwrap();
    let kept = on_disk(&logins, "refresh_token");
    assert!(issuer.world().is_alive(&kept));
    assert_eq!(names(".tmp"), 0, "swept");
}
