//! A test URL from the environment, on this machine only.
//!
//! A suite that writes to a server (creates databases, seeds counters,
//! deletes keys) must never be pointed at a shared or remote one by a
//! variable left over in a shell. [`require_local_url`] reads the suite's
//! own variable, and **panics** unless it is set to a URL whose host is
//! loopback, before anything connects. Modelled on tapper-rs's
//! `tests/test_redis` reader and slaudio's harness guards.

use std::net::IpAddr;

/// The URL in `var`, which must be set and name a server on this machine,
/// or a panic saying what to fix.
///
/// The URL's host must be `localhost` (any case), a loopback IP address
/// (`127.0.0.0/8`, `::1`, bracketed or not, or an IPv4-mapped `127.x`), and
/// so must every `host` or `hostaddr` query parameter (libpq and sqlx dial
/// those instead of the URL's authority). A URL with no host (a Unix socket,
/// `postgres:///db`) is refused too: the rule is about the host a test
/// dials. For a `postgres` or `postgresql` URL with no `hostaddr` of its own,
/// the process's `PGHOSTADDR` must be loopback too (or unset or empty): libpq
/// has always, and sqlx since 0.9.1 does, dial it instead of the host the URL
/// names. Nothing else is checked: pair it with the probe of the server
/// kind (`require_postgres_at`, feature `postgres`) or, for Redis, use
/// `require_local_redis_url` (feature `redis`), which also rules on the
/// database number.
///
/// Unset and empty are both "not set": that is how a variable someone left
/// unfilled arrives from compose or CI. There is no default to fall back to,
/// on purpose: a default is the dev stack's server.
///
/// # Panics
///
/// When `var` is unset or empty, is not a URL, names no host, or names a
/// host (in the authority or a `host`/`hostaddr` parameter) that is not
/// loopback, or when a postgres URL with no `hostaddr` of its own is run
/// under a set, non-empty `PGHOSTADDR` that is not a loopback IP address (a
/// value that is not Unicode included). The message names the variable, the
/// problem and the fix; it never shows the value, which can carry a password.
///
/// ```no_run
/// // e.g. `export MYAPP_TEST_DATABASE_URL=postgres://dev:dev@localhost:5432/myapp_test`
/// let url = stridelabs_testing::require_local_url("MYAPP_TEST_DATABASE_URL");
/// # let _ = url;
/// ```
pub fn require_local_url(var: &str) -> String {
    require_local_url_from(var, process_env)
}

/// [`require_local_url`], whose refusal for an unset (or empty) variable also
/// carries the consumer's own `hint`: how to create the thing the variable
/// names (a make target, a script), which this crate cannot know.
///
/// The rule is exactly [`require_local_url`]'s, and so is every refusal but
/// that one. For an unset or empty `var` the message reads
/// `<var> is not set. <hint>`, with `hint` verbatim (give it its own full
/// stop, and keep it free of secrets: it is printed), then the usual
/// explanation of the rule.
///
/// # Panics
///
/// As [`require_local_url`].
///
/// ```no_run
/// let url = stridelabs_testing::require_local_url_hinted(
///     "MYAPP_TEST_DATABASE_URL",
///     "Create the database with `make test-db`, then export its URL.",
/// );
/// # let _ = url;
/// ```
pub fn require_local_url_hinted(var: &str, hint: &str) -> String {
    require_local_url_hinted_from(var, hint, process_env)
}

/// The process environment, as the guards read it.
fn process_env(name: &str) -> Option<String> {
    env_value(name, std::env::var(name))
}

/// A variable's value from `std::env::var`'s result. A value that is not
/// Unicode reads as unset, except `PGHOSTADDR`'s: that one is set, so it is
/// kept (lossily, so it is not an IP address and is refused) rather than read
/// as unset and passed.
fn env_value(name: &str, value: Result<String, std::env::VarError>) -> Option<String> {
    match value {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotUnicode(raw)) if name == "PGHOSTADDR" => {
            Some(raw.to_string_lossy().into_owned())
        }
        Err(_) => None,
    }
}

/// The env-injectable seam behind [`require_local_url`], so unit tests reach
/// every refusal without mutating the environment.
fn require_local_url_from(var: &str, get: impl Fn(&str) -> Option<String>) -> String {
    require_local_url_with(var, None, get)
}

/// The env-injectable seam behind [`require_local_url_hinted`].
fn require_local_url_hinted_from(
    var: &str,
    hint: &str,
    get: impl Fn(&str) -> Option<String>,
) -> String {
    require_local_url_with(var, Some(hint), get)
}

fn require_local_url_with(
    var: &str,
    hint: Option<&str>,
    get: impl Fn(&str) -> Option<String>,
) -> String {
    let pghostaddr = get("PGHOSTADDR");
    checked_local_url_hinted(var, get(var).as_deref(), hint, pghostaddr.as_deref())
        .unwrap_or_else(|refusal| panic!("{refusal}"))
}

/// `value` (the variable's, if set) as a local test URL, or the refusal
/// message [`require_local_url`] panics with. (The un-hinted form of
/// [`checked_local_url_hinted`], which the crate's own callers use directly;
/// the tests read refusals through this one.)
#[cfg(test)]
pub(crate) fn checked_local_url(var: &str, value: Option<&str>) -> Result<String, String> {
    checked_local_url_hinted(var, value, None, None)
}

/// [`checked_local_url`], with the consumer's `hint` on the unset refusal and
/// the process's `PGHOSTADDR` (if set), which a postgres URL without a
/// `hostaddr` of its own dials instead of its host. The Redis reader passes
/// `None`: a Redis URL ignores it.
pub(crate) fn checked_local_url_hinted(
    var: &str,
    value: Option<&str>,
    hint: Option<&str>,
    pghostaddr: Option<&str>,
) -> Result<String, String> {
    let refuse = |problem: &str| Err(refusal(var, problem));
    let Some(raw) = value.filter(|value| !value.is_empty()) else {
        return Err(match hint {
            Some(hint) => refusal_lead(&format!("{var} is not set. {hint}"), var),
            None => refusal(var, "is not set"),
        });
    };
    let Ok(url) = url::Url::parse(raw) else {
        return refuse("is not a URL");
    };
    match url.host_str() {
        None | Some("") => return refuse("names no host (a Unix socket counts as none)"),
        Some(host) if !is_loopback(host) => {
            return refuse("names a host that is not loopback");
        }
        Some(_) => {}
    }
    let redirected = url
        .query_pairs()
        .any(|(key, value)| matches!(&*key, "host" | "hostaddr") && !is_loopback(&value));
    if redirected {
        return refuse(
            "has a `host` or `hostaddr` query parameter that is not loopback (a client dials \
             it instead of the URL's host)",
        );
    }
    // libpq has always honoured PGHOSTADDR for a URI that has no `hostaddr` of
    // its own, and sqlx does from 0.9.1; an explicit `hostaddr` wins in both
    // (and was checked above). A value that is not an IP at all is refused too,
    // on purpose: libpq would try it, sqlx 0.9.1 silently drops it, and the
    // guard cannot tell which client will run. Other schemes ignore it.
    let has_hostaddr = url.query_pairs().any(|(key, _)| key == "hostaddr");
    let postgres = matches!(url.scheme(), "postgres" | "postgresql");
    let remote_pghostaddr = pghostaddr
        .filter(|addr| !addr.is_empty())
        .is_some_and(|addr| {
            !addr
                .parse::<IpAddr>()
                .is_ok_and(|address| address.to_canonical().is_loopback())
        });
    if postgres && !has_hostaddr && remote_pghostaddr {
        return Err(refusal(
            var,
            "is a postgres URL, but the environment's PGHOSTADDR is not a loopback IP address \
             (a client dials it instead of the URL's host; unset it)",
        ));
    }
    Ok(raw.to_owned())
}

/// The message every refusal is: the variable, the problem, the fix.
pub(crate) fn refusal(var: &str, problem: &str) -> String {
    refusal_lead(&format!("{var} {problem}."), var)
}

/// [`refusal`] with its first sentence given whole, for the one refusal
/// (unset, with a consumer's hint) that is more than "`var` `problem`.".
fn refusal_lead(lead: &str, var: &str) -> String {
    format!(
        "\n{lead}\n\n\
         stridelabs-testing never skips a test for a missing server, and never lets a suite \
         write to a server on another machine: set {var} to a URL whose host is this machine \
         (`localhost`, `127.0.0.1` or `::1`), such as the server `docker compose up -d` starts. \
         The value is not shown: a URL can carry a password.\n"
    )
}

/// `localhost` (any case), or a loopback IP address, bracketed or not.
fn is_loopback(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<IpAddr>()
            .is_ok_and(|address| address.to_canonical().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lookup;

    const VAR: &str = "STRIDELABS_TESTING_LOCAL_URL";

    fn refused(value: &str) -> String {
        checked_local_url(VAR, Some(value)).expect_err(value)
    }

    /// Loopback hosts pass, in each spelling, for Postgres and Redis URLs
    /// alike, and come back as they were given.
    #[test]
    fn a_loopback_url_is_returned_as_given() {
        for url in [
            "postgres://dev:hunter2@localhost:5432/app_test",
            "postgres://dev:dev@LocalHost/app_test",
            "postgresql://dev:dev@127.0.0.1:5438/x",
            "postgres://dev:dev@127.0.0.2/x",
            "postgres://dev:dev@[::1]:5432/x",
            "postgres://dev:dev@[::ffff:127.0.0.1]:5432/x",
            "postgres://dev:dev@localhost/x?host=127.0.0.1&sslmode=disable",
            "redis://localhost:6390/1",
            "redis://:hunter2@127.0.0.1:6379/0",
        ] {
            assert_eq!(checked_local_url(VAR, Some(url)).as_deref(), Ok(url));
        }
        assert_eq!(
            require_local_url_from(VAR, lookup(&[(VAR, "redis://localhost:6390/1")])),
            "redis://localhost:6390/1"
        );
    }

    /// Any other host is refused, before anything connects: a remote name
    /// or address, a name that only starts like `localhost`, a host
    /// redirected by `host=`/`hostaddr=`, and no host at all. The message
    /// never shows the value.
    #[test]
    fn a_host_that_is_not_loopback_is_refused_without_showing_it() {
        for (url, problem) in [
            (
                "postgres://u:hunter2@db.example.com/app",
                "names a host that is not loopback",
            ),
            (
                "postgres://u:hunter2@192.0.2.1:5432/app",
                "names a host that is not loopback",
            ),
            (
                "postgres://u:hunter2@localhost.example.com/app",
                "names a host that is not loopback",
            ),
            (
                "postgres://u:hunter2@localhost./app",
                "names a host that is not loopback",
            ),
            (
                "postgres://u:hunter2@0.0.0.0/app",
                "names a host that is not loopback",
            ),
            (
                "postgres://u:hunter2@%6Cocalhost/app",
                "names a host that is not loopback",
            ),
            (
                "redis://:hunter2@10.0.0.5:6379/1",
                "names a host that is not loopback",
            ),
            (
                "postgres://u:hunter2@localhost/app?host=db.example.com",
                "has a `host` or `hostaddr` query parameter that is not loopback",
            ),
            (
                "postgres://u:hunter2@localhost/app?hostaddr=192.0.2.1",
                "has a `host` or `hostaddr` query parameter that is not loopback",
            ),
            (
                "postgres://u:hunter2@localhost/app?host=%2Fvar%2Frun%2Fpostgresql",
                "has a `host` or `hostaddr` query parameter that is not loopback",
            ),
            ("postgres:///app?password=hunter2", "names no host"),
            ("redis+unix:///tmp/redis.sock?pass=hunter2", "names no host"),
            ("localhost:5432", "names no host"),
            ("not a url hunter2", "is not a URL"),
        ] {
            let message = refused(url);
            assert!(
                message.contains(&format!("{VAR} {problem}")),
                "{url}: {message}"
            );
            assert!(!message.contains("hunter2"), "{url}: {message}");
        }
    }

    fn with_pghostaddr(url: &str, addr: Option<&str>) -> Result<String, String> {
        checked_local_url_hinted(VAR, Some(url), None, addr)
    }

    /// A postgres URL under a `PGHOSTADDR` that is not loopback is refused,
    /// naming the variable and never the address.
    #[test]
    fn a_non_loopback_pghostaddr_is_refused_for_a_postgres_url() {
        for scheme in ["postgres", "postgresql"] {
            let url = format!("{scheme}://u:hunter2@localhost/db");
            for addr in ["192.0.2.1", "not-an-ip", "2001:db8::1", "0.0.0.0"] {
                let message = with_pghostaddr(&url, Some(addr)).expect_err(addr);
                assert!(message.contains("PGHOSTADDR"), "{addr}: {message}");
                assert!(message.contains(VAR), "{addr}: {message}");
                assert!(!message.contains(addr), "{addr}: {message}");
                assert!(!message.contains("hunter2"), "{addr}: {message}");
            }
        }
    }

    /// The public entry point reads `PGHOSTADDR` through the lookup it is
    /// handed, and panics naming it.
    #[test]
    #[should_panic(expected = "PGHOSTADDR")]
    fn require_local_url_panics_on_a_remote_pghostaddr() {
        let _ = require_local_url_from(
            VAR,
            lookup(&[
                (VAR, "postgres://dev@localhost/db"),
                ("PGHOSTADDR", "192.0.2.1"),
            ]),
        );
    }

    /// A `PGHOSTADDR` that is not Unicode is set, not unset: it is kept and
    /// refused. Any other variable that is not Unicode still reads as unset.
    #[cfg(unix)]
    #[test]
    fn a_pghostaddr_that_is_not_unicode_is_refused() {
        use std::os::unix::ffi::OsStringExt as _;
        let raw = || std::ffi::OsString::from_vec(vec![b'1', b'2', b'7', 0xff]);
        let kept = env_value("PGHOSTADDR", Err(std::env::VarError::NotUnicode(raw())));
        assert!(kept.is_some());
        assert!(with_pghostaddr("postgres://dev@localhost/db", kept.as_deref()).is_err());
        assert_eq!(
            env_value(VAR, Err(std::env::VarError::NotUnicode(raw()))),
            None
        );
        assert_eq!(
            env_value("PGHOSTADDR", Err(std::env::VarError::NotPresent)),
            None
        );
    }

    /// A loopback, empty or unset `PGHOSTADDR` passes; so does any value for a
    /// URL that is not postgres, or that carries its own (loopback) `hostaddr`.
    #[test]
    fn a_loopback_or_irrelevant_pghostaddr_passes() {
        for url in [
            "postgres://dev@localhost/db",
            "postgresql://dev@localhost/db",
        ] {
            for addr in [
                None,
                Some(""),
                Some("127.0.0.1"),
                Some("::1"),
                Some("127.0.0.7"),
            ] {
                assert_eq!(with_pghostaddr(url, addr).as_deref(), Ok(url), "{addr:?}");
            }
        }
        for url in [
            "redis://localhost:6390/1",
            "postgres://dev@localhost/db?hostaddr=127.0.0.1",
        ] {
            assert_eq!(
                with_pghostaddr(url, Some("192.0.2.1")).as_deref(),
                Ok(url),
                "{url}"
            );
        }
        assert_eq!(
            require_local_url_from(
                VAR,
                lookup(&[(VAR, "postgres://dev@localhost/db"), ("PGHOSTADDR", "::1")])
            ),
            "postgres://dev@localhost/db"
        );
    }

    /// Unset and empty are both "not set": no default is ever dialled.
    #[test]
    fn an_unset_or_empty_variable_is_refused() {
        for value in [None, Some("")] {
            let message = checked_local_url(VAR, value).expect_err("must be refused");
            assert!(message.contains(&format!("{VAR} is not set.")), "{message}");
            assert!(message.contains("docker compose up -d"), "{message}");
        }
    }

    /// The public entry point panics with the refusal, read through the
    /// lookup it is handed.
    #[test]
    #[should_panic(expected = "STRIDELABS_TESTING_LOCAL_URL names a host that is not loopback")]
    fn require_local_url_panics_with_the_refusal() {
        let _ = require_local_url_from(VAR, lookup(&[(VAR, "postgres://db.example.com/app")]));
    }

    /// The tail every refusal carries, copied here so a change to the shared
    /// text fails these tests loudly instead of drifting.
    const TAIL: &str =
        "stridelabs-testing never skips a test for a missing server, and never lets a \
        suite write to a server on another machine: set STRIDELABS_TESTING_LOCAL_URL to a URL \
        whose host is this machine (`localhost`, `127.0.0.1` or `::1`), such as the server \
        `docker compose up -d` starts. The value is not shown: a URL can carry a password.\n";

    const HINT: &str = "Create it with `make test-db`, then export it.";

    /// The existing function's refusals are byte-for-byte what they were.
    #[test]
    fn the_unhinted_refusals_are_byte_unchanged() {
        assert_eq!(
            checked_local_url(VAR, None),
            Err(format!(
                "\nSTRIDELABS_TESTING_LOCAL_URL is not set.\n\n{TAIL}"
            ))
        );
        assert_eq!(
            checked_local_url(VAR, Some("")),
            Err(format!(
                "\nSTRIDELABS_TESTING_LOCAL_URL is not set.\n\n{TAIL}"
            ))
        );
        assert_eq!(
            checked_local_url(VAR, Some("postgres://db.example.com/app")),
            Err(format!(
                "\nSTRIDELABS_TESTING_LOCAL_URL names a host that is not loopback.\n\n{TAIL}"
            ))
        );
    }

    /// An unset or empty variable is refused with `<VAR> is not set. <hint>`,
    /// the hint verbatim, then the usual explanation.
    #[test]
    fn the_hinted_unset_refusal_carries_the_hint() {
        for value in [None, Some("")] {
            assert_eq!(
                checked_local_url_hinted(VAR, value, Some(HINT), None),
                Err(format!(
                    "\nSTRIDELABS_TESTING_LOCAL_URL is not set. {HINT}\n\n{TAIL}"
                ))
            );
        }
    }

    /// The hint touches the unset refusal only: every other refusal, and the
    /// URL returned, are the unhinted function's.
    #[test]
    fn the_hint_changes_no_other_outcome() {
        for url in [
            "postgres://u:hunter2@db.example.com/app",
            "postgres://u:hunter2@localhost/app?host=db.example.com",
            "postgres:///app?password=hunter2",
            "not a url hunter2",
            "postgres://dev:dev@localhost:5432/app_test",
        ] {
            assert_eq!(
                checked_local_url_hinted(VAR, Some(url), Some(HINT), None),
                checked_local_url(VAR, Some(url)),
                "{url}"
            );
        }
    }

    /// The public hinted entry point panics with the hinted refusal, and
    /// returns a local URL as given.
    #[test]
    #[should_panic(
        expected = "STRIDELABS_TESTING_LOCAL_URL is not set. Create it with `make test-db`"
    )]
    fn require_local_url_hinted_panics_with_the_hint() {
        let _ = require_local_url_hinted_from(VAR, HINT, lookup(&[]));
    }

    #[test]
    #[should_panic(expected = "STRIDELABS_TESTING_LOCAL_URL names a host that is not loopback")]
    fn require_local_url_hinted_panics_with_the_ordinary_refusal_when_set() {
        let _ = require_local_url_hinted_from(
            VAR,
            HINT,
            lookup(&[(VAR, "postgres://db.example.com/app")]),
        );
    }

    #[test]
    fn require_local_url_hinted_returns_a_local_url() {
        assert_eq!(
            require_local_url_hinted_from(
                VAR,
                HINT,
                lookup(&[(VAR, "postgres://dev:dev@localhost/x")])
            ),
            "postgres://dev:dev@localhost/x"
        );
    }
}
