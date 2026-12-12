//! [`dialled`]: the address sqlx's TCP connect goes to, for the checks that
//! are about where a connection goes.

use std::net::IpAddr;
use std::path::PathBuf;

use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions as _;

/// Where a connection built from some options goes, as [`dialled`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dialled {
    /// A Unix-domain socket (`PgConnectOptions::socket`, or a `host` that is
    /// an absolute path).
    Socket(PathBuf),
    /// A TCP connection to this address: the `hostaddr` when there is one,
    /// else a host that is itself an IP address (brackets removed).
    Ip(IpAddr),
    /// A TCP connection to a name the resolver will look up.
    Name(String),
}

/// The address `options` dial, which is not always what
/// `PgConnectOptions::get_host` returns.
///
/// sqlx dials the socket when there is one, else the `hostaddr` when there
/// is one, else the host. From sqlx 0.9.1 `hostaddr` (the URL's
/// `?hostaddr=`, a `PGHOSTADDR` in the environment, or the builder) is a
/// field of its own and `get_host()` keeps naming the host; in 0.9.0 a
/// `?hostaddr=` overwrote the host. This function reads what the sqlx in
/// use dials, on either version (the same URL can dial differently on the
/// two: on 0.9.0 a later `?host=` replaces an earlier `?hostaddr=`).
///
/// # The rule
///
/// - A check about **where we connect** (a loopback guard, a "local only"
///   rule, the upstream a test relay dials) reads the dialled address: use
///   this function, never an inline `get_host()`.
/// - A check about **whom we talk to** (Neon pooler detection, which Neon
///   routes on the SNI host, and TLS identity, which checks the
///   host) reads the host. [`neon_pooler`](crate::neon_pooler) deliberately
///   keeps the SNI host: a pooler host is a pooler whatever `hostaddr`
///   dials.
///
/// ```
/// use stridelabs_postgres::{connect_options, dialled, Dialled};
///
/// let options = connect_options("postgres://u@db.example.com/app?hostaddr=192.0.2.7")?;
/// assert_eq!(dialled(&options), Dialled::Ip("192.0.2.7".parse()?));
///
/// let options = connect_options("postgres://u@localhost/app")?;
/// assert_eq!(dialled(&options), Dialled::Name("localhost".to_owned()));
///
/// let options = connect_options("postgres://u@[::1]/app")?;
/// assert_eq!(dialled(&options), Dialled::Ip("::1".parse()?));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// No credential of `options` is read, formatted or kept.
#[must_use]
pub fn dialled(options: &PgConnectOptions) -> Dialled {
    if let Some(socket) = options.get_socket() {
        return Dialled::Socket(socket.to_path_buf());
    }
    let host = options.get_host();
    // First: `to_url_lossy` panics on a host that is a path.
    if host.starts_with('/') {
        return Dialled::Socket(PathBuf::from(host));
    }
    // sqlx 0.9.1 keeps `hostaddr` beside the host with no getter, so read it
    // from the URL of a sanitised clone: fixed user, password, host, database
    // and TLS files (a key given as PEM would otherwise be rendered), so no
    // credential the caller wrote is formatted, and the URL is dropped here. In 0.9.0 the pair never appears (`hostaddr=` set the host).
    let url = options
        .clone()
        .username("u")
        .password("")
        .host("h")
        .database("d")
        .ssl_root_cert("r")
        .ssl_client_cert("c")
        .ssl_client_key("k")
        .to_url_lossy();
    let hostaddr = url
        .query_pairs()
        .find(|(key, _)| key == "hostaddr")
        .and_then(|(_, value)| value.parse().ok());
    if let Some(address) = hostaddr {
        return Dialled::Ip(address);
    }
    // As sqlx 0.9.1 strips them before dialling (`SocketHost`).
    let bare = host.trim_matches(&['[', ']'][..]);
    match bare.parse::<IpAddr>() {
        Ok(address) => Dialled::Ip(address),
        Err(_) => Dialled::Name(bare.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use super::*;

    fn parsed(url: &str) -> PgConnectOptions {
        PgConnectOptions::from_str(url).expect("sqlx parses it")
    }

    #[test]
    fn a_hostaddr_is_the_dialled_address_whatever_the_host() {
        for url in [
            "postgres://u:p@a/db?host=a&hostaddr=192.0.2.7",
            "postgres://u:p@a/db?hostaddr=192.0.2.7",
        ] {
            assert_eq!(
                dialled(&parsed(url)),
                Dialled::Ip("192.0.2.7".parse().unwrap()),
                "{url}"
            );
        }
    }

    #[test]
    fn a_socket_is_the_dialled_address_before_anything_else() {
        assert_eq!(
            dialled(&parsed("postgres://u@h/db?host=/tmp")),
            Dialled::Socket(PathBuf::from("/tmp"))
        );
        let by_builder = PgConnectOptions::new().host("/var/run/postgresql");
        assert_eq!(
            dialled(&by_builder),
            Dialled::Socket(PathBuf::from("/var/run/postgresql"))
        );
        let by_socket = PgConnectOptions::new().socket("/tmp/pg");
        assert_eq!(
            dialled(&by_socket),
            Dialled::Socket(PathBuf::from("/tmp/pg"))
        );
    }

    #[test]
    fn a_bracketed_ipv6_host_is_an_unbracketed_ip() {
        assert_eq!(
            dialled(&parsed("postgres://u@[::1]/db")),
            Dialled::Ip("::1".parse().unwrap())
        );
    }

    #[test]
    fn an_ip_host_and_a_name_host() {
        assert_eq!(
            dialled(&parsed("postgres://u@127.0.0.1/db")),
            Dialled::Ip("127.0.0.1".parse().unwrap())
        );
        assert_eq!(
            dialled(&parsed("postgres://u@db.example.com/db")),
            Dialled::Name("db.example.com".to_owned())
        );
    }

    #[test]
    fn no_credential_of_the_input_is_in_any_output() {
        let canary = "canary-9f3a";
        let options = PgConnectOptions::new()
            .username(&format!("user-{canary}"))
            .password(&format!("pass-{canary}"))
            .database(&format!("db-{canary}"))
            .host("db.example.com");
        for with_addr in [false, true] {
            let options = if with_addr {
                parsed(&format!(
                    "postgres://user-{canary}:pass-{canary}@db.example.com/db-{canary}?hostaddr=192.0.2.7"
                ))
            } else {
                options.clone()
            };
            let out = format!("{:?}", dialled(&options));
            assert!(!out.contains(canary), "{out}");
        }
    }
}
