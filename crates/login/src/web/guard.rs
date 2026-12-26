//! Two small checks that every app with a session cookie needs.

use http::header::{HeaderMap, ORIGIN};
use url::Url;

/// Whether a request comes from the app's own pages. A write that is made with
/// the cookie must: a browser sends `Origin` with each one, so a request
/// without it, or with two, is refused too.
pub fn same_origin(headers: &HeaderMap, app_url: &str) -> bool {
    let Ok(app) = Url::parse(app_url) else {
        return false;
    };
    let app = app.origin();
    let mut sent = headers.get_all(ORIGIN).iter();
    match (sent.next(), sent.next()) {
        // An address without an origin of its own is written `null`, and so
        // is a page's that hides it.
        (Some(origin), None) if app.is_tuple() => {
            origin.as_bytes() == app.ascii_serialization().as_bytes()
        }
        _ => false,
    }
}

/// A path to land on in this app, or `/` when `path` could lead out of it.
/// Browsers read `\` as `/`, so `/\host` would. One this lets through can still
/// be too long for a cookie: see [`Cookie::set`](super::Cookie::set).
pub fn local_path(path: &str) -> &str {
    let stays = path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 2048
        && !path.contains(|c: char| c.is_control() || c == '\\');
    if stays {
        path
    } else {
        "/"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_apps_own_pages_may_write() {
        let app = "https://app.example";
        let from = |origins: &[&'static str], app: &str| {
            let mut headers = HeaderMap::new();
            for origin in origins {
                headers.append(ORIGIN, (*origin).try_into().unwrap());
            }
            same_origin(&headers, app)
        };
        assert!(from(&["https://app.example"], app));
        assert!(from(&["https://app.example"], "https://app.example:443/"));
        assert!(from(&["http://localhost:8080"], "http://localhost:8080"));
        for origins in [
            &[][..],
            &["null"],
            &["https://evil.example"],
            &["http://app.example"],
            &["https://app.example:8443"],
            &["https://app.example.evil.example"],
            &["https://app.example", "https://app.example"],
        ] {
            assert!(!from(origins, app), "{origins:?}");
        }
        assert!(!from(&["null"], "data:text/plain,x"));
        assert!(!from(&["null"], "app"));
    }

    #[test]
    fn a_landing_path_stays_in_the_app() {
        assert_eq!(local_path("/t/1?a=2#x"), "/t/1?a=2#x");
        for out in [
            "",
            "a",
            "https://evil.example/",
            "//evil.example",
            "/\\evil.example",
            "/a\\b",
            "/\t/evil.example",
            "/a\nSet-Cookie: b",
        ] {
            assert_eq!(local_path(out), "/", "{out:?}");
        }
        assert_eq!(local_path(&format!("/{}", "a".repeat(2048))), "/");
    }
}
