//! Reading the redirect back from the provider, whoever received it: the
//! loopback listener, a person who pasted its address, or an app's callback
//! route.

use url::form_urlencoded;

use crate::Secret;

/// What tells this sign-in's redirect from any other.
#[derive(Clone)]
pub(crate) struct Expected {
    pub state: Secret,
    pub issuer: String,
    /// The provider says it puts `iss` on every redirect.
    pub names_itself: bool,
}

/// What a redirect's query says.
pub(crate) enum Redirect {
    /// `state` is not this sign-in's: somebody else's redirect.
    NotOurs,
    /// RFC 9207: another provider answered, or the answer hides which one did.
    OtherIssuer,
    /// An OAuth error, as it was sent.
    Error {
        error: String,
        /// For the person at a command line; a server shows none of it.
        #[cfg_attr(not(feature = "cli"), allow(dead_code))]
        description: Option<String>,
    },
    NoCode,
    Code(Secret),
}

impl Expected {
    /// `state` first: without it the query is another sign-in's, and nothing
    /// else in it counts. Then `iss`, before an error or a code is believed.
    /// A parameter that comes twice counts as wrong (RFC 6749, 3.1).
    pub fn read(&self, query: &str) -> Redirect {
        let params: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let all = |name: &str| -> Vec<&str> {
            let named = params.iter().filter(|(k, _)| k == name);
            named.map(|(_, v)| v.as_str()).collect()
        };
        let single = |name: &str| match all(name)[..] {
            [value] => Some(value),
            _ => None,
        };
        if !single("state").is_some_and(|sent| self.state.matches(sent)) {
            return Redirect::NotOurs;
        }
        let from_the_provider = match all("iss")[..] {
            [] => !self.names_itself,
            [iss] => iss == self.issuer,
            _ => false,
        };
        if !from_the_provider {
            return Redirect::OtherIssuer;
        }
        if let Some(error) = all("error").first() {
            return Redirect::Error {
                error: error.to_string(),
                description: single("error_description").map(str::to_string),
            };
        }
        match single("code").filter(|code| !code.is_empty()) {
            Some(code) => Redirect::Code(Secret::new(code)),
            None => Redirect::NoCode,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(query: &str, names_itself: bool) -> String {
        let expected = Expected {
            state: Secret::new("st"),
            issuer: "https://a.example".into(),
            names_itself,
        };
        match expected.read(query) {
            Redirect::NotOurs => "not ours".into(),
            Redirect::OtherIssuer => "other issuer".into(),
            Redirect::Error { error, .. } => format!("error {error}"),
            Redirect::NoCode => "no code".into(),
            Redirect::Code(code) => format!("code {}", code.expose()),
        }
    }

    #[test]
    fn state_then_issuer_then_error_then_code() {
        for (query, want) in [
            ("code=c&state=st&iss=https://a.example", "code c"),
            ("code=c&iss=https://a.example", "not ours"),
            ("code=c&state=xx&iss=https://a.example", "not ours"),
            ("code=c&state=st&state=st&iss=https://a.example", "not ours"),
            ("error=e&state=xx&iss=https://b.example", "not ours"),
            ("code=c&state=st", "other issuer"),
            ("code=c&state=st&iss=https://a.example/", "other issuer"),
            ("error=e&state=st&iss=https://b.example", "other issuer"),
            (
                "code=c&state=st&iss=https://a.example&iss=https://a.example",
                "other issuer",
            ),
            ("error=e&code=c&state=st&iss=https://a.example", "error e"),
            ("error=e&error=f&state=st&iss=https://a.example", "error e"),
            ("code=&state=st&iss=https://a.example", "no code"),
            ("code=c&code=d&state=st&iss=https://a.example", "no code"),
        ] {
            assert_eq!(read(query, true), want, "{query}");
        }
    }

    #[test]
    fn a_provider_that_never_names_itself_may_stay_silent() {
        assert_eq!(read("code=c&state=st", false), "code c");
        let other = "code=c&state=st&iss=https://b.example";
        assert_eq!(read(other, false), "other issuer");
    }
}
