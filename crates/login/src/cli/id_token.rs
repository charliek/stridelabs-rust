//! Whose account a sign-in was for, from its ID token.

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use super::ClientConfig;
use crate::audience::Audience;
use crate::text::{prose, shows};
use crate::Secret;

/// The person, as the provider describes them. Not a credential. All of it can
/// be printed: the email and the name are cleaned for a terminal. The subject
/// is as the provider wrote it, since it tells people apart, and a sign-in
/// with one that could drive a terminal is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    #[serde(rename = "sub")]
    pub subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
}

impl Account {
    /// The same person, fit to be printed; or why not. An ID token's words
    /// come through here, and a login file's: other programs write those too.
    pub(super) fn checked(self) -> Result<Self, &'static str> {
        let subject = self.subject;
        if subject.trim().is_empty() {
            return Err("it names nobody");
        }
        // Any length: Dex makes longer ones than OpenID Connect allows.
        if !subject.chars().all(|c| shows(&c)) {
            return Err("its subject is no account's id");
        }
        let mut account = Self {
            subject,
            email: None,
            name: None,
        };
        account.describe(self.email, self.name);
        Ok(account)
    }

    /// Take a provider's words for the person, cleaned for a terminal.
    pub(super) fn describe(&mut self, email: Option<String>, name: Option<String>) {
        let clean = |text: Option<String>| text.map(|t| prose(&t)).filter(|t| !t.is_empty());
        (self.email, self.name) = (clean(email), clean(name));
    }
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    azp: Option<String>,
    // Seconds, which a provider may write with a fraction (RFC 7519, 2).
    exp: f64,
    iat: f64,
    auth_time: Option<f64>,
    nonce: Option<String>,
    sub: String,
    email: Option<String>,
    name: Option<String>,
}

/// What this sign-in's ID token has to say.
pub(crate) struct Asked<'a> {
    pub config: &'a ClientConfig,
    /// `None` for the device grant, which sends none.
    pub nonce: Option<&'a Secret>,
    /// The `max_age` that was sent, and how long ago the sign-in began.
    pub max_age: Option<(Duration, Duration)>,
    /// This machine's clock, in Unix seconds.
    pub now: u64,
}

/// Why an ID token is not believed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Doubt {
    /// All is right but the password's age.
    OldPassword,
    Other(&'static str),
}

impl From<&'static str> for Doubt {
    fn from(why: &'static str) -> Self {
        Self::Other(why)
    }
}

/// Clock skew allowed on the expiry, and on the age of the password.
const LEEWAY: f64 = 60.0;

/// Read an ID token that came straight from the token endpoint. Its signature
/// is not checked: the TLS connection to the provider vouches for it (OpenID
/// Connect Core, 3.1.3.7, rule 6). An error says which claim was wrong and
/// quotes nothing.
pub(crate) fn account(id_token: &Secret, asked: &Asked<'_>) -> Result<Account, Doubt> {
    let payload = id_token.expose().split('.').nth(1).unwrap_or_default();
    let claims: Claims = URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .and_then(|json| serde_json::from_slice(&json).ok())
        .ok_or("it cannot be read")?;
    let client = asked.config.client_id();
    if claims.iss != asked.config.issuer() {
        return Err("it is from another issuer".into());
    }
    if !claims.aud.is_for(client, claims.azp.as_deref()) {
        return Err("it is for another client".into());
    }
    if claims.exp + LEEWAY <= asked.now as f64 {
        return Err("it has expired (is this machine's clock right?)".into());
    }
    if let Some(nonce) = asked.nonce {
        if !claims.nonce.is_some_and(|sent| nonce.matches(&sent)) {
            return Err("it belongs to another sign-in".into());
        }
    }
    let mut aged = false;
    if let Some((max_age, elapsed)) = asked.max_age {
        // Both times are the provider's, so this machine's clock is not in
        // it. The person may have taken a while between the password and the
        // last page.
        let oldest = claims.iat - max_age.saturating_add(elapsed).as_secs_f64() - LEEWAY;
        let newest = claims.iat + LEEWAY;
        match claims.auth_time {
            Some(at) if (oldest..=newest).contains(&at) => {}
            Some(at) if at < oldest => aged = true,
            _ => return Err("it does not say when the password was given".into()),
        }
    }
    let account = Account {
        subject: claims.sub,
        email: claims.email,
        name: claims.name,
    };
    let account = account.checked()?;
    // Last: then nothing else is wrong, and a new sign-in helps.
    match aged {
        true => Err(Doubt::OldPassword),
        false => Ok(account),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn read_as(over: Value, max_age: Option<(u64, u64)>) -> Result<Account, &'static str> {
        let config = ClientConfig::new("https://auth.example", "app-cli", "openid").unwrap();
        let mut claims = json!({
            "iss": "https://auth.example", "aud": ["app-cli"], "exp": 1_000, "iat": 890,
            "nonce": "nonce-1", "sub": "u-1", "email": "ada@example.test",
        });
        for (name, value) in over.as_object().unwrap() {
            claims[name] = value.clone();
        }
        let token = format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()));
        let seconds = Duration::from_secs;
        let asked = Asked {
            config: &config,
            nonce: Some(&Secret::new("nonce-1")),
            max_age: max_age.map(|(age, elapsed)| (seconds(age), seconds(elapsed))),
            now: 900,
        };
        account(&Secret::new(token), &asked).map_err(|doubt| match doubt {
            Doubt::OldPassword => "an old password",
            Doubt::Other(why) => why,
        })
    }

    fn read(over: Value) -> Result<Account, &'static str> {
        read_as(over, None)
    }

    #[test]
    fn the_account_is_read_once_everything_matches() {
        let ada = read(json!({})).unwrap();
        assert_eq!(ada.subject, "u-1");
        assert_eq!(ada.email.as_deref(), Some("ada@example.test"));
        assert_eq!(ada.name, None);
        assert_eq!(read(json!({ "aud": "app-cli" })), Ok(ada.clone()));
        assert_eq!(read(json!({ "exp": 841.5 })), Ok(ada.clone()));
        let several = json!({ "aud": ["app-cli", "api"], "azp": "app-cli" });
        assert_eq!(read(several), Ok(ada));
        let named = read(json!({ "name": "A\u{1b}[2Jda" })).unwrap();
        assert_eq!(named.name.as_deref(), Some("A[2Jda"));
        let long = "u".repeat(300);
        let from_dex = read(json!({ "sub": long })).unwrap();
        assert_eq!(from_dex.subject, long, "as it was sent");
    }

    #[test]
    fn a_token_that_is_not_this_sign_ins_is_refused() {
        for (over, why) in [
            (json!({ "iss": "https://auth.example/" }), "another issuer"),
            (json!({ "aud": ["other"] }), "another client"),
            (json!({ "aud": [] }), "another client"),
            (json!({ "aud": ["app-cli", "api"] }), "another client"),
            (
                json!({ "aud": ["app-cli", "api"], "azp": "api" }),
                "another client",
            ),
            (json!({ "azp": "api" }), "another client"),
            (json!({ "exp": 840 }), "expired"),
            (json!({ "nonce": "nonce-2" }), "another sign-in"),
            (json!({ "nonce": null }), "another sign-in"),
            (json!({ "sub": "" }), "nobody"),
            (json!({ "sub": " " }), "nobody"),
            (json!({ "sub": "u-1\u{1b}[2J" }), "no account's id"),
            (json!({ "sub": "u-\u{202e}1" }), "no account's id"),
            (json!({ "exp": "soon" }), "cannot be read"),
        ] {
            let error = read(over.clone()).unwrap_err();
            assert!(error.contains(why), "{over}: {error}");
        }
    }

    #[test]
    fn a_password_older_than_asked_for_is_refused_by_the_providers_own_clock() {
        // Asked for 100 seconds, and the sign-in took 50: 890 - 150 - 60.
        let aged = |auth_time| read_as(json!({ "auth_time": auth_time }), Some((100, 50)));
        assert!(aged(json!(680)).is_ok());
        assert_eq!(aged(json!(679)), Err("an old password"));
        // Signing in again doesn't help against these.
        for untold in [json!(null), json!(951)] {
            assert!(aged(untold).unwrap_err().contains("does not say when"));
        }
        let old_and_wrong = json!({ "auth_time": 1, "sub": "" });
        assert!(read_as(old_and_wrong, Some((100, 50)))
            .unwrap_err()
            .contains("nobody"));
        assert!(read(json!({ "auth_time": 1 })).is_ok(), "not asked for");
    }
}
