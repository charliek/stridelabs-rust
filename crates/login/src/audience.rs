//! The `aud` and `azp` of an ID token.

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    /// Whether the token is for `client`: it is among the audiences; `azp`,
    /// if there, names it; and with several audiences `azp` must be there
    /// (OpenID Connect Core, 3.1.3.7, rules 3 to 5).
    pub fn is_for(&self, client: &str, azp: Option<&str>) -> bool {
        let (among, several) = match self {
            Self::One(aud) => (aud == client, false),
            Self::Many(auds) => (auds.iter().any(|aud| aud == client), auds.len() > 1),
        };
        among && azp.map_or(!several, |azp| azp == client)
    }
}
