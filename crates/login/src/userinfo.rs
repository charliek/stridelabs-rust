//! The userinfo endpoint (OpenID Connect Core, 5.3): what the provider says of
//! the person an access token is for.

use serde::de::DeserializeOwned;
use serde::Deserialize;
use url::Url;

use crate::http::{send, TransportError, DEADLINE};
use crate::Secret;

/// Why there is nothing to use.
pub(crate) struct Failed {
    pub why: String,
    /// Another time it may work.
    #[cfg_attr(not(feature = "web"), allow(dead_code))]
    pub transient: bool,
}

/// What it says of `subject`, the person in the ID token.
pub(crate) async fn fetch<T: DeserializeOwned>(
    http: &reqwest::Client,
    endpoint: &Url,
    access_token: &Secret,
    subject: &str,
) -> Result<T, Failed> {
    #[derive(Deserialize)]
    struct Said<T> {
        sub: String,
        #[serde(flatten)]
        about: T,
    }
    let failed = |why: String, transient| Failed { why, transient };
    let request = http.get(endpoint.clone());
    let request = request.bearer_auth(access_token.expose());
    let answer = send(request, endpoint, DEADLINE).await.map_err(|err| {
        let transient = !matches!(err, TransportError::Redirected(_));
        failed(err.to_string(), transient)
    })?;
    if !answer.is_success() {
        let refused = answer.challenges || answer.status == 401;
        return Err(failed(format!("HTTP {}", answer.status), !refused));
    }
    let said: Said<T> = answer.json().map_err(|why| failed(why, true))?;
    // OpenID Connect Core, 5.3.2: another person's answer is not used.
    if said.sub != subject {
        return Err(failed("it is about somebody else".into(), false));
    }
    Ok(said.about)
}
