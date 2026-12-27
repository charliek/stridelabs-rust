//! What the command-line tests share.
#![allow(dead_code)]

use std::io;
use std::path::Path;
use std::time::Duration;

use stridelabs_login::cli::{
    begin_pasted, sign_in, ClientConfig, ListenerOptions, LoginFile, Pages, Replaced, Session,
    SignInError, SignedIn,
};

use crate::common::{client, Issuer, CLIENT, RESOURCE};

const PROFILE: &str = "https://app.example";

pub fn config(issuer: &Issuer) -> ClientConfig {
    ClientConfig::new(&issuer.url, CLIENT, "openid email offline_access")
        .unwrap()
        .with_resource(RESOURCE)
        .unwrap()
}

/// Sign in through the loopback listener, with a browser that follows the
/// provider's redirect to it.
pub async fn browser_sign_in(
    issuer: &Issuer,
    config: &ClientConfig,
) -> Result<SignedIn, SignInError> {
    let options = ListenerOptions::new(Pages::new("Test App")).with_timeout(TIMEOUT);
    sign_in(&client(), config, &follows(issuer), &options).await
}

/// That browser.
pub fn follows(issuer: &Issuer) -> impl Fn(&str) -> io::Result<()> + Send + Sync {
    let browser = issuer.clone();
    move |url: &str| {
        let (browser, url) = (browser.clone(), url.to_owned());
        tokio::spawn(async move {
            let back = browser.browse(&url).await;
            let page = client().get(back).send().await;
            // The address has the code in it.
            page.map_err(reqwest::Error::without_url).unwrap();
        });
        Ok(())
    }
}

const TIMEOUT: Duration = Duration::from_secs(20);

/// The quickest way to a sign-in.
pub async fn signed_in(issuer: &Issuer) -> SignedIn {
    let pending = begin_pasted(&client(), &config(issuer)).await.unwrap();
    let back = issuer.browse(pending.authorize_url().expose()).await;
    let code = pending.read_address(back.as_str()).unwrap();
    pending.exchange(code).await.unwrap()
}

pub fn file(dir: &Path) -> LoginFile {
    LoginFile::new(dir, PROFILE)
}

pub fn session(dir: &Path) -> Session {
    Session::new(client(), file(dir))
}

/// A stored login whose access token has `expires_in` seconds left; the ones
/// after it have 900.
pub async fn stored(issuer: &Issuer, dir: &Path, expires_in: u64) -> Session {
    issuer.world().expires_in = expires_in;
    let signed_in = signed_in(issuer).await;
    issuer.world().expires_in = 900;
    let session = session(dir);
    session.adopt(signed_in, Replaced::Revoke).await.unwrap();
    session
}

/// One member of the login file.
pub fn on_disk(dir: &Path, name: &str) -> String {
    let text = std::fs::read(file(dir).path()).unwrap();
    let login: serde_json::Value = serde_json::from_slice(&text).unwrap();
    login[name].as_str().unwrap().to_owned()
}
