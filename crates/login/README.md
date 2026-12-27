# stridelabs-login

Signs people in, with OpenID Connect. It has two halves, for two kinds of
program, and a program turns on the one it is:

- **A command line uses the feature `cli`**: it signs a person in once, through
  a browser or a short code, and keeps that login for every later command.
- **An app's server uses the feature `web`**: it signs people in to its web
  pages, and writes the cookies for that.

It is **not** for:

- **An API that checks the token on a request.** That is `stridelabs-auth`. An
  app with a server and a command line uses both: the command line gets its
  token here, and the server checks it there.
- **Mobile apps.** They use the Flutter package.
- **Desktop apps, yet.** They need the system's keyring, which this has no
  store for.

A command line, to sign somebody in and in every command after that:

```rust,no_run
# use stridelabs_login::cli::ClientConfig;
# async fn example(http: reqwest::Client, config: ClientConfig, session: stridelabs_login::cli::Session,
# yes: fn(&str) -> bool) -> Result<(), Box<dyn std::error::Error>> {
use stridelabs_login::cli::{sign_in, ListenerOptions, Pages, Replaced, SystemOpener};

// `app login`: opens the browser, asks whether this is the right account
// (the browser may have been somebody else's), and keeps the login
let options = ListenerOptions::new(Pages::new("App"));
let signed_in = sign_in(&http, &config, &SystemOpener, &options).await?;
if !yes(&signed_in.account.subject) {
    session.discard(signed_in).await?;
    return Ok(());
}
session.adopt(signed_in, Replaced::Revoke).await?;

// any later command: refreshed first when it is about to end
let token = session.access_token().await?;
# let _ = token; Ok(()) }
```

A server, to send a browser to the sign-in page:

```rust,no_run
# async fn example(http: reqwest::Client) -> Result<(), Box<dyn std::error::Error>> {
use stridelabs_login::web::{WebClient, WebSignIn};

let back = "https://app.example/auth/callback";
let client = WebClient::new("https://auth.example", "app-web", back, "openid email")?;
let (address, pending) = WebSignIn::new(client, http).begin((), None).await?;
# let _ = (address, pending); Ok(()) }
```

Both are shown whole [below](#a-command-line-feature-cli). It uses OpenID
Connect and is built against slauth. It holds no policy: which provider, which
client, which API, which directory, and what to say to the person are the
app's.

| Feature | For | Adds |
|---|---|---|
| *(none)* | anyone | `Secret` (a text that prints as `[redacted]` and compares in constant time) and `random_token()` |
| `cli` | command lines, on macOS and Linux | module `cli`: `sign_in` (browser here), `begin_pasted` (browser elsewhere, the address pasted back), `begin_device` (a short code, RFC 8628); `Session` and `LoginFile`. Brings no TLS, no JWT library and no server crate (CI-guarded) |
| `web` | an app's server | module `web`: `WebSignIn`, `Cookie`, `CookieKey`, `same_origin`, `local_path`. Brings `stridelabs-auth` with `client-assertion`, and so aws-lc-rs; no TLS |

`default = []`. (`_flow` is what the two share; don't turn it on by itself.)

## Adding the dependency

No release has this crate yet, so pin the merged commit:

```toml
[dependencies]
stridelabs-login = { git = "https://github.com/charliek/stridelabs-rust.git", rev = "<commit>", features = ["cli"] } # a server: ["web"]
```

Pin every `stridelabs-*` crate of an app to the same commit. See the workspace
root README for the local `[patch]` co-development snippet.

**The HTTP client is yours**, and with it the TLS stack. Build it with
`redirect(reqwest::redirect::Policy::none())` and without default
authorization headers. A redirected answer is refused and a form is never sent
twice whatever its policy is, but only that setting keeps a request from
leaving for the other address at all.

## A command line (feature `cli`)

```rust,no_run
use stridelabs_login::cli::{
    begin_device, sign_in, ClientConfig, ListenerOptions, LoginFile, Pages, Replaced, Session,
    SystemOpener,
};

# async fn example(http: reqwest::Client, dir: std::path::PathBuf, here: bool, yes: fn() -> bool)
# -> Result<(), Box<dyn std::error::Error>> {
let config = ClientConfig::new("https://auth.example", "app-cli", "openid email offline_access")?
    .with_resource("https://app.example")?;
let session = Session::new(http.clone(), LoginFile::new(dir, "https://app.example"));

// `app login`
let signed_in = if here {
    let options = ListenerOptions::new(Pages::new("App"));
    sign_in(&http, &config, &SystemOpener, &options).await?
} else {
    let pending = begin_device(&http, &config).await?;
    eprintln!("Open {} and type {}", pending.verification_uri(), pending.user_code());
    pending.wait().await?
};
eprintln!("Signed in as {:?}. Keep it?", signed_in.account.email);
if yes() {
    session.adopt(signed_in, Replaced::Revoke).await?;
} else if let Err(why) = session.discard(signed_in).await {
    eprintln!("It could not be ended at the provider: {why}");
}

// Every other command, and every request of a long one
let token = session.access_token().await?;
# let _ = token;

// `app logout`
if let Some(out) = session.sign_out().await? {
    if let Some(why) = out.not_revoked {
        eprintln!("Signed out here, but not at the provider: {why}");
    }
}
# Ok(()) }
```

- **Ask for a token before each request**, not once per process. After a 401,
  ask once with `access_token_after_refusal` and believe a second 401.
- **Any number of processes share one login.** A refresh happens under a lock
  on the file, once; the others wait and take its result. A refresh token is
  presented once more when its answer was lost or settled nothing (a 503, or a
  proxy's 404): the rule is under "The login file".
- **Only `invalid_grant` ends a login** (`SessionError::Ended`): the file is
  deleted and the person signs in again. After any other failure it is kept:
  `Unavailable` is worth trying again later, also in a long wait, and `Refused`
  is not. Its `oauth_error` tells a client that is not registered right
  (`invalid_client`, `unauthorized_client`) from the rest.
- **Say whose account it is and ask, before `adopt`.** The browser may have
  been signed in as somebody else. `SignedIn::access_token` is there to ask
  the app's own server first whether it takes this person. Until `adopt` or
  `discard`, let no `?` drop it: it would live on at the provider with nobody
  holding it, and only a warning in the log.
- **`Replaced::Revoke`** ends the login that a new one replaces; right for
  slauth. At a provider where revoking one refresh token ends the browser's
  whole session, as Keycloak does, use `Leave`. `adopt_with` is told which by
  the login that is really replaced, and gives back whose it was and whether it
  lives on at the provider; `adopt` only logs that, and nothing about an old one
  that was to be left. The same choice is made for a new sign-in that couldn't be
  stored: with `Leave` it isn't ended.
- **`SystemOpener` opens no browser unless stdin and stderr are terminals**, so
  a script or an agent never does. `local_browser` helps an app choose between
  the three ways. A browser that doesn't start is `SignInError::Opener`, so the
  app can go on to a code; one that starts and shows nothing can't be noticed,
  so print the address too.
- **A code may be refused where a browser is not** (`NotOffered`, and
  `ClientNotAllowed`, which also stands for a scope that the client may not ask
  for with a code). Go on to `begin_pasted`, if somebody is there to paste.
- **The app must check that a resource is its server's.** If a server tells the
  command line which issuer, client or resource to use, compare the resource
  with that server's own address before signing in: otherwise a hostile server
  asks for, and gets, a token for another one. If it names no resource, don't
  leave it out: name one at the address the person typed, or refuse. The
  provider may otherwise choose for itself what the token is good for.
- **On a current-thread runtime, let a call that has begun come back** before
  the program ends: the refresh runs on a task that ends with the runtime.

### The login file

A program in another language can share a login: it needs the same directory
and profile, and the client's id. The golden tests in `src/cli/store.rs` hold
what this section says.

One directory for logins alone, mode `0700`. In it, for each login,
`<name>.json` and `<name>.lock`, mode `0600` too. The lock file is never
replaced or deleted, so set its mode after making it: a strict umask can take
away the owner's own access, and then no process can open it again. `<name>` is
the profile's letters and digits (ASCII), in lower case, with `-` for each run
of anything else and none at the ends, cut to 80 characters; then `-`; then the
first eight hex digits of the profile's SHA-256. `LoginFile::for_client` uses
the profile `<issuer> <client id>`.

```json
{ "version": 1, "profile": "https://app.example",
  "issuer": "https://auth.example", "client_id": "app-cli",
  "scope": "openid email offline_access", "resource": "https://app.example",
  "account": { "sub": "...", "email": "...", "name": null },
  "access_token": "...", "expires_at": 1766700000, "refresh_token": "..." }
```

`resource` is `""` when there is none, and `expires_at` is Unix seconds. To
read, take no lock. The file is at most 1 MiB; a larger one is refused.

To change anything, hold an exclusive `flock` on the `.lock` file from before
the reading to after the writing. To refresh, in this order:

1. Read the file again: another process may have refreshed it, or signed out.
2. Make `<name>.<anything>.tmp`, mode `0600`, write as many bytes into it as
   the new login may need (the present one's size and 16 KiB), and sync it. A
   disk that is full then nearly always shows itself now, not once the refresh
   token is spent. Setting the file's length alone reserves nothing.
3. Present the refresh token. Three answers settle it: a 2xx with a valid
   Bearer token response (RFC 6749, 5.1); a 4xx other than 429 with an OAuth
   error, of which `invalid_grant` alone ends the login; and a redirect, which
   is not followed. After anything else, no answer and a 5xx with an OAuth
   error included, present the same one once more at most, within slauth's 30
   seconds.
4. Write the new login into that file, cut it to size, sync it, and rename it
   over the old one. Only then use the new access token.
5. Sync the directory, and after deleting a login too: otherwise a crash can
   bring the spent one back. The change has been made even if this fails.

A `<name>.*.tmp` found while holding `<name>.lock` is a killed process's:
delete it. Leave another name's alone: its own lock may be held.

**Nothing in it is encrypted.** The modes keep other users out; a program that
runs as the same user can read it, as it can a browser's cookies.

## An app's server (feature `web`)

```rust,no_run
use stridelabs_login::web::{
    local_path, ClientAuth, Cookie, CookieKey, PendingLogin, WebClient, WebSignIn,
};
# use http::HeaderMap;
# async fn example(http: reqwest::Client, signer: stridelabs_auth::AssertionSigner, key: [u8; 32],
#   next: String, headers: HeaderMap, query: String) -> Result<(), Box<dyn std::error::Error>> {

// Once, at startup
let app = "https://app.example";
let client = WebClient::new(
    "https://auth.example",
    "app-server",
    format!("{app}/auth/callback"),
    "openid email",
)?
.with_auth(ClientAuth::Assertion(signer))?;
let web = WebSignIn::new(client, http);
let cookie = Cookie::host(app, "app_login")?;
let key = CookieKey::new(&key)?;

// GET /auth/login: redirect to `address`, and set the cookie
#[derive(serde::Serialize, serde::Deserialize)]
struct Landing { next: String }
let landing = Landing { next: local_path(&next).into() };
let (address, pending) = web.begin(landing, None).await?;
let set = cookie.set(&key.seal(&pending)?, PendingLogin::<Landing>::LIFE)?;

// GET /auth/callback
let pending: PendingLogin<Landing> =
    cookie.read(&headers).and_then(|sealed| key.open(sealed)).ok_or("start again")?;
let signed_in = web.finish(&pending, &query).await?;
let next = &pending.data().next;
// ... find or make the user by (issuer, subject), set the session's cookie,
// clear this one, redirect to `next`.
# let _ = (address, set, signed_in, next); Ok(()) }
```

`finish` checks, in this order: the provider that the sign-in was begun at,
`state`, its age (ten minutes), the issuer that the callback names (RFC 9207),
then it exchanges the code once with PKCE and checks the ID token: signature
(RS256), issuer, audience and authorized party, expiry, `iat`, `nonce`, and
that it names somebody.

- **What it doesn't decide:** whether this person may use the app. An email is
  the provider's word only when `email_verified` is true; `subject` with the
  issuer is what tells people apart.
- **What to tell the person.** `WebError::is_transient`: the provider is away,
  try later (a discovery document that could not be had is asked for again
  after 5 seconds, not at every request).
  `NotThisSignIn` and `Expired`: start again. `Denied`: they said no, or have no
  access to the app. Any other: it failed, and the log says why.
- **A cookie holds 4096 bytes**, its name and attributes too, and
  `Cookie::set` refuses more. `local_path` lets through up to 2048 bytes, which
  can grow past that once written as JSON and base64, a path full of quotes
  above all. Then begin again with `/` as the path.
- **Plain http** is for `localhost` and loopback addresses alone. A name under
  it, such as `app.localhost`, is refused as an issuer.
- **The client's key.** An assertion names the issuer as its audience. slauth
  wants that; a provider that wants its token address there, as Okta does,
  refuses it, and needs a client secret.
- **With more than one provider, a redirect address each**, registered there,
  unless every one of them sends `iss` (RFC 9207). Otherwise one of them can
  have another's code sent to itself (RFC 9700, 4.4). The callback route of a
  provider must take only a sign-in that was begun at that provider: call
  `finish` on that route's own `WebSignIn`, which refuses any other.
- **A sealed value has no age.** Put an expiry in the session's own value and
  compare it. A sealed value can be read by whoever holds it: no secret of the
  app's belongs there.
- **`Cookie`** adds `__Host-` or `__Secure-` over https and neither over plain
  http, where browsers would refuse them. Keep the sign-in and the session in
  `Cookie::host`: a neighbouring subdomain can plant a `Cookie::at_path` one,
  sealed or not, since a seal doesn't stop the app's own value from being
  copied. `same_origin` is the check for each request that changes something
  with the cookie alone.

## Testing

The tests run an in-process issuer on a loopback port and need nothing else;
the ones about many processes start real ones. `tests/live_issuer.rs` is
ignored by default and needs a slauth of your own, or slauth's reference server
(its header says how).
