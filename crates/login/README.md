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
| `test-support` | the tests of an app that has `cli` | `SignedIn::for_test`, a sign-in that no provider gave |
| `web` | an app's server | module `web`: `WebSignIn`, `Cookie`, `CookieKey`, `same_origin`, `local_path`. Brings `stridelabs-auth` with `client-assertion`, and so aws-lc-rs; no TLS |

`default = []`. (`_flow` is what the two share; don't turn it on by itself.)

## Adding the dependency

From `v0.15.0` on, the first release with this crate:

```toml
[dependencies]
stridelabs-login = { git = "https://github.com/charliek/stridelabs-rust.git", tag = "v0.17.0", features = ["cli"] } # a server: ["web"]
```

Pin every `stridelabs-*` crate of an app to the same tag. See the workspace
root README for the local `[patch]` co-development snippet.

**The HTTP client is yours**, and with it the TLS stack. Build it with
`redirect(reqwest::redirect::Policy::none())` and without default
authorization headers. A redirected answer is refused and a form is never sent
twice whatever its policy is, but only that setting keeps a request from
leaving for the other address at all.

## A command line (feature `cli`)

```rust,no_run
use stridelabs_login::cli::{
    begin_device_or_stop, ctrl_c, listen_for_ctrl_c, sign_in_or_stop, Account, ClientConfig,
    Credential, ListenerOptions, LocalNames, LoginFile, NotKept, NotRevoked, Pages, Place,
    Replaced, Session, SignInError, SignedIn, SystemOpener, Way, Wishes,
};
# use stridelabs_login::Secret;
# async fn confirmed(_: &Account) -> bool { true }
# async fn whoami(_: &Secret) -> Result<String, String> { Ok("Ada".into()) }
# fn send(_: &Secret) -> u16 { 200 }
# async fn paste(_: &reqwest::Client, _: &ClientConfig)
# -> Result<SignedIn, SignInError> { Err(SignInError::NoRefreshToken) }

# async fn example(http: reqwest::Client, dir: std::path::PathBuf, wishes: Wishes, named: Option<&str>)
# -> Result<(), Box<dyn std::error::Error>> {
let server = "https://app.example";
let config = ClientConfig::new("https://auth.example", "app-cli", "openid email offline_access")?
    .with_resource_at(server, named, LocalNames::Distinct)?
    .with_ending(Replaced::Revoke); // a sign-in that the crate refuses
let session = Session::new(http.clone(), LoginFile::new(dir, server));

let lives_on = |why: Option<&NotRevoked>| {
    if let Some(why) = why {
        eprintln!("A sign-in may live on at the provider: {why}");
    }
};

// Before anything is shown that Ctrl-C is to stop.
listen_for_ctrl_c("note: finishing first; Ctrl-C again ends this at once", 130)?;
// `app login`: the way that suits, and the next one where it won't do
let place = Place::look();
let mut way = Way::choose(&wishes, &place)?;
let signed_in = loop {
    let failed = |why: SignInError| {
        lives_on(why.not_revoked());
        why
    };
    way = match way {
        Way::Browser => {
            let opener = SystemOpener::telling(|url| eprintln!("Sign in here:\n\n  {url}\n"));
            let options = ListenerOptions::new(Pages::new("App"));
            match sign_in_or_stop(&http, &config, &opener, &options, ctrl_c()).await {
                Ok(done) => break done,
                Err(why) => why.instead().ok_or(failed(why))?,
            }
        }
        Way::Code => {
            let done = async {
                let pending = begin_device_or_stop(&http, &config, ctrl_c()).await?;
                eprintln!("Open {} and type {}", pending.verification_uri(), pending.user_code());
                pending.wait_or_stop(ctrl_c()).await
            };
            match done.await {
                Ok(done) => break done,
                Err(why) => {
                    lives_on(why.not_revoked());
                    why.instead(&place)?.ok_or(why)?
                }
            }
        }
        // `begin_pasted_or_stop`, and a question until the address is the right one
        Way::Paste => break paste(&http, &config).await.map_err(failed)?,
    };
};
// Is it the right account, and does the app's own server take it?
let not_kept = || Err("the sign-in was not kept".to_string());
let agreed = tokio::select! {
    biased;
    () = ctrl_c() => not_kept(),
    // What blocks in here runs on a thread of its own.
    agreed = async {
        match wishes.yes || confirmed(&signed_in.account).await {
            true => whoami(signed_in.access_token()).await,
            false => not_kept(),
        }
    } => agreed,
};
match session.settle(signed_in, |_| Replaced::Revoke, agreed).await {
    Ok(kept) => {
        lives_on(kept.adopted.not_revoked.as_ref());
        println!("Signed in as {}", kept.answer);
    }
    Err(NotKept::Refused { why, not_revoked, .. }) => {
        lives_on(not_revoked.as_ref());
        return Err(why.into());
    }
    Err(NotKept::NotStored(not_adopted)) => {
        lives_on(not_adopted.not_revoked.as_ref());
        return Err(not_adopted.why.into());
    }
}

// Every request of every command: a second token after a 401, and no third
let credential = Credential::stored(session.clone());
let mut tokens = credential.request();
let mut status = 401;
while let Some(token) = tokens.next().await? {
    status = send(&token);
    if status != 401 {
        break;
    }
}
if status == 401 {
    return Err("the server did not accept the sign-in".into());
}

// `app logout`
if let Some(out) = session.sign_out().await? {
    if let Some(why) = out.not_revoked {
        eprintln!("Signed out here, but not at the provider: {why}");
    }
}
# Ok(()) }
```

- **Ask for a token before each request**, not once per process.
  `Credential::request` gives it, and one more after a 401; believe a second
  401. A token from the environment goes through `Credential::given`, which
  refuses a text that is none. (`Session::access_token` and
  `access_token_after_refusal` are what is under it.)
- **Any number of processes share one login.** A refresh happens under a lock
  on the file, once; the others wait and take its result. A refresh token is
  presented once more when its answer was lost or settled nothing (a 503, or a
  proxy's 404): the rule is under "The login file".
- **Only `invalid_grant` ends a login** (`SessionError::Ended`): the file is
  deleted and the person signs in again. After any other failure it is kept:
  `Unavailable` is worth trying again later, also in a long wait, and `Refused`
  is not. Its `oauth_error` tells a client that is not registered right
  (`invalid_client`, `unauthorized_client`) from the rest.
- **Say whose account it is and ask, before it is stored.** The browser may have
  been signed in as somebody else. `SignedIn::access_token` is there to ask
  the app's own server first whether it takes this person. Then `settle` stores
  the sign-in or gives it up, by what came of asking. Do the asking in a function
  that borrows the `SignedIn`: one that a `?` drops lives on at the provider with
  nobody holding it, and only a warning in the log.
- **`Replaced::Revoke`** ends a sign-in that is given up; right for slauth. At a
  provider where revoking one refresh token ends the browser's whole session, as
  Keycloak does, answer `Leave`. The app is asked about the very sign-in: the
  login that was replaced, or the new one when it was refused or couldn't be
  stored. It is told whose the old login was and whether either lives on at the
  provider. An old login's provider has 8 seconds to end it; the new one is
  stored by then, so an app can say from `ending` what it is waiting for.
- **The crate refuses some sign-ins itself**, as when the ID token is another
  client's or the password too old. The provider has begun it by then and the app
  never holds it, so say beforehand what becomes of it: `with_ending`, with the
  answer that `ending` gives for this provider. `SignInError::not_revoked` tells
  why it lives on, if it does. Without `with_ending` it always does.
- **A lost answer to the browser's code** may have held a sign-in. If `with_ending`
  says `Revoke`, the provider is asked once more with the same code: one like slauth
  ends the sign-in of a code used twice, and tokens that come are given up. It ends in
  `SignInError::AnswerLost`, whose `not_revoked` tells what may be left. Ten minutes
  after the sign-in began, a refused code no longer settles it: it may have run out,
  and nothing was ended by the refusal.
- **Ctrl-C** must not end the program just as a sign-in begins at the provider.
  `listen_for_ctrl_c(note, exit_code)`, called before the code or the address is
  shown, listens for the whole program from then on, and `ctrl_c()` is ready once the
  key was pressed, also if that was before anybody asked.
  - Pass it to `sign_in_or_stop`, `begin_device_or_stop`, `wait_or_stop` and
    `begin_pasted_or_stop`. The plain `begin_device` and `begin_pasted` hear of no
    key: race them yourself, or a slow provider holds the program after a press.
  - Once a sign-in may have begun, a question on its way is heard out, and what comes
    is ended if `with_ending` says so. `not_revoked` tells what may be left.
  - `PendingSignIn::exchange` and all of `Session` (`settle` above all, which can wait
    45 seconds for the login file) hear of no key and run to their end. Never race or
    drop them, as that can leave a sign-in behind: ask for a Ctrl-C after `exchange`.
  - Ask at every later step too, as the key no longer ends the program by itself: at a
    prompt, at the question whose account it is, while the app's server is asked. It
    is a "no" there, and `settle` then gives the sign-in up. A question that blocks
    goes on a thread of its own.
  - From a second after the first press, another one ends the program with
    `exit_code`, 130 say. `note` tells the person so. If a stalled stdout holds that
    up, SIGKILL ends it.
  - A program that was started with the key ignored, as a script does with what it runs
    in the background (`&`), stays deaf to it. `tokio::signal::ctrl_c` would undo
    that: don't listen with it beside this.
- **What helps against an error** is `helps()`: signing in, waiting, telling
  whoever runs the app, or none of these. The exit code and the words are the
  app's.
- **`SystemOpener` opens no browser unless stdin and stderr are terminals**, so
  a script or an agent never does, and `Way::choose` starts nothing off a
  terminal unless the flags name both a way and `--yes`. A browser that doesn't
  start is `SignInError::Opener`; one that starts and shows nothing can't be
  noticed, so print the address too, as `SystemOpener::telling` does.
- **One way may be refused where another is not**, and `instead()` names the
  next: a code where no browser starts, pasting where the provider offers no code
  or not to this client (also for a scope it may not ask for that way). It says
  `NobodyHere` where only pasting is left and there is no terminal: don't wait.
- **A resource must be the app server's own.** If a server tells the command line
  which issuer, client or resource to use, `with_resource_at` compares it with
  the address the person typed: otherwise a hostile server asks for, and gets, a
  token for another one. If it names none, that is `NotNamed`: name one at the
  typed address, or refuse. The provider may otherwise choose for itself what the
  token is good for.
- **On a current-thread runtime, let a call that has begun come back** before
  the program ends: the refresh runs on a task that ends with the runtime.
- **A program that isn't async itself** runs each call to its end on one runtime
  that it keeps, since a client's connections belong to a runtime. Between two
  calls nothing runs there, and a person may take minutes to paste an address: so
  nothing notices that the provider, or a proxy before it, let a kept connection
  go. Give the crate a client that keeps none, `pool_max_idle_per_host(0)`: a
  connection that went without a word takes the next request with it, and with
  that the sign-in.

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
(RS256, unless the app names others, below), issuer, audience and authorized
party, expiry, `iat`, `nonce`, and that it names somebody.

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
  An ID token kept as the hint for signing out fits too: one signed with
  ML-DSA-44 is about 3,900 bytes, which leaves about 115. With a long name or
  address it doesn't fit. Then keep none, and give `end_session_url` no hint: the
  provider may ask the person before it signs them out.
- **Plain http** is for `localhost` and loopback addresses alone. A name under
  it, such as `app.localhost`, is refused as an issuer.
- **ID tokens signed with ML-DSA-44** are refused until the app names the
  algorithm:
  `.with_id_token_algorithms([SigningAlgorithm::Rs256, SigningAlgorithm::MlDsa44])?`
  on the `WebClient` (`stridelabs_auth::SigningAlgorithm`). Release that before
  the provider starts to use it. Each is checked under a published key of its own
  kind, and everything else the same way. An `at_hash`, which is optional in this
  flow, is not read, whatever the algorithm: both tokens come in one answer.
- **The client's key.** An assertion names the issuer as its audience. slauth
  wants that; a provider that wants its token address there, as Okta does,
  refuses it, and needs a client secret. The key may be Ed25519, P-256 or
  ML-DSA-44; it decides the algorithm.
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
