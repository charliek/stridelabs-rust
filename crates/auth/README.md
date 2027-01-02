# stridelabs-auth

The resource-server half of slauth, the StrideLabs auth service: verify the
access tokens slauth issues (RS256, and ML-DSA-44 where a service opts in) — or, through
`Verifier::for_issuer`, another issuer's, under claim rules you choose — and
hash the personal access tokens a service issues for itself.

A service holds one `Verifier` in its application state, hands it a bearer
token per request, and gets back a `VerifiedIdentity`. Turning that identity
into a database row — find-or-create, linking a pre-existing user by email,
admin checks — stays in the service; that is the part that differs everywhere.

## Feature topology

`default = []`. Verification, the JWKS cache and the PAT helpers are
unconditional: they are the crate. So is its tokio dependency (`sync`, `rt`,
`time`) and `futures-util` (`std` only): the JWKS cache runs each fetch on a
task of its own, spawned on the runtime the lookup is polled on, and bounds
each lookup's wait on a fetch with a timer on that lookup's runtime.
**A lookup that starts, joins or waits on a fetch requires a Tokio runtime
with IO and the time driver enabled, as reqwest does; a fresh cache hit needs
none** (see "The tokio runtime" below).

| Feature | Default | Adds |
|---|---|---|
| `axum` | off | `bearer_token(&Parts)`, via the `http` types crate |
| `http` | off | `From<AuthError> for stridelabs_http::AppError` |
| `client-assertion` | off | `AssertionSigner`: this app's identity at slauth, as signed `private_key_jwt` client assertions |
| `introspection` | off | `Introspector` and `PatValidator::introspecting`: slauth PATs by RFC 7662 introspection, as this app. Implies `client-assertion`; adds `serde_urlencoded` |
| `test-support` | off | `test_support` — offline JWT minting against committed throwaway keypairs, two RSA and two ML-DSA-44 |

Two of those names are unavoidably confusing, so: **`http` means the
*stridelabs-http* crate** (the house `AppError`), while `axum` is what pulls
in the `http` *types* crate. `axum` is named for the consumer rather than the
dependency because `http::request::Parts` is all the helper needs — depending
on axum itself would be heavier than the feature is.

`test-support` keeps test signing keys out of a production build's public API
— and keeps production builds lighter: it is what enables `jsonwebtoken`'s PEM
machinery (~13 transitive crates), which only offline minting needs.
Verification decodes keys from the JWKS, never from PEM, so put the feature in
`dev-dependencies` and release graphs never see it.

**No TLS, in any feature.** The crate's `reqwest` (0.13) has `json` and
nothing else: it never builds a client outside its own tests —
`Verifier::new` and `JwksCache::new` take yours — so the TLS stack, and with
it the process's rustls crypto provider, is your choice. To fetch an
`https://` JWKS, enable a TLS feature on your own `reqwest` 0.13 (`rustls`:
the aws-lc-rs provider plus the OS trust store), and keep one rustls provider
in your graph: rustls `ring` from something else (redis-rs `tls-rustls`, sqlx
`tls-rustls-ring`) next to aws-lc-rs makes `rustls::ClientConfig::builder()`
panic. CI's "Guard: stridelabs-auth pulls no rustls" keeps rustls out of this
crate's graph.

**One JWT crypto backend: aws-lc-rs.** The crate uses it directly, for
ML-DSA-44 signatures and to sign, and its `jsonwebtoken` (11) uses its
`aws_lc_rs` backend. That binds your whole graph, not just this crate:
jsonwebtoken picks its backend from crate features at runtime, Cargo unifies
those features across your graph, and with both `aws_lc_rs` and `rust_crypto`
on (or neither) it compiles cleanly and then panics at the first sign or
verify, in `verify_bearer`, `verify_with_jwks` and `TestKey::mint` alike. The
rule: **never enable jsonwebtoken `rust_crypto`**, on your own `jsonwebtoken`
or through any other dependency, **and use aws-lc-rs as the only rustls
provider** (install it at startup with
`rustls::crypto::aws_lc_rs::default_provider().install_default()` if your
service builds rustls configs itself). `rust_crypto` is rejected here because
it brings back the `rsa` crate (RUSTSEC-2023-0071, no fix). aws-lc-sys, a C
build like ring before it, comes along into production graphs.
`signing_and_verifying_work_on_the_one_crypto_backend` (in `verify.rs`) is the
test that panics when the backend set is wrong; a consumer's own mint-and-verify
test does the same for its graph.

`Verifier::verify_with_jwks`, `Verifier::claims_with_jwks`,
`Verifier::claims_with_jwks_checked`, `JwksCache::jwks_for_kid`,
`TestKey::jwks` and `test_support::test_jwks` take or return jsonwebtoken
11's `JwkSet`. To name
it, depend on the same major with the same backend:

```toml
jsonwebtoken = { version = "11", default-features = false, features = ["aws_lc_rs"] }
```

## Adding the dependency

```toml
[dependencies]
stridelabs-auth = { git = "https://github.com/charliek/stridelabs-rust.git", tag = "v0.16.0", features = ["axum", "http"] }

[dev-dependencies]
stridelabs-auth = { git = "https://github.com/charliek/stridelabs-rust.git", tag = "v0.16.0", features = ["test-support"] }
```

`PatValidator` (slauth PAT validation, below) is new in v0.7.0: pin
`tag = "v0.7.0"` or later to use it.

(During development against an unreleased commit, pin `rev = "<sha>"` instead
of `tag`; see the workspace root README for the local `[patch]` snippet.)

## Verifying a token

```rust
use stridelabs_auth::{SlauthConfig, Verifier};

let verifier = Verifier::new(
    SlauthConfig {
        issuer: "https://auth.example.com".into(),
        jwks_url: "https://auth.example.com/.well-known/jwks.json".into(),
        audience: "my-service".into(),
        pat_validate_url: None,
    },
    http_client.clone(),
);

let identity = verifier.verify_bearer(token).await?;   // -> VerifiedIdentity
```

`Verifier` is cheap to clone (two `Arc`s) and **must be built once**, not per
request: the key cache lives inside it. Put it in `AppState`.

`Verifier::new` builds the `JwksCache` itself, from `config.jwks_url`: a
cache pointed at one issuer and a config naming another is a hole no amount
of verification logic can close. (`Verifier::with_cache`, below, takes a
cache you built, and leaves that pairing to you.)

`Verifier::verify_with_jwks(token, &jwks, kid, issuer, audience)` is the same
logic with the network removed: an associated function, public, so a consumer
can test its own wiring without an HTTP client.

### Tokens with other claim rules

`verify_bearer` is for *sign-in* tokens: it insists on a non-empty `email` and
`sub` and hands back a `VerifiedIdentity`.

> **`verify_bearer` refuses a token without `email`** (`AuthError::MissingEmail`).
> From slauth's plan-032 token release, an access token carries `email` only
> when the grant holds the `email` scope: **every connector's token (an MCP
> client's included) has none**, nor does a first-party client's that did not
> ask for it. Wherever such a token can arrive, use `verify_bearer_claims` with
> your own claims type, its `email` optional.

A token minted for another purpose — an MCP access token, whose audience is
the MCP resource URL, whose email is optional and whose scopes are the point —
needs the same cryptography with different claims:

```rust
use stridelabs_auth::{ScopeClaim, ScopeSource};

#[derive(serde::Deserialize)]
struct ApiClaims {
    #[serde(default)]
    sub: String,
    #[serde(default)]
    scope: Option<ScopeClaim>,
    #[serde(default)]
    scp: Option<ScopeClaim>,
}

let claims: ApiClaims = verifier.verify_bearer_claims(token).await?;
if claims.sub.is_empty() {
    // the caller's rule to enforce, not this crate's
}
let scopes = ScopeSource::ScopeThenScp.scopes(claims.scope, claims.scp); // BTreeSet<String>
```

`Verifier::verify_bearer_claims::<C>` fetches the key set by `kid` exactly as
`verify_bearer` does, and `Verifier::claims_with_jwks::<C>(token, &jwks, kid,
issuer, audience)` is its network-free twin. Both run the one copy of the key
selection and validation logic (`verify_with_jwks` is built on
`claims_with_jwks`): an RS256-fit key under the `kid`, the signature, `exp`,
`iss` and `aud`, all three required. **Nothing about `email` or `sub` is
checked** — the caller owns those, including rejecting an empty `sub` if it
keys rows on it. A claim set that does not deserialize into `C` is
`AuthError::InvalidToken("claims are malformed")`, never serde's message
(which can quote the value). `stridelabs-mcp`'s verifier is built on this.

### slauth's RFC 9068 tokens: `at+jwt`, scopes, app name (v0.13.0)

slauth's plan-032 token release types people's access tokens `at+jwt`
(RFC 9068), writes `scope` (one space-separated string) beside `scp` (the
array), and releases `email` and `name` only by scope. Three opt-in pieces
follow it; none changes anything for a consumer that does not use it.

- **Require `typ: at+jwt`.** `ClaimChecks::with_access_token_type(true)`
  refuses a token whose header `typ` is not `at+jwt` or `application/at+jwt`
  (ignoring ASCII case), or is missing or `null`:
  `AuthError::InvalidToken("token type is not accepted")`, after every other
  check. A `typ` of another JSON type, or one named twice, is a header
  jsonwebtoken cannot read, refused as before whether or not this is on
  (`AuthError::MalformedToken` from a verifier). It is what refuses a user's ID token presented as a bearer token.
  `Verifier::with_access_token_type(true)` sets it on a built verifier (the
  way for `Verifier::new`), and `stridelabs-mcp`'s
  `McpVerifier::with_access_token_type` likewise. **Off by default; turn it on
  only once slauth's token release is the only slauth running in every
  environment you trust, plus one access-token lifetime and the leeway**
  (16 minutes today): a token minted earlier is typed `JWT`. Type your own
  test tokens first (`TestKey::mint_with_typ(Some("at+jwt"), …)`).
- **Scopes.** `ScopeSource::scopes(scope, scp)` reads the two claims, declared
  as `Option<ScopeClaim>` in your claims type (above).
  `ScopeSource::ScopeThenScp` reads `scope` when present, else `scp`: right
  for slauth's tokens on both sides of its release. `ScopeSource::Union`
  (the default, and `McpVerifier`'s) grants both. A claim of any other shape
  fails the claims type ("claims are malformed"); `null` is absent. A
  `serde_json::Value` caller reads one with
  `Option::<ScopeClaim>::deserialize(&claims["scope"])`. Neither `Claims` nor
  `VerifiedIdentity` carries scopes.
- **Name the app.** `AppName::new("slaudio")?` (1–64 bytes of ASCII letters,
  digits, `.`, `_`, `-`), given to `JwksCache::with_app_name(&app)` and
  `PatValidator::with_app_name(&app)`, sends
  `User-Agent: stridelabs-auth/<version> (slaudio)` on each key fetch and PAT
  validation, replacing the client's own for that request; slauth's log reads
  it to see which app still uses an old shape. Without one, the requests are
  built as before. A `Verifier::new` verifier builds its own cache, so take
  `Verifier::with_cache` (or, for MCP, `McpVerifier::with_cache`) to name the
  app in its fetches.

```rust
use stridelabs_auth::{AppName, Audience, ClaimChecks, JwksCache, PatValidator, Verifier};

let app = AppName::new("cadence-server")?;
let checks = ClaimChecks::new(&config.issuer, Audience::Required(config.audience.clone()))
    .with_nbf_validation(false)          // `Verifier::new`'s rules...
    .with_access_token_type(true);       // ...plus `at+jwt`, once it is safe
let verifier = Verifier::with_cache(
    checks,
    JwksCache::new(&config.jwks_url, http.clone()).with_app_name(&app),
);
let pats = PatValidator::from_config(&config, no_redirects).map(|pats| pats.with_app_name(&app));
```

### Tokens from another issuer: `Verifier::for_issuer`

`Verifier::new`'s claim rules are slauth's: `iss` exact, `aud` required, a
60 s leeway on `exp`, `nbf` not checked. An issuer with other rules — WorkOS,
whose access tokens carry no `aud` — gets a verifier built from a
`ClaimChecks`:

```rust
use std::time::Duration;
use stridelabs_auth::{Audience, ClaimChecks, Verifier};

// WorkOS: no `aud` in its access tokens; `iss` names the client.
let checks = ClaimChecks::new(
    format!("https://api.workos.com/user_management/{client_id}"),
    Audience::NotValidated,
)
.with_leeway(Duration::ZERO);          // `nbf` is checked by default

let verifier = Verifier::for_issuer(
    checks,
    format!("https://api.workos.com/sso/jwks/{client_id}"),
    Some(Duration::from_secs(3600)),   // JWKS TTL; `None` is `JWKS_TTL`
    http_client.clone(),
);

#[derive(serde::Deserialize)]
struct WorkosClaims {
    #[serde(default)]
    sub: String,
}

let claims: WorkosClaims = verifier.verify_bearer_claims(token).await?;
if claims.sub.is_empty() {
    // the caller's rule to enforce, not this crate's
}
```

`ClaimChecks::new(issuer, audience)` holds the signature algorithms accepted
and the claim rules, applied after the signature:

| Rule | Default | Change with |
|---|---|---|
| signed with | RS256 alone | `.with_algorithms([…])` or `.with_slauth_algorithms()` (below, "ML-DSA-44") |
| `iss` equals the issuer, exactly (a trailing slash is a mismatch) | always; `iss` required | — |
| `exp` | always; required | — |
| `aud` | `Audience::Required(aud)`: required, and equal to `aud` or an array containing it. `Audience::IfPresent(aud)`: absent passes; present, it must equal `aud` or be an array of strings containing it, and any other `aud` (a number, `null`, an array holding a non-string) is refused. `Audience::NotValidated`: not checked, whatever the token carries | the `Audience` you pass |
| Leeway on `exp` and `nbf` | 60 s (`DEFAULT_LEEWAY`) | `.with_leeway(Duration)` — whole seconds (a fraction is dropped), at most a day |
| `nbf`, when present | checked; never required | `.with_nbf_validation(false)` |
| `exp`, `nbf` and `iat`, when present, are whole seconds (a non-negative JSON integer) | not required | `.with_integer_time_claims(true)` |
| `iss` is a JSON string (not an array holding the issuer) | not required | `.with_string_issuer(true)` |

Times are whole Unix seconds: with no leeway a token is accepted through the
second its `exp` names and refused from the next, and refused while its
`nbf` is later than now. A present `nbf` that is not a number is "token is
malformed" while `nbf` is checked. As everywhere in jsonwebtoken, an `iss`
*array* that contains the issuer passes too, unless `.with_string_issuer(true)`
is on (below); RFC 7519 makes `iss` one string, and only the issuer's own key
can sign one.

**Integer time claims (opt-in).** jsonwebtoken reads `exp` and `nbf` as any
finite non-negative number, rounding a fraction to the nearest second, and
never reads `iat`. `.with_integer_time_claims(true)` also requires each of
`exp`, `nbf` and `iat` that is present to be a non-negative JSON integer, so a
fraction, a whole float (`3600.0`), an exponent form (`1.8e9`), a negative
number, a boolean, any string (a numeric one included) and `null` are refused
as `AuthError::InvalidToken` ("a time claim is not a whole number of
seconds"). An absent `nbf` or `iat` passes, and `exp` stays required. A time
claim jsonwebtoken refuses on its own keeps jsonwebtoken's reason (a malformed
`exp` is "a required claim is missing", a malformed `nbf` "token is malformed"
while `nbf` is checked). A payload naming `exp`, `nbf` or `iat` twice is
refused as "claims are malformed". Each claim's type is read from the
payload's JSON text, never through a `serde_json::Value`: a struct of
`Option`s reads `null` as absent, and with serde_json's `raw_value` feature
on anywhere in the graph (axum turns it on) a `Value` reads the object
`{"$serde_json::private::RawValue":"0"}` as the number `0`. The option is off on
`Verifier::new`, `claims_with_jwks` and `verify_with_jwks`, which build
slauth's checks themselves; it applies wherever your `ClaimChecks` do
(`for_issuer`, `with_cache`, `claims_with_jwks_checked`).

The rule is also a function, `time_claims_are_whole_seconds(payload_json:
&[u8]) -> bool`, over a token's payload JSON text (its second segment,
base64url-decoded), for a verifier that reads the claims itself and wants the
same rule. It takes the bytes, not a parsed `Value` or map, for the reason
above; a payload that is not a JSON object fails it.

**A string issuer (opt-in).** jsonwebtoken takes an `iss` that is an array
holding the issuer (`["https://auth.example.com"]`, alone or beside other
strings), where RFC 7519 §4.1.1 makes `iss` a single StringOrURI.
`.with_string_issuer(true)` refuses a token whose `iss` is not a JSON string,
as `AuthError::InvalidToken` ("the issuer claim is not a string"). `iss` stays
required and compared exactly, so the option adds only the type: an `iss`
jsonwebtoken refuses on its own keeps jsonwebtoken's reason (a number, a
boolean, `null` or an object is "a required claim is missing", an array
without the issuer "issuer is not accepted"), and a payload naming `iss` twice
is "claims are malformed". The type is read from the payload's JSON text, in
the same single read the integer-time option uses, and each option reads only
its own claims: alone, this one never reads (or refuses a token over) a time
claim, even one serde_json cannot read (`1e400`), and
`time_claims_are_whole_seconds` still ignores `iss`. With both on, the time
claims are checked first, so a token both refuse carries the time claims'
reason: adding this option never changes the reason for a token the other
already refuses. Like the integer-time option, it is off on `Verifier::new`,
`claims_with_jwks` and `verify_with_jwks`, and applies wherever your
`ClaimChecks` do. The rule is also a function, `issuer_is_a_string(payload_json:
&[u8]) -> bool`, over the same payload text; an absent `iss` passes it
(requiring one is the verifier's check).

**`Audience::NotValidated` skips the `aud` check, and is safe only when the
issuer binds the audience some other way**: when the exact `iss` you require
can only be stamped on tokens minted for your service. WorkOS's is
`https://api.workos.com/user_management/{client_id}`, so the issuer match
pins the client. Against an issuer that serves several services under one
`iss` (slauth, any shared OIDC provider) it accepts a token minted for any of
them. There is no `Default` for `Audience` and no conversion into
`NotValidated`: a consumer has to write it out, where a reviewer will see it.

**`Audience::IfPresent` accepts a token without `aud`**, so it is safe only
when the issuer names the audience in every token it mints for another
service: a token with no `aud` from the exact issuer you require passes,
whoever it was minted for. slauth stamps the audiences a client asked for (or
its default), and an empty array (which `IfPresent` refuses) when there are
none.
jsonwebtoken lets an `aud` it cannot parse through when `aud` is not
required, so this crate checks `IfPresent` itself, after the signature.

Everything else is `Verifier::new`'s, from the same code: RS256 only, unless
the checks say otherwise (`none` and HS256 are refused before the signature
whatever they say), a `kid` required
(`AuthError::MissingKid`), the key-fitness rules below, and the error
classification. `for_issuer` builds its own `JwksCache` from the URL, as `new`
does — no cache for one issuer can be paired with rules for another — with
the TTL you give it (`None` is `JWKS_TTL`, an hour) and every other bound at
its default, so it inherits the whole cache contract below: a key set is
never served past its TTL, a lookup once it has expired and cannot be
refetched is `AuthError::Jwks` (a 5xx), and so on.

On a `for_issuer` verifier:

- `verify_bearer_claims::<C>` applies its `ClaimChecks`, and
  `claim_checks()` returns them. `Verifier::claims_with_jwks_checked::<C>(token,
  &jwks, kid, &checks)` is the network-free twin, and `claims_with_jwks` is
  that function with slauth's rules (`claim_checks()` on a `Verifier::new`
  verifier).
- `verify_bearer` applies its `ClaimChecks`, then `VerifiedIdentity`'s rules
  (a non-empty `email` and `sub`). That is meaningful only for an issuer
  whose access tokens carry an email: a WorkOS access token has none by
  default, so every one would be `AuthError::MissingEmail`. Use
  `verify_bearer_claims` with your own claims type, and check `sub` yourself.
- `config()` is **informational only**: a `SlauthConfig` synthesized from
  its arguments, with the issuer, the JWKS URL, no `pat_validate_url`, and
  `audience` the `Required` value or, under `NotValidated`, a sentinel no
  issuer mints (`"\0audience not validated"`, starting with a NUL
  character; never empty). It does not hold this verifier's rules
  (`claim_checks()` does). **Never rebuild the verifier with
  `Verifier::new(config)`**: that applies slauth's rules (`aud` required, a
  60 s leeway, `nbf` unchecked), not this verifier's leeway or `nbf`
  setting, so under `Required` it can accept tokens this verifier refuses.
  Under `NotValidated` the sentinel makes that mistake refuse every real
  token instead. Clone the verifier.
- `Debug` prints the JWKS URL redacted, as `Verifier::new`'s does. The
  issuer and the audience print as configured (the issuer exactly, so a
  trailing-slash mismatch is visible), except that an issuer that is a URL
  carrying userinfo, a query or a fragment prints as
  `scheme://host[:port]/path`, as `SlauthConfig`'s does.

`TestClaims::without_audience()` mints a token with no `aud`, and
`TestClaims::not_before_in(secs)` one with an `nbf` (feature
`test-support`, below).

### Your own cache: `Verifier::with_cache` (v0.10.0)

`Verifier::with_cache(checks, cache)` is `for_issuer` over a `JwksCache` you
built: its TTL, its refetch interval (a test suite that wants none, say), its
HTTP client and its opt-in `report_unusable_keys` are yours. **Pairing the
cache with the rules is then your job**: build both from the same issuer
configuration, and hand the cache to one verifier. `config()` is synthesized
as for `for_issuer`, with the cache's JWKS URL. Two opt-in settings go with
it, both off by default:

- `JwksCache::report_unusable_keys(true)`: a kid the issuer publishes with no
  key that can verify RS256 (nor ML-DSA-44, for checks that accept it) is
  `AuthError::UnusableKey(reason)`, a 5xx at the consumer, rather than a 401 (below, "Unusable keys").
- `Verifier::screen(ScreenPolicy::Strict)`: a malformed, oversized,
  `crit`-bearing token, one signed with an algorithm the verifier does not
  accept, or one with an empty or oversized `kid`, is refused before the key
  lookup (below, "Before the key lookup").

```rust
use std::time::Duration;
use stridelabs_auth::{Audience, ClaimChecks, JwksCache, ScreenPolicy, Verifier};

let cache = JwksCache::new(jwks_url, http_client.clone())
    .with_ttl(Duration::from_secs(3600))
    .report_unusable_keys(true);
let checks = ClaimChecks::new(issuer, Audience::IfPresent("my-service".into()))
    .with_leeway(Duration::ZERO);
let verifier = Verifier::with_cache(checks, cache).screen(ScreenPolicy::Strict);

let claims: serde_json::Value = verifier.verify_bearer_claims(token).await?;
// …then the service's own rules on `sub`, `email` and the rest.
```

`report_unusable_keys` is on the cache, so `Verifier::new` and
`for_issuer`, which build theirs, never report; `screen` works on any
verifier.

### ML-DSA-44: post-quantum signatures, opt-in

A verifier accepts RS256 alone until its `ClaimChecks` say otherwise, and one
that says nothing answers every token exactly as before, errors included.
`SigningAlgorithm::MlDsa44` is ML-DSA-44 (FIPS 204), in a token and a key set
as RFC 9964 writes them: a header `alg` of `ML-DSA-44`, and an `AKP` key.

```rust
use stridelabs_auth::{Audience, ClaimChecks, JwksCache, SigningAlgorithm, Verifier};

// Accept both, RS256 and ML-DSA-44:
let checks = ClaimChecks::new(issuer, Audience::Required("my-service".into()))
    .with_slauth_algorithms();
let verifier = Verifier::with_cache(checks, JwksCache::new(jwks_url, http_client.clone()));

// In a later release, ML-DSA-44 alone. Build the verifier from these checks:
// one that is already built keeps the algorithms it was given.
let checks = ClaimChecks::new(issuer, Audience::Required("my-service".into()))
    .with_algorithms([SigningAlgorithm::MlDsa44]);
let verifier = Verifier::with_cache(checks, JwksCache::new(jwks_url, http_client.clone()));
```

A `Verifier::new` verifier opts in as
`Verifier::with_cache(old.claim_checks().clone().with_slauth_algorithms(), cache)`,
its rules otherwise its own, and an `McpVerifier` through
`McpVerifier::with_cache`.

**Accepting ML-DSA-44 protects nothing by itself.** The point of it is an
attacker who can forge an RS256 signature, and while a service accepts RS256
it accepts that forgery. A service is protected once it drops RS256, which it
can do when every token it is sent, in every environment, is an ML-DSA-44 one
and the last RS256 one has expired. An empty list refuses every token.

**The published key decides the algorithm, never the token.** An `AKP` key is
for ML-DSA-44 when its `alg` says exactly that (RFC 9964 requires an `alg`),
its `pub` is 1,312 octets of unpadded base64url, `use` and `key_ops`, where
present, are `sig` and include `verify`, it holds no `priv`, and it names no
member twice. A token is verified only when its header names an accepted
algorithm **and** a key under its `kid` is for that same one:

| A token whose | Refusal |
|---|---|
| `alg` is not accepted | `InvalidToken("algorithm is not accepted")`, or `MalformedToken` for one jsonwebtoken does not know, before the key lookup |
| `kid` has a usable key, but of the other algorithm | `InvalidToken("algorithm is not accepted")`, with no refetch |
| `kid` has no usable key of either kind | `UnknownKid` (`Jwks` for an RS256 token whose RSA key cannot be built); with `report_unusable_keys`, `UnusableKey` |
| `kid` is in no set, or was retired | as for RS256 (the cache, below) |

So over an accepting verifier a token cannot use the mismatch to cause a fetch
or to be answered as an outage. (A verifier left at RS256 alone keeps its old
answers here too: an RS256 token naming an ML-DSA-44 key's `kid` is one naming
a key that is not RSA.)

jsonwebtoken has no ML-DSA, so this crate reads an ML-DSA-44 token's header
itself, strictly (no member named twice, no `crit` under either screen), and
checks the signature with aws-lc-rs over the token's exact bytes. The claims
then go through the same jsonwebtoken validation as an RS256 token's, so every
rule of a `ClaimChecks` means the same for both; a test compares the two over
the same payloads.

`JwksCache::verify_claims::<C>(token, screen, &checks)` is the call underneath,
for a service that keeps a cache and its checks itself. The cache holds no
policy, so checks that accept different algorithms can share one (a `Verifier`
or an `McpVerifier` owns its own), each answered by its own list. The functions that take a `&JwkSet` verify RS256
only, since that type cannot say a key is an ML-DSA-44 one, and
`jwks_for_kid` answers as it always has.

A token is larger: its signature is 3,227 characters where an RS256 one is
342, so about 4 KiB in all. Check any limit on header size in front of a
service (a proxy's, say) before the issuer turns it on.

## Security notes

### What is checked

In order, after the screen ("Before the key lookup", below): the issuer's
key set has a key under the token's `kid` that is
**fit for RS256 signatures**; the key is usable; the **RS256** signature (or
ML-DSA-44's, where the checks accept it, above);
`exp`; `iss` equals the configured issuer; `aud` contains the configured
audience; a **non-empty `email`** claim; a **non-empty `sub`**. (That is
`verify_bearer` on a `Verifier::new` verifier. A `Verifier::for_issuer`
verifier's claim rules are its `ClaimChecks`, above; the key and signature
checks are the same.)

"Fit" means an RSA key whose `alg`, `use` and `key_ops`, where present, say
RS256, `sig` and `verify`. jsonwebtoken builds a verifier from a JWK without
reading any of them, so without this an RSA key the issuer published for
encryption (`use: enc`, `alg: RSA-OAEP`) would verify a token that names its
kid. A kid with only unfit keys is `UnknownKid` (401), not `Jwks` (503): there
is no verification key by that name, and the kid is the caller's to choose, so
a 503 would hand anyone a way to raise the error rate whenever the issuer
publishes encryption keys next to its signing keys. Keys sharing a kid are all
considered, so a listed-first encryption key cannot hide the signing key. A
cache built with `report_unusable_keys(true)` answers that case itself
instead, as `UnusableKey`, at most one refetch per refetch floor (below):
for a service whose issuer publishes no encryption keys under its signing
kids, a broken signing key is better a retryable 5xx than a sign-out.

Pinning the algorithm to RS256 is what rules out the two classic forgeries
(`alg: none`, and HS256 signed with the issuer's public key as an HMAC
secret). Both are covered by tests. `jsonwebtoken` cannot mint an `alg: none`
token, so its test assembles the header by hand: `Algorithm` has no such
variant, so the header fails to parse (`AuthError::MalformedToken`) before any
check runs.

### Before the key lookup: `ScreenPolicy`

Before it asks the cache for the token's key (which may fetch), a verifier
screens the token. `ScreenPolicy::Basic`, the default and what every verifier
has always done: the header must parse, else `MalformedToken`, and carry a
`kid`, else `MissingKid`. `Verifier::screen(ScreenPolicy::Strict)` adds,
still before the lookup:

| Check | Refusal |
|---|---|
| at most `screen::MAX_TOKEN_BYTES` (16 KiB) | `MalformedToken` |
| exactly three dot-separated segments, none empty, each unpadded base64url | `MalformedToken` |
| a header jsonwebtoken parses, or an ML-DSA-44 token's where that is accepted | `MalformedToken` |
| no `crit` header parameter, whatever its value (`[]` and `null` included) | `InvalidToken("critical header parameters are not supported")` |
| a payload that is UTF-8 throughout and a JSON object | `MalformedToken` |
| `alg` RS256, or another the verifier accepts | `InvalidToken("algorithm is not accepted")` |
| a `kid`, not empty | `MissingKid` |
| a `kid` of at most `screen::MAX_KID_BYTES` (256 bytes) | `InvalidToken("key id is too long")` |

So a token that cannot verify costs no lookup, and can neither make the cache
fetch nor be answered with an outage's error (`Jwks`, `UnseenKid`,
`UnusableKey`) while the issuer is down: every refusal is the token's, a 401
in the house mappings. `crit` is refused in any form because RFC 7515
§4.1.11 has a recipient refuse a `crit` naming an extension it does not
support, and this crate supports none. The checks are tapper-rs's pre-lookup
screen, moved here (plan 016 C-1), with its test cases.

`screen::check(token, policy)` (`check_with(token, policy, algorithms)` for a
verifier that accepts more than RS256) runs the same screen with no verifier, key or
I/O, from the same code: `Ok(())` exactly when a verifier with that policy
would go on to its key lookup, else that verifier's refusal. For a service
that answers some tokens before it has a verifier (an issuer not configured
yet) and still wants a malformed token to be a 401, not the 503 an outage
gets.

`sub` is treated as an **opaque** OIDC subject. In a slauth deployment it
happens to be the Kratos identity UUID and services key their user rows on it,
but nothing here parses or validates its shape.

Two deliberate hardenings over the original implementation this crate
replaced:

- **An empty `sub` is rejected** (`AuthError::MissingSubject`). The original
  accepted `""`, which would key every emptily-subjected token onto one user.
  A token with no `sub` claim at all fails the same way.
- **JWKS refetches are rate-limited** — see below.

### The JWKS cache: never past the TTL, refreshed ahead of it

`JwksCache::jwks_for_kid(kid)` returns a key set that *contains* `kid` (with
`report_unusable_keys`, a key under it that can verify), or an error, and
**never a set past its TTL**. A set's age counts from its last
*successful* fetch; every bound below is per cache instance, on its own
monotonic clock.

- **Fresh hit.** A set younger than `JWKS_TTL` (**1 hour**) that contains the
  kid is served from memory.
- **Refresh ahead.** In the last tenth of the TTL (at least 60 s, at most
  10 min: the last 6 minutes at the defaults), a lookup the set answers is
  still served at once and also starts a background refresh nobody waits on.
  A failed refresh is retried 1 s after it *completed*, doubling to 8 s
  (never more than the refetch floor), while the set keeps answering until
  its TTL, so an
  issuer blip near the hour costs nothing. It needs traffic in that window,
  and it is off for a TTL under three refetch floors (below); without it,
  the first lookup at or after the TTL fetches.
- **No stale fallback.** From the TTL on, a lookup waits for the fetch in
  flight or starts one, and is refused with `AuthError::Jwks` (a 503, from
  the `http` feature and from stridelabs-mcp alike) if that fails.
  A key the issuer retired (say,
  because it leaked) stops verifying no later than one TTL after the last
  successful fetch that still published it, whatever the issuer is doing.
  Through v0.8.0 that bound was `JWKS_TTL + MIN_REFETCH_INTERVAL`.
- **Prompt recovery.** After a failure, the next fetch of a needed set is
  allowed on the same spacing, 1 s after that failure completed, doubling to
  8 s; lookups in between are refused at once. Once the issuer is back,
  recovery takes at most what is left of an attempt still failing at that
  moment (up to `FETCH_TIMEOUT`, 10 s), then the backoff (up to 8 s), then
  one successful fetch (up to `FETCH_TIMEOUT`): about 28 s at the defaults,
  and only once a lookup arrives to start that fetch.
- **Unknown kids are rate-limited.** Refetching on an unknown kid, not just
  on age, is what makes a key rotation take effect in seconds rather than an
  hour. Against a set inside its TTL it happens **at most once per refetch
  floor** (30 s at the defaults), counted from the start of the last attempt
  of any kind. Without that floor, anyone can mint a syntactically valid
  token carrying a random `kid` and turn every request into an outbound
  HTTPS call — a request amplifier pointed at the one service every other
  service depends on. Inside the floor the answer comes from memory, and
  tells two cases apart by the kids of the sets this cache fetched (it
  remembers the last few sets' kids, at most 64; only a fetched set adds to
  that memory, so forged kids cannot grow it):
  - a kid **seen** in an earlier set and since removed is a retired key:
    `AuthError::UnknownKid` (401), so a client refreshes its token at once;
  - a kid **never seen** may be a rotation newer than the last fetch, or a
    forged kid: `AuthError::UnseenKid`, "refetch suppressed" (a 503, as for
    `Jwks`).
    The token is refused either way, and the next lookup past the floor
    refetches; a kid still absent after that refetch is `UnknownKid`.

  Only a set inside its TTL gives either verdict: without one the error is
  `Jwks`, not a 401 blaming the caller's token for an outage.
- **Unusable keys, when asked** (`JwksCache::report_unusable_keys(true)`,
  off by default). A set holds a kid only if some key under it can verify
  an RS256 signature: an RSA key whose `alg`, `use` and `key_ops`, where
  present, allow it, and whose `n` and `e` are what aws-lc-rs, the RS256
  verifier, accepts: unpadded base64url, minimal big-endian octets (no
  leading zero octet), an odd `e` of 2 to 33 bits (so 3 or more), an odd
  modulus of 2048 to 8192 bits. Any other key would reach verification and
  fail it, a 401
  blaming the token. Every fetched set is checked, and the setting is read
  at each lookup, so it holds from the moment it is set. A kid the set holds with no
  such key takes the unknown kid's floor: one refetch per floor, so a usable
  key the issuer rotates in under it is picked up, and otherwise
  `AuthError::UnusableKey(UnusableReason)` (the first key's reason: not RSA,
  `n`/`e` missing or malformed, the modulus size, or ruled out by `alg`,
  `use` or `key_ops`), from memory inside the floor. The issuer published
  that kid, so this is the issuer's defect and no verdict on the token: map
  it where `Jwks` goes (the house mappings do), or a broken key entry signs
  out every holder of a valid token until the set's next refresh. It
  carries no kid, like every `AuthError`. Off, the set is served and the
  verifier's key selection decides, as through v0.9.0: a kid with no fit key
  is `UnknownKid`, and a fit key that cannot be built is `Jwks`.
- **An empty set is a failed fetch.** A response that parses as a JWKS with
  zero entries in `keys` (`{"keys": []}`) can verify nothing, so it is an
  issuer fault, not a rotation: `AuthError::Jwks` ("response has no keys"),
  handled as an unparseable body is. The previous set, if any, keeps serving
  until its TTL, the failure counts toward the backoff, every lookup waiting
  on that fetch gets the error, and no kid is remembered as seen from it, so
  a consumer sees its key-set error rather than `UnknownKid` (a sign-out) or
  `UnseenKid`. Only zero entries counts: a set whose keys are all unusable is
  still a set (`report_unusable_keys` above, or the verifier's key
  selection). Through v0.10.0 an empty set was cached like any other.
- **The body is capped.** A fetch reads at most `jwks::MAX_JWKS_BYTES`
  (1 MiB; an issuer's set is a few keys of under 2 KiB each), chunk by
  chunk and inside `FETCH_TIMEOUT`. A larger body, a valid key set
  included, is a failed fetch (`AuthError::Jwks`), handled as any other is,
  and never buffered whole: the read stops at the chunk that would pass the
  cap. When your client decodes (a reqwest decoder feature in your graph),
  the cap counts decoded bytes, not bytes on the wire.

The **refetch floor** `F` is `min(MIN_REFETCH_INTERVAL, max(ttl, 1 s))`. A
TTL below the interval lowers it, so a TTL of 1 s or more is refetched at
expiry rather than refused for an interval longer than the set lives; but
never under 1 s unless the interval itself is, so a zero TTL is still
rate-limited. A TTL under 1 s is refused from its expiry until `F` after the
last completed attempt ("key set expired inside the minimum refetch
spacing"). A zero TTL caches nothing: each fetch serves only the lookups that
waited on it, and fetches start at most once per `F`: once a second while the
interval is at least 1 s, and once per interval when it is shorter (a zero
interval: no limit).

The cost of the floor is bounded and worth naming: **a key rotation landing
within 30 seconds of the last attempt is invisible for the rest of that
floor**, so tokens signed by the brand-new key are refused (`UnseenKid`) for
up to 30 seconds. A failed attempt counts, so a rotation that coincides with an issuer
blip waits out both. Issuers roll keys on the order of days.

**Load on the issuer**, per cache, with a failing issuer and steady traffic:
at most one unknown-kid fetch per floor against a valid set (2 a minute);
and, in the refresh window and after expiry alike, attempts 1, 2, 4, 8, 8 …
s apart (about 8 a minute). Nobody can make the age-driven ones happen
early. Replicas of one service expire, and so retry, in lockstep.

**Concurrency.** A fetch is single-flight and runs on a tokio task of its
own: cancelling the request that started it never cancels it, no lock is
held across it, and a fresh hit never waits behind one. A herd of misses —
what a restart or a rotation actually produces — makes one request. Every
lookup that joins a fetch has a bound of its own, a timer on its own runtime:
`FETCH_TIMEOUT` plus 1 s on a *first* attempt (the fetch's own 10 s timeout
normally ends it first), 2 s on a *retry*, so a black-holed issuer cannot
hold every request for a whole fetch timeout over and over. At its bound a
lookup gets `Jwks` while the fetch carries on. A joiner checks the set's age again when it resumes, and refuses
a set that crossed its TTL meanwhile.

**The tokio runtime.** Lookups require a Tokio runtime with IO and the time
driver enabled, as reqwest does: a lookup that starts a fetch (a
refresh-ahead included) or joins one panics outside a runtime, as v0.8.0's
did, and on a runtime built without `enable_time` a lookup that has to wait
on a fetch panics in tokio's timer; a fresh hit needs no runtime. The fetch
is spawned on the runtime of the lookup that starts it, which **must keep
being driven until the fetch ends**. A fetch on a
current-thread runtime whose `block_on` has returned is frozen with it:
lookups on other runtimes that need it give up at their own bound (their
own runtime's timer, never the frozen one's), but the slot stays taken until
that runtime finishes the fetch or is dropped. A runtime shut down mid-fetch
drops the task, which counts as a failed attempt; its waiters get `Jwks`.

`JwksCache::with_ttl` and `JwksCache::with_min_refetch_interval` replace the
two durations, for tests that need to watch a set expire or a floor close
without sleeping. The defaults are the contract: a zero interval turns all
rate limiting off, and `Verifier::new` always builds its cache with the
defaults. `Verifier::for_issuer` takes an optional TTL (`with_ttl`'s
semantics) and leaves the refetch interval at its default.
`Verifier::with_cache` takes the cache as you built it.

The cache is an **instance** holding an **injected, shared** `reqwest::Client`.
The original was a process-global `OnceLock` that built and discarded a fresh
client (TLS setup included) on every fetch.

### Errors never echo the token

No `AuthError` variant carries the token, a claim value, or even the `kid` —
all attacker-supplied on exactly the requests that produce an error, and these
strings end up in logs.

`AuthError::InvalidToken` is the only variant whose payload derives from the
token at all, and it is a *classification*: the `jsonwebtoken` error kind is
mapped to one of a fixed set of phrases, never rendered with `Display`. That
is a departure from the original implementation this crate replaced, whose
`format!("token rejected: {e}")` could quote the claim value that failed to
parse.

Nor do they echo the JWKS URL, and neither does any type's `Debug`.
`AuthError::Jwks` renders a failed fetch's `reqwest::Error` with
`without_url()`: a `reqwest::Error` otherwise ends `for url (…)` with the
query string, and a JWKS URL is configuration that can carry a credential.
`SlauthConfig`, `JwksCache` and `Verifier` print it in `Debug` as
`scheme://host[:port]/path` (userinfo, query and fragment dropped; so is
`pat_validate_url`'s), so `tracing::info!(?config)` is safe. The issuer
(`SlauthConfig`'s and `ClaimChecks`') prints exactly as configured unless it
is a URL carrying one of those parts, when it is redacted the same way. A
canary test pins both: a URL with a token in the query and userinfo in the
authority, checked in the error's `Display`/`Debug`, in the line the `http`
feature logs for the 503, and in each type's `Debug`.

With the `http` feature:

| `AuthError` | `AppError` | Status |
|---|---|---|
| `Jwks(_)` | `ServiceUnavailable(anyhow)` | 503 |
| `UnseenKid` | `ServiceUnavailable(anyhow)` | 503 |
| `UnusableKey(_)` | `ServiceUnavailable(anyhow)` | 503 |
| everything else | `Unauthorized("invalid or missing credentials")` | 401 |

The first three are `AuthError::is_unavailable()`: keys that could not be had
or used say nothing about the caller's token, so the answer is a 503 whose
detail is logged and not returned, and the client keeps its token and retries.
It is the status an MCP endpoint on stridelabs-mcp answers them with, which
asks the same function. Neither answer carries a `Retry-After`. Anyone can
mint a token with a random kid, so forged kids inside the refetch floor are one
logged 503 each: their detail, `slauth JWKS: … refetch suppressed`, is distinct from a
fetch failure's, so 5xx alerting can exclude it, and a consumer that cares
about the volume rate-limits unauthenticated traffic. `AuthError` is
`#[non_exhaustive]`: a consumer mapping it itself asks `is_unavailable()`
rather than listing variants (`UnusableKey` only arises from a cache built with
`report_unusable_keys(true)`). Every other
failure collapses to one generic 401 message: that payload reaches the client
verbatim, and telling a caller which
check failed ("audience is not accepted" vs "signature is invalid") is a free
oracle for anyone assembling a token. The specific `AuthError` is still in the
caller's hand before the conversion — log it there.

## `bearer_token` (feature `axum`)

```rust
use stridelabs_auth::{bearer_token, AuthError};

let token: &str = bearer_token(&parts)?;
let identity = state.verifier.verify_bearer(token).await?;
```

The scheme is matched case-insensitively (RFC 7235) while the credential is
returned verbatim apart from surrounding whitespace — its case is never
touched, because a JWT's base64url is case-sensitive. The result borrows from
`parts`, so extraction allocates nothing. Every way of not having a token (no
header, non-UTF-8 header, another scheme, no scheme at all, empty credential)
is the same `AuthError::MissingToken`.

## slauth PATs: `PatValidator`

A validator asks slauth one of two questions, by how it is built:

- `PatValidator::new` / `from_config`: *whose PAT is this?*, at
  `/api/v1/pat/validate`. **Any valid PAT passes, whether or not its holder
  may use this app.** slauth has deprecated that route.
- `PatValidator::introspecting` (feature `introspection`): *may this PAT's
  holder use me?*, at `/oauth2/introspect`, with the app proving which app it
  is. See [PATs by introspection](#pats-by-introspection-feature-introspection).

The rest of this section is the first.

```rust
use stridelabs_auth::{PatValidationError, PatValidator, SLAUTH_PAT_PREFIX};

// Once, at startup. `None` when the config names no `pat_validate_url`:
// the service then takes no slauth PATs.
// The client MUST follow no redirects (below).
let no_redirects = reqwest::Client::builder()
    .redirect(reqwest::redirect::Policy::none())
    .build()?;
let pats: Option<PatValidator> = PatValidator::from_config(&config, no_redirects);

// Per request, when the service takes PATs:
if let Some(pats) = &pats {
    if bearer.starts_with(SLAUTH_PAT_PREFIX) {
        match pats.validate(bearer).await {
            Ok(identity_id) => { /* a uuid::Uuid: the slauth identity */ }
            Err(PatValidationError::Rejected { reason }) => { /* 401 */ }
            Err(PatValidationError::Unavailable { reason }) => { /* 503 */ }
        }
    }
}
```

slauth issues `slp_live_…` PATs and resolves them at
`POST /api/v1/pat/validate` (`Authorization: Bearer <pat>`,
`Content-Length: 0`, an empty body: the length is stated, as httpx states
it, because over HTTP/1.1 a front end such as Google's answers a `POST`
without one with a 411). The
validator is that call and nothing more — the Rust twin of
stridelabs-python's `PATValidator`, with its outcomes and its messages:

| What happened | Result |
|---|---|
| not `slp_live_` + exactly 43 characters (`is_slauth_pat`) | `Rejected("Invalid PAT format")`, without calling slauth |
| the answer came from anywhere but the validate URL (a following client was redirected elsewhere) | `Unavailable("Authentication service error")` |
| no complete answer within 5 s (`PAT_VALIDATION_TIMEOUT`) | `Unavailable("Authentication service timeout")` |
| any other transport failure | `Unavailable("Authentication service unavailable")` |
| a body over 16 KiB (`slauth_pat::MAX_ANSWER_BYTES`) | `Unavailable("Authentication service error")` |
| HTTP 401 | `Rejected("Invalid or expired PAT")` |
| any other status but 200, a 3xx included | `Unavailable("Authentication service error")` |
| a body that is not a JSON object, or names a member twice | `Unavailable("Authentication service error")` |
| `valid` anything but `true` | `Rejected(<reason>)` for one of slauth's codes (`invalid_format`, `not_found`, `revoked`, `expired`), else `Rejected("Invalid token")` |
| `identity_id` not a UUID | `Unavailable("Authentication service error")` |
| otherwise | `Ok(identity_id)` |

**The client MUST NOT follow redirects: build it with
`reqwest::redirect::Policy::none()`.** The validator takes the consumer's
client, so its TLS stack and root store stay the consumer's choice — and so
does its redirect policy, which reqwest defaults to *following*. With
redirects off, every 3xx is the service error Python's httpx (which follows
none) made of it, and no redirect's answer is ever read as slauth's verdict.

With a following client, one check remains as defence in depth, and it is
only that: an answer whose final URL is not the validate URL — another
origin, or another path on slauth's — is a service error whatever it says.
It **cannot see** a redirect that ends where it started:
`POST /validate` → `303` → `GET /validate` has the requested URL as its
final one, so whatever answers that `GET` decides — a `valid: true` would be
trusted, and an outage could come back as a 401. A test pins that
limitation. (reqwest drops `Authorization` from a redirect that leaves the
origin, so the PAT itself does not follow one there.)

`is_slauth_pat` is Python's `is_pat_token` rule to the letter: the prefix,
then 43 Unicode scalar values, alphabet unchecked. Route a bearer token on
the prefix alone and let `validate` refuse a wrong shape, so a mangled slauth
PAT is refused as a PAT rather than tried as a JWT.

Where Python's behaviour is undefined (an unhandled exception) or cannot be
expressed, the answer is the nearest defined one: a token no HTTP header can
carry is `Rejected("Invalid PAT format")`, and JSON that is not an object is
a service error. Three hardenings go further than Python: the final-URL
check on redirects (above, and no substitute for a no-redirect client);
a body cap, where Python read any size; and `reason`, which passes through
only as one of slauth's four codes — Python passed any value through, so an
endpoint echoing its request could put the token or the URL into an error.
The 5 s is one deadline for the whole exchange (httpx's applied per phase).
`PatValidator::with_timeout` replaces the 5 s, for tests.

Caching is the consumer's to add (store and TTL are app-specific), and so is
what a PAT may do: slauth's answer carries an identity and no scopes.

Neither the token nor the validate URL ever appears in a
`PatValidationError` — it holds a fixed message or one of slauth's codes —
nor in the `warn` line each `Unavailable` outcome logs (a `reqwest::Error`
is rendered `without_url()`), nor in `PatValidator`'s `Debug`, which prints
the URL as `scheme://host[:port]/path`. The request's `Authorization` value
is marked sensitive.

### PATs by introspection (feature `introspection`)

New in v0.14.0. It needs a slauth that serves `/oauth2/introspect`
(v2026.12.21 or later) and holds this app's public key.

```rust
use stridelabs_auth::{AppName, AssertionSigner, Introspector, PatValidator};

// Once, at startup. The private key is the PKCS#8 PEM that
// `slauth admin client-key new` wrote, from the app's secret store.
let signer = AssertionSigner::from_pkcs8_pem(
    "slaudio-server",                   // the resource server's id at slauth
    "https://auth.stridelabs.ai",       // exactly discovery's `issuer`
    &config.slauth_client_key,
)?;
tracing::info!(kid = signer.thumbprint(), "slauth client key");

// The client MUST follow no redirects, and set no default `Authorization`.
let no_redirects = reqwest::Client::builder()
    .redirect(reqwest::redirect::Policy::none())
    .build()?;
let introspector = Introspector::new(&config.slauth_introspection_url, no_redirects, signer)
    .with_app_name(&AppName::new("slaudio")?);

// One validator per surface, each with the audience that surface goes by.
let rest = PatValidator::introspecting(introspector.clone(), "slaudio");
let mcp = PatValidator::introspecting(introspector, "https://slaudio.example.com/mcp");
```

`validate` returns the identity, as ever. `resolve` returns a `ValidatedPat`:
the identity, `expires_at` (Unix seconds, if the PAT expires) and `scope`.

| slauth answers | Result | The app answers |
|---|---|---|
| 200, `active` is `true`, a UUID `sub`, the signer's issuer as `iss`, the expected audience in `aud` | `Ok` | 200 |
| 200, `active` is `false` | `Rejected("Invalid or expired PAT")`, whatever the cause | 401 |
| 200 with anything else: `active` not a boolean, a wrong `iss` or `aud`, a malformed `sub`, `exp` or `scope` | `Unavailable`, and an `error` line naming the member | its outage status |
| any other status, a redirect, a timeout (5 s for the whole call), a body over 16 KiB, not a JSON object, or one that names a member twice | `Unavailable` | its outage status |

- **There is no fallback to `/api/v1/pat/validate`, and don't add one.** That
  route passes any valid PAT, so a fallback undoes the check whenever
  introspection fails.
- **A 400 or 401 from slauth is your app failing to authenticate**, not a
  verdict on the token. The `error` line carries the key's thumbprint; compare
  it with the registry's `kid`, then check the issuer's spelling and the
  host's clock.
- Every request signs a new assertion, good once and for 60 s, always with the
  key's `kid`. An answer is one request: nothing here retries.
- **The token and the assertion are sent once**: the request's body can't be
  replayed, so neither the client's retry policy nor a 307 sends it again.
  Build the client to follow no redirects all the same, as above.
- `with_timeout` only shortens the 5 s.
- **Your own cache** (apps on `stridelabs-mcp` get this from
  `SlauthPatCredential`): read the clock before calling `resolve`, and store the
  answer until `pat.cache_deadline(asked_at, ttl)`: the TTL cut to 300 s
  (`INTROSPECTION_CACHE_MAX_TTL`), and never past the PAT's expiry. Store no
  answer whose deadline has passed, and no error. Keep `scope` with it, keep
  one audience's answers from another's, and **change the cache's key prefix
  when you switch**, so an answer the old route cached is not honoured.
- **`scope` narrows the app's own ceiling and never widens it**: `None` leaves
  it alone, an empty set grants nothing. slauth's PATs carry none today.

`AssertionSigner` alone (feature `client-assertion`) signs for any slauth
endpoint that takes a client assertion: `signer.sign()?.form_params()` are the
two form fields. It takes an unencrypted PKCS#8 key, Ed25519, P-256 or
ML-DSA-44, and signs with aws-lc-rs. No error or `Debug` here holds the key, an
assertion or the token.

**The key decides the algorithm**, so moving an app to ML-DSA-44 is a new key and
no code: register its public half at a slauth that takes such keys, then give the
app the new PEM. A version of this crate from before ML-DSA-44 client keys refuses
that PEM at startup (`UnsupportedKey`), so going back to one means going back to
the old key too. The PEM holds the key's seed (RFC 9881), as `slauth admin
client-key new` writes it; one with the expanded key beside the seed, as OpenSSL
writes, or alone, reads too. An assertion is about 3.6 KB, in the body of a form.

## Personal access tokens

```rust
use stridelabs_auth::{pat, PatFormat};

// Once, at startup — an invalid prefix should fail the boot, not the tokens.
let format = PatFormat::new("sw_")?;

let token = format.generate();
// token.raw            -> "sw_a1b2c3d4…"   shown to the user once, never stored
// token.hash           -> 64 hex chars     the stored, indexed secret
// token.prefix_display -> "sw_a1b2c3d4"    non-secret, for a token list

// On an incoming request:
if format.has_prefix(raw) {
    let row = tokens::find_active_by_hash(&db, &pat::hash(raw)).await?;
}
```

- The prefix is a parameter (`sw_` is one service's brand, not a shared crate's),
  validated as non-empty, ≤ 16 bytes, ASCII alphanumeric/`_`/`-`. The ASCII
  rule is load-bearing: the display prefix is a byte slice.
- `has_prefix` is **a `starts_with` and nothing more** — deliberately. It is a
  cheap "looks like one of ours"
  filter that skips a database round-trip for an obvious JWT. It validates
  neither the length nor the alphabet of the rest, and a `true` says nothing
  about validity; only the hash lookup does.
- Hashing is **SHA-256, not a password KDF**, on purpose. The body is 32 random
  alphanumeric characters (~190 bits), so an offline attacker holding the hash
  has nothing to guess; what matters instead is that verification is one
  indexed lookup per proxied request, where a bcrypt-per-request design would
  be a self-inflicted denial of service.

Storage, expiry, revocation and last-used tracking stay in the service — they
are database concerns and every service models them differently.

## Test support

```rust
use stridelabs_auth::test_support::{TestClaims, TestKey};

let key = TestKey::primary();
let token = key.mint(
    &TestClaims::new("https://auth.test", "my-service")
        .subject("user-1")
        .email("u@example.com")
        .build(),
);

// Serve the matching key set from a mock issuer:
Mock::given(method("GET")).and(path("/jwks"))
    .respond_with(ResponseTemplate::new(200)
        .set_body_raw(key.jwks_json().to_owned(), "application/json"))
    .mount(&server).await;
```

`TestClaims` defaults to a token that verifies; each setter takes it one step
away (`.email("")`, `.without_email()`, `.subject("")`, `.expires_in(-3600)`,
`.without_audience()`, `.not_before_in(30)`). No `nbf` is minted unless
`.not_before_in` asks for one; a token for an issuer that sends no `aud` is
`TestClaims::new(issuer, "").without_audience()`.
`.claim(name, value)` adds any other claim — `.claim("scope", json!("a b"))`,
`.claim("scp", json!(["a"]))`, `.claim("client_id", json!("c"))` — and is
applied last, so it also replaces one of the builder's own (an `aud` array,
say).
`TestKey::mint_with_typ(Some("at+jwt"), &claims)` mints a token typed as
slauth types its access tokens (`None` leaves `typ` out; `mint` writes `JWT`),
and `mint_with_kid_and_typ` takes both.
`MlDsaTestKey` is `TestKey`'s sibling for a service that accepts ML-DSA-44:
`primary()` and `secondary()`, the same `mint` family (typed `at+jwt` unless
told otherwise) and `mint_raw`, and `jwks_json()`, or `jwks_json_with(TestKey::primary())`
for the set of an issuer that signs with both.
`TestKey::secondary()` is an unrelated keypair, for the two cases that need a
key the verifier does not trust: a wrong-key signature (`mint_with_kid` with
the primary kid) and a rotation the cache has to notice.

All of them are **throwaway keys committed to this repository** — not
secrets, never used for real authentication, generated fresh for this
workspace rather than copied from any service. See
[`testdata/README.md`](testdata/README.md); the repository `.gitignore` has a
global `*.pem` rule with an explicit exception for that directory.

### Against a live issuer

`tests/live_issuer.rs` checks the crate against a real issuer: eight
`#[ignore]`d tests, which **panic** without their variables instead of
skipping. The profile test accepts scopes in `scope` or `scp`, and one test
requires `typ: at+jwt` of the access token and refuses the ID token on its
type, so it needs an issuer that types its access tokens (slauth from its
plan-032 token release). Run them with

```sh
cargo test -p stridelabs-auth --features test-support --test live_issuer -- --ignored
```

with `STRIDELABS_TEST_ISSUER` (the issuer's base URL), `STRIDELABS_TEST_AUDIENCE`,
`STRIDELABS_TEST_ACCESS_TOKEN`, `STRIDELABS_TEST_SUBJECT` and
`STRIDELABS_TEST_EMAIL` set, plus `STRIDELABS_TEST_ID_TOKEN` for the ID-token
test. The tests obtain no token: the issuer's side hands one over. The issuer
must be reachable over **plain HTTP**: this workspace's reqwest has no TLS, so an
HTTPS issuer is not supported. slauth's reference server provides such an
issuer.

With `--features introspection,test-support`, seven more tests introspect the
issuer's tokens as one of its resource servers, with an Ed25519 and a P-256
key; the file's header lists their variables. slauth's
`libs/server/scripts/run-client-tests.sh --features introspection` runs all of
it against its reference server.

`tests/live_issuer_ml_dsa.rs` is a target of its own, since it needs an issuer
that signs access tokens with ML-DSA-44: the same variables for the issuer, the
audience, the subject and the email, and `STRIDELABS_TEST_ML_DSA_ACCESS_TOKEN`.

`tests/live_issuer_ml_dsa_assertion.rs` is another (feature `client-assertion`):
it needs an issuer with a client whose registered key is an ML-DSA-44 one, and
signs nobody in. Its header lists the variables.

## Not included

Issuer-side signing (minting real tokens), OAuth2 authorization-code/PKCE flow
handling, and caching PAT validations (a [`PatValidator`](#slauth-pats-patvalidator)
answer is the consumer's to cache — stridelabs-mcp's `redis` feature has one).
