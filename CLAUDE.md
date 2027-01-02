# CLAUDE.md — stridelabs-rust conventions

Conventions and context for working in this repository (for contributors and
coding agents). Read this before making changes.

## What this is

Shared Rust crates for StrideLabs services — the Rust twin of
[stridelabs-python](https://github.com/charliek/stridelabs-python). Patterns
that show up in every service (config loading, observability, HTTP
error/CORS/proxy plumbing, JWT verification against slauth — the StrideLabs
auth service — test harnesses) are solved once here instead of copy-pasted per
repo. The crates are extracted from existing StrideLabs services (same
author, near identical conventions), then proven by adopting them back into
one of them.

This is a **library-only workspace, never a running service**: no binary, no
`main.rs`, no deployed container. `docker-compose.yml` exists solely to give
the fail-loud Postgres and Redis tests (`stridelabs-testing`'s, and
`stridelabs-redis`'s and `stridelabs-mcp`'s live suites) something real to
fail loudly against.

## What belongs here

These crates are shared by the StrideLabs apps that adopt them. Keep them
strong and following best practice across apps, but pragmatic: the library
must never be what holds an app's work back.

- **What earns a place.** Either reason is enough:
  1. it codifies a convention apps should share, such as config, logging, CI
     guards, error shapes or auth;
  2. it is a specific capability two or more apps reuse, even when it is not
     a convention (`stridelabs-inworld` is the example).

  Judge a reused client by its reuse, not by how specific it looks. Evidence
  from production apps outweighs evidence from experimental ones.
- **What stays in the app.** Code only one app needs stays in that app,
  written so it can be lifted later: an internal crate with a narrow API, no
  dependency on the app's config, database or types, and its own tests. Moving
  it here is then a copy, not a refactor.
- **Additive and opt-in.** A change made for one app must not limit another.
  New behaviour goes behind a feature (most crates are `default = []`), and
  policy stays with the consumer. Auth in particular stays
  deployment-flexible: no baked-in hosting shape, issuer setup or transport.
- **Curate.** This workspace follows the same rules. Patterns only one app
  uses, and complexity that exists to reproduce a legacy implementation
  rather than a standard, get trimmed. Prefer deleting code to adding
  machinery.
- **Contributing from an app.** An app that finds a general gap fixes it here,
  with this file's gate, a CHANGELOG entry under `[Unreleased]` and a review.
  The app pins the merged commit by `rev` until a release tag includes it. If
  the change would block the app's own milestone, the app implements it
  locally first and upstreams it in parallel.

## Versioning and consumption

- **Lockstep versioning**: every crate in the workspace ships at the same
  `[workspace.package].version`, bumped together regardless of which crate(s)
  actually changed. There is no independent per-crate release cadence.
- **`publish = false` on every crate.** These are never pushed to crates.io.
  Consumers add a **git dependency** pinned to a tag (release-accepted) or a
  commit rev (PR-accepted, pending release) — see each crate's README for the
  exact `[dependencies]` snippet and the `[patch]` snippet for local
  co-development.
- `Cargo.lock` is committed; CI runs every command that builds this workspace
  with `--locked` (`downstream-limen` alone re-resolves limen's lock, on
  purpose) so a consumer's build is never surprised by a dependency it didn't
  review.
- **Releases.** Tag at good milestones, when consumers benefit.
  - **First, coordinate:** check with the active consumers and with anyone
    who has unreleased work on `main`, and don't take a version number
    someone else has planned.
  - **Prerequisite:** `[workspace.package].version` (and so `Cargo.lock`)
    must already read `X.Y.Z`. The first change of a cycle usually bumps it;
    if none did, the release commit bumps it.
  - **The release itself:** on a `release/vX.Y.Z` branch, a release commit
    (date the CHANGELOG section; move every README `tag = "vX.Y.Z"` snippet;
    otherwise docs-only), a merge commit into `main`, then an annotated tag on
    that merge.
  - **Afterwards,** tell consumers the tag.

## Toolchain

- Rust is pinned to **1.100.1** in `rust-toolchain.toml`, the one place the
  version is written: `.mise.toml` makes mise read it from there, and CI's
  `setup-rust-toolchain` steps take no `toolchain:` input, so they install the
  file's. Reach Cargo through mise: `mise exec -- cargo …` (or
  `mise exec -- make …`).
- The MSRV (`rust-version`, 1.97) is a floor below the pin, checked by CI's
  `MSRV` step with that toolchain (see the README's MSRV policy).
- `.cargo/config.toml` sets `resolver.incompatible-rust-versions = "fallback"`
  so the dependency graph resolves against the pinned compiler instead of
  grabbing a transitive crate that needs a newer rustc.
- Local infra: `docker compose up -d` (Postgres 16 on host port 5438 rather than
  5432, and Redis 7 on host port 6390 rather than 6379, so neither collides
  with other local stacks). If something else already holds 5438 (cadence
  does), pick a free port and give it to both sides: `STRIDELABS_PG_PORT=5439
  make up` for compose, and
  `DATABASE_URL=postgres://postgres:localdev@localhost:5439/stridelabs_test` for
  the tests (`require_postgres` reads `DATABASE_URL` before its default URL).
  Redis works the same way: `STRIDELABS_REDIS_PORT=6391 make up` and
  `REDIS_URL=redis://localhost:6391/0` (`require_redis` reads `REDIS_URL`
  first). `docker compose up -d redis` starts Redis alone.

## Quality gate (run before every commit)

```bash
mise exec -- cargo fmt --all
mise exec -- cargo clippy --workspace --all-targets --all-features -- -D warnings
mise exec -- cargo test --workspace
```

`mise exec -- make check` runs fmt-check + clippy + test together. CI
(`.github/workflows/ci.yml`) additionally runs the full test suite with
`--all-features`, a `--no-default-features` build, and `cargo doc`, all
`--locked`, against live Postgres and Redis services.

**DB- and Redis-touching tests need `docker compose up -d` (or `make up`)
running first.** `cargo test --workspace` (default features) never needs it —
`stridelabs-testing`'s `postgres` and `redis` features and the `live-tests`
features of `stridelabs-redis`, `stridelabs-mcp` and `stridelabs-voice` are off by default, so
those tests don't even compile into that run. They *do* compile and run under
`mise exec -- make test-all-features` (`cargo test --workspace
--all-features`), which is why that's the lane to run before trusting a
change touches Postgres or Redis correctly — and why CI runs it against live
services rather than only the default-features lane. If a server isn't up,
`require_postgres` / `require_redis` panic loudly (that's the point); they
will not silently skip.

## Crate map

All thirteen crates are implemented: `stridelabs-config`,
`stridelabs-observability`, `stridelabs-http`, `stridelabs-auth`,
`stridelabs-testing`, `stridelabs-mcp`, `stridelabs-redis`,
`stridelabs-gcp`, `stridelabs-inworld`, `stridelabs-postgres`,
`stridelabs-perplexity`, `stridelabs-voice` and `stridelabs-login`.

| Crate | Status | Contents |
|---|---|---|
| `stridelabs-config` | Implemented | Env-var helpers (`env_or`/`env_parse`/`parse_string_array`, and their `_from` forms over an injectable lookup, whose errors never carry the value), layered YAML/JSON file loading with field-pathed errors (feature `file`, default on), a validation-error accumulator (also for startup refusals) + socket/fraction checks |
| `stridelabs-observability` | Implemented | tracing init (text/JSON/Google Cloud Logging lines, `LogFormat::from_environment`, `TargetCaps` that hold under `RUST_LOG`), a `RequestLogLayer` (outermost: request id, request/trace span, one `httpRequest` entry per request) and a `RequestIdLayer` tower middleware, optional Prometheus wiring |
| `stridelabs-http` | Implemented | `AppError`→`IntoResponse` convention, security-headers layer, CORS layer (feature `cors`), graceful-shutdown helpers, reverse-proxy primitives (feature `proxy`), an SSRF-hardened outbound fetch (feature `ssrf`; `ssrf-test-support` admits a local TLS test server), the aws-lc-rs rustls provider install (feature `tls`), OpenAPI spec mechanics — canonical serialization, route enumeration, committed-spec freshness (feature `openapi`), URL redaction for log lines (feature `redact-url`) |
| `stridelabs-auth` | Implemented | Resource-server token verification: slauth's access tokens (`Verifier::new`), and other issuers' (e.g. WorkOS, no `aud`) under consumer-chosen `ClaimChecks` (`Verifier::for_issuer`, `Audience::NotValidated`/`IfPresent`), or over a consumer's own cache (`Verifier::with_cache`); an opt-in pre-lookup screen (`ScreenPolicy::Strict`) and opt-in unusable-key reporting (`report_unusable_keys`, `AuthError::UnusableKey`); rate-limited JWKS cache, RS256 verification and, opt-in, ML-DSA-44 (`ClaimChecks::with_algorithms`, `SigningAlgorithm`, `JwksCache::verify_claims`), bearer extraction (feature `axum`), slauth PAT validation (`PatValidator`), or introspection as this app (`PatValidator::introspecting` over an `Introspector`, feature `introspection`), signed client assertions (`AssertionSigner`, feature `client-assertion`; an Ed25519, P-256 or ML-DSA-44 key), PAT hashing, offline test-key minting (feature `test-support`) |
| `stridelabs-testing` | Implemented | Fail-loud real-Postgres pool (feature `postgres`) and real-Redis probe (feature `redis`), local-only URL guards (`require_local_url`; `RedisDbPolicy::RefuseZero` opt-in), `oneshot` axum router-test helpers, a one-line wiremock JSON stub |
| `stridelabs-mcp` | Implemented | MCP-server middle on rmcp: canonical protected resource + RFC 9728 metadata router, slauth bearer verification (audience = resource URL; JWKS outage → 503) and its `401` challenges, stateless Streamable HTTP router, scoped/rate-limited/audited tool boundary, slauth PATs as a credential with a fail-through cache, the committed `tools/list` snapshot, MCP token minting (feature `test-support`); a Redis-backed limiter and PAT cache (feature `redis`), the SSRF-hardened image fetch (feature `image-fetch`), the CORS preset (feature `cors`) |
| `stridelabs-redis` | Implemented | A lazy, single-flight Redis handle (`rediss://` over rustls, no crypto provider of its own): an atomic fixed-window counter that is never replayed, idempotent `GET` / `SET EX`, `EVAL` under a caller-chosen replay policy (`Replay`), `PING` |
| `stridelabs-gcp` | Implemented | Policy-free Google Cloud building blocks on the consumer's `reqwest::Client`: an ADC access-token provider with a single-flight cache (`service_account` keys behind feature `service-account-key`), offline service-account key validation (`ServiceAccountKey::validate`), a small GCS JSON-API client (opt-in crc32c on uploads), Vertex AI `generateContent` (feature `vertex`); errors keep only allow-listed upstream codes and token-endpoint origins |
| `stridelabs-inworld` | Implemented | A policy-free Inworld text-to-speech client on the consumer's `reqwest::Client`: one bounded synthesis (whole-exchange timeout, streamed response cap with a `Content-Length` pre-check, pre-decode base64 guard, decoded-audio and text bounds), errors classified as unavailable/rejected/malformed and safe to log, an optional MP3 shape check; `client_builder()` (feature `client-builder`) |
| `stridelabs-postgres` | Implemented | Postgres connection hygiene on sqlx (no TLS feature of its own; the consumer picks): `connect_options` with a query-parameter allow-list, `search_path`/NUL refusals and no password file, refusals that never print a value; `error_summary` (SQLSTATE + fixed description); `lazy_pool`; Neon pooler detection; `LOG_CAPS` for sqlx's targets that log raw errors, URL values or server notices; a begin guard (feature `guard`: `GuardedPool`, a bounded, cancel-safe `BEGIN` with `SET LOCAL` bounds (`TxBounds`) and a per-pool release probe while a `BEGIN` given up on may still be answered; `test-support` adds its hidden test seams) |
| `stridelabs-perplexity` | Implemented | A policy-free Perplexity Agent API web-search client on the consumer's `reqwest::Client`: one bounded search (whole-exchange timeout, streamed response cap with a `Content-Length` pre-check, input bound), only a `completed` response an answer, errors classified as unavailable/rejected/incomplete/malformed and safe to log, a faithful `SearchAnswer` (assistant text, every result with its citation id, usage; `SearchAnswer::from_json` for a body already in hand) and an optional `sources` display helper; no features, no TLS |
| `stridelabs-voice` | Implemented | The provider-neutral voice core: the client protocol (revision 1, `PROTOCOL.md` + a golden fixture), the speech-to-text and text-to-speech provider traits, the UTC windows, the text-to-speech character budget and the speech-to-text audio budget with a fenced lease (Redis scripts, byte for byte tapper's extraction base), `Voice` and its `VoiceRefusal`s; behind `axum` the relay, the stream's admission and `Voice::speak`; the `muse` and `inworld` adapters behind features (the app injects the `Connector` and the `InworldClient`: no client and no crypto provider built here, guarded in CI); `test-support` scripted adapters and mock providers, `openapi` schemas |
| `stridelabs-login` | Implemented | Signing in with OpenID Connect. Feature `cli`, for command lines: a browser here (loopback, RFC 8252), one elsewhere (paste, or the device grant, RFC 8628), one login file that many short-lived processes share, refreshed once under a lock, and a Ctrl-C listener that leaves no sign-in behind. Feature `web`, for an app's server: the code exchange (public, client secret or `private_key_jwt`), the ID token's checks (RS256 and, opt-in, ML-DSA-44: `WebClient::with_id_token_algorithms`), sealed cookies (`Cookie`, `CookieKey`). Policy-free, on the consumer's `reqwest::Client`; the login file's format is shared with programs in other languages (golden tests) |

Each crate documents its own **feature topology** in its README — most are
`default = []` so a consumer's dependency graph stays as lean as it wants.

## Conventions

- **Typed errors (`thiserror`) inside these crates.** `anyhow` is deliberately
  *not* used here even though it shows up at consumers' binary/app boundaries
  — a shared library crate's public error type is part of its contract, so it
  stays enumerable and matchable. (The one documented exception is
  `stridelabs-http`'s `AppError::Internal(#[from] anyhow::Error)`, which exists
  because `anyhow` is the right tool at the axum-app boundary; see that crate's
  README.)
- Match the surrounding code's comment density and idiom; comments explain
  *why*, not *what*.
- Every crate's feature topology is documented in its own README, not just
  inferred from `Cargo.toml`.
- **Tests fail loudly on a missing external dependency — never skip.**
  `stridelabs-testing::require_postgres` panics with a message naming the env
  var and the compose command rather than silently short-circuiting; crates
  that need Postgres for their own tests use it the same way. A green test
  suite must mean the behavior was actually exercised.
- Unit tests never mutate process environment variables (`std::env::set_var`
  in a test is a race with every other test in the binary). Code that reads
  env vars is routed through an injectable lookup seam so tests can supply a
  fake without touching the real environment.

## Commits

Each commit: implement → quality gate green → simplify
pass → review → quality gate green → commit. Keep commits scoped to a crate or
a coherent slice of one; feature branches land as a reviewed PR (not committed
directly to `main`).
