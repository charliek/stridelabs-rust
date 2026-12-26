//! Access-token verification: the thing this crate exists for.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{
    AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse, RSAKeyParameters,
};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::config::{redact_issuer, SlauthConfig};
use crate::error::{invalid_token, AuthError, UnusableReason};
use crate::json::Json;
use crate::jwks::JwksCache;
use crate::ml_dsa;
use crate::screen::{screened, ScreenPolicy, Screened};

/// The clock-skew leeway a [`ClaimChecks`] applies to `exp` (and to `nbf`,
/// when it is checked) unless [`ClaimChecks::with_leeway`] replaces it:
/// jsonwebtoken's own default, and what [`Verifier::new`] has always applied.
pub const DEFAULT_LEEWAY: Duration = Duration::from_secs(60);

/// The most leeway a [`ClaimChecks`] applies; [`ClaimChecks::with_leeway`]
/// caps a longer one here. Skew past a day is not clock skew, and
/// jsonwebtoken computes `now - leeway` and `now + leeway` in unchecked `u64`
/// seconds: an unbounded leeway panics a build with overflow checks on (a
/// debug build, so every test) and wraps in one without.
const MAX_LEEWAY: Duration = Duration::from_secs(24 * 60 * 60);

/// The `audience` of the [`SlauthConfig`] a [`Verifier::for_issuer`]
/// verifier synthesizes under [`Audience::NotValidated`]: an `aud` no issuer
/// mints. It starts with a NUL, a control character no service identifier
/// contains, so it is never empty either. A [`Verifier::new`] mistakenly
/// built from that config requires `aud` to equal it, and so accepts no
/// token a real issuer mints, where an empty audience would have accepted
/// any token with `aud: ""` under slauth's laxer time rules.
const NOT_VALIDATED_AUDIENCE: &str = "\0audience not validated";

/// The [`AuthError::InvalidToken`] reason under
/// [`ClaimChecks::with_integer_time_claims`].
const NOT_WHOLE_SECONDS: &str = "a time claim is not a whole number of seconds";

/// The [`AuthError::InvalidToken`] reason under
/// [`ClaimChecks::with_string_issuer`].
const NOT_A_STRING_ISSUER: &str = "the issuer claim is not a string";

/// The [`AuthError::InvalidToken`] reason under
/// [`ClaimChecks::with_access_token_type`].
const NOT_AN_ACCESS_TOKEN_TYPE: &str = "token type is not accepted";

/// The [`AuthError::InvalidToken`] reason for a payload a type rule cannot
/// read: one naming a claim it reads twice, or holding one serde_json
/// cannot (`1e400`). The reason [`invalid_token`] gives claims that
/// deserialize badly.
const CLAIMS_MALFORMED: &str = "claims are malformed";

/// An algorithm an access token may be signed with
/// ([`ClaimChecks::with_algorithms`]).
///
/// `#[non_exhaustive]`: another can join without breaking a consumer's
/// `match`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigningAlgorithm {
    /// `RS256`: RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 §3.3), with an
    /// `RSA` key.
    Rs256,
    /// `ML-DSA-44`: the smallest parameter set of FIPS 204, a post-quantum
    /// signature, with an `AKP` key (RFC 9964).
    MlDsa44,
}

/// Whether, and against what, a token's `aud` claim is checked.
///
/// There is deliberately no `Default`, and no conversion produces
/// [`Audience::NotValidated`]: skipping the audience check is something a
/// consumer has to spell out, in the one place a reviewer will look for it.
// `Debug` is derived and prints the `Required` value: an audience is this
// service's identifier at the issuer, configuration rather than a secret, and
// the value to compare when a token's `aud` is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Audience {
    /// `aud` must be present, and equal this value or, as an array, contain
    /// it. What [`Verifier::new`] applies, with `SlauthConfig::audience`.
    Required(String),
    /// `aud` is checked **only when present**: absent, it passes; a string
    /// must equal this value; an array must contain it and hold nothing but
    /// strings. Any other `aud` (a number, a boolean, an object, `null`, an
    /// array holding a non-string) is refused ("audience is not accepted").
    ///
    /// For a resource server whose issuer leaves `aud` out of some tokens
    /// meant for it. **Safe only when the issuer names the audience in every
    /// token it mints for another service**: a token without `aud` is
    /// accepted from the exact `iss` the [`ClaimChecks`] require, whoever it
    /// was minted for. slauth stamps the audiences a client asked for (or
    /// its default), and an empty array, which this refuses, when there are
    /// none.
    IfPresent(String),
    /// `aud` is **not checked**: absent, present, or naming another service
    /// altogether, it passes.
    ///
    /// **Safe only when the issuer binds the audience some other way**: when
    /// the exact `iss` the [`ClaimChecks`] require can only ever be stamped
    /// on tokens minted for this service. WorkOS is the case this exists for:
    /// its access tokens carry no `aud`, and their `iss` is
    /// `https://api.workos.com/user_management/{client_id}`, so the exact
    /// issuer match pins the client. Against an issuer that serves several
    /// relying parties under one `iss` (slauth, or any shared OIDC provider)
    /// it accepts a token minted for any of them, and this service becomes a
    /// confused deputy for every other one.
    NotValidated,
}

/// The rules a token is checked against: the algorithms it may be signed
/// with, and, once its signature has verified, the issuer, the [`Audience`],
/// the clock-skew leeway, and whether `nbf` is checked.
///
/// - The signature must be RS256, unless [`ClaimChecks::with_algorithms`]
///   says otherwise.
/// - `exp` and `iss` are always required; `aud` only under
///   [`Audience::Required`] ([`Audience::IfPresent`] checks it when it is
///   there). A token missing one is rejected ("a required claim is
///   missing"), never let through unchecked.
/// - `iss` must equal the issuer **exactly**: a trailing-slash mismatch is a
///   rejected token, not a near miss. (Like every jsonwebtoken check, an
///   `iss` *array* that contains the issuer passes too, unless
///   [`ClaimChecks::with_string_issuer`] is on; RFC 7519 makes `iss` a
///   single string, and only the issuer's own key can sign one.)
/// - `exp` and `nbf` are whole Unix seconds, compared with the leeway: a
///   token is expired once `exp < now - leeway`, so with no leeway it is
///   accepted through the second its `exp` names and refused from the next;
///   it is not yet valid while `nbf > now + leeway`. An absent `nbf` is fine
///   either way; a present one that is not a number is "token is malformed"
///   while `nbf` is checked.
/// - Under [`ClaimChecks::with_integer_time_claims`] (off by default), each
///   of `exp`, `nbf` and `iat` that is present must also be a non-negative
///   JSON integer ([`time_claims_are_whole_seconds`]).
/// - Under [`ClaimChecks::with_string_issuer`] (off by default), `iss` must
///   also be a JSON string ([`issuer_is_a_string`]).
/// - Under [`ClaimChecks::with_access_token_type`] (off by default), the
///   header's `typ` must be `at+jwt` or `application/at+jwt` (RFC 9068).
///
/// [`ClaimChecks::new`] starts from a 60 s leeway ([`DEFAULT_LEEWAY`]) with
/// `nbf` checked, and none of integer time claims, a string issuer or the
/// access-token type required. [`Verifier::new`]'s
/// rules, kept as they have always been, differ in one respect: `nbf` is not
/// checked (see [`Verifier::claim_checks`]).
///
/// `Debug` prints the issuer exactly as configured, as [`SlauthConfig`]'s
/// does: seeing it exactly is what debugging a trailing-slash mismatch
/// takes. An issuer that is a URL carrying userinfo, a query or a fragment
/// (no real `iss` does) prints as `scheme://host[:port]/path` instead, so a
/// credential pasted into one never reaches a log. The audience prints as
/// [`Audience`]'s does. The JWKS URL lives with the [`Verifier`] and is
/// redacted there.
#[derive(Clone, PartialEq, Eq)]
pub struct ClaimChecks {
    issuer: String,
    audience: Audience,
    /// Whole seconds, at most [`MAX_LEEWAY`]: exactly what is applied.
    leeway: Duration,
    validate_nbf: bool,
    integer_time_claims: bool,
    string_issuer: bool,
    access_token_type: bool,
    /// In the enum's order, each once.
    algorithms: Vec<SigningAlgorithm>,
}

impl ClaimChecks {
    /// Rules for tokens from `issuer`, compared exactly, with `audience`'s
    /// `aud` check, a 60 s leeway ([`DEFAULT_LEEWAY`]) and `nbf` checked.
    pub fn new(issuer: impl Into<String>, audience: Audience) -> ClaimChecks {
        ClaimChecks {
            issuer: issuer.into(),
            audience,
            leeway: DEFAULT_LEEWAY,
            validate_nbf: true,
            integer_time_claims: false,
            string_issuer: false,
            access_token_type: false,
            algorithms: vec![SigningAlgorithm::Rs256],
        }
    }

    /// Replace the clock-skew leeway on `exp` and `nbf` ([`DEFAULT_LEEWAY`]
    /// by default). `Duration::ZERO` for none.
    ///
    /// jsonwebtoken counts whole seconds, so a fraction is dropped (1.5 s is
    /// 1 s: never more lenient than asked), and a leeway over a day is
    /// capped at a day (skew past that is not clock skew, and jsonwebtoken's
    /// unchecked arithmetic on it would overflow). [`ClaimChecks::leeway`]
    /// returns the value applied.
    #[must_use]
    pub fn with_leeway(mut self, leeway: Duration) -> ClaimChecks {
        self.leeway = Duration::from_secs(leeway.min(MAX_LEEWAY).as_secs());
        self
    }

    /// Whether a present `nbf` is checked (on by default). An absent `nbf`
    /// is never required.
    #[must_use]
    pub fn with_nbf_validation(mut self, validate: bool) -> ClaimChecks {
        self.validate_nbf = validate;
        self
    }

    /// Whether each present `exp`, `nbf` and `iat` must be a whole number of
    /// seconds: a non-negative JSON integer ([`time_claims_are_whole_seconds`]).
    /// Off by default, and on [`Verifier::new`],
    /// [`Verifier::claims_with_jwks`] and [`Verifier::verify_with_jwks`],
    /// which build their own checks.
    ///
    /// jsonwebtoken reads `exp` and `nbf` as any finite non-negative number
    /// and rounds a fraction to the nearest second, and never reads `iat`.
    /// On, a token is refused, as [`AuthError::InvalidToken`] ("a time claim
    /// is not a whole number of seconds"), whose `exp`, `nbf` or `iat` is a
    /// fraction, a whole float (`3600.0`), an exponent form (`1.8e9`), a
    /// negative number, a boolean, a string (a numeric one included) or
    /// `null`. An absent `nbf` or `iat` still passes, and `exp` stays
    /// required. A time claim jsonwebtoken already refuses keeps its own
    /// reason ("a required claim is missing" for a malformed `exp`, "token
    /// is malformed" for a malformed `nbf` while it is checked); the check
    /// runs after every other one. A payload naming `exp`, `nbf` or `iat`
    /// twice is refused ("claims are malformed"). Each claim's type is read
    /// from the payload's JSON text, never through a `serde_json::Value`
    /// ([`time_claims_are_whole_seconds`] says why).
    #[must_use]
    pub fn with_integer_time_claims(mut self, on: bool) -> ClaimChecks {
        self.integer_time_claims = on;
        self
    }

    /// Whether `iss` must be a JSON string, the single StringOrURI RFC 7519
    /// §4.1.1 makes it ([`issuer_is_a_string`]). Off by default, and on
    /// [`Verifier::new`], [`Verifier::claims_with_jwks`] and
    /// [`Verifier::verify_with_jwks`], which build their own checks.
    ///
    /// jsonwebtoken also accepts an `iss` array that contains the issuer
    /// (`["https://auth.example.com"]`, alone or beside other strings). On,
    /// a token whose `iss` is not a string is refused, as
    /// [`AuthError::InvalidToken`] ("the issuer claim is not a string").
    /// `iss` is required and compared exactly either way, so this adds only
    /// the type: an `iss` jsonwebtoken already refuses keeps its own reason
    /// (a number, a boolean, `null` or an object is "a required claim is
    /// missing", an array without the issuer "issuer is not accepted"), and
    /// the check runs after every other one. A payload naming `iss` twice is
    /// refused ("claims are malformed"). The type is read from the payload's
    /// JSON text, never through a `serde_json::Value`
    /// ([`time_claims_are_whole_seconds`] says why), in the one read
    /// [`ClaimChecks::with_integer_time_claims`] also uses. Each option reads
    /// only its own claims: on alone, this one never reads a time claim, so
    /// one serde_json cannot read (`1e400`) refuses nothing here.
    ///
    /// With that option on too, the time claims are checked first, so a
    /// token both refuse carries the time claims' reason: turning this on
    /// never changes the reason for a token that option already refuses.
    #[must_use]
    pub fn with_string_issuer(mut self, on: bool) -> ClaimChecks {
        self.string_issuer = on;
        self
    }

    /// Whether the token's header must type it as an access token, as RFC
    /// 9068 §4 asks of a resource server: `typ` present, a JSON string named
    /// once, and `at+jwt` or `application/at+jwt`, ignoring ASCII case (a
    /// media type's case does not matter, RFC 7515 §4.1.9). Off by default,
    /// and on [`Verifier::new`], [`Verifier::claims_with_jwks`] and
    /// [`Verifier::verify_with_jwks`], which build their own checks
    /// ([`Verifier::with_access_token_type`] turns it on for a built
    /// verifier).
    ///
    /// On, any other `typ` is refused, as [`AuthError::InvalidToken`]
    /// ("token type is not accepted"): `JWT` (an ID token, or an access
    /// token from an issuer that does not type them), none at all, or
    /// `null`. A header jsonwebtoken itself cannot read (a `typ` that is
    /// another JSON type, or one named twice) never gets this far, on or
    /// off: a verifier refuses it as [`AuthError::MalformedToken`] before
    /// the key lookup, and [`Verifier::claims_with_jwks_checked`] as
    /// [`AuthError::InvalidToken`] ("claims are malformed"); the rule would
    /// refuse it too. The check runs after every other one, so a token
    /// another rule refuses keeps that rule's reason.
    ///
    /// **When to turn it on:** only once every issuer this service trusts
    /// types its access tokens. slauth does from its plan-032 token release;
    /// a token minted by an older release is typed `JWT` and is refused, so
    /// wait until that release is the only one running, plus one access-token
    /// lifetime and this leeway. Mint test tokens with
    /// `TestKey::mint_with_typ` (feature `test-support`).
    #[must_use]
    pub fn with_access_token_type(mut self, on: bool) -> ClaimChecks {
        self.access_token_type = on;
        self
    }

    /// The algorithms a token may be signed with, in place of RS256 alone,
    /// the default. An empty list refuses every token.
    ///
    /// **The published key decides, never the token.** The key set says what
    /// each key is for: an `RSA` key fit for RS256 is for RS256, and an `AKP`
    /// key whose `alg` is `ML-DSA-44` for that. A token is verified only when
    /// its header names an algorithm in this list and a key under its `kid`
    /// is for that same one. A header that names another is
    /// [`AuthError::InvalidToken`] ("algorithm is not accepted").
    ///
    /// Applies wherever a token is verified against a fetched key set:
    /// [`crate::JwksCache::verify_claims`] and [`Verifier`]'s `verify_bearer`
    /// and `verify_bearer_claims`. The functions that take a `&JwkSet`
    /// ([`Verifier::claims_with_jwks_checked`]) only ever verify RS256,
    /// because jsonwebtoken's `JwkSet` cannot say that a key is an ML-DSA-44
    /// one; they still refuse RS256 when this list leaves it out.
    ///
    /// # Moving a service from RS256 to ML-DSA-44
    ///
    /// 1. Accept both ([`ClaimChecks::with_slauth_algorithms`]) before the
    ///    issuer signs any token for this service with ML-DSA-44.
    /// 2. Once every token this service is sent, in every environment, is an
    ///    ML-DSA-44 one, and the last RS256 one has expired, accept that
    ///    alone: `with_algorithms([SigningAlgorithm::MlDsa44])`.
    ///
    /// **Only the second step protects a service** from someone who can forge
    /// an RS256 signature: while RS256 is accepted, so is the forgery.
    #[must_use]
    pub fn with_algorithms(
        mut self,
        algorithms: impl IntoIterator<Item = SigningAlgorithm>,
    ) -> ClaimChecks {
        self.algorithms = algorithms.into_iter().collect();
        self.algorithms.sort_unstable_by_key(|each| *each as u8);
        self.algorithms.dedup();
        self
    }

    /// [`ClaimChecks::with_algorithms`] with both algorithms slauth may sign
    /// an access token with: RS256 and ML-DSA-44.
    #[must_use]
    pub fn with_slauth_algorithms(self) -> ClaimChecks {
        self.with_algorithms([SigningAlgorithm::Rs256, SigningAlgorithm::MlDsa44])
    }

    /// The `iss` a token must carry, exactly.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// How a token's `aud` is checked.
    pub fn audience(&self) -> &Audience {
        &self.audience
    }

    /// The leeway applied to `exp` and `nbf`: whole seconds, at most a day.
    pub fn leeway(&self) -> Duration {
        self.leeway
    }

    /// Whether a present `nbf` is checked.
    pub fn validates_nbf(&self) -> bool {
        self.validate_nbf
    }

    /// Whether each present time claim must be a whole number of seconds
    /// ([`ClaimChecks::with_integer_time_claims`]).
    pub fn requires_integer_time_claims(&self) -> bool {
        self.integer_time_claims
    }

    /// Whether `iss` must be a JSON string
    /// ([`ClaimChecks::with_string_issuer`]).
    pub fn requires_string_issuer(&self) -> bool {
        self.string_issuer
    }

    /// Whether the header must type the token `at+jwt`
    /// ([`ClaimChecks::with_access_token_type`]).
    pub fn requires_access_token_type(&self) -> bool {
        self.access_token_type
    }

    /// The algorithms a token may be signed with
    /// ([`ClaimChecks::with_algorithms`]), each once: RS256 alone unless
    /// replaced.
    pub fn algorithms(&self) -> &[SigningAlgorithm] {
        &self.algorithms
    }

    fn accepts(&self, algorithm: SigningAlgorithm) -> bool {
        self.algorithms.contains(&algorithm)
    }

    /// [`Verifier::new`]'s rules, unchanged since before `ClaimChecks`
    /// existed: `aud` required and equal to `audience`, jsonwebtoken's 60 s
    /// leeway, and `nbf` not checked.
    fn slauth(issuer: &str, audience: &str) -> ClaimChecks {
        ClaimChecks::new(issuer, Audience::Required(audience.to_owned())).with_nbf_validation(false)
    }

    /// The jsonwebtoken validation these rules come to, for a token it
    /// verifies itself ([`ml_dsa::decode`] puts its own algorithm in).
    fn validation(&self) -> Validation {
        // `Validation::new(RS256)` pins the algorithm — an `alg: none` or
        // HS256 token (the classic "verify with the public key as an HMAC
        // secret" forgery) is rejected before the signature is even checked.
        // `exp` validation is on by default and stays on.
        let mut validation = Validation::new(Algorithm::RS256);
        if !self.accepts(SigningAlgorithm::Rs256) {
            // None: jsonwebtoken then refuses every token's algorithm.
            validation.algorithms.clear();
        }
        validation.set_issuer(&[&self.issuer]);
        validation.leeway = self.leeway.as_secs();
        validation.validate_nbf = self.validate_nbf;
        // set_issuer/set_audience only validate the claims WHEN PRESENT —
        // jsonwebtoken's `Validation::new` requires only `exp`, so without
        // the required-claims lists below a token that simply omits `iss` or
        // `aud` sails through. (The original implementation this crate
        // replaced had that hole; hardening, not parity.)
        match &self.audience {
            Audience::Required(audience) => {
                validation.set_audience(&[audience]);
                validation.set_required_spec_claims(&["exp", "iss", "aud"]);
            }
            // `IfPresent` is checked by `audience_if_present` instead:
            // jsonwebtoken lets an `aud` it cannot parse (a number, an array
            // holding one) through when `aud` is not required.
            Audience::NotValidated | Audience::IfPresent(_) => {
                // Off, not merely unset: with no audience configured,
                // jsonwebtoken rejects every token that carries one.
                validation.validate_aud = false;
                validation.set_required_spec_claims(&["exp", "iss"]);
            }
        }
        validation
    }

    /// Every check on a token jsonwebtoken verifies with `key`: its signature
    /// and [`ClaimChecks::validation`], then [`ClaimChecks::after_decode`].
    fn claims<C: DeserializeOwned>(&self, token: &str, key: &DecodingKey) -> Result<C, AuthError> {
        let claims = decode::<C>(token, key, &self.validation())
            .map(|data| data.claims)
            .map_err(|err| invalid_token(&err))?;
        self.after_decode(token, || typed_access_token(token))?;
        Ok(claims)
    }

    /// [`ClaimChecks::claims`] for an ML-DSA-44 token, whose own header has
    /// `typ`: the same checks in the same order, the claims' by the same
    /// code.
    fn ml_dsa_claims<C: DeserializeOwned>(
        &self,
        token: &str,
        key: &ml_dsa::PublicKey,
        typ: Option<&str>,
    ) -> Result<C, AuthError> {
        let claims = ml_dsa::decode::<C>(token, key, self.validation())?;
        self.after_decode(token, || typ.is_some_and(is_access_token_type))?;
        Ok(claims)
    }

    /// Every check on a token whose signature and [`ClaimChecks::validation`]
    /// have passed: under [`Audience::IfPresent`], [`audience_if_present`],
    /// then, when required, [`time_claims_are_whole_seconds`], then, when
    /// required, [`issuer_is_a_string`], then, when required, that the
    /// token's own header types it as an access token (`typed`).
    fn after_decode(&self, token: &str, typed: impl FnOnce() -> bool) -> Result<(), AuthError> {
        self.registered_claims(token)?;
        if self.access_token_type && !typed() {
            return Err(AuthError::InvalidToken(NOT_AN_ACCESS_TOKEN_TYPE.into()));
        }
        Ok(())
    }

    /// Every check of [`ClaimChecks::after_decode`] but the header's type.
    fn registered_claims(&self, token: &str) -> Result<(), AuthError> {
        if let Audience::IfPresent(audience) = &self.audience {
            if !audience_if_present(token, audience) {
                return Err(invalid_token(&ErrorKind::InvalidAudience.into()));
            }
        }
        // One read of the payload's bytes into `RegisteredClaims`, of the
        // claims of the rules that are on only, never through a
        // `serde_json::Value`, which can change a value's JSON type.
        let registered = match (self.integer_time_claims, self.string_issuer) {
            (false, false) => return Ok(()),
            (true, false) => RegisteredClaims::read_token::<true, false>(token),
            (false, true) => RegisteredClaims::read_token::<false, true>(token),
            (true, true) => RegisteredClaims::read_token::<true, true>(token),
        };
        let refused = |reason: &str| AuthError::InvalidToken(reason.into());
        let registered = registered.ok_or_else(|| refused(CLAIMS_MALFORMED))?;
        // The time claims first (`with_string_issuer` documents it).
        if self.integer_time_claims && !registered.are_whole_seconds() {
            return Err(refused(NOT_WHOLE_SECONDS));
        }
        if self.string_issuer && !registered.issuer_is_string() {
            return Err(refused(NOT_A_STRING_ISSUER));
        }
        Ok(())
    }
}

/// Whether each registered time claim in a token's payload (`exp`, `nbf`,
/// `iat`) is absent or a whole number of seconds: a non-negative JSON
/// integer. `payload_json` is the payload's JSON text, its second segment
/// base64url-decoded.
///
/// The rule [`ClaimChecks::with_integer_time_claims`] applies, public for a
/// verifier that reads a token's claims some other way and wants the same
/// one. A fraction (`3600.0` and `1.8e9` included), a negative number, a
/// boolean, a string, an array, an object and `null` fail; so does a payload
/// that is not a JSON object, or that names one of the three claims twice
/// (stricter than a JSON map, which keeps the last). Only the type is
/// checked: comparing `exp` and `nbf` with the clock is the verifier's job,
/// and every other claim is ignored.
///
/// **Why bytes, not a `serde_json::Value`:** a `Value` does not keep a
/// claim's JSON type. A struct of `Option`s reads `null` as absent, and with
/// serde_json's `raw_value` feature on anywhere in the graph (axum turns it
/// on), the object `{"$serde_json::private::RawValue":"0"}` becomes
/// `Value::Number(0)`, a whole number to `as_u64`. This reads each claim's
/// type as the JSON text has it.
///
/// ```
/// use stridelabs_auth::time_claims_are_whole_seconds;
///
/// assert!(time_claims_are_whole_seconds(br#"{"exp":1800000000,"iat":0}"#));
/// assert!(time_claims_are_whole_seconds(br#"{"exp":1800000000,"sub":"s"}"#));
/// assert!(!time_claims_are_whole_seconds(br#"{"exp":1800000000,"nbf":null}"#));
/// assert!(!time_claims_are_whole_seconds(br#"{"exp":3600.0}"#));
/// assert!(!time_claims_are_whole_seconds(br#"{"exp":1,"exp":2}"#));
/// ```
pub fn time_claims_are_whole_seconds(payload_json: &[u8]) -> bool {
    RegisteredClaims::read::<true, false>(payload_json)
        .is_some_and(|claims| claims.are_whole_seconds())
}

/// Whether the `iss` in a token's payload is absent or a JSON string.
/// `payload_json` is the payload's JSON text, its second segment
/// base64url-decoded.
///
/// The rule [`ClaimChecks::with_string_issuer`] applies, public for a
/// verifier that reads a token's claims some other way and wants the same
/// one, as [`time_claims_are_whole_seconds`] is for the time claims. An
/// array (one holding only the issuer included), a number, a boolean, an
/// object and `null` fail; so does a payload that is not a JSON object, or
/// that names `iss` twice. Only the type is checked: requiring `iss` and
/// comparing it with the issuer is the verifier's job (an absent one passes
/// here), and every other claim is ignored, the time claims included
/// whatever their value (`1e400` too). An `iss` serde_json cannot read at
/// all (`1e400`) fails. It reads the payload's JSON text, not a
/// `serde_json::Value`, for the reason [`time_claims_are_whole_seconds`]
/// gives.
///
/// ```
/// use stridelabs_auth::issuer_is_a_string;
///
/// assert!(issuer_is_a_string(br#"{"iss":"https://auth.example.com","exp":1}"#));
/// assert!(issuer_is_a_string(br#"{"exp":1800000000,"sub":"s"}"#));
/// assert!(!issuer_is_a_string(br#"{"iss":["https://auth.example.com"]}"#));
/// assert!(!issuer_is_a_string(br#"{"iss":null}"#));
/// assert!(!issuer_is_a_string(br#"{"iss":"a","iss":"a"}"#));
/// ```
pub fn issuer_is_a_string(payload_json: &[u8]) -> bool {
    RegisteredClaims::read::<false, true>(payload_json)
        .is_some_and(|claims| claims.issuer_is_string())
}

/// The registered claims a type rule reads (`exp`, `nbf` and `iat` for the
/// time rule, `iss` for the issuer rule), each as its JSON type: `None` when
/// absent, or when no rule asked for it. One read serves every rule that is
/// on, and reads only their claims ([`ReadFor`]). Read from a JSON object
/// only (an array in field order, which serde's derive would take, is an
/// error), and a claim it reads named twice is an error.
#[derive(Default)]
struct RegisteredClaims {
    exp: Option<JsonType>,
    nbf: Option<JsonType>,
    iat: Option<JsonType>,
    iss: Option<JsonType>,
}

impl RegisteredClaims {
    /// `payload_json`'s registered claims for the rules asked for
    /// ([`ReadFor`]), or `None` when it is not one JSON object, or names one
    /// of those claims twice, or holds one serde_json cannot read.
    fn read<const TIME: bool, const ISSUER: bool>(payload_json: &[u8]) -> Option<RegisteredClaims> {
        serde_json::from_slice::<ReadFor<TIME, ISSUER>>(payload_json)
            .ok()
            .map(|read| read.0)
    }

    /// [`RegisteredClaims::read`] on `token`'s payload, decoded as
    /// jsonwebtoken decodes it.
    fn read_token<const TIME: bool, const ISSUER: bool>(token: &str) -> Option<RegisteredClaims> {
        // "Insecure" only in that it checks nothing: `decode` just did.
        jsonwebtoken::dangerous::insecure_decode_claims::<ReadFor<TIME, ISSUER>>(token)
            .ok()
            .map(|read| read.0)
    }

    /// [`ClaimChecks::with_integer_time_claims`]'s rule: each time claim
    /// absent or a non-negative integer.
    fn are_whole_seconds(&self) -> bool {
        [self.exp, self.nbf, self.iat]
            .into_iter()
            .all(|time| time.is_none_or(|time| time == JsonType::UnsignedInteger))
    }

    /// [`ClaimChecks::with_string_issuer`]'s rule: `iss` absent or a string.
    fn issuer_is_string(&self) -> bool {
        self.iss.is_none_or(|iss| iss == JsonType::String)
    }
}

/// [`RegisteredClaims`] as the rules asked for read them: `TIME` reads `exp`,
/// `nbf` and `iat`, `ISSUER` reads `iss`.
///
/// Every other member, a claim of a rule not asked for among them, is
/// skipped unread, as the time rule's reader has always skipped `iss`: any
/// JSON value passes, `1e400` included (a number serde_json cannot hold,
/// which fails a [`JsonType`] read), and naming it twice is no error. So
/// each rule reads a payload as it would alone: a predicate's verdict never
/// depends on the other rule's claims, and a rule that is off never refuses
/// a token.
struct ReadFor<const TIME: bool, const ISSUER: bool>(RegisteredClaims);

impl<'de, const TIME: bool, const ISSUER: bool> Deserialize<'de> for ReadFor<TIME, ISSUER> {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ReadFor<TIME, ISSUER>, D::Error> {
        struct Visitor<const TIME: bool, const ISSUER: bool>;

        impl<'de, const TIME: bool, const ISSUER: bool> serde::de::Visitor<'de> for Visitor<TIME, ISSUER> {
            type Value = ReadFor<TIME, ISSUER>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<ReadFor<TIME, ISSUER>, A::Error> {
                let mut claims = RegisteredClaims::default();
                // An owned key: one with an escape (`"\u0065xp"`) is `exp`.
                while let Some(key) = map.next_key::<String>()? {
                    let (name, slot) = match key.as_str() {
                        "exp" if TIME => ("exp", &mut claims.exp),
                        "nbf" if TIME => ("nbf", &mut claims.nbf),
                        "iat" if TIME => ("iat", &mut claims.iat),
                        "iss" if ISSUER => ("iss", &mut claims.iss),
                        // Not asked for: skipped unread.
                        _ => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                            continue;
                        }
                    };
                    if slot.is_some() {
                        return Err(serde::de::Error::duplicate_field(name));
                    }
                    // `JsonType` itself, not `Option<JsonType>`, which would
                    // read `null` as absent.
                    *slot = Some(map.next_value::<JsonType>()?);
                }
                Ok(ReadFor(claims))
            }
        }

        deserializer.deserialize_map(Visitor::<TIME, ISSUER>)
    }
}

/// A claim's JSON type, read from the JSON itself: only as much as a type
/// rule asks. A number serde_json cannot hold (`1e400`, out of an `f64`'s
/// range) has none: reading it fails, as it always has for a time claim
/// under the time rule. [`ReadFor`] never reads a claim of a rule that is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonType {
    /// A non-negative integer.
    UnsignedInteger,
    /// A string, escaped or not.
    String,
    /// Anything else: a negative integer, a float, a boolean, `null`, an
    /// array or an object (the raw-value object included). (With
    /// serde_json's `arbitrary_precision` on, which nothing here enables, an
    /// integer that fits a `u64` still arrives as one; a float or a larger
    /// integer arrives as an object and is refused, so the time rule still
    /// fails closed.)
    Other,
}

impl<'de> Deserialize<'de> for JsonType {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<JsonType, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = JsonType;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value")
            }

            // serde_json reports a non-negative integer here and nowhere else.
            fn visit_u64<E>(self, _: u64) -> Result<JsonType, E> {
                Ok(JsonType::UnsignedInteger)
            }

            fn visit_i64<E>(self, _: i64) -> Result<JsonType, E> {
                Ok(JsonType::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<JsonType, E> {
                Ok(JsonType::Other)
            }

            fn visit_bool<E>(self, _: bool) -> Result<JsonType, E> {
                Ok(JsonType::Other)
            }

            // Every JSON string: serde_json reports one without an escape to
            // `visit_borrowed_str` and an unescaped copy to `visit_str`, and
            // serde forwards `visit_borrowed_str` and `visit_string` here.
            fn visit_str<E>(self, _: &str) -> Result<JsonType, E> {
                Ok(JsonType::String)
            }

            fn visit_unit<E>(self) -> Result<JsonType, E> {
                Ok(JsonType::Other)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<JsonType, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(JsonType::Other)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<JsonType, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(JsonType::Other)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// [`Audience::IfPresent`]'s rule, on the payload of a token jsonwebtoken has
/// just verified, read again with its own payload decoding.
fn audience_if_present(token: &str, audience: &str) -> bool {
    /// The `aud` member, `null` included: `Some(Json::Null)` is not absent.
    #[derive(Deserialize)]
    struct AudMember {
        #[serde(default, deserialize_with = "present")]
        aud: Option<Json>,
    }

    fn present<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Json>, D::Error> {
        Json::deserialize(deserializer).map(Some)
    }

    // "Insecure" only in that it checks nothing: `decode` just did.
    let member = jsonwebtoken::dangerous::insecure_decode_claims::<AudMember>(token).ok();
    match member.map(|member| member.aud) {
        None => false,
        Some(None) => true,
        Some(Some(aud)) => aud.names_audience(audience),
    }
}

/// [`ClaimChecks::with_access_token_type`]'s rule, on the header of a token
/// jsonwebtoken has just verified: `typ` present once, a JSON string, and an
/// access token's ([`is_access_token_type`]).
///
/// The header is read member by member rather than through jsonwebtoken's
/// `Header`, which cannot tell a `typ` named twice from one named once.
fn typed_access_token(token: &str) -> bool {
    /// The header's `typ` string, `None` when absent or `null`. Reading
    /// fails on a second `typ`, and on one of any other type.
    struct Typ(Option<String>);

    impl<'de> Deserialize<'de> for Typ {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Typ, D::Error> {
            struct Visitor;

            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Typ;

                fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    formatter.write_str("a JSON object")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Typ, A::Error> {
                    let (mut seen, mut typ) = (false, None);
                    // An owned key: one with an escape (`"\u0074yp"`) is `typ`.
                    while let Some(key) = map.next_key::<String>()? {
                        if key != "typ" {
                            map.next_value::<serde::de::IgnoredAny>()?;
                            continue;
                        }
                        if seen {
                            return Err(serde::de::Error::duplicate_field("typ"));
                        }
                        seen = true;
                        typ = map.next_value::<Option<String>>()?;
                    }
                    Ok(Typ(typ))
                }
            }

            deserializer.deserialize_map(Visitor)
        }
    }

    let Some(header) = token.split('.').next() else {
        return false;
    };
    let Ok(header_json) = URL_SAFE_NO_PAD.decode(header) else {
        return false;
    };
    match serde_json::from_slice::<Typ>(&header_json) {
        Ok(Typ(Some(typ))) => is_access_token_type(&typ),
        _ => false,
    }
}

/// Whether a header's `typ` is `at+jwt` or `application/at+jwt`, in any ASCII
/// case.
fn is_access_token_type(typ: &str) -> bool {
    typ.eq_ignore_ascii_case("at+jwt") || typ.eq_ignore_ascii_case("application/at+jwt")
}

impl fmt::Debug for ClaimChecks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimChecks")
            .field("issuer", &redact_issuer(&self.issuer))
            .field("audience", &self.audience)
            .field("leeway", &self.leeway)
            .field("validate_nbf", &self.validate_nbf)
            .field("integer_time_claims", &self.integer_time_claims)
            .field("string_issuer", &self.string_issuer)
            .field("access_token_type", &self.access_token_type)
            .field("algorithms", &self.algorithms)
            .finish()
    }
}

/// The claims this crate reads. Anything else in the token is ignored.
///
/// slauth writes `email` and `name` only when the grant holds the `email`
/// and `profile` scopes, and both are declared optional here so that a token
/// which omits them fails the *documented* check ([`AuthError::MissingEmail`])
/// rather than a deserialization error — the distinction matters when
/// reading a log.
#[derive(Debug, Clone, Deserialize)]
pub struct Claims {
    /// The OIDC subject. `default` so an absent claim arrives as `""` and is
    /// rejected by the same check as an empty one.
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

/// A caller whose token passed every check.
///
/// `sub` is an **opaque** stable identifier for the end user at the issuer.
/// In a slauth deployment it happens to be the Kratos identity UUID, and
/// services key their user rows on it — but that is a fact about that
/// deployment, not a promise of this type. Nothing here parses it.
#[derive(Debug, Clone)]
pub struct VerifiedIdentity {
    pub sub: String,
    /// Non-empty, guaranteed.
    pub email: String,
    /// May be empty: a display name is not something to reject a login over.
    pub name: String,
}

/// Verifies access tokens against a cached JWKS: slauth's
/// ([`Verifier::new`]), or another issuer's under rules of the consumer's
/// choosing ([`Verifier::for_issuer`], or [`Verifier::with_cache`] over a
/// cache the consumer built).
///
/// Cheap to clone (two `Arc`s), and **meant to be cloned rather than rebuilt**:
/// the key cache lives inside, so a verifier constructed per request would
/// fetch the JWKS per request. Build one in the service's application state
/// and clone it from there.
#[derive(Debug, Clone)]
pub struct Verifier {
    inner: Arc<Inner>,
    /// What `verify_bearer_claims` checks: derived from the config by
    /// `Verifier::new`, the consumer's own by `Verifier::for_issuer`. Outside
    /// `inner`, so that [`Verifier::with_access_token_type`] can set it on a
    /// verifier already built; copied on write if the verifier was cloned.
    checks: Arc<ClaimChecks>,
    /// What is checked before the key lookup: outside the `Arc`, so that
    /// [`Verifier::screen`] can set it on a verifier already built.
    screen: ScreenPolicy,
}

// `Debug` stays derived here and on `Verifier`: every URL either holds is
// inside `SlauthConfig`, `ClaimChecks` (the issuer) or `JwksCache`, whose own
// `Debug` impls redact it. `jwks::tests::debug_never_renders_url_material`
// renders a `Verifier::new` verifier, and
// `verify::tests::a_for_issuer_verifier_never_debugs_url_material` a
// `Verifier::for_issuer` one, to hold the composition to that.
#[derive(Debug)]
struct Inner {
    config: SlauthConfig,
    jwks: JwksCache,
}

impl Verifier {
    /// Build a verifier for `config`, fetching keys with `http`.
    ///
    /// The [`JwksCache`] is constructed **here**, from `config.jwks_url`,
    /// rather than being accepted as an argument. A cache pointed at one
    /// issuer and a config naming another is a hole that no amount of
    /// verification logic can close, so the two cannot be supplied
    /// separately.
    ///
    /// Its claim rules are slauth's: `iss` equal to `config.issuer`, `aud`
    /// required and equal to `config.audience`, a 60 s leeway, and `nbf` not
    /// checked ([`Verifier::claim_checks`]). The key set is cached for
    /// [`crate::JWKS_TTL`].
    pub fn new(config: SlauthConfig, http: reqwest::Client) -> Verifier {
        let jwks = JwksCache::new(config.jwks_url.clone(), http);
        let checks = ClaimChecks::slauth(&config.issuer, &config.audience);
        Verifier::from_parts(config, checks, jwks)
    }

    fn from_parts(config: SlauthConfig, checks: ClaimChecks, jwks: JwksCache) -> Verifier {
        Verifier {
            inner: Arc::new(Inner { config, jwks }),
            checks: Arc::new(checks),
            screen: ScreenPolicy::default(),
        }
    }

    /// Build a verifier for tokens from `checks`' issuer, under `checks`'
    /// rules, fetching that issuer's keys from `jwks_url` with `http`.
    ///
    /// For an issuer that is not slauth, or not slauth's rules: a token
    /// without an `aud` ([`Audience::NotValidated`]), a zero leeway, `nbf`
    /// checked. The signature side is [`Verifier::new`]'s, from the same
    /// code: RS256 only, a `kid` required, and only a key fit for RS256
    /// signatures under it, unless `checks` accept another algorithm
    /// ([`ClaimChecks::with_algorithms`]).
    ///
    /// The [`JwksCache`] is constructed here, as [`Verifier::new`] does and
    /// for the same reason: no cache for one issuer can be paired with rules
    /// for another. It is cached for `jwks_ttl`, or [`crate::JWKS_TTL`] when
    /// `None` ([`JwksCache::with_ttl`] says what other values do), with every
    /// other bound of the cache contract ([`crate::jwks`]) at its default: a
    /// key set is never served past its TTL, is refreshed ahead of it, and a
    /// lookup once it has expired and cannot be refetched is
    /// [`AuthError::Jwks`], a 5xx at the consumer.
    ///
    /// [`Verifier::config`] on the result is synthesized from the arguments;
    /// see there.
    pub fn for_issuer(
        checks: ClaimChecks,
        jwks_url: impl Into<String>,
        jwks_ttl: Option<Duration>,
        http: reqwest::Client,
    ) -> Verifier {
        let mut jwks = JwksCache::new(jwks_url, http);
        if let Some(ttl) = jwks_ttl {
            jwks = jwks.with_ttl(ttl);
        }
        Verifier::with_cache(checks, jwks)
    }

    /// Build a verifier for tokens from `checks`' issuer, under `checks`'
    /// rules, with keys from `cache`: [`Verifier::for_issuer`] over a
    /// [`JwksCache`] the consumer built, so that its refetch interval, its
    /// HTTP client and its opt-in settings
    /// ([`JwksCache::report_unusable_keys`]) are the consumer's.
    ///
    /// **Pairing the cache with the rules is the caller's job here**: a cache
    /// reading one issuer's key set under `checks` for another is a hole no
    /// verification logic closes, which is why [`Verifier::new`] and
    /// [`Verifier::for_issuer`] build theirs from the URL they are given.
    /// Build the cache from the same configuration as the issuer, and hand
    /// it to one verifier: the verifier owns it from here on.
    ///
    /// [`Verifier::config`] on the result is synthesized, as for
    /// [`Verifier::for_issuer`], with the cache's JWKS URL.
    ///
    /// ```no_run
    /// # async fn example(http: reqwest::Client, token: &str)
    /// # -> Result<(), stridelabs_auth::AuthError> {
    /// use std::time::Duration;
    ///
    /// use stridelabs_auth::{Audience, ClaimChecks, JwksCache, ScreenPolicy, Verifier};
    ///
    /// let cache = JwksCache::new("https://auth.example.com/.well-known/jwks.json", http)
    ///     .with_ttl(Duration::from_secs(3600))
    ///     .report_unusable_keys(true);
    /// let checks = ClaimChecks::new(
    ///     "https://auth.example.com",
    ///     Audience::IfPresent("my-service".into()),
    /// )
    /// .with_leeway(Duration::ZERO);
    /// let verifier = Verifier::with_cache(checks, cache).screen(ScreenPolicy::Strict);
    ///
    /// let claims: serde_json::Value = verifier.verify_bearer_claims(token).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_cache(checks: ClaimChecks, cache: JwksCache) -> Verifier {
        let config = SlauthConfig {
            issuer: checks.issuer.clone(),
            jwks_url: cache.jwks_url().to_owned(),
            audience: match &checks.audience {
                Audience::Required(audience) | Audience::IfPresent(audience) => audience.clone(),
                Audience::NotValidated => NOT_VALIDATED_AUDIENCE.to_owned(),
            },
            pat_validate_url: None,
        };
        Verifier::from_parts(config, checks, cache)
    }

    /// This verifier with `policy` deciding what is checked before a token's
    /// key is looked up ([`ScreenPolicy::Basic`] by default, what every
    /// verifier has always done). [`ScreenPolicy::Strict`] refuses a
    /// malformed, oversized or `crit`-bearing token, one signed with an
    /// algorithm the verifier does not accept, or one with an empty or
    /// oversized `kid`, before the lookup, so with no fetch and never with an
    /// outage's error ([`crate::screen`]).
    #[must_use]
    pub fn screen(mut self, policy: ScreenPolicy) -> Verifier {
        self.screen = policy;
        self
    }

    /// What this verifier checks before a key lookup ([`Verifier::screen`]).
    pub fn screen_policy(&self) -> ScreenPolicy {
        self.screen
    }

    /// The configuration this verifier was built with.
    ///
    /// For a [`Verifier::for_issuer`] or [`Verifier::with_cache`] verifier,
    /// which takes no [`SlauthConfig`], one synthesized from its arguments,
    /// and **informational only**: its issuer and JWKS URL, no
    /// `pat_validate_url`, and `audience` the [`Audience::Required`] or
    /// [`Audience::IfPresent`] value, or under [`Audience::NotValidated`] a
    /// sentinel no issuer mints (the string `"\0audience not validated"`,
    /// which starts with a NUL character; never empty). It does not hold this
    /// verifier's rules; read [`Verifier::claim_checks`] for those.
    ///
    /// **Do not rebuild a `for_issuer` verifier with `Verifier::new(config)`.**
    /// That applies slauth's rules ([`Verifier::new`]): `aud` required, a
    /// 60 s leeway and `nbf` unchecked, not this verifier's leeway or `nbf`
    /// setting. Under [`Audience::Required`] or [`Audience::IfPresent`] the
    /// result can accept tokens this verifier refuses: up to 60 s past their
    /// `exp` where this one's leeway is smaller, or with an `nbf` still ahead
    /// where this one checks it. Under [`Audience::NotValidated`] the
    /// sentinel makes it refuse every token a real issuer mints, so that
    /// mistake fails closed, but it is still not this verifier. Clone the
    /// verifier instead.
    pub fn config(&self) -> &SlauthConfig {
        &self.inner.config
    }

    /// The claim rules [`Verifier::verify_bearer_claims`] applies: the
    /// [`ClaimChecks`] a [`Verifier::for_issuer`] verifier was built with, or
    /// for a [`Verifier::new`] one, slauth's (`config.issuer`, `aud` required
    /// and equal to `config.audience`, a 60 s leeway, `nbf` not checked).
    ///
    /// Handy for [`Verifier::claims_with_jwks_checked`] in a test of the
    /// consumer's own wiring.
    pub fn claim_checks(&self) -> &ClaimChecks {
        &self.checks
    }

    /// This verifier with [`ClaimChecks::with_access_token_type`] set to
    /// `on` in its claim rules, everything else about them unchanged: the
    /// way to require `typ: at+jwt` of a [`Verifier::new`] verifier, whose
    /// rules are built for it. (A [`Verifier::for_issuer`] or
    /// [`Verifier::with_cache`] verifier can take it in its
    /// [`ClaimChecks`] instead; this sets the same flag.)
    ///
    /// Off by default; [`ClaimChecks::with_access_token_type`] says when it
    /// is safe to turn on.
    #[must_use]
    pub fn with_access_token_type(mut self, on: bool) -> Verifier {
        Arc::make_mut(&mut self.checks).access_token_type = on;
        self
    }

    /// Verify a bearer token's value (the part after `Bearer `).
    ///
    /// Everything [`Verifier::verify_bearer_claims`] checks, under this
    /// verifier's [`ClaimChecks`], then [`VerifiedIdentity`]'s rules: a
    /// non-empty `email` and a non-empty `sub`. On a [`Verifier::for_issuer`]
    /// verifier they apply as-is, so this is meaningful only for an issuer
    /// whose access tokens carry an email: WorkOS's carry none by default,
    /// and every one would be [`AuthError::MissingEmail`].
    ///
    /// **slauth's access tokens carry `email` only when the grant holds the
    /// `email` scope** (from its plan-032 token release: identity claims
    /// follow the scope). Every connector's token, an MCP client's included,
    /// has none, so this refuses all of them as [`AuthError::MissingEmail`],
    /// and a first-party client that does not ask for `email` gets the same.
    /// Use [`Verifier::verify_bearer_claims`] with a claims type of your own
    /// (its `email` optional) wherever such a token may arrive, and check
    /// `sub` yourself.
    ///
    /// May fetch the issuer's JWKS; see [`crate::jwks`] for when.
    pub async fn verify_bearer(&self, token: &str) -> Result<VerifiedIdentity, AuthError> {
        let claims: Claims = self.verify_bearer_claims(token).await?;
        identity_from(claims)
    }

    /// Verify a bearer token's value and return its claims as `C`, with none
    /// of [`Verifier::verify_bearer`]'s identity checks.
    ///
    /// The cryptographic and spec-claim checks are the same ones, from the
    /// same code: this verifier's [`ScreenPolicy`] ([`Verifier::screen`]; by
    /// default a header that parses and carries a `kid`, else
    /// [`AuthError::MalformedToken`] or [`AuthError::MissingKid`]), key
    /// selection by `kid`, the RS256 signature (or that of another algorithm
    /// its checks accept: [`ClaimChecks::with_algorithms`]), then this
    /// verifier's [`ClaimChecks`] ([`Verifier::claim_checks`]): for a
    /// [`Verifier::new`] verifier, `exp`, `iss` and `aud`, all three
    /// required. Over a cache that reports unusable keys
    /// ([`JwksCache::report_unusable_keys`]), a key is selected only if it
    /// can verify RS256 (its labels, and `n` and `e` as aws-lc-rs accepts them), and a
    /// kid with no such key is [`AuthError::UnusableKey`]; otherwise the
    /// selection is [`Verifier::claims_with_jwks_checked`]'s. What is **not**
    /// checked is anything about `email` or `sub`:
    /// those are [`VerifiedIdentity`]'s contract, and a token for another
    /// purpose (an MCP access token, whose audience is a resource URL and
    /// whose email is optional) has different claim rules. The caller owns
    /// them, including rejecting an empty `sub` if its rows are keyed on it.
    ///
    /// A claims shape that doesn't deserialize into `C` is
    /// [`AuthError::InvalidToken`] ("claims are malformed"), never the serde
    /// message, which can quote the offending value.
    ///
    /// May fetch the issuer's JWKS; see [`crate::jwks`] for when.
    pub async fn verify_bearer_claims<C: DeserializeOwned>(
        &self,
        token: &str,
    ) -> Result<C, AuthError> {
        let screened = screened(token, self.screen, self.checks.algorithms())?;
        self.inner
            .jwks
            .screened_claims(token, screened, &self.checks)
            .await
    }

    /// The whole of verification, minus the network.
    ///
    /// An associated function, not a method: it takes no `self`, does no I/O,
    /// and is public so a consumer can test its own wiring — or verify a token
    /// against a key set it obtained some other way — without a
    /// [`Verifier`] or an HTTP client.
    ///
    /// Checks, in order: everything [`Verifier::claims_with_jwks`] checks,
    /// then a non-empty `email` claim and a non-empty `sub` claim.
    pub fn verify_with_jwks(
        token: &str,
        jwks: &JwkSet,
        kid: &str,
        issuer: &str,
        audience: &str,
    ) -> Result<VerifiedIdentity, AuthError> {
        let claims: Claims = Verifier::claims_with_jwks(token, jwks, kid, issuer, audience)?;
        identity_from(claims)
    }

    /// [`Verifier::verify_bearer_claims`] minus the network, for a
    /// [`Verifier::new`] verifier: the token's claims as `C`, after every
    /// cryptographic and spec-claim check and no claim semantics beyond them.
    ///
    /// Checks, in order: the set holds a key under `kid` that is fit for RS256
    /// signatures (an RSA key whose `alg`, `use` and `key_ops`, where present,
    /// allow it); the key is usable; RS256 signature; `exp` (60 s leeway);
    /// `iss` equals `issuer`; `aud` contains `audience`. `exp`, `iss` and
    /// `aud` must be present; `nbf` is not checked. Nothing about `email` or
    /// `sub` — the caller owns those (see [`Verifier::verify_bearer_claims`]).
    ///
    /// [`Verifier::claims_with_jwks_checked`] with slauth's rules
    /// ([`Verifier::claim_checks`] on a [`Verifier::new`] verifier); the one
    /// copy of the logic is there.
    pub fn claims_with_jwks<C: DeserializeOwned>(
        token: &str,
        jwks: &JwkSet,
        kid: &str,
        issuer: &str,
        audience: &str,
    ) -> Result<C, AuthError> {
        Verifier::claims_with_jwks_checked(token, jwks, kid, &ClaimChecks::slauth(issuer, audience))
    }

    /// The whole of claims verification minus the network, under `checks`:
    /// the token's claims as `C`, after every cryptographic check and the
    /// spec-claim rules `checks` sets, and no claim semantics beyond them.
    ///
    /// Checks, in order: the set holds a key under `kid` that is fit for RS256
    /// signatures (an RSA key whose `alg`, `use` and `key_ops`, where present,
    /// allow it); the key is usable; RS256 signature (no other algorithm,
    /// `none` and HS256 included, and not RS256 either if `checks` leave it
    /// out: [`ClaimChecks::with_algorithms`]); `exp` and, if `checks` says so,
    /// `nbf`, with its leeway; `iss` equals its issuer exactly; under
    /// [`Audience::Required`], `aud` contains the audience, and under
    /// [`Audience::IfPresent`], a present `aud` does. `exp` and `iss` must be
    /// present, and `aud` under [`Audience::Required`]. Nothing about `email`
    /// or `sub` — the caller owns those (see
    /// [`Verifier::verify_bearer_claims`]). [`ClaimChecks`] has the details.
    ///
    /// Failures are [`AuthError::UnknownKid`] (no key fit for RS256 under
    /// `kid`), [`AuthError::Jwks`] (a fit key that cannot be used: the
    /// issuer's fault) or [`AuthError::InvalidToken`] with a fixed phrase,
    /// never text from the token.
    pub fn claims_with_jwks_checked<C: DeserializeOwned>(
        token: &str,
        jwks: &JwkSet,
        kid: &str,
        checks: &ClaimChecks,
    ) -> Result<C, AuthError> {
        let key = fit_key(jwks, kid)?;
        checks.claims(token, &key)
    }
}

/// Here and not beside the cache, which holds no policy: these are where a
/// token, the fetched keys and the checks meet.
impl JwksCache {
    /// Verify `token` against this cache's keys and return its claims as `C`:
    /// `screen` before the key lookup, the lookup, the signature, then
    /// `checks`. [`Verifier::verify_bearer_claims`] for a consumer that holds
    /// a cache and its checks itself, and the way for several `checks` (an
    /// API's and an MCP endpoint's, say, one of them accepting an algorithm
    /// the other does not) to share one cache.
    ///
    /// One thing is stricter than a [`Verifier`]: an empty `kid` is
    /// [`AuthError::MissingKid`] under either screen, where a verifier's
    /// [`ScreenPolicy::Basic`] looks an RS256 token's up.
    ///
    /// # Which refusal
    ///
    /// Under [`ClaimChecks::algorithms`] that hold ML-DSA-44, for a token
    /// whose algorithm and published key disagree:
    ///
    /// | the token | refusal |
    /// |---|---|
    /// | its `alg` is not one `checks` accept | [`AuthError::InvalidToken`] (or [`AuthError::MalformedToken`] for one jsonwebtoken does not know), before any lookup |
    /// | its `kid` has a usable key, but of another algorithm | [`AuthError::InvalidToken`] ("algorithm is not accepted"), with no refetch |
    /// | its `kid` has no usable key of either kind | [`AuthError::UnknownKid`], or [`AuthError::Jwks`] for an RS256 token whose RSA key cannot be built; over a cache that reports unusable keys, [`AuthError::UnusableKey`] |
    /// | its `kid` is in no set, or was retired | [`JwksCache::jwks_for_kid`]'s |
    ///
    /// Of several keys under one `kid`, the first usable one for the token's
    /// algorithm verifies it. With RS256 alone, the default, every answer is
    /// what it was before there was a choice.
    ///
    /// May fetch the issuer's JWKS; see [`crate::jwks`] for when, and for the
    /// Tokio runtime it needs.
    ///
    /// ```no_run
    /// # async fn example(http: reqwest::Client, token: &str)
    /// # -> Result<(), stridelabs_auth::AuthError> {
    /// use stridelabs_auth::{Audience, ClaimChecks, JwksCache, ScreenPolicy};
    ///
    /// let cache = JwksCache::new("https://auth.example.com/.well-known/jwks.json", http);
    /// let checks = ClaimChecks::new(
    ///     "https://auth.example.com",
    ///     Audience::Required("my-service".into()),
    /// )
    /// .with_slauth_algorithms();
    ///
    /// let claims: serde_json::Value =
    ///     cache.verify_claims(token, ScreenPolicy::Strict, &checks).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn verify_claims<C: DeserializeOwned>(
        &self,
        token: &str,
        screen: ScreenPolicy,
        checks: &ClaimChecks,
    ) -> Result<C, AuthError> {
        let screened = screened(token, screen, checks.algorithms())?;
        if screened.kid().is_empty() {
            return Err(AuthError::MissingKid);
        }
        self.screened_claims(token, screened, checks).await
    }

    /// The rest of [`JwksCache::verify_claims`], for a token already screened
    /// under `checks`' algorithms.
    async fn screened_claims<C: DeserializeOwned>(
        &self,
        token: &str,
        screened: Screened,
        checks: &ClaimChecks,
    ) -> Result<C, AuthError> {
        let accepts_ml_dsa = checks.accepts(SigningAlgorithm::MlDsa44);
        let keys = self.keys_for_kid(screened.kid(), accepts_ml_dsa).await?;
        // The key under the kid is for an algorithm the header does not name.
        let another_algorithms = || invalid_token(&ErrorKind::InvalidAlgorithm.into());
        match screened {
            Screened::Jwt { kid } => {
                if accepts_ml_dsa && !keys.has_rs256_key(&kid) && keys.ml_dsa_key(&kid).is_some() {
                    return Err(another_algorithms());
                }
                let key = if self.reports_unusable_keys() {
                    usable_key(&keys.set, &kid)?
                } else {
                    fit_key(&keys.set, &kid)?
                };
                checks.claims(token, &key)
            }
            Screened::MlDsa44 { kid, typ } => match keys.ml_dsa_key(&kid) {
                Some(key) => checks.ml_dsa_claims(token, key, typ.as_deref()),
                None if keys.has_rs256_key(&kid) => Err(another_algorithms()),
                None => Err(AuthError::UnknownKid),
            },
        }
    }
}

/// The key under `kid` that may verify an RS256 signature, as every verifier
/// has always chosen it ([`Verifier::claims_with_jwks_checked`]).
fn fit_key(jwks: &JwkSet, kid: &str) -> Result<DecodingKey, AuthError> {
    // Only a key the issuer published for RS256 signatures may verify one.
    // `DecodingKey::from_jwk` ignores the JWK's `alg`, `use` and `key_ops`,
    // so without this an RSA key labelled for encryption (`use: enc`,
    // `alg: RSA-OAEP`, or a label jsonwebtoken 11 parses as
    // `UNKNOWN_ALGORITHM` where 9 rejected the whole set) would verify a
    // token naming its kid. A kid with no fit key is `UnknownKid` (401),
    // not `Jwks` (500): there is no signature-verification key by that
    // name, the same verdict as a kid missing from the set; and the kid is
    // the caller's choice, so a 500 would let anyone raise this service's
    // error rate against an issuer that publishes encryption keys
    // alongside its signing keys. Keys sharing a kid are all considered,
    // so an encryption key listed first does not hide the signing key.
    // (A cache that reports unusable keys answers that case itself, once
    // per refetch floor at most: `usable_key`.)
    let jwk = keys_under(jwks, kid)
        .find(|jwk| rs256_parameters(jwk).is_ok())
        .ok_or(AuthError::UnknownKid)?;
    // A key the issuer published but we can't build a verifier from is the
    // issuer's problem, not the caller's — hence `Jwks`, which maps to a
    // 5xx, and not a 401 blaming a token that never got to be checked.
    DecodingKey::from_jwk(jwk)
        .map_err(|_| AuthError::Jwks("key set contains an unusable signing key".into()))
}

/// The first key under `kid` that can verify an RS256 signature
/// ([`first_rs256_key`]), over a cache that reports unusable keys: that cache
/// served this set because it holds one, so a kid with none is
/// [`AuthError::UnusableKey`] (the first key's reason) only defensively.
fn usable_key(jwks: &JwkSet, kid: &str) -> Result<DecodingKey, AuthError> {
    first_rs256_key(keys_under(jwks, kid))
        .map_err(|reason| reason.map_or(AuthError::UnknownKid, AuthError::UnusableKey))
}

/// The kids in `set` under which no key can verify an RS256 signature, each
/// with the first key's [`UnusableReason`]: what a cache that reports
/// unusable keys refuses ([`JwksCache::report_unusable_keys`]). Computed once
/// per fetched set, off the cache's lock.
pub(crate) fn unusable_kids(set: &JwkSet) -> HashMap<String, UnusableReason> {
    let mut by_kid: HashMap<&str, Vec<&Jwk>> = HashMap::new();
    for jwk in &set.keys {
        if let Some(kid) = jwk.common.key_id.as_deref() {
            by_kid.entry(kid).or_default().push(jwk);
        }
    }
    by_kid
        .into_iter()
        .filter_map(|(kid, keys)| Some((kid.to_owned(), first_rs256_key(keys).err()??)))
        .collect()
}

/// The keys `jwks` publishes under `kid`, in order.
fn keys_under<'a>(jwks: &'a JwkSet, kid: &'a str) -> impl Iterator<Item = &'a Jwk> {
    jwks.keys
        .iter()
        .filter(move |jwk| jwk.common.key_id.as_deref() == Some(kid))
}

/// The first of `keys` that can verify an RS256 signature ([`rs256_key`]),
/// or, when none can, the first one's reason (`None`: no keys at all).
fn first_rs256_key<'a>(
    keys: impl IntoIterator<Item = &'a Jwk>,
) -> Result<DecodingKey, Option<UnusableReason>> {
    let mut first_reason = None;
    for jwk in keys {
        match rs256_key(jwk) {
            Ok(key) => return Ok(key),
            Err(reason) => {
                first_reason.get_or_insert(reason);
            }
        }
    }
    Err(first_reason)
}

/// [`VerifiedIdentity`]'s claim rules, applied to claims that already passed
/// every cryptographic and spec-claim check.
fn identity_from(claims: Claims) -> Result<VerifiedIdentity, AuthError> {
    // Services key their user rows on email (usually a UNIQUE NOT NULL
    // column), so a missing one must be rejected rather than collapsed to
    // "" — which would make every emailless token the same user.
    let email = claims
        .email
        .filter(|email| !email.is_empty())
        .ok_or(AuthError::MissingEmail)?;

    // Hardening over the original implementation this crate replaced,
    // which accepted `sub: ""`. An empty subject is the same
    // collapse-to-one-user failure as an empty email, one layer down.
    if claims.sub.is_empty() {
        return Err(AuthError::MissingSubject);
    }

    Ok(VerifiedIdentity {
        sub: claims.sub,
        email,
        name: claims.name.unwrap_or_default(),
    })
}

/// `jwk`'s RSA parameters, if it is an RSA key its issuer allows for RS256
/// signature verification, else why its type or a label rules that out. An
/// absent `alg`, `use` or `key_ops` allows it (RFC 7517 makes all three
/// optional); a present one must say RS256, say `sig`, or include `verify`.
/// Anything else, an unrecognised label included, rules the key out. An RSA
/// key jsonwebtoken could not parse as one, because its `n` or `e` is missing
/// or not a string, is [`UnusableReason::MalformedComponents`], not `NotRsa`.
fn rs256_parameters(jwk: &Jwk) -> Result<&RSAKeyParameters, UnusableReason> {
    let common = &jwk.common;
    let rsa = match &jwk.algorithm {
        AlgorithmParameters::RSA(rsa) => rsa,
        // jsonwebtoken's untagged catch-all: an RSA key that lacks `n` or `e`,
        // or has one that is not a string, parses as `Other`, not as a
        // failure of the whole set.
        AlgorithmParameters::Other(other)
            if other.fields.get("kty").and_then(serde_json::Value::as_str) == Some("RSA") =>
        {
            return Err(UnusableReason::MalformedComponents);
        }
        _ => return Err(UnusableReason::NotRsa),
    };
    if !common
        .key_algorithm
        .is_none_or(|alg| alg == KeyAlgorithm::RS256)
    {
        return Err(UnusableReason::Alg);
    }
    if !common
        .public_key_use
        .as_ref()
        .is_none_or(|key_use| *key_use == PublicKeyUse::Signature)
    {
        return Err(UnusableReason::Use);
    }
    if !common
        .key_operations
        .as_ref()
        .is_none_or(|ops| ops.contains(&KeyOperations::Verify))
    {
        return Err(UnusableReason::KeyOps);
    }
    Ok(rsa)
}

/// The modulus sizes the RS256 verifier accepts, in bits (aws-lc-rs's
/// `RSA_PKCS1_2048_8192_SHA256`): a key outside them can never verify.
const RS256_MODULUS_BITS: std::ops::RangeInclusive<usize> = 2048..=8192;

/// The public exponent sizes aws-lc accepts, in bits: at least 2 (so no
/// `e = 1`), at most 33 (its limit against slow verification).
const RS256_EXPONENT_BITS: std::ops::RangeInclusive<usize> = 2..=33;

/// `jwk` as an RS256 decoding key, or why it can never be one: what a cache
/// that reports unusable keys checks ([`first_rs256_key`]).
///
/// [`rs256_parameters`] first, then the components must be what the RS256
/// verifier (aws-lc-rs 1.18, on aws-lc) accepts, or verification would
/// refuse every signature as invalid, blaming the token for the key:
///
/// - `n` and `e` unpadded base64url (the decoding `DecodingKey::from_jwk`
///   runs);
/// - each non-empty with no leading zero octet: aws-lc-rs refuses any other
///   encoding of a public component (`public_component_to_bn`), and RFC 7518
///   §6.3.1 requires the minimal form;
/// - `e` odd and 2 to 33 bits long (aws-lc's
///   `is_public_component_of_rsa_key_good`), so 0, 1 and any even exponent
///   never verify;
/// - `n` 2048 to 8192 bits long ([`UnusableReason::ModulusSize`] otherwise)
///   and odd.
///
/// Everything but the size is [`UnusableReason::MalformedComponents`].
fn rs256_key(jwk: &Jwk) -> Result<DecodingKey, UnusableReason> {
    let rsa = rs256_parameters(jwk)?;
    let (Ok(modulus), Ok(exponent)) = (
        URL_SAFE_NO_PAD.decode(&rsa.n),
        URL_SAFE_NO_PAD.decode(&rsa.e),
    ) else {
        return Err(UnusableReason::MalformedComponents);
    };
    // The bit length of a minimal big-endian integer; `None` for one that is
    // empty or starts with a zero octet.
    let bits = |octets: &[u8]| match octets.first() {
        Some(&first) if first != 0 => Some(octets.len() * 8 - first.leading_zeros() as usize),
        _ => None,
    };
    let odd = |octets: &[u8]| octets.last().is_some_and(|last| last & 1 == 1);
    let (Some(modulus_bits), Some(exponent_bits)) = (bits(&modulus), bits(&exponent)) else {
        return Err(UnusableReason::MalformedComponents);
    };
    if !odd(&exponent) || !RS256_EXPONENT_BITS.contains(&exponent_bits) {
        return Err(UnusableReason::MalformedComponents);
    }
    if !RS256_MODULUS_BITS.contains(&modulus_bits) {
        return Err(UnusableReason::ModulusSize);
    }
    if !odd(&modulus) {
        return Err(UnusableReason::MalformedComponents);
    }
    Ok(DecodingKey::from_rsa_raw_components(&modulus, &exponent))
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{decode_header, encode, EncodingKey, Header};
    use serde_json::{json, Value};
    use wiremock::{MockServer, ResponseTemplate};

    use super::*;
    use crate::mock_issuer::{
        issuer, issuer_then, jwks_body, jwks_url_of, primary_body, primary_issuer, requests,
    };
    use crate::test_support::{TestClaims, TestKey, AUDIENCE, ISSUER, PRIMARY_KID};

    fn verify(token: &str) -> Result<VerifiedIdentity, AuthError> {
        Verifier::verify_with_jwks(
            token,
            &TestKey::primary().jwks(),
            PRIMARY_KID,
            ISSUER,
            AUDIENCE,
        )
    }

    fn claims() -> TestClaims {
        TestClaims::new(ISSUER, AUDIENCE)
    }

    #[test]
    fn a_good_token_yields_its_identity() {
        let token = TestKey::primary().mint(
            &claims()
                .subject("kratos-uuid-1")
                .email("u@example.com")
                .name("Test User")
                .build(),
        );

        let identity = verify(&token).expect("valid token");

        assert_eq!(identity.sub, "kratos-uuid-1");
        assert_eq!(identity.email, "u@example.com");
        assert_eq!(identity.name, "Test User");
    }

    #[test]
    fn a_missing_name_is_not_a_rejection() {
        let token = TestKey::primary().mint(&claims().without_name().build());

        assert_eq!(verify(&token).expect("valid token").name, "");
    }

    #[test]
    fn rejects_a_token_missing_its_issuer_or_audience() {
        // `set_issuer`/`set_audience` alone validate those claims only when
        // they are PRESENT — `set_required_spec_claims` is what makes
        // omission fatal. Regression test for a review-found hole (the
        // original implementation this crate replaced had the same gap):
        // without it, dropping `iss` or `aud` from an otherwise-valid token
        // bypassed both checks.
        for claim in ["iss", "aud"] {
            let mut claims = claims()
                .subject("kratos-uuid-1")
                .email("u@example.com")
                .build();
            claims
                .as_object_mut()
                .expect("claims build to an object")
                .remove(claim);

            let token = TestKey::primary().mint(&claims);
            let err = verify(&token).unwrap_err();

            assert!(
                matches!(err, AuthError::InvalidToken(_)),
                "token without {claim} must be rejected, got: {err}"
            );
        }
    }

    #[test]
    fn rejects_a_malformed_token() {
        for garbage in ["", "not.a.jwt", "aaaa"] {
            let err = verify(garbage).unwrap_err();
            assert!(
                matches!(err, AuthError::InvalidToken(_)),
                "{garbage}: {err}"
            );
        }
    }

    #[test]
    fn rejects_an_unknown_kid() {
        let token = TestKey::primary().mint(&claims().build());

        let err = Verifier::verify_with_jwks(
            &token,
            &TestKey::primary().jwks(),
            "no-such-kid",
            ISSUER,
            AUDIENCE,
        )
        .unwrap_err();

        assert!(matches!(err, AuthError::UnknownKid), "{err}");
    }

    #[test]
    fn rejects_a_token_signed_by_another_key() {
        // Signed by key 2 but labelled with key 1's kid: the shape of a
        // forgery, and the reason the signature is checked against the key the
        // *set* names rather than the one the token claims.
        let token = TestKey::secondary().mint_with_kid(PRIMARY_KID, &claims().build());

        let err = verify(&token).unwrap_err();

        assert_eq!(err.to_string(), "token rejected: signature is invalid");
    }

    #[test]
    fn rejects_a_symmetric_algorithm() {
        // HS256 with the public modulus as the "secret" — the classic
        // algorithm-confusion forgery. `Validation::new(RS256)` refuses it.
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(PRIMARY_KID.to_string());
        let token = encode(
            &header,
            &claims().build(),
            &EncodingKey::from_secret(b"public key material"),
        )
        .expect("sign");

        let err = verify(&token).unwrap_err();

        assert!(matches!(err, AuthError::InvalidToken(_)), "{err}");
    }

    #[test]
    fn rejects_a_foreign_issuer() {
        let token =
            TestKey::primary().mint(&TestClaims::new("https://evil.example", AUDIENCE).build());

        let err = verify(&token).unwrap_err();

        assert_eq!(err.to_string(), "token rejected: issuer is not accepted");
    }

    #[test]
    fn rejects_another_services_audience() {
        let token = TestKey::primary().mint(&TestClaims::new(ISSUER, "some-other-app").build());

        let err = verify(&token).unwrap_err();

        assert_eq!(err.to_string(), "token rejected: audience is not accepted");
    }

    #[test]
    fn rejects_an_expired_token() {
        let token = TestKey::primary().mint(&claims().expires_in(-3600).build());

        let err = verify(&token).unwrap_err();

        assert_eq!(err.to_string(), "token rejected: token has expired");
    }

    #[test]
    fn rejects_an_empty_email() {
        let token = TestKey::primary().mint(&claims().email("").build());

        assert!(matches!(
            verify(&token).unwrap_err(),
            AuthError::MissingEmail
        ));
    }

    #[test]
    fn rejects_a_missing_email() {
        let token = TestKey::primary().mint(&claims().without_email().build());

        assert!(matches!(
            verify(&token).unwrap_err(),
            AuthError::MissingEmail
        ));
    }

    #[test]
    fn rejects_an_empty_sub() {
        let token = TestKey::primary().mint(&claims().subject("").build());

        assert!(matches!(
            verify(&token).unwrap_err(),
            AuthError::MissingSubject
        ));
    }

    #[test]
    fn rejects_a_missing_sub() {
        // No `sub` key at all, not just an empty one.
        let mut without_sub = claims().build();
        without_sub
            .as_object_mut()
            .expect("claims are an object")
            .remove("sub");
        let token = TestKey::primary().mint(&without_sub);

        assert!(matches!(
            verify(&token).unwrap_err(),
            AuthError::MissingSubject
        ));
    }

    #[test]
    fn no_error_message_contains_the_token() {
        let token = TestKey::secondary().mint_with_kid(PRIMARY_KID, &claims().build());

        let message = verify(&token).unwrap_err().to_string();

        assert!(!message.contains(&token));
        assert!(!message.contains(PRIMARY_KID));
    }

    // --- the generic claims path ---------------------------------------------

    /// A claim set some other kind of token carries: no email in sight, a
    /// space-separated `scope` string and the `scp` array.
    #[derive(Debug, serde::Deserialize)]
    struct ResourceClaims {
        sub: String,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        scp: Vec<String>,
        #[serde(default)]
        client_id: Option<String>,
        #[serde(default)]
        email: Option<String>,
    }

    fn resource_claims(token: &str) -> Result<ResourceClaims, AuthError> {
        Verifier::claims_with_jwks(
            token,
            &TestKey::primary().jwks(),
            PRIMARY_KID,
            ISSUER,
            AUDIENCE,
        )
    }

    #[test]
    fn claims_with_jwks_returns_the_callers_claim_type() {
        let token = TestKey::primary().mint(
            &claims()
                .subject("kratos-uuid-1")
                .without_email()
                .claim("scope", json!("files:read files:write"))
                .claim("scp", json!(["files:read"]))
                .claim("client_id", json!("connector-1"))
                .build(),
        );

        let claims = resource_claims(&token).expect("valid token");

        assert_eq!(claims.sub, "kratos-uuid-1");
        assert_eq!(claims.scope.as_deref(), Some("files:read files:write"));
        assert_eq!(claims.scp, ["files:read"]);
        assert_eq!(claims.client_id.as_deref(), Some("connector-1"));
        assert_eq!(claims.email, None);
    }

    #[test]
    fn claims_with_jwks_applies_no_email_or_subject_rules() {
        // Both are `verify_with_jwks` rejections; the generic path leaves
        // them to its caller.
        for spoiled in [
            claims().without_email(),
            claims().email(""),
            claims().subject(""),
        ] {
            let token = TestKey::primary().mint(&spoiled.build());

            assert!(matches!(
                verify(&token).unwrap_err(),
                AuthError::MissingEmail | AuthError::MissingSubject
            ));
            Verifier::claims_with_jwks::<Value>(
                &token,
                &TestKey::primary().jwks(),
                PRIMARY_KID,
                ISSUER,
                AUDIENCE,
            )
            .expect("the generic path checks no claim semantics");
        }
    }

    #[test]
    fn claims_with_jwks_runs_every_cryptographic_and_spec_claim_check() {
        let wrong_key = TestKey::secondary().mint_with_kid(PRIMARY_KID, &claims().build());
        let foreign_issuer =
            TestKey::primary().mint(&TestClaims::new("https://evil.example", AUDIENCE).build());
        let foreign_audience =
            TestKey::primary().mint(&TestClaims::new(ISSUER, "some-other-app").build());
        let expired = TestKey::primary().mint(&claims().expires_in(-3600).build());
        let mut without_aud = claims().build();
        without_aud
            .as_object_mut()
            .expect("claims are an object")
            .remove("aud");
        let without_aud = TestKey::primary().mint(&without_aud);

        for (token, expected) in [
            (&wrong_key, "token rejected: signature is invalid"),
            (&foreign_issuer, "token rejected: issuer is not accepted"),
            (
                &foreign_audience,
                "token rejected: audience is not accepted",
            ),
            (&expired, "token rejected: token has expired"),
            (&without_aud, "token rejected: a required claim is missing"),
        ] {
            let err = resource_claims(token).unwrap_err();
            assert_eq!(err.to_string(), expected);
        }

        let err = Verifier::claims_with_jwks::<Value>(
            &TestKey::primary().mint(&claims().build()),
            &TestKey::primary().jwks(),
            "no-such-kid",
            ISSUER,
            AUDIENCE,
        )
        .unwrap_err();
        assert!(matches!(err, AuthError::UnknownKid), "{err}");
    }

    #[test]
    fn a_claim_shape_the_caller_cannot_read_is_malformed_not_quoted() {
        // `scope` must be a string for `ResourceClaims`; the serde message
        // for this would quote the value.
        let token = TestKey::primary().mint(&claims().claim("scope", json!(["hunter2"])).build());

        let err = resource_claims(&token).unwrap_err();

        assert_eq!(err.to_string(), "token rejected: claims are malformed");
        assert!(!format!("{err:?}").contains("hunter2"));
    }

    // --- the network-facing half ------------------------------------------

    fn verifier_against(server: &MockServer) -> Verifier {
        Verifier::new(
            SlauthConfig {
                issuer: ISSUER.into(),
                jwks_url: jwks_url_of(server),
                audience: AUDIENCE.into(),
                pat_validate_url: None,
            },
            reqwest::Client::new(),
        )
    }

    #[tokio::test]
    async fn verify_bearer_fetches_the_key_set_once_for_many_tokens() {
        let server = primary_issuer(1).await;
        let verifier = verifier_against(&server);

        for i in 0..3 {
            let token = TestKey::primary().mint(&claims().subject(format!("user-{i}")).build());
            let identity = verifier.verify_bearer(&token).await.expect("valid token");
            assert_eq!(identity.sub, format!("user-{i}"));
        }
    }

    #[tokio::test]
    async fn verify_bearer_claims_fetches_once_and_skips_the_identity_rules() {
        let server = primary_issuer(1).await;
        let verifier = verifier_against(&server);

        for i in 0..2 {
            let token = TestKey::primary().mint(
                &claims()
                    .subject(format!("user-{i}"))
                    .without_email()
                    .claim("scope", json!("files:read"))
                    .build(),
            );
            let claims: ResourceClaims = verifier
                .verify_bearer_claims(&token)
                .await
                .expect("valid token");
            assert_eq!(claims.sub, format!("user-{i}"));
            assert_eq!(claims.scope.as_deref(), Some("files:read"));
        }
    }

    #[tokio::test]
    async fn verify_bearer_claims_rejects_like_verify_bearer() {
        let outage = issuer(ResponseTemplate::new(503), 1).await;
        let token = TestKey::primary().mint(&claims().build());
        let err = verifier_against(&outage)
            .verify_bearer_claims::<Value>(&token)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Jwks(_)), "{err}");

        let silent = MockServer::start().await;
        let err = verifier_against(&silent)
            .verify_bearer_claims::<Value>("not-a-jwt")
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::MalformedToken), "{err}");
    }

    #[tokio::test]
    async fn verify_bearer_rejects_a_token_with_no_kid() {
        let server = MockServer::start().await;
        // No mock is mounted: reaching the issuer at all would be the bug.
        let verifier = verifier_against(&server);
        let token = encode(
            &Header::new(Algorithm::RS256),
            &claims().build(),
            &EncodingKey::from_rsa_pem(TestKey::primary().pem().as_bytes()).expect("key"),
        )
        .expect("sign");

        let err = verifier.verify_bearer(&token).await.unwrap_err();

        assert!(matches!(err, AuthError::MissingKid), "{err}");
    }

    #[tokio::test]
    async fn verify_bearer_rejects_garbage_without_fetching() {
        let server = MockServer::start().await;
        let verifier = verifier_against(&server);

        let err = verifier.verify_bearer("not-a-jwt").await.unwrap_err();

        assert!(matches!(err, AuthError::MalformedToken), "{err}");
    }

    /// The defect report's end-to-end repro, through the public entry point:
    /// warm the cache, let the key set pass its TTL, and have the issuer go
    /// down. The refetch fails, and so must the token right after it, inside
    /// the backoff that failure opened (v0.8.0 accepted it there, up to one
    /// interval past the TTL).
    #[tokio::test]
    async fn verify_bearer_refuses_a_token_once_its_key_set_expired_and_cannot_be_refetched() {
        // The issuer answers once, with its keys, and is down after that:
        // exactly one failed refetch is expected, not two.
        let server = issuer_then(primary_body(), ResponseTemplate::new(500)).await;
        // The defaults, and no lookup in the refresh window: the first lookup
        // past the TTL is the one that refetches.
        let verifier = verifier_against(&server);
        let token = TestKey::primary().mint(&claims().build());

        verifier.verify_bearer(&token).await.expect("warm cache");
        verifier
            .inner
            .jwks
            .advance_for_test(crate::JWKS_TTL + std::time::Duration::from_secs(1));

        for attempt in ["the refetch that fails", "inside the backoff it opened"] {
            let err = verifier.verify_bearer(&token).await.unwrap_err();
            assert!(matches!(err, AuthError::Jwks(_)), "{attempt}: {err}");
        }
    }

    #[tokio::test]
    async fn verify_bearer_surfaces_a_jwks_outage() {
        let server = issuer(ResponseTemplate::new(503), 1).await;
        let verifier = verifier_against(&server);
        let token = TestKey::primary().mint(&claims().build());

        let err = verifier.verify_bearer(&token).await.unwrap_err();

        assert!(matches!(err, AuthError::Jwks(_)), "{err}");
    }

    // --- the crypto backend -------------------------------------------------

    /// jsonwebtoken 10+ takes its crypto from crate features, unified across
    /// the whole graph this test is built in (the workspace's, and in a
    /// consumer, the consumer's). With exactly one of `aws_lc_rs` and
    /// `rust_crypto` on it works; with neither, or both, it still compiles
    /// cleanly and then panics at the first sign or verify. That is how the
    /// bare 9 → 11 bump passed clippy and failed only at test time. So this
    /// signs with the test-support key and verifies the token the way a
    /// service does (JWKS over HTTP into `verify_bearer`) and with a direct
    /// `jsonwebtoken::decode`. The wrong-key decode proves the backend really
    /// checks a signature rather than accepting whatever it is handed.
    #[tokio::test]
    async fn signing_and_verifying_work_on_the_one_crypto_backend() {
        let server = primary_issuer(1).await;
        let token = TestKey::primary().mint(&claims().subject("backend-check").build());

        let identity = verifier_against(&server)
            .verify_bearer(&token)
            .await
            .expect("a minted token verifies through the JWKS path");
        assert_eq!(identity.sub, "backend-check");

        let decoding_key = |key: TestKey| {
            let jwks = key.jwks();
            DecodingKey::from_jwk(jwks.find(key.kid()).expect("the key's own kid"))
                .expect("committed test JWK is a usable RSA key")
        };
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[AUDIENCE]);

        let data = decode::<Claims>(&token, &decoding_key(TestKey::primary()), &validation)
            .expect("a minted token decodes directly");
        assert_eq!(data.claims.sub, "backend-check");

        let err = decode::<Claims>(&token, &decoding_key(TestKey::secondary()), &validation)
            .expect_err("a token must not verify under a key that did not sign it");
        assert_eq!(err.kind(), &ErrorKind::InvalidSignature);
    }

    // --- which key may verify -----------------------------------------------

    /// One key of a committed test JWKS, as JSON, to relabel.
    fn key_json(key: TestKey) -> Value {
        let set: Value = serde_json::from_str(key.jwks_json()).expect("committed JWKS");
        set["keys"][0].clone()
    }

    /// The primary key's JWK with `changes` applied (a `null` removes the
    /// member).
    fn primary_key_with(changes: &Value) -> Value {
        let mut key = key_json(TestKey::primary());
        let members = key.as_object_mut().expect("a JWK is an object");
        for (name, value) in changes.as_object().expect("changes are an object") {
            if value.is_null() {
                members.remove(name);
            } else {
                members.insert(name.clone(), value.clone());
            }
        }
        key
    }

    /// [`primary_key_with`] as JWKS text, the form the cache fetches.
    fn primary_jwks_json_with(changes: Value) -> String {
        json!({ "keys": [primary_key_with(&changes)] }).to_string()
    }

    fn parse(jwks_json: &str) -> JwkSet {
        serde_json::from_str(jwks_json).expect("parses as a JWKS")
    }

    /// A good token from the primary key, checked against `jwks`.
    fn verify_against(jwks: &JwkSet) -> Result<VerifiedIdentity, AuthError> {
        let token = TestKey::primary().mint(&claims().build());
        Verifier::verify_with_jwks(&token, jwks, PRIMARY_KID, ISSUER, AUDIENCE)
    }

    #[test]
    fn a_key_labelled_for_another_algorithm_does_not_verify() {
        // The key really did sign the token; only its `alg` label is wrong.
        // `RSA-OAEP-512` is a name jsonwebtoken does not know: 9 refused the
        // whole set over it, 11 parses it as `UNKNOWN_ALGORITHM`, and
        // `DecodingKey::from_jwk` never looks at it.
        for alg in [
            "RSA-OAEP-512",
            "RSA-OAEP",
            "RSA-OAEP-256",
            "RSA1_5",
            "RS512",
            "PS256",
        ] {
            let jwks = parse(&primary_jwks_json_with(json!({ "alg": alg })));

            let err = verify_against(&jwks).unwrap_err();

            assert!(matches!(err, AuthError::UnknownKid), "alg {alg}: {err}");
        }
    }

    #[test]
    fn a_key_for_encryption_does_not_verify() {
        let jwks = parse(&primary_jwks_json_with(json!({ "use": "enc" })));

        let err = verify_against(&jwks).unwrap_err();

        assert!(matches!(err, AuthError::UnknownKid), "{err}");
    }

    #[test]
    fn a_key_whose_operations_exclude_verify_does_not_verify() {
        for ops in [json!(["encrypt", "wrapKey"]), json!(["sign"]), json!([])] {
            let jwks = parse(&primary_jwks_json_with(json!({ "key_ops": ops })));

            let err = verify_against(&jwks).unwrap_err();

            assert!(matches!(err, AuthError::UnknownKid), "key_ops {ops}: {err}");
        }
    }

    #[test]
    fn a_non_rsa_key_under_the_kid_does_not_verify() {
        // Unlabelled, so the key type is the only thing ruling each one out:
        // an EC P-256 public key (RFC 7517 appendix A.1) and a symmetric key.
        let foreign = [
            json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
                "kid": PRIMARY_KID,
            }),
            json!({ "kty": "oct", "k": "cHVibGljIGtleSBtYXRlcmlhbA", "kid": PRIMARY_KID }),
        ];
        for key in foreign {
            let jwks = parse(&json!({ "keys": [key] }).to_string());

            let err = verify_against(&jwks).unwrap_err();

            assert!(matches!(err, AuthError::UnknownKid), "{key}: {err}");
        }
    }

    #[test]
    fn a_signing_key_verifies_with_or_without_its_labels() {
        for changes in [
            json!({}),
            json!({ "use": null, "alg": null }),
            json!({ "use": null, "alg": null, "key_ops": ["verify"] }),
            json!({ "key_ops": ["sign", "verify"] }),
        ] {
            let jwks = parse(&primary_jwks_json_with(changes.clone()));

            verify_against(&jwks).unwrap_or_else(|err| panic!("{changes}: {err}"));
        }
    }

    #[test]
    fn an_encryption_key_sharing_the_kid_does_not_hide_the_signing_key() {
        // A different keypair's public half, published as an encryption key
        // under the same kid and listed first.
        let mut encryption = key_json(TestKey::secondary());
        encryption["kid"] = json!(PRIMARY_KID);
        encryption["use"] = json!("enc");
        encryption["alg"] = json!("RSA-OAEP");
        let jwks =
            parse(&json!({ "keys": [encryption, key_json(TestKey::primary())] }).to_string());

        verify_against(&jwks).expect("the signing key under the kid verifies");
    }

    #[tokio::test]
    async fn verify_bearer_refuses_a_fetched_key_labelled_for_encryption() {
        // Through the fetch: jsonwebtoken 11 parses the set (9 refused it, a
        // `Jwks` outage for every token), and the key still may not verify.
        let jwks_json = primary_jwks_json_with(json!({ "alg": "RSA-OAEP-512", "use": "enc" }));
        let server = issuer(jwks_body(&jwks_json), 1).await;
        let token = TestKey::primary().mint(&claims().build());

        let err = verifier_against(&server)
            .verify_bearer(&token)
            .await
            .unwrap_err();

        assert!(matches!(err, AuthError::UnknownKid), "{err}");
    }

    // --- claim checks: `ClaimChecks` and `claims_with_jwks_checked` ---------

    /// A stand-in for a per-client issuer like WorkOS's, which binds the
    /// client, so its tokens carry no `aud`.
    const CLIENT_ISSUER: &str = "https://api.workos.test/user_management/client_01TEST";

    /// The rules lumen applies to WorkOS tokens: no `aud` check, no leeway,
    /// `nbf` checked (the default).
    fn client_checks() -> ClaimChecks {
        ClaimChecks::new(CLIENT_ISSUER, Audience::NotValidated).with_leeway(Duration::ZERO)
    }

    /// A WorkOS-shaped claim set: the client issuer, no `aud`, no email.
    fn client_claims() -> TestClaims {
        TestClaims::new(CLIENT_ISSUER, "")
            .without_audience()
            .without_email()
            .without_name()
            .subject("user_01TEST")
    }

    fn mint(claims: TestClaims) -> String {
        TestKey::primary().mint(&claims.build())
    }

    /// `claims`, minted with `claim` removed.
    fn mint_without(claims: TestClaims, claim: &str) -> String {
        let mut built = claims.build();
        let removed = built
            .as_object_mut()
            .expect("claims are an object")
            .remove(claim);
        assert!(removed.is_some(), "the claim set had a {claim} to remove");
        TestKey::primary().mint(&built)
    }

    fn checked(token: &str, checks: &ClaimChecks) -> Result<Value, AuthError> {
        Verifier::claims_with_jwks_checked(token, &TestKey::primary().jwks(), PRIMARY_KID, checks)
    }

    #[track_caller]
    fn assert_rejected(result: Result<Value, AuthError>, reason: &str, case: &str) {
        match result {
            Ok(claims) => panic!("{case}: accepted, expected \"{reason}\": {claims}"),
            Err(err) => assert_eq!(
                err.to_string(),
                format!("token rejected: {reason}"),
                "{case}"
            ),
        }
    }

    /// `claims` signed HS256 under the primary kid, with a public string as
    /// the HMAC secret: the algorithm-confusion forgery.
    fn hs256(claims: TestClaims) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(PRIMARY_KID.to_string());
        encode(
            &header,
            &claims.build(),
            &EncodingKey::from_secret(b"public key material"),
        )
        .expect("sign")
    }

    /// `claims` under a hand-written `header` (JSON text), with an empty
    /// signature: a token jsonwebtoken cannot produce.
    fn unsigned(header: &str, claims: TestClaims) -> String {
        let payload = serde_json::to_vec(&claims.build()).expect("claims serialize");
        format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        )
    }

    /// An `alg: none` token naming the primary kid.
    fn alg_none(claims: TestClaims) -> String {
        unsigned(
            &format!(r#"{{"alg":"none","typ":"JWT","kid":"{PRIMARY_KID}"}}"#),
            claims,
        )
    }

    #[test]
    fn the_hand_assembled_header_is_one_jsonwebtoken_reads() {
        // The control for `alg_none`: the same assembly with a real
        // algorithm parses, kid and all, so `none` is what is refused.
        let token = unsigned(
            &format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{PRIMARY_KID}"}}"#),
            client_claims(),
        );
        let header = decode_header(&token).expect("an RS256 header parses");
        assert_eq!(header.kid.as_deref(), Some(PRIMARY_KID));
        assert!(decode_header(alg_none(client_claims())).is_err());
    }

    #[test]
    fn claim_checks_default_to_a_60s_leeway_with_nbf_checked() {
        let checks = ClaimChecks::new(CLIENT_ISSUER, Audience::NotValidated);

        assert_eq!(checks.issuer(), CLIENT_ISSUER);
        assert_eq!(checks.audience(), &Audience::NotValidated);
        assert_eq!(checks.leeway(), Duration::from_secs(60));
        assert_eq!(DEFAULT_LEEWAY, Duration::from_secs(60));
        assert!(checks.validates_nbf());
        assert!(!checks.clone().with_nbf_validation(false).validates_nbf());
    }

    #[test]
    fn a_leeway_is_whole_seconds_and_at_most_a_day() {
        let with = |leeway| client_checks().with_leeway(leeway);
        assert_eq!(
            with(Duration::from_millis(1_500)).leeway(),
            Duration::from_secs(1)
        );
        assert_eq!(with(Duration::from_millis(999)).leeway(), Duration::ZERO);
        assert_eq!(
            with(Duration::from_secs(86_400)).leeway(),
            Duration::from_secs(86_400)
        );
        assert_eq!(with(Duration::MAX).leeway(), Duration::from_secs(86_400));

        // Capped, the leeway reaches jsonwebtoken's unchecked `now - leeway`
        // and `now + leeway` as a value they can hold, and means a day.
        let a_day = with(Duration::MAX);
        checked(&mint(client_claims()), &a_day).expect("a fresh token");
        checked(&mint(client_claims().expires_in(-3600)), &a_day).expect("an hour past exp");
        checked(&mint(client_claims().not_before_in(3600)), &a_day).expect("an hour before nbf");
        assert_rejected(
            checked(&mint(client_claims().expires_in(-2 * 86_400)), &a_day),
            "token has expired",
            "two days past exp",
        );
    }

    #[test]
    fn not_validated_accepts_a_token_with_or_without_an_aud() {
        for (case, claims) in [
            ("no aud", client_claims()),
            (
                "another service's aud",
                client_claims().claim("aud", json!("some-other-app")),
            ),
            (
                "an aud array",
                client_claims().claim("aud", json!(["a", "b"])),
            ),
        ] {
            let claims = checked(&mint(claims), &client_checks())
                .unwrap_or_else(|err| panic!("{case}: {err}"));
            assert_eq!(claims["sub"], json!("user_01TEST"), "{case}");
        }
    }

    #[test]
    fn required_rejects_a_missing_or_wrong_aud_and_accepts_the_right_one() {
        let checks = ClaimChecks::new(ISSUER, Audience::Required(AUDIENCE.into()));

        checked(&mint(claims()), &checks).expect("the configured audience");
        checked(
            &mint(claims().claim("aud", json!(["x", AUDIENCE]))),
            &checks,
        )
        .expect("an array containing it");
        assert_rejected(
            checked(&mint(TestClaims::new(ISSUER, "some-other-app")), &checks),
            "audience is not accepted",
            "wrong aud",
        );
        assert_rejected(
            checked(&mint(claims().without_audience()), &checks),
            "a required claim is missing",
            "missing aud",
        );
    }

    #[test]
    fn a_zero_leeway_refuses_a_token_one_second_past_its_exp() {
        assert_rejected(
            checked(&mint(client_claims().expires_in(-1)), &client_checks()),
            "token has expired",
            "exp = now - 1, leeway 0",
        );
    }

    #[test]
    fn a_60s_leeway_accepts_a_token_30s_past_its_exp_and_no_further_than_60() {
        let sixty = client_checks().with_leeway(Duration::from_secs(60));
        let token = mint(client_claims().expires_in(-30));

        checked(&token, &sixty).expect("30 s past exp, inside 60 s");
        checked(
            &token,
            &ClaimChecks::new(CLIENT_ISSUER, Audience::NotValidated),
        )
        .expect("the default leeway is the same 60 s");
        assert_rejected(
            checked(&mint(client_claims().expires_in(-90)), &sixty),
            "token has expired",
            "90 s past exp",
        );
    }

    #[test]
    fn nbf_is_checked_when_asked_and_never_required() {
        let checking = client_checks();
        let ignoring = client_checks().with_nbf_validation(false);
        let not_yet = mint(client_claims().not_before_in(30));
        let valid_since = mint(client_claims().not_before_in(-30));
        let without = mint(client_claims());
        let malformed = mint(client_claims().claim("nbf", json!("soon")));

        assert_rejected(
            checked(&not_yet, &checking),
            "token is not valid yet",
            "nbf = now + 30, leeway 0",
        );
        checked(&not_yet, &ignoring).expect("nbf not checked");
        assert_rejected(
            checked(&malformed, &checking),
            "token is malformed",
            "nbf a string",
        );
        checked(&malformed, &ignoring).expect("nbf not checked, whatever it holds");
        for checks in [&checking, &ignoring] {
            checked(&valid_since, checks).expect("nbf in the past");
            checked(&without, checks).expect("no nbf");
        }
    }

    #[test]
    fn iss_and_exp_are_required_and_iss_is_exact() {
        let other_client =
            TestClaims::new("https://api.workos.test/user_management/client_02OTHER", "")
                .without_audience();
        let trailing_slash = TestClaims::new(format!("{CLIENT_ISSUER}/"), "").without_audience();

        for (case, token, reason) in [
            (
                "missing iss",
                mint_without(client_claims(), "iss"),
                "a required claim is missing",
            ),
            (
                "missing exp",
                mint_without(client_claims(), "exp"),
                "a required claim is missing",
            ),
            (
                "another client's iss",
                mint(other_client),
                "issuer is not accepted",
            ),
            (
                "a trailing slash",
                mint(trailing_slash),
                "issuer is not accepted",
            ),
        ] {
            assert_rejected(checked(&token, &client_checks()), reason, case);
        }
    }

    /// jsonwebtoken's rule, as `ClaimChecks`' docs state it: an `iss` array
    /// passes when it holds the issuer, and only then (unless
    /// `with_string_issuer` is on: `the_issuer_matrix_…`).
    #[test]
    fn an_iss_array_passes_only_when_it_holds_the_issuer() {
        let holding = client_claims().claim("iss", json!(["https://other.test", CLIENT_ISSUER]));
        let lacking = client_claims().claim("iss", json!(["https://other.test"]));

        checked(&mint(holding), &client_checks()).expect("the array holds the issuer");
        assert_rejected(
            checked(&mint(lacking), &client_checks()),
            "issuer is not accepted",
            "the array lacks the issuer",
        );
    }

    #[test]
    fn checked_refuses_alg_none_and_hs256() {
        for (case, token) in [
            ("HS256", hs256(client_claims())),
            ("alg none", alg_none(client_claims())),
        ] {
            let err = checked(&token, &client_checks()).unwrap_err();
            assert!(matches!(err, AuthError::InvalidToken(_)), "{case}: {err}");
        }
        assert_rejected(
            checked(&hs256(client_claims()), &client_checks()),
            "algorithm is not accepted",
            "HS256",
        );
    }

    #[test]
    fn checked_shares_the_key_fitness_rules() {
        let token = mint(client_claims());

        let err = Verifier::claims_with_jwks_checked::<Value>(
            &token,
            &TestKey::primary().jwks(),
            "no-such-kid",
            &client_checks(),
        )
        .unwrap_err();
        assert!(matches!(err, AuthError::UnknownKid), "unknown kid: {err}");

        let encryption_key = parse(&primary_jwks_json_with(json!({ "use": "enc" })));
        let err = Verifier::claims_with_jwks_checked::<Value>(
            &token,
            &encryption_key,
            PRIMARY_KID,
            &client_checks(),
        )
        .unwrap_err();
        assert!(
            matches!(err, AuthError::UnknownKid),
            "encryption key: {err}"
        );
    }

    #[test]
    fn verifier_new_keeps_slauths_rules() {
        let verifier = Verifier::new(
            SlauthConfig {
                issuer: ISSUER.into(),
                jwks_url: "http://127.0.0.1:1/jwks".into(),
                audience: AUDIENCE.into(),
                pat_validate_url: None,
            },
            reqwest::Client::new(),
        );

        assert_eq!(
            verifier.claim_checks(),
            &ClaimChecks::new(ISSUER, Audience::Required(AUDIENCE.into()))
                .with_nbf_validation(false)
        );
        assert_eq!(verifier.claim_checks().leeway(), Duration::from_secs(60));
        // Through `claims_with_jwks`, the same rules, as v0.8.0 applied them:
        // 60 s of leeway on `exp`, and `nbf` never looked at.
        for (case, token) in [
            ("30 s past exp", mint(claims().expires_in(-30))),
            ("nbf 30 s ahead", mint(claims().not_before_in(30))),
            ("nbf a string", mint(claims().claim("nbf", json!("soon")))),
        ] {
            resource_claims(&token).unwrap_or_else(|err| panic!("{case}: {err}"));
        }
    }

    // --- `Verifier::for_issuer` ---------------------------------------------

    /// What a consumer like lumen reads out of a WorkOS access token.
    #[derive(Debug, serde::Deserialize)]
    struct ClientClaims {
        sub: String,
        #[serde(default)]
        sid: Option<String>,
    }

    fn client_verifier(server: &MockServer, jwks_ttl: Option<Duration>) -> Verifier {
        Verifier::for_issuer(
            client_checks(),
            jwks_url_of(server),
            jwks_ttl,
            reqwest::Client::new(),
        )
    }

    #[test]
    fn a_for_issuer_verifiers_config_is_synthesized_and_its_rules_are_its_own() {
        let checks = client_checks();
        let verifier = Verifier::for_issuer(
            checks.clone(),
            "https://jwks.test/jwks",
            None,
            reqwest::Client::new(),
        );

        assert_eq!(verifier.claim_checks(), &checks);
        let config = verifier.config();
        assert_eq!(config.issuer, CLIENT_ISSUER);
        assert_eq!(config.jwks_url, "https://jwks.test/jwks");
        assert_eq!(config.audience, NOT_VALIDATED_AUDIENCE);
        assert!(
            config.audience.starts_with('\0'),
            "NotValidated's sentinel is no audience an issuer mints, and never empty: {:?}",
            config.audience
        );
        assert_eq!(config.pat_validate_url, None);

        let required = Verifier::for_issuer(
            ClaimChecks::new(ISSUER, Audience::Required(AUDIENCE.into())),
            "https://jwks.test/jwks",
            None,
            reqwest::Client::new(),
        );
        assert_eq!(required.config().audience, AUDIENCE);
    }

    /// `config()` on a `NotValidated` verifier, fed back into
    /// `Verifier::new`, gets slauth's rules: `aud` required, 60 s leeway,
    /// `nbf` unchecked. Had its audience been `""`, a token the original
    /// refuses (`aud: ""` with an `nbf` an hour ahead, or 30 s past `exp`)
    /// would pass the rebuilt one. With the sentinel it refuses those, and the
    /// audience-less token the original accepts too.
    #[tokio::test]
    async fn a_verifier_rebuilt_from_a_not_validated_config_accepts_no_token() {
        // One fetch for each verifier: each builds its own cache.
        let server = primary_issuer(2).await;
        let original = client_verifier(&server, None);
        let rebuilt = Verifier::new(original.config().clone(), reqwest::Client::new());

        let audience_less = mint(client_claims());
        let empty_aud = || client_claims().claim("aud", json!(""));
        let nbf_ahead = mint(empty_aud().not_before_in(3600));
        let past_exp = mint(empty_aud().expires_in(-30));

        original
            .verify_bearer_claims::<Value>(&audience_less)
            .await
            .expect("the original accepts a WorkOS-shaped token");
        for (case, token, reason) in [
            (
                "aud \"\", nbf an hour ahead",
                &nbf_ahead,
                "token is not valid yet",
            ),
            ("aud \"\", 30 s past exp", &past_exp, "token has expired"),
        ] {
            assert_rejected(original.verify_bearer_claims(token).await, reason, case);
        }

        for (case, token, reason) in [
            ("no aud", &audience_less, "a required claim is missing"),
            (
                "aud \"\", nbf an hour ahead",
                &nbf_ahead,
                "audience is not accepted",
            ),
            (
                "aud \"\", 30 s past exp",
                &past_exp,
                "audience is not accepted",
            ),
        ] {
            assert_rejected(
                rebuilt.verify_bearer_claims(token).await,
                reason,
                &format!("rebuilt, {case}"),
            );
        }
    }

    #[tokio::test]
    async fn a_for_issuer_verifier_applies_its_own_rules() {
        let server = primary_issuer(1).await;
        let verifier = client_verifier(&server, None);

        let shaped = mint(client_claims().claim("sid", json!("session_01TEST")));
        let read: ClientClaims = verifier
            .verify_bearer_claims(&shaped)
            .await
            .expect("a WorkOS-shaped token: no aud, no email");
        assert_eq!(read.sub, "user_01TEST");
        assert_eq!(read.sid.as_deref(), Some("session_01TEST"));
        verifier
            .verify_bearer_claims::<Value>(&mint(client_claims().claim("aud", json!("any"))))
            .await
            .expect("an aud is not checked either");

        // Its leeway, `nbf` and issuer rules, not slauth's.
        for (case, token, reason) in [
            (
                "a second past exp",
                mint(client_claims().expires_in(-1)),
                "token has expired",
            ),
            (
                "nbf 30 s ahead",
                mint(client_claims().not_before_in(30)),
                "token is not valid yet",
            ),
            ("slauth's issuer", mint(claims()), "issuer is not accepted"),
        ] {
            assert_rejected(verifier.verify_bearer_claims(&token).await, reason, case);
        }

        // `verify_bearer` adds `VerifiedIdentity`'s rules on top: a token
        // with no email is no identity.
        let err = verifier.verify_bearer(&shaped).await.unwrap_err();
        assert!(matches!(err, AuthError::MissingEmail), "{err}");
        let identity = verifier
            .verify_bearer(&mint(client_claims().email("u@example.com")))
            .await
            .expect("with an email it is one");
        assert_eq!(identity.sub, "user_01TEST");
    }

    #[tokio::test]
    async fn a_for_issuer_verifier_refuses_bad_headers() {
        // Only the HS256 token gets as far as the key set.
        let server = primary_issuer(1).await;
        let verifier = client_verifier(&server, None);
        let no_kid = encode(
            &Header::new(Algorithm::RS256),
            &client_claims().build(),
            &EncodingKey::from_rsa_pem(TestKey::primary().pem().as_bytes()).expect("key"),
        )
        .expect("sign");

        let err = verifier
            .verify_bearer_claims::<Value>(&no_kid)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::MissingKid), "no kid: {err}");

        let err = verifier
            .verify_bearer_claims::<Value>(&alg_none(client_claims()))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::MalformedToken), "alg none: {err}");

        assert_rejected(
            verifier.verify_bearer_claims(&hs256(client_claims())).await,
            "algorithm is not accepted",
            "HS256",
        );

        // Inside the refetch floor of that fetch: from memory, no request,
        // and a kid no fetched set held is a suppressed refetch.
        let token = TestKey::primary().mint_with_kid("no-such-kid", &client_claims().build());
        let err = verifier
            .verify_bearer_claims::<Value>(&token)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::UnseenKid), "unseen kid: {err}");
    }

    /// The plan's C1 inheritance test: `for_issuer` builds its own
    /// [`JwksCache`], so its key set is never served past the TTL it was
    /// given. Inside the TTL the cached set verifies with the issuer down;
    /// at the TTL, to the nanosecond, it is refused (`Jwks`, a 5xx at the
    /// consumer), both by the refetch that fails and by the lookup right
    /// after it, inside the backoff that failure opened.
    #[tokio::test]
    async fn a_for_issuer_verifier_never_serves_its_key_set_past_its_ttl() {
        const TTL: Duration = Duration::from_secs(60);
        // The issuer answers once, with its keys, and is down after that:
        // exactly one failed refetch is expected, so a lookup inside the TTL
        // that dialed it would fail the test when the server drops.
        let server = issuer_then(primary_body(), ResponseTemplate::new(500)).await;
        // TTL 60 s: under three refetch floors, so no refresh-ahead, and the
        // first lookup at the TTL is the one that refetches.
        let verifier = client_verifier(&server, Some(TTL));
        let token = mint(client_claims());

        verifier
            .verify_bearer_claims::<Value>(&token)
            .await
            .expect("warm cache");
        verifier
            .inner
            .jwks
            .advance_for_test(TTL - Duration::from_nanos(1));
        verifier
            .verify_bearer_claims::<Value>(&token)
            .await
            .expect("inside the TTL, from memory");

        verifier
            .inner
            .jwks
            .advance_for_test(Duration::from_nanos(1));
        for attempt in ["the refetch that fails", "inside the backoff it opened"] {
            let err = verifier
                .verify_bearer_claims::<Value>(&token)
                .await
                .unwrap_err();
            assert!(matches!(err, AuthError::Jwks(_)), "{attempt}: {err}");
            #[cfg(feature = "http")]
            assert_eq!(
                stridelabs_http::AppError::from(err).status(),
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "{attempt}"
            );
        }
    }

    /// No TTL is [`crate::JWKS_TTL`], not anything shorter: the same 61 s
    /// that a 60 s TTL refuses at is a plain hit.
    #[tokio::test]
    async fn a_for_issuer_verifier_without_a_ttl_caches_for_the_default() {
        let server = primary_issuer(1).await;
        let verifier = client_verifier(&server, None);
        let token = mint(client_claims());

        verifier
            .verify_bearer_claims::<Value>(&token)
            .await
            .expect("warm cache");
        verifier
            .inner
            .jwks
            .advance_for_test(Duration::from_secs(61));
        verifier
            .verify_bearer_claims::<Value>(&token)
            .await
            .expect("inside the default hour, from memory");
    }

    /// `?verifier` on a `for_issuer` verifier, and `?` on each part of it that
    /// holds a URL: the issuer's and the JWKS URL's userinfo and query, and
    /// the client's default headers, never print. The issuer and the endpoint
    /// are still named, redacted, everywhere they are held. (`Audience` has no
    /// row: it prints its identifier, which is configuration, not a secret.)
    #[test]
    fn a_for_issuer_verifier_never_debugs_url_material() {
        let issuer = "https://CANARY-user:CANARY-pass@issuer.example/user_management/client_01TEST?token=CANARY-token";
        let url = "http://CANARY-user:CANARY-pass@jwks.example:8443/jwks?token=CANARY-token";
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_static("Bearer CANARY-header"),
        );
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .expect("a plain client builds");
        let checks = ClaimChecks::new(issuer, Audience::NotValidated).with_leeway(Duration::ZERO);
        let verifier =
            Verifier::for_issuer(checks.clone(), url, Some(Duration::from_secs(60)), client);

        let shown_issuer = r#""https://issuer.example/user_management/client_01TEST""#;
        let shown_jwks = r#""http://jwks.example:8443/jwks""#;
        // Component to composite, and every leak listed: breaking one
        // part's redaction names exactly the rows it reaches.
        let rows = [
            ("ClaimChecks", format!("{checks:?}"), 1, 0),
            (
                "the synthesized SlauthConfig",
                format!("{:?}", verifier.config()),
                1,
                1,
            ),
            ("Verifier::for_issuer", format!("{verifier:?}"), 2, 2),
        ];
        let leaks: Vec<&str> = rows
            .iter()
            .filter(|(_, rendered, _, _)| rendered.contains("CANARY"))
            .map(|(name, _, _, _)| *name)
            .collect();
        assert!(
            leaks.is_empty(),
            "Debug leaked URL or client-header material in {leaks:?}: {rows:#?}"
        );
        for (name, rendered, issuers, endpoints) in &rows {
            assert_eq!(
                rendered.matches(shown_issuer).count(),
                *issuers,
                "{name} names the issuer, redacted: {rendered}"
            );
            assert_eq!(
                rendered.matches(shown_jwks).count(),
                *endpoints,
                "{name} names the JWKS endpoint, redacted: {rendered}"
            );
        }
    }

    // --- `Audience::IfPresent` ----------------------------------------------

    fn if_present() -> ClaimChecks {
        ClaimChecks::new(ISSUER, Audience::IfPresent(AUDIENCE.into()))
    }

    /// A good token whose `aud` is `aud`.
    fn with_aud(aud: Value) -> String {
        mint(claims().claim("aud", aud))
    }

    #[test]
    fn if_present_accepts_no_aud_its_own_or_an_array_holding_it() {
        for (case, token) in [
            ("no aud", mint(claims().without_audience())),
            ("the audience", with_aud(json!(AUDIENCE))),
            ("an array holding it", with_aud(json!(["other", AUDIENCE]))),
            ("an array of it alone", with_aud(json!([AUDIENCE]))),
        ] {
            checked(&token, &if_present()).unwrap_or_else(|err| panic!("{case}: {err}"));
        }
    }

    #[test]
    fn if_present_refuses_another_audience_and_a_malformed_aud() {
        let cases = [
            ("another audience", json!("some-other-app")),
            ("the audience and a space", json!(format!("{AUDIENCE} "))),
            ("an array without it", json!(["some-other-app"])),
            ("an empty array", json!([])),
            ("a number", json!(5)),
            ("null", json!(null)),
            ("a boolean", json!(true)),
            ("an object", json!({ "aud": AUDIENCE })),
            ("an array holding it and a number", json!([AUDIENCE, 1])),
            ("an array holding it and null", json!([AUDIENCE, null])),
            ("an array holding it nested", json!([[AUDIENCE]])),
        ];
        for (case, aud) in &cases {
            assert_rejected(
                checked(&with_aud(aud.clone()), &if_present()),
                "audience is not accepted",
                case,
            );
        }
        // The control: not checking `aud` at all, every one of these
        // verifies, so the refusal is `IfPresent`'s rule.
        let not_validated = ClaimChecks::new(ISSUER, Audience::NotValidated);
        for (case, aud) in &cases {
            checked(&with_aud(aud.clone()), &not_validated)
                .unwrap_or_else(|err| panic!("{case}, not validated: {err}"));
        }
    }

    /// The raw-value object, which a `Value` reads as the audience inside it
    /// when serde_json's `raw_value` is on (axum, a dev-dependency, turns it
    /// on here), is an object: not the audience, and not a string in an
    /// array. `Audience::Required` is jsonwebtoken's check, and refuses it
    /// too.
    #[test]
    fn if_present_refuses_a_raw_value_audience() {
        let marker =
            |json: &str| format!(r#"{{"$serde_json::private::RawValue":{}}}"#, json!(json));
        let string = marker(&format!("\"{AUDIENCE}\""));
        assert_eq!(
            serde_json::from_str::<Value>(&string).expect("parses"),
            json!(AUDIENCE),
            "serde_json's raw_value is on in this build"
        );
        let token = |aud: &str| {
            mint_raw(&format!(
                r#"{{"iss":"{ISSUER}","sub":"user_01TEST","exp":{},"aud":{aud}}}"#,
                valid_exp()
            ))
        };
        // The control: the same payload with a plain `aud` verifies.
        checked(&token(&format!("\"{AUDIENCE}\"")), &if_present()).expect("a plain aud");
        for aud in [
            string.clone(),
            marker(&format!("[\"{AUDIENCE}\"]")),
            format!("[{string}]"),
            format!("[\"{AUDIENCE}\",{string}]"),
        ] {
            assert_rejected(
                checked(&token(&aud), &if_present()),
                "audience is not accepted",
                &aud,
            );
            let required = ClaimChecks::new(ISSUER, Audience::Required(AUDIENCE.into()));
            assert!(checked(&token(&aud), &required).is_err(), "required: {aud}");
        }
    }

    /// `IfPresent` changes the `aud` rule alone: `exp` and `iss` are still
    /// required, `iss` still exact, and the signature still checked.
    #[test]
    fn if_present_keeps_every_other_check() {
        for (case, token, reason) in [
            (
                "no exp",
                mint_without(claims().without_audience(), "exp"),
                "a required claim is missing",
            ),
            (
                "no iss",
                mint_without(claims().without_audience(), "iss"),
                "a required claim is missing",
            ),
            (
                "another issuer",
                mint(TestClaims::new("https://evil.example", AUDIENCE)),
                "issuer is not accepted",
            ),
            (
                "expired",
                mint(claims().without_audience().expires_in(-3600)),
                "token has expired",
            ),
            (
                "another key's signature",
                TestKey::secondary().mint_with_kid(PRIMARY_KID, &claims().build()),
                "signature is invalid",
            ),
        ] {
            assert_rejected(checked(&token, &if_present()), reason, case);
        }
    }

    // --- `Verifier::with_cache` ---------------------------------------------

    #[test]
    fn a_with_cache_verifiers_config_is_synthesized_from_its_cache() {
        let cache = JwksCache::new("https://jwks.test/jwks", reqwest::Client::new());
        let verifier = Verifier::with_cache(if_present(), cache);

        assert_eq!(verifier.claim_checks(), &if_present());
        assert_eq!(verifier.screen_policy(), ScreenPolicy::Basic);
        let config = verifier.config();
        assert_eq!(config.issuer, ISSUER);
        assert_eq!(config.jwks_url, "https://jwks.test/jwks");
        assert_eq!(config.audience, AUDIENCE);
        assert_eq!(config.pat_validate_url, None);
    }

    /// The cache is the consumer's, tuning and all: with its refetch
    /// interval at zero, an unknown kid refetches on every lookup, where the
    /// cache `Verifier::for_issuer` builds would answer the second from
    /// memory (`UnseenKid`) inside its 30 s floor.
    #[tokio::test]
    async fn a_with_cache_verifier_keeps_its_caches_refetch_interval() {
        // The warm-up, then one refetch per unknown-kid lookup.
        let server = primary_issuer(3).await;
        let cache = JwksCache::new(jwks_url_of(&server), reqwest::Client::new())
            .with_min_refetch_interval(Duration::ZERO);
        let verifier = Verifier::with_cache(
            ClaimChecks::new(ISSUER, Audience::Required(AUDIENCE.into())),
            cache,
        );

        verifier
            .verify_bearer_claims::<Value>(&mint(claims()))
            .await
            .expect("warm cache");
        let forged = TestKey::primary().mint_with_kid("no-such-kid", &claims().build());
        for lookup in ["first", "second"] {
            let err = verifier
                .verify_bearer_claims::<Value>(&forged)
                .await
                .unwrap_err();
            assert!(
                matches!(err, AuthError::UnknownKid),
                "{lookup}: refetched, and the issuer's verdict: {err}"
            );
        }
    }

    /// The shape tapper adopts (plan 016 C-5): its own cache reporting
    /// unusable keys, `aud` checked if present, no leeway, the strict screen,
    /// and its claims read as JSON for its own identity rules.
    #[tokio::test]
    async fn tappers_verifier_shape_verifies_and_refuses() {
        let server = primary_issuer(1).await;
        let cache = JwksCache::new(jwks_url_of(&server), reqwest::Client::new())
            .with_ttl(Duration::from_secs(3600))
            .report_unusable_keys(true);
        let verifier = Verifier::with_cache(
            ClaimChecks::new(ISSUER, Audience::IfPresent("tapper".into()))
                .with_leeway(Duration::ZERO),
            cache,
        )
        .screen(ScreenPolicy::Strict);
        assert_eq!(verifier.screen_policy(), ScreenPolicy::Strict);
        let tapper = || TestClaims::new(ISSUER, "tapper");

        for (case, claims) in [
            ("no aud", tapper().without_audience()),
            ("aud tapper", tapper()),
            (
                "aud an array",
                tapper().claim("aud", json!(["tapper", "other"])),
            ),
        ] {
            let read: Value = verifier
                .verify_bearer_claims(&mint(claims))
                .await
                .unwrap_or_else(|err| panic!("{case}: {err}"));
            assert_eq!(read["iss"], json!(ISSUER), "{case}");
        }
        for (case, token, reason) in [
            (
                "another service's aud",
                mint(TestClaims::new(ISSUER, "other")),
                "audience is not accepted",
            ),
            (
                "a second past exp",
                mint(tapper().expires_in(-1)),
                "token has expired",
            ),
            (
                "HS256, refused by the screen",
                hs256(tapper()),
                "algorithm is not accepted",
            ),
        ] {
            assert_rejected(verifier.verify_bearer_claims(&token).await, reason, case);
        }
    }

    // --- a cache that reports unusable keys ---------------------------------

    fn reporting_verifier(server: &MockServer) -> Verifier {
        Verifier::with_cache(
            ClaimChecks::new(ISSUER, Audience::Required(AUDIENCE.into())),
            JwksCache::new(jwks_url_of(server), reqwest::Client::new()).report_unusable_keys(true),
        )
    }

    /// Each way the issuer's only key under the token's kid can be unusable,
    /// as the change that makes it so and the reason reported.
    /// `modulus` (base64url) with a zero octet in front: the same integer,
    /// not in minimal form.
    fn with_leading_zero(modulus: &str) -> String {
        let mut octets = vec![0];
        octets.extend(URL_SAFE_NO_PAD.decode(modulus).expect("base64url"));
        URL_SAFE_NO_PAD.encode(octets)
    }

    /// `modulus` (base64url) with its lowest bit cleared.
    fn made_even(modulus: &str) -> String {
        let mut octets = URL_SAFE_NO_PAD.decode(modulus).expect("base64url");
        *octets.last_mut().expect("a modulus") &= 0xFE;
        URL_SAFE_NO_PAD.encode(octets)
    }

    fn unusable_changes() -> Vec<(&'static str, Value, UnusableReason)> {
        use UnusableReason::*;
        let modulus = key_json(TestKey::primary())["n"]
            .as_str()
            .expect("the test key's n")
            .to_owned();
        vec![
            (
                "no n (parsed as `Other`)",
                json!({ "n": null }),
                MalformedComponents,
            ),
            ("no e", json!({ "e": null }), MalformedComponents),
            (
                "an n that is a number",
                json!({ "n": 65537 }),
                MalformedComponents,
            ),
            (
                "an n that is not base64url",
                json!({ "n": "not!base64url" }),
                MalformedComponents,
            ),
            (
                "a padded n",
                json!({ "n": format!("{modulus}==") }),
                MalformedComponents,
            ),
            ("an empty e", json!({ "e": "" }), MalformedComponents),
            // What aws-lc-rs refuses at verification: the key's own `n` with
            // a leading zero octet (it signed the token, so only the encoding
            // stops it), and exponents it never accepts.
            (
                "the key's n with a leading zero octet",
                json!({ "n": with_leading_zero(&modulus) }),
                MalformedComponents,
            ),
            ("e zero (`AA`)", json!({ "e": "AA" }), MalformedComponents),
            ("e one", json!({ "e": "AQ" }), MalformedComponents),
            (
                "e 65537 with a leading zero octet",
                json!({ "e": "AAEAAQ" }),
                MalformedComponents,
            ),
            ("an even e", json!({ "e": "AQAA" }), MalformedComponents),
            (
                "an e of 41 bits",
                json!({ "e": "AQAAAAAB" }),
                MalformedComponents,
            ),
            (
                "an even n",
                json!({ "n": made_even(&modulus) }),
                MalformedComponents,
            ),
            (
                "a 1024-bit modulus",
                json!({ "n": URL_SAFE_NO_PAD.encode([0xC5_u8; 128]) }),
                ModulusSize,
            ),
            ("an unknown key type", json!({ "kty": "XYZ" }), NotRsa),
            ("alg RS512", json!({ "alg": "RS512" }), Alg),
            ("use enc", json!({ "use": "enc" }), Use),
            (
                "key_ops without verify",
                json!({ "key_ops": ["encrypt"] }),
                KeyOps,
            ),
        ]
    }

    #[tokio::test]
    async fn over_a_reporting_cache_an_unusable_key_is_refused_with_its_reason() {
        let token = mint(claims());
        for (case, change, reason) in unusable_changes() {
            let server = issuer(jwks_body(&primary_jwks_json_with(change)), 1).await;

            let err = reporting_verifier(&server)
                .verify_bearer_claims::<Value>(&token)
                .await
                .unwrap_err();

            assert!(
                matches!(err, AuthError::UnusableKey(got) if got == reason),
                "{case}: expected UnusableKey({reason}), got {err}"
            );
            for rendered in [err.to_string(), format!("{err:?}")] {
                assert!(!rendered.contains(PRIMARY_KID), "{case}: {rendered}");
            }
        }
        for (case, foreign) in [
            (
                "an EC key",
                json!({ "kty": "EC", "crv": "P-256", "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4", "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM", "kid": PRIMARY_KID }),
            ),
            (
                "a symmetric key",
                json!({ "kty": "oct", "k": "cHVibGljIGtleSBtYXRlcmlhbA", "kid": PRIMARY_KID }),
            ),
        ] {
            let server = issuer(jwks_body(&json!({ "keys": [foreign] }).to_string()), 1).await;
            let err = reporting_verifier(&server)
                .verify_bearer_claims::<Value>(&token)
                .await
                .unwrap_err();
            assert!(
                matches!(err, AuthError::UnusableKey(UnusableReason::NotRsa)),
                "{case}: {err}"
            );
        }
    }

    /// The control: over a cache that does not report them (the default),
    /// the same keys are refused as through v0.9.0, never as `UnusableKey`.
    #[tokio::test]
    async fn without_reporting_an_unusable_key_is_refused_as_before() {
        let token = mint(claims());
        for (case, change, _) in unusable_changes() {
            let server = issuer(jwks_body(&primary_jwks_json_with(change)), 1).await;

            let err = verifier_against(&server)
                .verify_bearer_claims::<Value>(&token)
                .await
                .unwrap_err();

            assert!(!matches!(err, AuthError::UnusableKey(_)), "{case}: {err}");
        }
    }

    /// Keys sharing a kid are all considered, so a key that cannot verify,
    /// listed first, does not hide the usable one behind it.
    #[tokio::test]
    async fn over_a_reporting_cache_an_unusable_key_does_not_hide_a_usable_one() {
        for (case, change, _) in unusable_changes() {
            let mut first = primary_key_with(&change);
            first["kid"] = json!(PRIMARY_KID);
            let set = json!({ "keys": [first, key_json(TestKey::primary())] }).to_string();
            let server = issuer(jwks_body(&set), 1).await;

            reporting_verifier(&server)
                .verify_bearer_claims::<Value>(&mint(claims()))
                .await
                .unwrap_or_else(|err| panic!("{case}: {err}"));
        }
    }

    #[test]
    fn unusable_kids_lists_each_kid_with_no_usable_key_and_its_first_reason() {
        let under = |kid: &str, change: Value| {
            let mut key = primary_key_with(&change);
            key["kid"] = json!(kid);
            key
        };
        let set = parse(
            &json!({ "keys": [
                under("broken", json!({ "use": "enc" })),
                under("broken", json!({ "alg": "RS512" })),
                under("fixed-later", json!({ "key_ops": ["sign"] })),
                under("fixed-later", json!({})),
                under("fine", json!({})),
                under("fine", json!({ "alg": "RS512" })),
                primary_key_with(&json!({ "kid": null, "use": "enc" })),
            ] })
            .to_string(),
        );

        assert_eq!(
            unusable_kids(&set),
            HashMap::from([("broken".to_owned(), UnusableReason::Use)])
        );
        assert!(unusable_kids(&TestKey::primary().jwks()).is_empty());
    }

    /// [`rs256_key`]'s component rules, at their edges: what aws-lc-rs
    /// accepts. Building a `DecodingKey` copies bytes and checks nothing, so
    /// the tokens through the reporting verifier above are what show a
    /// refused key never reaches verification.
    #[test]
    fn the_components_are_minimal_with_an_odd_modulus_and_a_small_odd_exponent() {
        use UnusableReason::{MalformedComponents, ModulusSize};
        let with = |n: Vec<u8>, e: Vec<u8>| {
            let key = primary_key_with(&json!({
                "n": URL_SAFE_NO_PAD.encode(n),
                "e": URL_SAFE_NO_PAD.encode(e),
            }));
            rs256_key(&serde_json::from_value(key).expect("a JWK")).map(|_| ())
        };
        // `top`, then `rest` octets of 0xFF: odd, `8 × rest` bits plus top's.
        let modulus = |top: u8, rest: usize| {
            let mut octets = vec![top];
            octets.extend(std::iter::repeat_n(0xFF, rest));
            octets
        };
        let zero_then = |octets: Vec<u8>| [vec![0], octets].concat();
        let f4 = || vec![1, 0, 1];

        for (case, n, e) in [
            ("2048 bits", modulus(0x80, 255), f4()),
            ("8192 bits", modulus(0xFF, 1023), f4()),
            ("e 3", modulus(0x80, 255), vec![3]),
            ("e of 33 bits", modulus(0x80, 255), vec![1, 0, 0, 0, 1]),
        ] {
            assert_eq!(with(n, e), Ok(()), "{case}");
        }
        let mut even = modulus(0x80, 255);
        *even.last_mut().expect("octets") = 0xFE;
        for (case, n, reason) in [
            ("2047 bits", modulus(0x7F, 255), ModulusSize),
            ("8193 bits", modulus(0x01, 1024), ModulusSize),
            (
                "2048 bits after a zero octet",
                zero_then(modulus(0x80, 255)),
                MalformedComponents,
            ),
            (
                "2047 bits after a zero octet",
                zero_then(modulus(0x7F, 255)),
                MalformedComponents,
            ),
            ("all zeros", vec![0; 256], MalformedComponents),
            ("empty", Vec::new(), MalformedComponents),
            ("even", even, MalformedComponents),
        ] {
            assert_eq!(with(n, f4()), Err(reason), "n {case}");
        }
        for (case, e) in [
            ("zero", vec![0]),
            ("one", vec![1]),
            ("even", vec![1, 0, 0]),
            ("34 bits", vec![2, 0, 0, 0, 1]),
            ("65537 after a zero octet", zero_then(f4())),
            ("empty", Vec::new()),
        ] {
            assert_eq!(
                with(modulus(0x80, 255), e),
                Err(MalformedComponents),
                "e {case}"
            );
        }
    }

    /// The review's case, end to end: a key aws-lc-rs refuses is a bad
    /// signature to the default verifier (the premise: it does reach
    /// verification there and fail, a 401) and `UnusableKey` to a reporting
    /// one, which then lets a usable key under the same kid verify.
    #[tokio::test]
    async fn a_key_aws_lc_rs_refuses_is_unusable_not_a_bad_signature() {
        let token = mint(claims());
        let modulus = key_json(TestKey::primary())["n"]
            .as_str()
            .expect("the test key's n")
            .to_owned();
        for (case, change) in [
            (
                "a leading zero octet in n",
                json!({ "n": with_leading_zero(&modulus) }),
            ),
            ("e zero", json!({ "e": "AA" })),
        ] {
            let alone = primary_jwks_json_with(change.clone());

            let server = issuer(jwks_body(&alone), 1).await;
            assert_rejected(
                verifier_against(&server).verify_bearer_claims(&token).await,
                "signature is invalid",
                &format!("{case}, default selection"),
            );

            let server = issuer(jwks_body(&alone), 1).await;
            let err = reporting_verifier(&server)
                .verify_bearer_claims::<Value>(&token)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    AuthError::UnusableKey(UnusableReason::MalformedComponents)
                ),
                "{case}, reporting: {err}"
            );

            let pair = json!({ "keys": [primary_key_with(&change), key_json(TestKey::primary())] });
            let server = issuer(jwks_body(&pair.to_string()), 1).await;
            reporting_verifier(&server)
                .verify_bearer_claims::<Value>(&token)
                .await
                .unwrap_or_else(|err| panic!("{case}, then a usable key: {err}"));
        }
    }

    // --- report_unusable_keys set after the cache fetched -------------------

    fn required() -> ClaimChecks {
        ClaimChecks::new(ISSUER, Audience::Required(AUDIENCE.into()))
    }

    /// Reporting turned on after the cache fetched holds at once: the set
    /// fetched without it was checked like any other, so its held kid with no
    /// usable key is `UnusableKey` from memory inside the floor, and once the
    /// floor opens the recovery refetch picks up the fixed key.
    #[tokio::test]
    async fn reporting_turned_on_after_a_fetch_applies_to_the_set_held() {
        let broken = primary_jwks_json_with(json!({ "use": "enc" }));
        let server = issuer_then(jwks_body(&broken), primary_body()).await;
        let cache = JwksCache::new(jwks_url_of(&server), reqwest::Client::new());
        cache
            .jwks_for_kid(PRIMARY_KID)
            .await
            .expect("served while reporting is off");
        let verifier = Verifier::with_cache(required(), cache.report_unusable_keys(true));
        let token = mint(claims());

        let err = verifier
            .verify_bearer_claims::<Value>(&token)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::UnusableKey(UnusableReason::Use)),
            "{err}"
        );
        assert_eq!(requests(&server).await, 1, "from memory, inside the floor");

        verifier
            .inner
            .jwks
            .advance_for_test(crate::MIN_REFETCH_INTERVAL);
        verifier
            .verify_bearer_claims::<Value>(&token)
            .await
            .expect("the floor's recovery refetch finds the fixed key");
        assert_eq!(requests(&server).await, 2);
    }

    /// And turned off after the cache fetched: the set held is served for the
    /// kid again, and the default selection decides (no fit key under it:
    /// `UnknownKid`), from memory.
    #[tokio::test]
    async fn reporting_turned_off_after_a_fetch_no_longer_applies() {
        let broken = primary_jwks_json_with(json!({ "use": "enc" }));
        let server = issuer(jwks_body(&broken), 1).await;
        let cache =
            JwksCache::new(jwks_url_of(&server), reqwest::Client::new()).report_unusable_keys(true);
        let err = cache.jwks_for_kid(PRIMARY_KID).await.unwrap_err();
        assert!(
            matches!(err, AuthError::UnusableKey(UnusableReason::Use)),
            "while reporting: {err}"
        );
        let verifier = Verifier::with_cache(required(), cache.report_unusable_keys(false));

        let err = verifier
            .verify_bearer_claims::<Value>(&mint(claims()))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::UnknownKid), "{err}");
        verifier
            .inner
            .jwks
            .jwks_for_kid(PRIMARY_KID)
            .await
            .expect("the set held serves the kid");
    }

    // --- integer time claims ------------------------------------------------

    /// A registered time claim, as the integer-time-claims matrix varies it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TimeClaim {
        Exp,
        Nbf,
        Iat,
    }

    impl TimeClaim {
        const ALL: [TimeClaim; 3] = [TimeClaim::Exp, TimeClaim::Nbf, TimeClaim::Iat];

        fn name(self) -> &'static str {
            match self {
                TimeClaim::Exp => "exp",
                TimeClaim::Nbf => "nbf",
                TimeClaim::Iat => "iat",
            }
        }

        /// E: a valid value at `now`, an hour ahead for `exp`, a minute
        /// behind for `nbf`.
        fn valid(self, now: u64) -> u64 {
            match self {
                TimeClaim::Exp => now + 3600,
                TimeClaim::Nbf => now - 60,
                TimeClaim::Iat => now,
            }
        }

        /// M, for the exponent form `Me3`: a valid value too, rounded to
        /// thousands away from the clock (`exp` 1 h to about 1 h 17 min
        /// ahead, `nbf` 60 s to about 17 min behind).
        fn thousands(self, now: u64) -> u64 {
            match self {
                TimeClaim::Exp => self.valid(now).div_ceil(1000),
                TimeClaim::Nbf | TimeClaim::Iat => self.valid(now) / 1000,
            }
        }
    }

    /// The eight shapes of a time claim the matrix tries.
    #[derive(Debug, Clone, Copy)]
    enum TimeShape {
        Fraction,
        WholeFloat,
        Exponent,
        Negative,
        Bool,
        NumericString,
        String,
        Null,
    }

    impl TimeShape {
        const ALL: [TimeShape; 8] = [
            TimeShape::Fraction,
            TimeShape::WholeFloat,
            TimeShape::Exponent,
            TimeShape::Negative,
            TimeShape::Bool,
            TimeShape::NumericString,
            TimeShape::String,
            TimeShape::Null,
        ];

        /// The claim's value as JSON text.
        fn text(self, claim: TimeClaim, now: u64) -> String {
            let e = claim.valid(now);
            match self {
                TimeShape::Fraction => format!("{e}.5"),
                TimeShape::WholeFloat => format!("{e}.0"),
                TimeShape::Exponent => format!("{}e3", claim.thousands(now)),
                TimeShape::Negative => "-1".to_owned(),
                TimeShape::Bool => "true".to_owned(),
                TimeShape::NumericString => format!("\"{e}\""),
                TimeShape::String => "\"soon\"".to_owned(),
                TimeShape::Null => "null".to_owned(),
            }
        }

        /// A number serde_json reads as a float, which jsonwebtoken takes
        /// (rounded) for `exp` and `nbf`.
        fn is_float(self) -> bool {
            matches!(
                self,
                TimeShape::Fraction | TimeShape::WholeFloat | TimeShape::Exponent
            )
        }

        /// The cell's verdict with the option off, then on: `None` passes,
        /// `Some` is refused with that reason. Off, jsonwebtoken 11.1.0
        /// takes any float `exp` or `nbf`, refuses anything else as a
        /// missing `exp` or a malformed `nbf`, and never reads `iat`; on,
        /// every float and every `iat` cell is refused by the option, and
        /// jsonwebtoken's refusals come first.
        fn verdicts(self, claim: TimeClaim) -> (Option<&'static str>, Option<&'static str>) {
            match (claim, self.is_float()) {
                (TimeClaim::Iat, _) | (_, true) => (None, Some(NOT_WHOLE_SECONDS)),
                (TimeClaim::Exp, false) => (
                    Some("a required claim is missing"),
                    Some("a required claim is missing"),
                ),
                (TimeClaim::Nbf, false) => (Some("token is malformed"), Some("token is malformed")),
            }
        }
    }

    /// `payload`, JSON text, signed RS256 by the primary key under its kid
    /// exactly as written: no serializer sees it, so `Me3` and `E.0` reach
    /// the verifier as they read here.
    fn mint_raw(payload: &str) -> String {
        let header = format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{PRIMARY_KID}"}}"#);
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let key = EncodingKey::from_rsa_pem(TestKey::primary().pem().as_bytes())
            .expect("committed test key parses");
        let signature =
            jsonwebtoken::crypto::sign(input.as_bytes(), &key, Algorithm::RS256).expect("sign");
        format!("{input}.{signature}")
    }

    /// A [`client_checks`] token whose `exp`, `nbf` and `iat` are valid
    /// integers at `now`, except `claim`, which is `text` (absent for
    /// `None`). The token's own payload segment is decoded and checked to
    /// carry `claim` exactly as asked.
    fn time_token(now: u64, claim: TimeClaim, text: Option<&str>) -> String {
        let mut members = vec![
            format!(r#""iss":"{CLIENT_ISSUER}""#),
            r#""sub":"user_01TEST""#.to_owned(),
        ];
        for each in TimeClaim::ALL {
            let value = if each == claim {
                text.map(str::to_owned)
            } else {
                Some(each.valid(now).to_string())
            };
            if let Some(value) = value {
                members.push(format!(r#""{}":{value}"#, each.name()));
            }
        }
        let token = mint_raw(&format!("{{{}}}", members.join(",")));

        let segment = token.split('.').nth(1).expect("a payload segment");
        let payload =
            String::from_utf8(URL_SAFE_NO_PAD.decode(segment).expect("base64url")).expect("UTF-8");
        let member = format!(r#""{}":"#, claim.name());
        match text {
            Some(text) => assert!(
                payload.contains(&format!("{member}{text}")),
                "the signed payload carries {member}{text}: {payload}"
            ),
            None => assert!(
                !payload.contains(&member),
                "the signed payload has no {member}: {payload}"
            ),
        }
        token
    }

    /// The 24 cells (3 claims × 8 shapes) at `now`: a name, the token, and
    /// the verdicts off and on ([`TimeShape::verdicts`]).
    #[allow(clippy::type_complexity)]
    fn time_matrix(now: u64) -> Vec<(String, String, Option<&'static str>, Option<&'static str>)> {
        TimeClaim::ALL
            .into_iter()
            .flat_map(|claim| {
                TimeShape::ALL.into_iter().map(move |shape| {
                    let text = shape.text(claim, now);
                    let (off, on) = shape.verdicts(claim);
                    (
                        format!("{} {shape:?} ({text})", claim.name()),
                        time_token(now, claim, Some(&text)),
                        off,
                        on,
                    )
                })
            })
            .collect()
    }

    #[track_caller]
    fn assert_verdict(result: Result<Value, AuthError>, verdict: Option<&str>, case: &str) {
        match verdict {
            None => {
                result.unwrap_or_else(|err| panic!("{case}: refused, expected to pass: {err}"));
            }
            Some(reason) => assert_rejected(result, reason, case),
        }
    }

    fn integer_time_checks() -> ClaimChecks {
        client_checks().with_integer_time_claims(true)
    }

    #[test]
    fn integer_time_claims_are_off_by_default_and_debug_prints_them() {
        let default = ClaimChecks::new(CLIENT_ISSUER, Audience::NotValidated);
        assert!(!default.requires_integer_time_claims());
        assert!(!ClaimChecks::slauth(ISSUER, AUDIENCE).requires_integer_time_claims());
        let config = SlauthConfig {
            issuer: ISSUER.into(),
            jwks_url: "https://jwks.test/jwks".into(),
            audience: AUDIENCE.into(),
            pat_validate_url: None,
        };
        assert!(!Verifier::new(config, reqwest::Client::new())
            .claim_checks()
            .requires_integer_time_claims());

        let on = default.clone().with_integer_time_claims(true);
        assert!(on.requires_integer_time_claims());
        assert_ne!(on, default);
        assert_eq!(on.clone().with_integer_time_claims(false), default);

        assert!(
            format!("{default:?}").contains("integer_time_claims: false"),
            "{default:?}"
        );
        assert!(
            format!("{on:?}").contains("integer_time_claims: true"),
            "{on:?}"
        );
    }

    /// The design's matrix (plan 003 D2 §8): every cell off, then on.
    /// Off, every float `exp` and `nbf` passes, so each derived value is a
    /// valid time and the option is what refuses it; 14 cells change.
    #[test]
    fn the_time_claim_matrix_without_and_with_integer_time_claims() {
        let now = jsonwebtoken::get_current_timestamp();
        let matrix = time_matrix(now);
        assert_eq!(matrix.len(), 24);
        assert_eq!(
            matrix.iter().filter(|(_, _, off, on)| off != on).count(),
            14,
            "3 float cells each of exp and nbf, and all 8 of iat"
        );

        for (case, token, off, on) in &matrix {
            assert_verdict(
                checked(token, &client_checks()),
                *off,
                &format!("off, {case}"),
            );
            assert_verdict(
                checked(token, &integer_time_checks()),
                *on,
                &format!("on, {case}"),
            );
        }
    }

    #[test]
    fn integer_time_claims_pass_integers_and_absent_nbf_or_iat_and_still_require_exp() {
        let now = jsonwebtoken::get_current_timestamp();
        let integers = time_token(now, TimeClaim::Exp, Some(&(now + 3600).to_string()));
        for checks in [&client_checks(), &integer_time_checks()] {
            let claims = checked(&integers, checks).expect("integer exp, nbf and iat");
            assert_eq!(claims["exp"], json!(now + 3600));
            checked(&time_token(now, TimeClaim::Nbf, None), checks).expect("no nbf");
            checked(&time_token(now, TimeClaim::Iat, None), checks).expect("no iat");
            assert_rejected(
                checked(&time_token(now, TimeClaim::Exp, None), checks),
                "a required claim is missing",
                "no exp",
            );
        }
        // The builder's tokens are integers throughout.
        checked(
            &mint(client_claims().not_before_in(-60)),
            &integer_time_checks(),
        )
        .expect("a TestClaims token");
    }

    /// A payload that is not a JSON object never reaches the option's map
    /// read: jsonwebtoken refuses it first, with or without the option.
    #[test]
    fn a_payload_that_is_not_an_object_is_refused_before_the_option() {
        let exp = jsonwebtoken::get_current_timestamp() + 3600;
        for payload in [
            format!(r#"[{exp},null,"user_01TEST","{CLIENT_ISSUER}","aud"]"#),
            format!("{exp}"),
            r#""claims""#.to_owned(),
            "null".to_owned(),
        ] {
            let token = mint_raw(&payload);
            let off = checked(&token, &client_checks()).expect_err(&payload);
            let on = checked(&token, &integer_time_checks()).expect_err(&payload);
            assert_eq!(on.to_string(), off.to_string(), "{payload}");
            assert_ne!(
                on.to_string(),
                format!("token rejected: {NOT_WHOLE_SECONDS}"),
                "{payload}"
            );
        }
    }

    /// Both verifiers built from a consumer's `ClaimChecks` apply the
    /// option through `verify_bearer_claims`, over the whole matrix.
    #[tokio::test]
    async fn for_issuer_and_with_cache_verifiers_apply_integer_time_claims() {
        // One fetch per verifier: each holds its own cache.
        let server = primary_issuer(3).await;
        let for_issuer = |checks: ClaimChecks| {
            Verifier::for_issuer(checks, jwks_url_of(&server), None, reqwest::Client::new())
        };
        let off = for_issuer(client_checks());
        let on = for_issuer(integer_time_checks());
        let with_cache = Verifier::with_cache(
            integer_time_checks(),
            JwksCache::new(jwks_url_of(&server), reqwest::Client::new()),
        );
        assert!(!off.claim_checks().requires_integer_time_claims());
        assert!(on.claim_checks().requires_integer_time_claims());
        assert!(with_cache.claim_checks().requires_integer_time_claims());

        for (case, token, off_verdict, on_verdict) in
            time_matrix(jsonwebtoken::get_current_timestamp())
        {
            for (verifier, name, verdict) in [
                (&off, "for_issuer off", off_verdict),
                (&on, "for_issuer on", on_verdict),
                (&with_cache, "with_cache on", on_verdict),
            ] {
                assert_verdict(
                    verifier.verify_bearer_claims(&token).await,
                    verdict,
                    &format!("{name}, {case}"),
                );
            }
        }
    }

    /// `claims_with_jwks` and `verify_with_jwks` build slauth's checks
    /// themselves, so the option is never on there.
    #[test]
    fn claims_with_jwks_and_verify_with_jwks_never_require_integer_time_claims() {
        let now = jsonwebtoken::get_current_timestamp();
        let token = mint_raw(&format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"s","email":"u@example.com","exp":{}.0,"iat":{now}.5}}"#,
            now + 3600
        ));

        Verifier::claims_with_jwks::<Value>(
            &token,
            &TestKey::primary().jwks(),
            PRIMARY_KID,
            ISSUER,
            AUDIENCE,
        )
        .expect("claims_with_jwks: a float exp and iat pass");
        verify(&token).expect("verify_with_jwks: a float exp and iat pass");
        // The control: the same rules with the option on refuse this token.
        assert_rejected(
            checked(
                &token,
                &ClaimChecks::slauth(ISSUER, AUDIENCE).with_integer_time_claims(true),
            ),
            NOT_WHOLE_SECONDS,
            "slauth's rules with the option on",
        );
    }

    #[test]
    fn time_claims_are_whole_seconds_reads_types_not_values() {
        let read = |text: &str| time_claims_are_whole_seconds(text.as_bytes());
        for passes in [
            r#"{}"#,
            r#"{"exp":0,"nbf":0,"iat":0}"#,
            r#"{"exp":18446744073709551615}"#,
            r#"{"exp":1,"auth_time":1.5,"other":null,"nested":{"iat":1.5}}"#,
            r#"{"\u0065xp":1}"#,
            r#"{"sub":"s","sub":"t"}"#,
        ] {
            assert!(read(passes), "{passes}");
        }
        for fails in [
            r#"{"\u0065xp":1.5}"#,
            r#"{"exp":1,"exp":2}"#,
            r#"{"iat":1,"\u0069at":2}"#,
            r#"[1]"#,
            r#"1"#,
            r#"null"#,
            r#"{"exp":1} trailing"#,
            r#"{"iat":{"$serde_json::private::RawValue":"0"}}"#,
            r#"{"iat":{"$serde_json::private::Number":"0"}}"#,
            r#"{"exp":18446744073709551616}"#,
            r#"{"exp":1e3}"#,
            r#"{"exp":1000.0}"#,
            r#"{"exp":-0}"#,
            r#"{"nbf":null}"#,
            r#"{"iat":"1"}"#,
            r#"{"iat":false}"#,
            r#"{"iat":[1]}"#,
            r#"{"iat":{"s":1}}"#,
        ] {
            assert!(!read(fails), "{fails}");
        }
    }

    /// The payload text a `serde_json::Value` misreads when serde_json's
    /// `raw_value` feature is on: an object holding the private `RawValue`
    /// token becomes the number inside it.
    fn raw_value_iat_payload(now: u64) -> String {
        format!(
            r#"{{"iss":"{CLIENT_ISSUER}","sub":"user_01TEST","exp":{},"iat":{{"$serde_json::private::RawValue":"0"}}}}"#,
            now + 3600
        )
    }

    /// The rule as first written, over a `serde_json::Value` map (tapper's
    /// `whole_seconds_or_absent`): the control the new reading must beat.
    fn value_map_rule(payload: &str) -> bool {
        let claims: serde_json::Map<String, Value> =
            serde_json::from_str(payload).expect("a JSON object");
        ["exp", "nbf", "iat"].into_iter().all(|claim| {
            claims
                .get(claim)
                .is_none_or(|value| value.as_u64().is_some())
        })
    }

    /// An object-valued `iat` is refused with the option on, in this test
    /// build, where serde_json's `raw_value` is on (axum, a dev-dependency,
    /// turns it on) and a `Value` reads that object as `0`.
    #[test]
    fn a_raw_value_object_is_not_a_whole_number_of_seconds() {
        // Not vacuous: `raw_value` is on here, so a `Value` normalises the
        // object to a number and the rule over it accepts the payload.
        assert_eq!(
            serde_json::from_str::<Value>(r#"{"$serde_json::private::RawValue":"0"}"#)
                .expect("parses"),
            json!(0),
            "serde_json's raw_value is on in this build"
        );
        let payload = raw_value_iat_payload(jsonwebtoken::get_current_timestamp());
        assert!(value_map_rule(&payload), "a Value map misreads the object");

        let token = mint_raw(&payload);
        checked(&token, &client_checks()).expect("off: jsonwebtoken never reads iat");
        let err = checked(&token, &integer_time_checks()).expect_err("on: refused");
        // The reason's literal text, not the constant.
        assert_eq!(
            err.to_string(),
            "token rejected: a time claim is not a whole number of seconds"
        );
        assert!(!time_claims_are_whole_seconds(payload.as_bytes()));
    }

    /// A time claim named twice is no claim to judge: with the option on, a
    /// repeated `iat` (which jsonwebtoken never reads) is malformed, and a
    /// repeated `exp` or `nbf` jsonwebtoken refuses itself, either way.
    #[test]
    fn a_repeated_time_claim_is_malformed() {
        let now = jsonwebtoken::get_current_timestamp();
        let exp = now + 3600;
        let iat_twice = mint_raw(&format!(
            r#"{{"iss":"{CLIENT_ISSUER}","sub":"user_01TEST","exp":{exp},"iat":{now},"iat":{now}}}"#
        ));
        checked(&iat_twice, &client_checks()).expect("off: jsonwebtoken never reads iat");
        assert_rejected(
            checked(&iat_twice, &integer_time_checks()),
            "claims are malformed",
            "iat twice, on",
        );

        for (case, payload) in [
            (
                "exp twice",
                format!(
                    r#"{{"iss":"{CLIENT_ISSUER}","sub":"user_01TEST","exp":{exp},"exp":{exp}}}"#
                ),
            ),
            (
                "nbf twice",
                format!(
                    r#"{{"iss":"{CLIENT_ISSUER}","sub":"user_01TEST","exp":{exp},"nbf":{now},"nbf":{now}}}"#
                ),
            ),
        ] {
            let token = mint_raw(&payload);
            let off = checked(&token, &client_checks()).expect_err(case);
            let on = checked(&token, &integer_time_checks()).expect_err(case);
            assert_eq!(on.to_string(), off.to_string(), "{case}");
        }
    }

    // --- string issuer -----------------------------------------------------

    fn string_issuer_checks() -> ClaimChecks {
        client_checks().with_string_issuer(true)
    }

    /// A token's payload segment, decoded: the JSON text that was signed.
    fn signed_payload(token: &str) -> String {
        let segment = token.split('.').nth(1).expect("a payload segment");
        String::from_utf8(URL_SAFE_NO_PAD.decode(segment).expect("base64url")).expect("UTF-8")
    }

    /// A [`client_checks`] token whose `iss` is `member` (JSON text, the key
    /// included) and whose `exp` is `exp` (JSON text), signed exactly as
    /// written: no serializer keeps an escaped or a repeated key. The signed
    /// payload is checked to carry both.
    fn registered_token(member: &str, exp: &str) -> String {
        let token = mint_raw(&format!(r#"{{"sub":"user_01TEST","exp":{exp},{member}}}"#));
        let payload = signed_payload(&token);
        assert!(
            payload.contains(member) && payload.contains(&format!(r#""exp":{exp},"#)),
            "the signed payload carries {member} and exp {exp}: {payload}"
        );
        token
    }

    /// An `exp` an hour ahead, as JSON text.
    fn valid_exp() -> String {
        (jsonwebtoken::get_current_timestamp() + 3600).to_string()
    }

    /// The `iss` shapes the string-issuer matrix tries: a name, the member's
    /// JSON text, and the verdicts with the option off, then on (`None`
    /// passes). Off, jsonwebtoken 11.1.0 takes a string equal to the issuer
    /// or an array of strings holding it, and refuses any other array as
    /// another issuer and any other value as a missing claim; on, every
    /// array it takes is refused by the option, and its own refusals come
    /// first.
    #[allow(clippy::type_complexity)]
    fn issuer_cells() -> Vec<(
        &'static str,
        String,
        Option<&'static str>,
        Option<&'static str>,
    )> {
        const NOT_ACCEPTED: Option<&str> = Some("issuer is not accepted");
        const MISSING: Option<&str> = Some("a required claim is missing");
        const MALFORMED: Option<&str> = Some(CLAIMS_MALFORMED);
        const NOT_A_STRING: Option<&str> = Some(NOT_A_STRING_ISSUER);
        let iss = CLIENT_ISSUER;
        let other = "https://other.example";
        vec![
            ("a string", format!(r#""iss":"{iss}""#), None, None),
            (
                "a string with escapes",
                format!(r#""iss":"{}""#, iss.replace('/', r"\/")),
                None,
                None,
            ),
            (
                "an escaped key, a string",
                format!(r#""\u0069ss":"{iss}""#),
                None,
                None,
            ),
            (
                "an array of the issuer",
                format!(r#""iss":["{iss}"]"#),
                None,
                NOT_A_STRING,
            ),
            (
                "the issuer, then another",
                format!(r#""iss":["{iss}","{other}"]"#),
                None,
                NOT_A_STRING,
            ),
            (
                "another, then the issuer",
                format!(r#""iss":["{other}","{iss}"]"#),
                None,
                NOT_A_STRING,
            ),
            (
                "an escaped key, an array",
                format!(r#""\u0069ss":["{iss}"]"#),
                None,
                NOT_A_STRING,
            ),
            (
                "an array without the issuer",
                format!(r#""iss":["{other}"]"#),
                NOT_ACCEPTED,
                NOT_ACCEPTED,
            ),
            (
                "an empty array",
                r#""iss":[]"#.to_owned(),
                NOT_ACCEPTED,
                NOT_ACCEPTED,
            ),
            (
                "an array holding a number",
                format!(r#""iss":["{iss}",1]"#),
                MISSING,
                MISSING,
            ),
            ("a number", r#""iss":1"#.to_owned(), MISSING, MISSING),
            ("a boolean", r#""iss":true"#.to_owned(), MISSING, MISSING),
            ("null", r#""iss":null"#.to_owned(), MISSING, MISSING),
            (
                "an object",
                format!(r#""iss":{{"iss":"{iss}"}}"#),
                MISSING,
                MISSING,
            ),
            (
                "the raw-value object",
                format!(r#""iss":{{"$serde_json::private::RawValue":"\"{iss}\""}}"#),
                MISSING,
                MISSING,
            ),
            (
                "iss twice",
                format!(r#""iss":"{iss}","iss":"{iss}""#),
                MALFORMED,
                MALFORMED,
            ),
            (
                "iss twice, one key escaped",
                format!(r#""iss":"{iss}","\u0069ss":"{iss}""#),
                MALFORMED,
                MALFORMED,
            ),
            (
                "a string, then an array",
                format!(r#""iss":"{iss}","iss":["{iss}"]"#),
                MALFORMED,
                MALFORMED,
            ),
        ]
    }

    #[test]
    fn string_issuer_is_off_by_default_and_debug_prints_it() {
        let default = ClaimChecks::new(CLIENT_ISSUER, Audience::NotValidated);
        assert!(!default.requires_string_issuer());
        assert!(!ClaimChecks::slauth(ISSUER, AUDIENCE).requires_string_issuer());
        let config = SlauthConfig {
            issuer: ISSUER.into(),
            jwks_url: "https://jwks.test/jwks".into(),
            audience: AUDIENCE.into(),
            pat_validate_url: None,
        };
        assert!(!Verifier::new(config, reqwest::Client::new())
            .claim_checks()
            .requires_string_issuer());

        let on = default.clone().with_string_issuer(true);
        assert!(on.requires_string_issuer());
        assert!(!on.requires_integer_time_claims(), "the options are apart");
        assert_ne!(on, default);
        assert_ne!(on, default.clone().with_integer_time_claims(true));
        assert_eq!(on.clone().with_string_issuer(false), default);

        assert!(
            format!("{default:?}").contains("string_issuer: false"),
            "{default:?}"
        );
        assert!(format!("{on:?}").contains("string_issuer: true"), "{on:?}");
    }

    /// Every `iss` shape off, then on. The four arrays jsonwebtoken takes
    /// are what the option changes.
    #[test]
    fn the_issuer_matrix_without_and_with_string_issuer() {
        let cells = issuer_cells();
        assert_eq!(
            cells.iter().filter(|(_, _, off, on)| off != on).count(),
            4,
            "the arrays holding the issuer, one under an escaped key"
        );

        for (case, member, off, on) in &cells {
            let token = registered_token(member, &valid_exp());
            assert_verdict(
                checked(&token, &client_checks()),
                *off,
                &format!("off, {case}"),
            );
            assert_verdict(
                checked(&token, &string_issuer_checks()),
                *on,
                &format!("on, {case}"),
            );
        }
    }

    /// Both verifiers built from a consumer's `ClaimChecks` apply the
    /// option through `verify_bearer_claims`, over the whole matrix.
    #[tokio::test]
    async fn for_issuer_and_with_cache_verifiers_apply_string_issuer() {
        // One fetch per verifier: each holds its own cache.
        let server = primary_issuer(3).await;
        let for_issuer = |checks: ClaimChecks| {
            Verifier::for_issuer(checks, jwks_url_of(&server), None, reqwest::Client::new())
        };
        let off = for_issuer(client_checks());
        let on = for_issuer(string_issuer_checks());
        let with_cache = Verifier::with_cache(
            string_issuer_checks(),
            JwksCache::new(jwks_url_of(&server), reqwest::Client::new()),
        );
        assert!(!off.claim_checks().requires_string_issuer());
        assert!(on.claim_checks().requires_string_issuer());
        assert!(with_cache.claim_checks().requires_string_issuer());

        for (case, member, off_verdict, on_verdict) in issuer_cells() {
            let token = registered_token(&member, &valid_exp());
            for (verifier, name, verdict) in [
                (&off, "for_issuer off", off_verdict),
                (&on, "for_issuer on", on_verdict),
                (&with_cache, "with_cache on", on_verdict),
            ] {
                assert_verdict(
                    verifier.verify_bearer_claims(&token).await,
                    verdict,
                    &format!("{name}, {case}"),
                );
            }
        }
    }

    #[test]
    fn an_array_issuer_is_refused_with_a_fixed_reason() {
        let token = registered_token(&format!(r#""iss":["{CLIENT_ISSUER}"]"#), &valid_exp());

        let err = checked(&token, &string_issuer_checks()).expect_err("on: refused");

        // The reason's literal text, not the constant, and nothing of the
        // claim's value.
        assert_eq!(
            err.to_string(),
            "token rejected: the issuer claim is not a string"
        );
        assert!(matches!(err, AuthError::InvalidToken(_)), "{err:?}");
        assert!(!err.to_string().contains("workos"), "{err}");
    }

    /// `claims_with_jwks` and `verify_with_jwks` build slauth's checks
    /// themselves, so the option is never on there.
    #[test]
    fn claims_with_jwks_and_verify_with_jwks_never_require_a_string_issuer() {
        let token = mint_raw(&format!(
            r#"{{"iss":["{ISSUER}"],"aud":"{AUDIENCE}","sub":"s","email":"u@example.com","exp":{}}}"#,
            valid_exp()
        ));

        Verifier::claims_with_jwks::<Value>(
            &token,
            &TestKey::primary().jwks(),
            PRIMARY_KID,
            ISSUER,
            AUDIENCE,
        )
        .expect("claims_with_jwks: an array issuer passes");
        verify(&token).expect("verify_with_jwks: an array issuer passes");
        // The control: the same rules with the option on refuse this token.
        assert_rejected(
            checked(
                &token,
                &ClaimChecks::slauth(ISSUER, AUDIENCE).with_string_issuer(true),
            ),
            NOT_A_STRING_ISSUER,
            "slauth's rules with the option on",
        );
    }

    /// The two type rules, each alone and together, over tokens that break
    /// one, the other, both, or neither. Together, the time claims are
    /// checked first: a token both refuse carries the time claims' reason.
    #[test]
    fn string_issuer_and_integer_time_claims_each_alone_and_together() {
        const TIME: Option<&str> = Some(NOT_WHOLE_SECONDS);
        const ISS: Option<&str> = Some(NOT_A_STRING_ISSUER);
        const MALFORMED: Option<&str> = Some(CLAIMS_MALFORMED);
        let now = jsonwebtoken::get_current_timestamp();
        let exp = valid_exp();
        let fraction = format!("{}.5", now + 3600);
        let string = format!(r#""iss":"{CLIENT_ISSUER}""#);
        let array = format!(r#""iss":["{CLIENT_ISSUER}"]"#);
        let iat_twice = |iss: &str| format!(r#"{iss},"iat":{now},"iat":{now}"#);

        // (case, iss member and the rest, exp, verdicts: time alone, issuer
        // alone, both); with neither, every token passes.
        for (case, member, exp, time_alone, issuer_alone, both) in [
            ("well-typed", string.clone(), &exp, None, None, None),
            ("an array issuer", array.clone(), &exp, None, ISS, ISS),
            (
                "a fractional exp",
                string.clone(),
                &fraction,
                TIME,
                None,
                TIME,
            ),
            ("both", array.clone(), &fraction, TIME, ISS, TIME),
            (
                "iat twice",
                iat_twice(&string),
                &exp,
                MALFORMED,
                None,
                MALFORMED,
            ),
            (
                "iat twice and an array issuer",
                iat_twice(&array),
                &exp,
                MALFORMED,
                ISS,
                MALFORMED,
            ),
        ] {
            let token = registered_token(&member, exp);
            for (checks, name, verdict) in [
                (client_checks(), "neither", None),
                (
                    client_checks().with_integer_time_claims(true),
                    "time alone",
                    time_alone,
                ),
                (string_issuer_checks(), "issuer alone", issuer_alone),
                (
                    string_issuer_checks().with_integer_time_claims(true),
                    "both",
                    both,
                ),
            ] {
                assert_verdict(
                    checked(&token, &checks),
                    verdict,
                    &format!("{name}, {case}"),
                );
            }
        }
    }

    #[test]
    fn issuer_is_a_string_reads_types_not_values() {
        let read = |text: &str| issuer_is_a_string(text.as_bytes());
        for passes in [
            r#"{}"#,
            r#"{"iss":"a"}"#,
            r#"{"iss":""}"#,
            r#"{"iss":"https:\/\/a"}"#,
            r#"{"\u0069ss":"a"}"#,
            r#"{"iss":"a","sub":"s","sub":"t"}"#,
            // The time claims are another rule's.
            r#"{"iss":"a","exp":1.5,"iat":1,"iat":2}"#,
            r#"{"aud":["a"],"nested":{"iss":["a"]}}"#,
        ] {
            assert!(read(passes), "{passes}");
        }
        for fails in [
            r#"{"iss":["a"]}"#,
            r#"{"iss":["a","b"]}"#,
            r#"{"iss":[]}"#,
            r#"{"\u0069ss":["a"]}"#,
            r#"{"iss":1}"#,
            r#"{"iss":true}"#,
            r#"{"iss":null}"#,
            r#"{"iss":{"a":1}}"#,
            r#"{"iss":{"$serde_json::private::RawValue":"\"a\""}}"#,
            r#"{"iss":"a","iss":"a"}"#,
            r#"{"iss":"a","\u0069ss":"a"}"#,
            r#"[{"iss":"a"}]"#,
            r#""a""#,
            r#"null"#,
            r#"{"iss":"a"} trailing"#,
        ] {
            assert!(!read(fails), "{fails}");
        }
    }

    /// `time_claims_are_whole_seconds` never reads `iss`, whatever it holds:
    /// S1b's predicate, unchanged.
    #[test]
    fn time_claims_are_whole_seconds_ignores_the_issuer() {
        for payload in [
            r#"{"exp":1,"iss":["a"]}"#,
            r#"{"exp":1,"iss":null}"#,
            r#"{"exp":1,"iss":"a","iss":"b"}"#,
            r#"{"exp":1,"iss":"a","\u0069ss":["b"]}"#,
        ] {
            assert!(
                time_claims_are_whole_seconds(payload.as_bytes()),
                "{payload}"
            );
        }
    }

    /// The issuer rule as a `serde_json::Value` would have it: the control
    /// the bytes reading must beat.
    fn value_issuer_rule(payload: &str) -> bool {
        let claims: serde_json::Map<String, Value> =
            serde_json::from_str(payload).expect("a JSON object");
        claims.get("iss").is_none_or(Value::is_string)
    }

    /// In this test build serde_json's `raw_value` is on (axum, a
    /// dev-dependency, turns it on), so a `Value` reads the raw-value object
    /// as the string inside it. jsonwebtoken refuses that `iss` itself, and
    /// so does the bytes reading.
    #[test]
    fn a_raw_value_issuer_is_not_a_string() {
        let member = format!(r#""iss":{{"$serde_json::private::RawValue":"\"{CLIENT_ISSUER}\""}}"#);
        let payload = format!(r#"{{"sub":"user_01TEST","exp":{},{member}}}"#, valid_exp());
        // Not vacuous: a `Value` normalises the object to a string.
        assert_eq!(
            serde_json::from_str::<Value>(&payload).expect("parses")["iss"],
            json!(CLIENT_ISSUER),
            "serde_json's raw_value is on in this build"
        );
        assert!(value_issuer_rule(&payload), "a Value map misreads it");
        assert!(!issuer_is_a_string(payload.as_bytes()));

        let token = registered_token(&member, &valid_exp());
        for checks in [client_checks(), string_issuer_checks()] {
            assert_rejected(
                checked(&token, &checks),
                "a required claim is missing",
                "the raw-value object",
            );
        }
    }

    /// Each predicate reads only its own rule's claims: the other rule's are
    /// skipped unread, whatever they hold, `1e400` (a number serde_json
    /// cannot hold) and repeats included. The time cases are the verdicts the
    /// time reader gave before `iss` was read at all (stridelabs-auth at
    /// f244683, run on these payloads).
    #[test]
    fn each_predicate_skips_the_other_rules_claims_unread() {
        let time = |text: &str| time_claims_are_whole_seconds(text.as_bytes());
        for passes in [
            r#"{"exp":1,"iss":1e400}"#,
            r#"{"exp":1,"iss":1e400,"iss":["b"]}"#,
            r#"{"exp":1,"other":1e400}"#,
        ] {
            assert!(time(passes), "{passes}");
        }
        for fails in [
            r#"{"exp":1,"iat":1e400}"#,
            r#"{"exp":1e400}"#,
            r#"{"exp":1,"nbf":-1e400}"#,
        ] {
            assert!(!time(fails), "{fails}");
        }

        let issuer = |text: &str| issuer_is_a_string(text.as_bytes());
        for passes in [
            r#"{"iss":"a","iat":1e400}"#,
            r#"{"iss":"a","exp":1e400,"nbf":-1e400}"#,
            r#"{"iss":"a","exp":1e400,"exp":1e400}"#,
            r#"{"iss":"a","iat":1,"iat":2}"#,
        ] {
            assert!(issuer(passes), "{passes}");
        }
        for fails in [r#"{"iss":1e400}"#, r#"{"iss":"a","iss":1e400}"#] {
            assert!(!issuer(fails), "{fails}");
        }
    }

    /// A consumer's claims type that reads `sub` alone, as `McpClaims` reads
    /// no `iat`: serde's derive skips every other member unread, so a token
    /// carrying `1e400` there reaches the type rules.
    #[derive(Debug, serde::Deserialize)]
    struct SubjectOnly {
        sub: String,
    }

    fn checked_subject(token: &str, checks: &ClaimChecks) -> Result<Value, AuthError> {
        Verifier::claims_with_jwks_checked::<SubjectOnly>(
            token,
            &TestKey::primary().jwks(),
            PRIMARY_KID,
            checks,
        )
        .map(|claims| json!({ "sub": claims.sub }))
    }

    /// A rule that is off never reads its claims, through a signed token: an
    /// `iat` serde_json cannot hold is refused by the time rule, which reads
    /// it (as it always has), and never by the issuer rule alone.
    #[test]
    fn a_rule_that_is_off_never_reads_its_claims() {
        const MALFORMED: Option<&str> = Some(CLAIMS_MALFORMED);
        const MISSING: Option<&str> = Some("a required claim is missing");
        let exp = valid_exp();
        let iat_out_of_range =
            registered_token(&format!(r#""iss":"{CLIENT_ISSUER}","iat":1e400"#), &exp);
        let iss_out_of_range = registered_token(r#""iss":1e400"#, &exp);

        // Why a claims type of its own: a `Value` cannot read the number, so
        // `checked` refuses the token before any rule runs.
        assert_rejected(
            checked(&iat_out_of_range, &client_checks()),
            CLAIMS_MALFORMED,
            "a Value reads 1e400",
        );
        let subject = checked_subject(&iat_out_of_range, &client_checks()).expect("neither rule");
        assert_eq!(subject["sub"], "user_01TEST");

        // (case, token, verdicts: time alone, issuer alone, both); with
        // neither, `iat_out_of_range` passes (above).
        for (case, token, time_alone, issuer_alone, both) in [
            ("iat 1e400", &iat_out_of_range, MALFORMED, None, MALFORMED),
            // jsonwebtoken cannot read this `iss` either and refuses it as
            // missing before any rule, with or without them: the outcome
            // before `iss` was read too.
            ("iss 1e400", &iss_out_of_range, MISSING, MISSING, MISSING),
        ] {
            for (checks, name, verdict) in [
                (
                    client_checks().with_integer_time_claims(true),
                    "time alone",
                    time_alone,
                ),
                (string_issuer_checks(), "issuer alone", issuer_alone),
                (
                    string_issuer_checks().with_integer_time_claims(true),
                    "both",
                    both,
                ),
            ] {
                assert_verdict(
                    checked_subject(token, &checks),
                    verdict,
                    &format!("{name}, {case}"),
                );
            }
        }
        assert_rejected(
            checked_subject(&iss_out_of_range, &client_checks()),
            "a required claim is missing",
            "neither, iss 1e400",
        );
    }

    // --- `with_access_token_type`: the header's `typ` (RFC 9068 §4) --------

    fn typed_checks() -> ClaimChecks {
        client_checks().with_access_token_type(true)
    }

    /// `claims` signed under a hand-written `header` (JSON text): a header
    /// jsonwebtoken cannot write (a repeated or non-string `typ`).
    fn signed_with_header(header: &str, claims: TestClaims) -> String {
        let payload = serde_json::to_vec(&claims.build()).expect("claims serialize");
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let key = EncodingKey::from_rsa_pem(TestKey::primary().pem().as_bytes())
            .expect("committed test key parses");
        let signature =
            jsonwebtoken::crypto::sign(input.as_bytes(), &key, Algorithm::RS256).expect("sign");
        format!("{input}.{signature}")
    }

    /// A header with the primary kid and `typ_member` (JSON text, empty for
    /// none) spliced in.
    fn header_with(typ_member: &str) -> String {
        let comma = if typ_member.is_empty() { "" } else { "," };
        format!(r#"{{"alg":"RS256","kid":"{PRIMARY_KID}"{comma}{typ_member}}}"#)
    }

    #[test]
    fn access_token_type_is_off_by_default_and_debug_prints_it() {
        let checks = client_checks();
        assert!(!checks.requires_access_token_type());
        assert!(format!("{checks:?}").contains("access_token_type: false"));
        assert!(typed_checks().requires_access_token_type());
        assert!(format!("{:?}", typed_checks()).contains("access_token_type: true"));
        // Off, every type passes: the `JWT` an ID token or an older slauth
        // carries, no `typ`, and `at+jwt`.
        let key = TestKey::primary();
        for typ in [Some("JWT"), None, Some("at+jwt"), Some("anything")] {
            checked(&key.mint_with_typ(typ, &client_claims().build()), &checks)
                .unwrap_or_else(|e| panic!("typ {typ:?} refused while off: {e}"));
        }
    }

    #[test]
    fn on_the_access_token_types_pass_in_any_case() {
        let key = TestKey::primary();
        for typ in [
            "at+jwt",
            "application/at+jwt",
            "AT+JWT",
            "Application/At+Jwt",
        ] {
            checked(
                &key.mint_with_typ(Some(typ), &client_claims().build()),
                &typed_checks(),
            )
            .unwrap_or_else(|e| panic!("typ {typ:?} refused: {e}"));
        }
        // An escaped member name is still `typ`.
        let escaped = signed_with_header(&header_with(r#""\u0074yp":"at+jwt""#), client_claims());
        checked(&escaped, &typed_checks()).expect("an escaped typ is typ");
    }

    #[test]
    fn on_any_other_type_is_refused() {
        let key = TestKey::primary();
        // The negative control: the same claims, typed `JWT`, which passes
        // with the check off (above) and is refused with it on.
        for typ in [
            Some("JWT"),
            None,
            Some("jwt"),
            Some("at+jwt "),
            Some(" at+jwt"),
            Some("at+jwt; charset=utf-8"),
            Some("application/jwt"),
            Some("at-jwt"),
            Some(""),
        ] {
            assert_rejected(
                checked(
                    &key.mint_with_typ(typ, &client_claims().build()),
                    &typed_checks(),
                ),
                "token type is not accepted",
                &format!("typ {typ:?}"),
            );
        }
        // `null` reaches the rule, which refuses it.
        let null = signed_with_header(&header_with(r#""typ":null"#), client_claims());
        assert_rejected(
            checked(&null, &typed_checks()),
            "token type is not accepted",
            "typ null",
        );
        assert!(!typed_access_token(&null), "the rule passed typ null");
        // A header jsonwebtoken cannot read (a `typ` that is not a string, or
        // one named twice) never reaches the rule, on or off: it is refused
        // as it always was, "claims are malformed" here and
        // `MalformedToken` from a verifier's screen (below). The rule refuses
        // each on its own too.
        for member in [
            r#""typ":1"#,
            r#""typ":["at+jwt"]"#,
            r#""typ":{"t":"at+jwt"}"#,
            r#""typ":"at+jwt","typ":"at+jwt""#,
            r#""typ":"at+jwt","\u0074yp":"JWT""#,
            r#""typ":"JWT","\u0074yp":"at+jwt""#,
        ] {
            let token = signed_with_header(&header_with(member), client_claims());
            for checks in [typed_checks(), client_checks()] {
                assert_rejected(
                    checked(&token, &checks),
                    "claims are malformed",
                    &format!("header member {member}"),
                );
            }
            assert!(!typed_access_token(&token), "the rule passed {member}");
        }
        // The rule's controls: one `typ`, escaped or not, passes it.
        for member in [r#""typ":"at+jwt""#, r#""\u0074yp":"Application/AT+JWT""#] {
            let token = signed_with_header(&header_with(member), client_claims());
            assert!(typed_access_token(&token), "the rule refused {member}");
        }
    }

    #[test]
    fn a_token_another_rule_refuses_keeps_that_rules_reason() {
        let key = TestKey::primary();
        let expired = key.mint_with_typ(Some("JWT"), &client_claims().expires_in(-120).build());
        assert_rejected(
            checked(&expired, &typed_checks()),
            "token has expired",
            "expired and typed JWT",
        );
        let whole_seconds = typed_checks().with_integer_time_claims(true);
        let fractional = key.mint_with_typ(
            Some("JWT"),
            &client_claims().claim("iat", json!(1.5)).build(),
        );
        assert_rejected(
            checked(&fractional, &whole_seconds),
            NOT_WHOLE_SECONDS,
            "a fractional iat and typed JWT",
        );
    }

    #[tokio::test]
    async fn a_built_verifier_takes_the_access_token_type() {
        let server = primary_issuer(1).await;
        let key = TestKey::primary();
        let jwt = key.mint_with_typ(Some("JWT"), &claims().build());
        let typed = key.mint_with_typ(Some("at+jwt"), &claims().build());

        let plain = verifier_against(&server);
        let required = plain.clone().with_access_token_type(true);
        assert!(!plain.claim_checks().requires_access_token_type());
        assert!(required.claim_checks().requires_access_token_type());
        // Only the flag moved: slauth's rules are otherwise as they were.
        assert_eq!(
            required
                .claim_checks()
                .clone()
                .with_access_token_type(false),
            *plain.claim_checks()
        );

        // The clone made first keeps its own rules (copy on write), and
        // shares the key cache: one fetch serves all four verifications.
        plain.verify_bearer(&jwt).await.expect("off: JWT passes");
        required
            .verify_bearer(&typed)
            .await
            .expect("on: at+jwt passes");
        match required.verify_bearer(&jwt).await {
            Err(AuthError::InvalidToken(reason)) => {
                assert_eq!(reason, "token type is not accepted");
            }
            other => panic!("expected the type refused, got {other:?}"),
        }
        plain
            .verify_bearer(&typed)
            .await
            .expect("off: at+jwt passes");
        assert!(!required
            .clone()
            .with_access_token_type(false)
            .claim_checks()
            .requires_access_token_type());
    }

    #[tokio::test]
    async fn for_issuer_and_with_cache_verifiers_apply_the_access_token_type() {
        let key = TestKey::primary();
        let jwt = key.mint_with_typ(Some("JWT"), &client_claims().build());
        let typed = key.mint_with_typ(Some("at+jwt"), &client_claims().build());
        let server = primary_issuer(2).await;
        let for_issuer = Verifier::for_issuer(
            typed_checks(),
            jwks_url_of(&server),
            None,
            reqwest::Client::new(),
        );
        let with_cache = Verifier::with_cache(
            typed_checks(),
            JwksCache::new(jwks_url_of(&server), reqwest::Client::new()),
        );
        for verifier in [for_issuer, with_cache] {
            verifier
                .verify_bearer_claims::<Value>(&typed)
                .await
                .expect("at+jwt passes");
            match verifier.verify_bearer_claims::<Value>(&jwt).await {
                Err(AuthError::InvalidToken(reason)) => {
                    assert_eq!(reason, "token type is not accepted");
                }
                other => panic!("expected the type refused, got {other:?}"),
            }
            // A header jsonwebtoken cannot read stops at the screen, before
            // any lookup, as it always has.
            let twice = signed_with_header(
                &header_with(r#""typ":"at+jwt","typ":"at+jwt""#),
                client_claims(),
            );
            assert!(matches!(
                verifier.verify_bearer_claims::<Value>(&twice).await,
                Err(AuthError::MalformedToken)
            ));
        }
    }
}
