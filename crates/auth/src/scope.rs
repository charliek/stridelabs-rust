//! Reading the scopes an access token grants.
//!
//! An issuer writes them in one of two claims, or both: `scope`, a
//! space-separated string (RFC 9068 §2.2.3, from RFC 8693 §4.2), and `scp`,
//! a JSON array. slauth writes both from its plan-032 token release, and only
//! `scp` before it; the two always say the same thing in a token that has
//! both. A [`ScopeSource`] decides which one is read.
//!
//! Neither [`crate::Claims`] nor [`crate::VerifiedIdentity`] carries scopes:
//! declare the two claims in a claims type of your own and read them here.
//!
//! ```
//! use serde::Deserialize;
//! use stridelabs_auth::{ScopeClaim, ScopeSource};
//!
//! #[derive(Deserialize)]
//! struct ApiClaims {
//!     sub: String,
//!     #[serde(default)]
//!     scope: Option<ScopeClaim>,
//!     #[serde(default)]
//!     scp: Option<ScopeClaim>,
//! }
//!
//! // `verifier.verify_bearer_claims::<ApiClaims>(token).await?`, then:
//! let claims: ApiClaims = serde_json::from_str(
//!     r#"{"sub":"u-1","scope":"openid read","scp":["openid","read"]}"#,
//! )?;
//! let scopes = ScopeSource::ScopeThenScp.scopes(claims.scope, claims.scp);
//! assert!(scopes.contains("read"));
//! # Ok::<(), serde_json::Error>(())
//! ```
//!
//! A claims type of `serde_json::Value` reads them as
//! `Option::<ScopeClaim>::deserialize(&claims["scope"])`.

use std::collections::BTreeSet;

use serde::Deserialize;

/// Which of a token's scope claims [`ScopeSource::scopes`] reads.
///
/// Either way, each claim may be a space-separated string or an array, and
/// a claim in any other shape (a number, an object, an array holding a
/// non-string) fails to deserialize as a [`ScopeClaim`], so the token's
/// claims are malformed, even one this source would not read. A `null` claim
/// counts as absent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScopeSource {
    /// The union of `scope` and `scp`: what stridelabs-mcp's verifier has
    /// always granted, and the default.
    #[default]
    Union,
    /// `scope` when the token carries it, else `scp`: this crate's
    /// compatibility rule for an issuer moving from `scp` to RFC 9068's
    /// `scope`, and the precedence fastmcp (so a Python MCP server built on
    /// it) applies. A `scope` that is present but empty grants nothing, whatever
    /// `scp` holds. Never more than [`ScopeSource::Union`] grants: for a
    /// token carrying both, a scope only `scp` names is not granted.
    ///
    /// The source for a REST API reading slauth's tokens: both claims while
    /// slauth writes both, `scp` alone from an older token.
    ScopeThenScp,
}

impl ScopeSource {
    /// The scopes `scope` and `scp` grant, read as this source says.
    ///
    /// A string is split on whitespace; an array's items are scopes as they
    /// are, an empty one dropped (an item with a space in it is not a scope
    /// token, and simply never matches a required one).
    pub fn scopes(self, scope: Option<ScopeClaim>, scp: Option<ScopeClaim>) -> BTreeSet<String> {
        let scp = match self {
            ScopeSource::ScopeThenScp if scope.is_some() => None,
            _ => scp,
        };
        [scope, scp]
            .into_iter()
            .flatten()
            .flat_map(ScopeClaim::into_scopes)
            .collect()
    }
}

/// A scope claim's value, in either shape issuers use: a space-separated
/// string (`scope`) or an array of strings (`scp`). Read it with
/// [`ScopeSource::scopes`].
///
/// Deserializing anything else fails ("claims are malformed" from a
/// verifier), and its `Debug` prints the scopes, which are not secret.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct ScopeClaim(Shape);

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum Shape {
    Joined(String),
    List(Vec<String>),
}

impl ScopeClaim {
    fn into_scopes(self) -> Vec<String> {
        match self.0 {
            Shape::Joined(joined) => joined.split_whitespace().map(str::to_owned).collect(),
            Shape::List(list) => list.into_iter().filter(|scope| !scope.is_empty()).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn claim(value: Value) -> Option<ScopeClaim> {
        Option::<ScopeClaim>::deserialize(&value).expect("a scope claim")
    }

    fn scopes(source: ScopeSource, scope: Value, scp: Value) -> Vec<String> {
        source
            .scopes(claim(scope), claim(scp))
            .into_iter()
            .collect()
    }

    #[test]
    fn each_source_on_scope_on_scp_on_both_and_on_neither() {
        use ScopeSource::{ScopeThenScp, Union};
        // (scope, scp, Union's grant, ScopeThenScp's grant)
        let cases = [
            (json!("a b"), Value::Null, vec!["a", "b"], vec!["a", "b"]),
            (
                Value::Null,
                json!(["a", "b"]),
                vec!["a", "b"],
                vec!["a", "b"],
            ),
            (
                json!("a"),
                json!(["a", "c"]),
                vec!["a", "c"],
                vec!["a"], // `scp` unread when `scope` is present
            ),
            (Value::Null, Value::Null, vec![], vec![]),
            // A present, empty `scope` grants nothing under ScopeThenScp.
            (json!(""), json!(["a"]), vec!["a"], vec![]),
        ];
        for (scope, scp, union, scope_first) in cases {
            let case = format!("scope {scope}, scp {scp}");
            assert_eq!(scopes(Union, scope.clone(), scp.clone()), union, "{case}");
            assert_eq!(scopes(ScopeThenScp, scope, scp), scope_first, "{case}");
        }
    }

    #[test]
    fn either_claim_reads_either_shape() {
        assert_eq!(
            scopes(ScopeSource::Union, json!(["a", ""]), json!(" b  c ")),
            vec!["a", "b", "c"]
        );
    }

    #[test]
    fn any_other_shape_is_not_a_scope_claim() {
        for value in [json!(1), json!({}), json!(["a", 1]), json!(true)] {
            assert!(
                Option::<ScopeClaim>::deserialize(&value).is_err(),
                "{value} read as a scope claim"
            );
        }
    }

    #[test]
    fn the_default_is_the_union() {
        assert_eq!(ScopeSource::default(), ScopeSource::Union);
    }
}
