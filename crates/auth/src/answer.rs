//! Reading slauth's answer about a PAT: one JSON object, each of its members
//! named once.
//!
//! `serde_json`'s own map keeps the last of two members with one name, and
//! RFC 8259 leaves their meaning undefined, so two readers of the same bytes
//! can disagree. An answer that decides whether a token is let in is not
//! read either way: it is malformed, as text that is not JSON is.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{Deserialize, Deserializer, Error as _, IgnoredAny, MapAccess, Visitor};
use serde_json::{Map, Value};

/// `body` as an object's members, or `None` when it is not one JSON object or
/// names a member twice, whether or not the caller reads that member.
///
/// Names are compared as decoded (`"\u0061ctive"` is `active`). Only the top
/// level is checked: every member the callers read is a string, a number, a
/// boolean or an array of strings, so no name inside a nested object can
/// reach a verdict.
///
/// The names are a pass of their own, before the `Value` the members come
/// from, so this only ever refuses more than a `Value` does.
pub(crate) fn members(body: &[u8]) -> Option<Map<String, Value>> {
    let Names(names) = serde_json::from_slice(body).ok()?;
    let Ok(Value::Object(members)) = serde_json::from_slice(body) else {
        return None;
    };
    // With serde_json's `raw_value` on in the graph (axum turns it on), a
    // `Value` replaces `{"$serde_json::private::RawValue":"…"}` with what the
    // string holds, whose names the pass above never saw. So the two must
    // agree on every name.
    (names.len() == members.len() && names.iter().all(|name| members.contains_key(name)))
        .then_some(members)
}

/// An object's names, none repeated.
struct Names(BTreeSet<String>);

impl<'de> Deserialize<'de> for Names {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Names, D::Error> {
        struct NamesVisitor;

        impl<'de> Visitor<'de> for NamesVisitor {
            type Value = Names;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Names, A::Error> {
                let mut names = BTreeSet::new();
                while let Some((name, IgnoredAny)) = map.next_entry::<String, IgnoredAny>()? {
                    if !names.insert(name) {
                        return Err(A::Error::custom("a member named twice"));
                    }
                }
                Ok(Names(names))
            }
        }

        deserializer.deserialize_map(NamesVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// For an object that names each member once, exactly what
    /// `serde_json::Value` reads, and for anything that isn't an object or
    /// isn't JSON, nothing.
    #[test]
    fn anything_but_a_repeated_name_is_read_as_a_value_reads_it() {
        for body in [
            &b"{}"[..],
            br#" { "active" : true , "aud" : ["a", "b"], "exp": 4102444800 } "#,
            br#"{"a":null,"b":-1,"c":1.5,"d":18446744073709551615,"e":{"f":[{}]}}"#,
            br#"{"\u0061":"\ud83d\ude00","A":1,"":2}"#,
            br#"{"a":{"b":1,"b":2}}"#,
            // Refused by both.
            b"",
            b"[]",
            b"null",
            br#"[["active",true]]"#,
            br#"{"a":1}x"#,
            br#"{"a":1}{"a":1}"#,
            br#"{"a":1,}"#,
            br#"{"a":1e400}"#,
            br#"{"a":tr"#,
            b"{\"a\":\"\xff\"}",
            b"{\"\xff\":1}",
            b"\xef\xbb\xbf{}",
        ] {
            let value = match serde_json::from_slice(body) {
                Ok(Value::Object(object)) => Some(object),
                _ => None,
            };
            assert_eq!(members(body), value, "{}", body.escape_ascii());
        }
    }

    #[test]
    fn a_name_repeated_at_the_top_level_is_not_an_answer() {
        for body in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1,"a":1}"#,
            r#"{"a":null,"b":1,"a":null}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"":1,"":2}"#,
        ] {
            assert_eq!(members(body.as_bytes()), None, "{body}");
        }
    }

    /// serde_json's private marker names, which a `Value` may act on
    /// depending on the features in the graph: a repeated name can't hide in
    /// the string one carries, and none makes an answer of what a `Value`
    /// refuses.
    #[test]
    fn serde_jsons_marker_names_hide_nothing_and_admit_nothing() {
        for hidden in [
            r#"{\"active\":false,\"active\":true}"#,
            r#"{\"active\":true}"#,
            // The marker again, inside, where a `Value` keeps it as a name.
            r#"{\"active\":false,\"active\":true,\"$serde_json::private::RawValue\":null}"#,
        ] {
            let body = format!(r#"{{"$serde_json::private::RawValue":"{hidden}"}}"#);
            let answer = members(body.as_bytes());
            assert!(
                answer.is_none_or(|answer| !answer.contains_key("active")),
                "{body}"
            );
        }
        for marker in ["RawValue", "Number"] {
            let body = format!(r#"{{"$serde_json::private::{marker}":null,"valid":true}}"#);
            let value = serde_json::from_str::<Value>(&body).ok();
            let answer = members(body.as_bytes()).map(Value::Object);
            assert_eq!(answer, value, "{body}");
        }
    }
}
