//! Reading slauth's answer about a PAT: one JSON object, each of its members
//! named once.
//!
//! `serde_json`'s own map keeps the last of two members with one name, and
//! RFC 8259 leaves their meaning undefined, so two readers of the same bytes
//! can disagree. An answer that decides whether a token is let in is not
//! read either way: it is malformed, as text that is not JSON is.
//!
//! Nor is a member read through `serde_json`'s `Value`, which can take an
//! object for what it holds ([`crate::json`]).
//!
//! An ML-DSA token's header is read the same way ([`crate::ml_dsa`]).

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, Visitor};
use serde_json::Value;

use crate::json::Json;

/// `body` as an object's members, or `None` when it is not one JSON object or
/// names a member twice, whether or not the caller reads that member.
///
/// Names are compared as decoded (`"\u0061ctive"` is `active`). Only the top
/// level is checked: a nested object is [`Json::Other`], so no name inside
/// one can reach a verdict.
///
/// The body must also be an object to a `Value`, with the same names, so this
/// only ever refuses more than a `Value` does.
pub(crate) fn members(body: &[u8]) -> Option<BTreeMap<String, Json>> {
    let Members(members) = serde_json::from_slice(body).ok()?;
    let Ok(Value::Object(object)) = serde_json::from_slice(body) else {
        return None;
    };
    // With `raw_value` on, a `Value` replaces a whole body that is the marker
    // object with what its string holds, whose names the pass above never saw.
    (members.len() == object.len() && members.keys().all(|name| object.contains_key(name)))
        .then_some(members)
}

/// An object's members, no name repeated.
struct Members(BTreeMap<String, Json>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Members, D::Error> {
        struct MembersVisitor;

        impl<'de> Visitor<'de> for MembersVisitor {
            type Value = Members;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members = BTreeMap::new();
                while let Some((name, value)) = map.next_entry::<String, Json>()? {
                    if members.insert(name, value).is_some() {
                        return Err(A::Error::custom("a member named twice"));
                    }
                }
                Ok(Members(members))
            }
        }

        deserializer.deserialize_map(MembersVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `Value` as [`Json`] holds it.
    fn as_json(value: Value) -> Json {
        match value {
            Value::Bool(value) => Json::Bool(value),
            Value::Number(number) => number.as_u64().map_or(Json::Other, Json::Integer),
            Value::String(text) => Json::String(text),
            Value::Array(items) => Json::Array(items.into_iter().map(as_json).collect()),
            Value::Null => Json::Null,
            Value::Object(_) => Json::Other,
        }
    }

    fn read_by_value(body: &[u8]) -> Option<BTreeMap<String, Json>> {
        match serde_json::from_slice(body) {
            Ok(Value::Object(object)) => Some(
                object
                    .into_iter()
                    .map(|(name, value)| (name, as_json(value)))
                    .collect(),
            ),
            _ => None,
        }
    }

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
            br#"{"a":0,"b":-0,"c":1.0,"d":1e3,"e":18446744073709551616,"f":-9223372036854775808}"#,
            br#"{"a":"\"\u0041\n","b":[],"c":[[true,"x"],null,{}],"d":false}"#,
            // Refused by both (`1e400` unless `arbitrary_precision` is on).
            b"",
            b"[]",
            b"null",
            br#"[["active",true]]"#,
            br#"{"a":1}x"#,
            br#"{"a":1}{"a":1}"#,
            br#"{"a":1,}"#,
            br#"{"a":1e400}"#,
            br#"{"a":{"b":1e400}}"#,
            br#"{"a":[{"b":1e400}]}"#,
            b"{\"a\":{\"b\":\"\xff\"}}",
            br#"{"a":tr"#,
            b"{\"a\":\"\xff\"}",
            b"{\"\xff\":1}",
            b"\xef\xbb\xbf{}",
        ] {
            assert_eq!(
                members(body),
                read_by_value(body),
                "{}",
                body.escape_ascii()
            );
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
            // `raw_value` is on in this build (axum, a dev-dependency), so a
            // `Value` sees the hidden names and the two readings disagree.
            assert_eq!(members(body.as_bytes()), None, "{body}");
        }
        for marker in ["RawValue", "Number"] {
            let body = format!(r#"{{"$serde_json::private::{marker}":null,"valid":true}}"#);
            assert_eq!(
                members(body.as_bytes()),
                read_by_value(body.as_bytes()),
                "{body}"
            );
        }
    }

    /// As a member's value, or in an array, the marker object is an object.
    /// What a `Value` can't read in one is still refused.
    #[test]
    fn a_marker_object_is_an_object_wherever_it_stands() {
        let marker = r#"{"$serde_json::private::RawValue":"true"}"#;
        let body = format!(r#"{{"a":{marker},"b":[true,{marker}],"c":{{"d":{marker}}}}}"#);
        let expected = [
            ("a", Json::Other),
            ("b", Json::Array(vec![Json::Bool(true), Json::Other])),
            ("c", Json::Other),
        ]
        .map(|(name, value)| (name.to_owned(), value));
        assert_eq!(members(body.as_bytes()), Some(expected.into()));
        for body in [
            r#"{"a":{"$serde_json::private::RawValue":"tr"}}"#,
            r#"{"a":{"$serde_json::private::RawValue":null}}"#,
        ] {
            assert_eq!(
                members(body.as_bytes()),
                read_by_value(body.as_bytes()),
                "{body}"
            );
        }
    }
}
