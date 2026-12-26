//! A JSON value read for a verdict, by the type its text has.
//!
//! Not a `serde_json::Value`: with serde_json's `raw_value` feature on
//! anywhere in the graph (axum and sqlx turn it on), a `Value` reads the
//! object `{"$serde_json::private::RawValue":"true"}` as the boolean in its
//! string. Here an object is an object, whatever features are on.

use std::fmt;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// One JSON value, holding only what a verdict is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Json {
    Bool(bool),
    /// A non-negative integer that fits (what `Value::as_u64` takes).
    Integer(u64),
    String(String),
    Array(Vec<Json>),
    Null,
    /// Any other number, or an object: never part of a verdict.
    Other,
}

impl Json {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text),
            _ => None,
        }
    }

    /// Whether this, an `aud`, names `audience`: the string itself, or an
    /// array of strings holding it.
    pub(crate) fn names_audience(&self, audience: &str) -> bool {
        match self {
            Json::String(aud) => aud == audience,
            Json::Array(auds) => {
                auds.iter().all(|aud| aud.as_str().is_some())
                    && auds.iter().any(|aud| aud.as_str() == Some(audience))
            }
            _ => false,
        }
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Json, D::Error> {
        struct JsonVisitor;

        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = Json;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Json, E> {
                Ok(Json::Bool(value))
            }

            // serde_json reports a non-negative integer here and nowhere else.
            fn visit_u64<E>(self, value: u64) -> Result<Json, E> {
                Ok(Json::Integer(value))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Json, E> {
                Ok(Json::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Json, E> {
                Ok(Json::Other)
            }

            fn visit_str<E>(self, value: &str) -> Result<Json, E> {
                Ok(Json::String(value.to_owned()))
            }

            fn visit_unit<E>(self) -> Result<Json, E> {
                Ok(Json::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Json::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Json::Other)
            }
        }

        deserializer.deserialize_any(JsonVisitor)
    }
}
