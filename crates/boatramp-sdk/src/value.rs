//! SQL values: the cells the `sql` and `orm` modules bind and return.
//!
//! [`Value`] mirrors the host's `sql-types.value` variant one to one, including its wire spelling
//! (serde: externally tagged, kebab-case — `"null"`, `{"integer": 3}`, `{"text": "x"}`, …), which is
//! also the cross-language fixture format (`fixtures/orm/`).
//!
//! Conversions:
//! - [`ToValue`] turns a Rust value into a bound parameter / literal;
//! - [`FromValue`] decodes a returned cell, with a typed [`DecodeError`] on a mismatch.
//!
//! Integers, floats, `bool`, `String`/`&str`, `Vec<u8>`, `Option<T>`, `serde_json::Value`, and the
//! jiff time types ([`jiff::Timestamp`], [`jiff::civil::Date`], [`jiff::civil::DateTime`]) are
//! supported. Time values are written as text (RFC 3339 for a timestamp, `YYYY-MM-DD` for a date,
//! `YYYY-MM-DDTHH:MM:SS[.f]` for a civil datetime), the portable form every engine accepts; they
//! decode from that text, and a timestamp also decodes from integer Unix seconds.

use serde::{Deserialize, Serialize};

use crate::requires::{self, Marker};

/// A JSON document carried as text. Constructed only through [`Value::json`] /
/// [`Value::json_text`] (or decoded from the host), so sending one is always visible to the
/// `requires` derivation as the `sql-json` usage marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JsonText(String);

impl JsonText {
    /// The JSON text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parse the JSON text.
    pub fn parse(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::from_str(&self.0)
    }

    /// A value the host returned (no usage marker: receiving JSON needs nothing from the host).
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn from_host(text: String) -> Self {
        Self(text)
    }

    /// The JSON text, consumed.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

/// A bound parameter or a returned cell (the host's `sql-types.value`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Value {
    /// SQL `NULL`.
    Null,
    /// A boolean.
    Boolean(bool),
    /// A 64-bit signed integer.
    Integer(i64),
    /// A double-precision float.
    Float(f64),
    /// Text.
    Text(String),
    /// Bytes.
    Blob(Vec<u8>),
    /// A JSON document (bound with the engine's JSON column type: `jsonb`/`json` on Postgres, a
    /// JSON string on MySQL, text on SQLite). Needs the host's `sql-json` feature.
    Json(JsonText),
}

impl Value {
    /// A JSON document value. Marks the component as needing `sql-json`.
    #[must_use]
    pub fn json(value: &serde_json::Value) -> Self {
        requires::mark(&requires::SQL_JSON);
        Self::Json(JsonText(value.to_string()))
    }

    /// A JSON document value from already-serialized text. Marks `sql-json`.
    #[must_use]
    pub fn json_text(text: impl Into<String>) -> Self {
        requires::mark(&requires::SQL_JSON);
        Self::Json(JsonText(text.into()))
    }

    /// The variant name, as in the wire format (`"integer"`, `"text"`, …).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean(_) => "boolean",
            Self::Integer(_) => "integer",
            Self::Float(_) => "float",
            Self::Text(_) => "text",
            Self::Blob(_) => "blob",
            Self::Json(_) => "json",
        }
    }

    /// Whether this is SQL `NULL`.
    #[must_use]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

/// Why a cell could not be decoded into the requested Rust type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The cell's kind does not convert to the requested type.
    Type {
        /// What was requested.
        expected: &'static str,
        /// The cell's kind ([`Value::kind`]).
        found: &'static str,
    },
    /// The cell had the right kind but its content did not parse (e.g. a malformed timestamp).
    Invalid {
        /// What was requested.
        expected: &'static str,
        /// The parse failure.
        reason: String,
    },
    /// An integer did not fit the requested width.
    OutOfRange {
        /// What was requested.
        expected: &'static str,
    },
    /// A row has no column of this name.
    MissingColumn(String),
    /// A row has no cell at this index.
    MissingIndex(usize),
    /// Decoding a named column failed.
    Column {
        /// The column.
        column: String,
        /// The underlying failure.
        source: Box<Self>,
    },
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Type { expected, found } => write!(f, "expected {expected}, found {found}"),
            Self::Invalid { expected, reason } => write!(f, "invalid {expected}: {reason}"),
            Self::OutOfRange { expected } => write!(f, "integer out of range for {expected}"),
            Self::MissingColumn(c) => write!(f, "no column named `{c}`"),
            Self::MissingIndex(i) => write!(f, "no cell at index {i}"),
            Self::Column { column, source } => write!(f, "column `{column}`: {source}"),
        }
    }
}

impl std::error::Error for DecodeError {}

fn type_err<T>(expected: &'static str, v: &Value) -> Result<T, DecodeError> {
    Err(DecodeError::Type {
        expected,
        found: v.kind(),
    })
}

/// Convert a Rust value into a bound [`Value`].
pub trait ToValue {
    /// The bound value.
    fn to_value(&self) -> Value;
}

/// Decode a returned cell.
pub trait FromValue: Sized {
    /// Decode `v`.
    fn from_value(v: &Value) -> Result<Self, DecodeError>;
}

impl ToValue for Value {
    fn to_value(&self) -> Value {
        self.clone()
    }
}

impl FromValue for Value {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        Ok(v.clone())
    }
}

impl<T: ToValue + ?Sized> ToValue for &T {
    fn to_value(&self) -> Value {
        (**self).to_value()
    }
}

impl<T: ToValue> ToValue for Option<T> {
    fn to_value(&self) -> Value {
        self.as_ref().map_or(Value::Null, ToValue::to_value)
    }
}

impl<T: FromValue> FromValue for Option<T> {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        match v {
            Value::Null => Ok(None),
            other => T::from_value(other).map(Some),
        }
    }
}

impl ToValue for bool {
    fn to_value(&self) -> Value {
        Value::Boolean(*self)
    }
}

impl FromValue for bool {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        match v {
            Value::Boolean(b) => Ok(*b),
            // SQLite and MySQL have no boolean storage class: `0`/`1`.
            Value::Integer(0) => Ok(false),
            Value::Integer(1) => Ok(true),
            other => type_err("bool", other),
        }
    }
}

macro_rules! int_value {
    ($($t:ty),*) => {$(
        impl ToValue for $t {
            fn to_value(&self) -> Value {
                Value::Integer(i64::from(*self))
            }
        }
        impl FromValue for $t {
            fn from_value(v: &Value) -> Result<Self, DecodeError> {
                match v {
                    Value::Integer(i) => <$t>::try_from(*i)
                        .map_err(|_| DecodeError::OutOfRange { expected: stringify!($t) }),
                    other => type_err(stringify!($t), other),
                }
            }
        }
    )*};
}
int_value!(i8, i16, i32, i64, u8, u16, u32);

impl FromValue for u64 {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        match v {
            Value::Integer(i) => {
                Self::try_from(*i).map_err(|_| DecodeError::OutOfRange { expected: "u64" })
            }
            other => type_err("u64", other),
        }
    }
}

impl ToValue for f64 {
    fn to_value(&self) -> Value {
        Value::Float(*self)
    }
}

impl ToValue for f32 {
    fn to_value(&self) -> Value {
        Value::Float(f64::from(*self))
    }
}

impl FromValue for f64 {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        match v {
            Value::Float(f) => Ok(*f),
            #[allow(clippy::cast_precision_loss)]
            Value::Integer(i) => Ok(*i as Self),
            other => type_err("f64", other),
        }
    }
}

impl FromValue for f32 {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        #[allow(clippy::cast_possible_truncation)]
        f64::from_value(v).map(|f| f as Self)
    }
}

impl ToValue for str {
    fn to_value(&self) -> Value {
        Value::Text(self.to_owned())
    }
}

impl ToValue for String {
    fn to_value(&self) -> Value {
        Value::Text(self.clone())
    }
}

impl FromValue for String {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        match v {
            Value::Text(s) => Ok(s.clone()),
            // A JSON column read as text is still its JSON text.
            Value::Json(j) => Ok(j.as_str().to_owned()),
            other => type_err("String", other),
        }
    }
}

impl ToValue for [u8] {
    fn to_value(&self) -> Value {
        Value::Blob(self.to_vec())
    }
}

impl ToValue for Vec<u8> {
    fn to_value(&self) -> Value {
        Value::Blob(self.clone())
    }
}

impl FromValue for Vec<u8> {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        match v {
            Value::Blob(b) => Ok(b.clone()),
            other => type_err("Vec<u8>", other),
        }
    }
}

impl ToValue for serde_json::Value {
    fn to_value(&self) -> Value {
        Value::json(self)
    }
}

impl FromValue for serde_json::Value {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let text = match v {
            Value::Json(j) => j.as_str(),
            // SQLite (and any engine without a JSON type) returns JSON as text.
            Value::Text(s) => s.as_str(),
            Value::Null => return Ok(Self::Null),
            other => return type_err("serde_json::Value", other),
        };
        serde_json::from_str(text).map_err(|e| DecodeError::Invalid {
            expected: "serde_json::Value",
            reason: e.to_string(),
        })
    }
}

impl ToValue for jiff::Timestamp {
    fn to_value(&self) -> Value {
        Value::Text(self.to_string())
    }
}

impl FromValue for jiff::Timestamp {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        match v {
            Value::Integer(secs) => Self::from_second(*secs).map_err(|e| DecodeError::Invalid {
                expected: "jiff::Timestamp",
                reason: e.to_string(),
            }),
            Value::Text(s) => parse_timestamp(s),
            other => type_err("jiff::Timestamp", other),
        }
    }
}

/// RFC 3339 / ISO 8601 with an offset; also the engines' `YYYY-MM-DD HH:MM:SS[.f][+offset]` text
/// (a space separator), and a bare civil datetime read as UTC (SQLite's `CURRENT_TIMESTAMP`).
fn parse_timestamp(s: &str) -> Result<jiff::Timestamp, DecodeError> {
    let invalid = |e: jiff::Error| DecodeError::Invalid {
        expected: "jiff::Timestamp",
        reason: e.to_string(),
    };
    let normalized = s.trim().replacen(' ', "T", 1);
    if let Ok(ts) = normalized.parse::<jiff::Timestamp>() {
        return Ok(ts);
    }
    // Postgres `+00` offsets (hour only) — widen to `+00:00`.
    if let Some(idx) = normalized.rfind(['+', '-'])
        && idx > 10
        && normalized.len() - idx == 3
        && let Ok(ts) = format!("{normalized}:00").parse::<jiff::Timestamp>()
    {
        return Ok(ts);
    }
    let civil = normalized
        .parse::<jiff::civil::DateTime>()
        .map_err(invalid)?;
    civil
        .to_zoned(jiff::tz::TimeZone::UTC)
        .map(|z| z.timestamp())
        .map_err(invalid)
}

impl ToValue for jiff::civil::Date {
    fn to_value(&self) -> Value {
        Value::Text(self.to_string())
    }
}

impl FromValue for jiff::civil::Date {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        match v {
            Value::Text(s) => {
                // A date column may come back with a time part on some engines.
                let head = s.trim().get(..10).unwrap_or(s);
                head.parse().map_err(|e: jiff::Error| DecodeError::Invalid {
                    expected: "jiff::civil::Date",
                    reason: e.to_string(),
                })
            }
            other => type_err("jiff::civil::Date", other),
        }
    }
}

impl ToValue for jiff::civil::DateTime {
    fn to_value(&self) -> Value {
        Value::Text(self.to_string())
    }
}

impl FromValue for jiff::civil::DateTime {
    fn from_value(v: &Value) -> Result<Self, DecodeError> {
        match v {
            Value::Text(s) => s
                .trim()
                .replacen(' ', "T", 1)
                .parse()
                .map_err(|e: jiff::Error| DecodeError::Invalid {
                    expected: "jiff::civil::DateTime",
                    reason: e.to_string(),
                }),
            other => type_err("jiff::civil::DateTime", other),
        }
    }
}

/// Reference a usage marker so a value-level need reaches the `requires` derivation. Re-exported
/// for the escape hatch: code that builds host calls by hand declares its needs with it.
#[doc(hidden)]
pub fn mark(m: &'static Marker) {
    requires::mark(m);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_spelling_matches_the_host_variant() {
        let vals = vec![
            Value::Null,
            Value::Boolean(true),
            Value::Integer(-3),
            Value::Float(1.5),
            Value::Text("x".into()),
            Value::Blob(vec![1, 2]),
            Value::json_text("{\"a\":1}"),
        ];
        let s = serde_json::to_string(&vals).unwrap();
        assert_eq!(
            s,
            r#"["null",{"boolean":true},{"integer":-3},{"float":1.5},{"text":"x"},{"blob":[1,2]},{"json":"{\"a\":1}"}]"#
        );
        let back: Vec<Value> = serde_json::from_str(&s).unwrap();
        assert_eq!(back, vals);
    }

    #[test]
    fn integers_decode_with_range_checks() {
        assert_eq!(i32::from_value(&Value::Integer(7)).unwrap(), 7);
        assert_eq!(
            u8::from_value(&Value::Integer(300)),
            Err(DecodeError::OutOfRange { expected: "u8" })
        );
        assert!(matches!(
            i64::from_value(&Value::Text("1".into())),
            Err(DecodeError::Type {
                expected: "i64",
                found: "text"
            })
        ));
        assert_eq!(Option::<i64>::from_value(&Value::Null).unwrap(), None);
        assert!(bool::from_value(&Value::Integer(1)).unwrap());
    }

    #[test]
    fn jiff_values_round_trip_as_text() {
        let ts: jiff::Timestamp = "2026-12-17T10:20:30Z".parse().unwrap();
        let v = ts.to_value();
        assert_eq!(v, Value::Text("2026-12-17T10:20:30Z".into()));
        assert_eq!(jiff::Timestamp::from_value(&v).unwrap(), ts);
        // Engine spellings.
        for s in [
            "2026-12-17 10:20:30",
            "2026-12-17 10:20:30+00",
            "2026-12-17 10:20:30+00:00",
        ] {
            assert_eq!(
                jiff::Timestamp::from_value(&Value::Text(s.into())).unwrap(),
                ts,
                "{s}"
            );
        }
        assert_eq!(
            jiff::Timestamp::from_value(&Value::Integer(ts.as_second())).unwrap(),
            ts
        );
        let d: jiff::civil::Date = "2026-12-17".parse().unwrap();
        assert_eq!(jiff::civil::Date::from_value(&d.to_value()).unwrap(), d);
        assert_eq!(
            jiff::civil::Date::from_value(&Value::Text("2026-12-17 00:00:00".into())).unwrap(),
            d
        );
    }

    #[test]
    fn json_decodes_from_json_or_text_cells() {
        let j = serde_json::json!({"a": [1, 2]});
        assert_eq!(serde_json::Value::from_value(&j.to_value()).unwrap(), j);
        assert_eq!(
            serde_json::Value::from_value(&Value::Text("[1]".into())).unwrap(),
            serde_json::json!([1])
        );
    }
}
