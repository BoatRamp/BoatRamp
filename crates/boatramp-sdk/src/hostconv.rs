//! Guest-side conversions between the SDK types and the generated host bindings (wasm32 only).

use crate::error::SqlError;
use crate::raw::boatramp::handlers::sql_types as w;
use crate::row::Rows;
use crate::value::{JsonText, Value};

pub(crate) fn value_to_host(v: Value) -> w::Value {
    match v {
        Value::Null => w::Value::Null,
        Value::Boolean(b) => w::Value::Boolean(b),
        Value::Integer(i) => w::Value::Integer(i),
        Value::Float(f) => w::Value::Float(f),
        Value::Text(s) => w::Value::Text(s),
        Value::Blob(b) => w::Value::Blob(b),
        // Only a marked constructor (or a value the host itself returned) yields a JSON value, so
        // the `sql-json` need is already recorded where it was created.
        Value::Json(j) => w::Value::Json(j.into_string()),
    }
}

pub(crate) fn value_from_host(v: w::Value) -> Value {
    match v {
        w::Value::Null => Value::Null,
        w::Value::Boolean(b) => Value::Boolean(b),
        w::Value::Integer(i) => Value::Integer(i),
        w::Value::Float(f) => Value::Float(f),
        w::Value::Text(s) => Value::Text(s),
        w::Value::Blob(b) => Value::Blob(b),
        w::Value::Json(s) => Value::Json(JsonText::from_host(s)),
    }
}

pub(crate) fn rows_from_host(r: w::QueryResult) -> Rows {
    Rows::new(
        r.columns,
        r.rows
            .into_iter()
            .map(|row| row.values.into_iter().map(value_from_host).collect())
            .collect(),
    )
}

pub(crate) fn sql_error(e: w::Error) -> SqlError {
    match e {
        w::Error::Syntax(m) => SqlError::Syntax(m),
        w::Error::Constraint(m) => SqlError::Constraint(m),
        w::Error::Other(m) => SqlError::Other(m),
    }
}
