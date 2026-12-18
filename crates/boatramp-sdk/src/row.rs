//! Result rows: what `sql` queries and `orm` selects return, decoded by column name.
//!
//! ```ignore
//! #[derive(boatramp_sdk::FromRow)]
//! struct Hit { id: i64, path: String, at: jiff::Timestamp }
//!
//! let hits: Vec<Hit> = db.query_as("SELECT id, path, at FROM hits", params![])?;
//! ```

use serde::{Deserialize, Serialize};

use crate::value::{DecodeError, FromValue, Value};

/// The rows a query returned: column names plus one value list per row (the host's
/// `query-result`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Rows {
    /// Column names, in result order.
    pub columns: Vec<String>,
    /// Each row's cells, in `columns` order.
    pub rows: Vec<Vec<Value>>,
}

impl Rows {
    /// Rows from columns and cell lists.
    #[must_use]
    pub fn new(columns: Vec<String>, rows: Vec<Vec<Value>>) -> Self {
        Self { columns, rows }
    }

    /// The number of rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether there are no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Borrow each row.
    pub fn iter(&self) -> impl Iterator<Item = Row<'_>> {
        self.rows.iter().map(|cells| Row {
            columns: &self.columns,
            cells,
        })
    }

    /// The first row, if any.
    #[must_use]
    pub fn first(&self) -> Option<Row<'_>> {
        self.iter().next()
    }

    /// Decode every row as `T`.
    pub fn decode<T: FromRow>(&self) -> Result<Vec<T>, DecodeError> {
        self.iter().map(|r| T::from_row(&r)).collect()
    }

    /// Decode the first row as `T` (`None` when there are no rows).
    pub fn decode_first<T: FromRow>(&self) -> Result<Option<T>, DecodeError> {
        self.first().map(|r| T::from_row(&r)).transpose()
    }
}

/// One row: cells addressed by column name or index.
#[derive(Debug, Clone, Copy)]
pub struct Row<'a> {
    columns: &'a [String],
    cells: &'a [Value],
}

impl<'a> Row<'a> {
    /// A row over borrowed columns and cells.
    #[must_use]
    pub fn new(columns: &'a [String], cells: &'a [Value]) -> Self {
        Self { columns, cells }
    }

    /// The raw cell for `column` (the first column of that name).
    #[must_use]
    pub fn value(&self, column: &str) -> Option<&'a Value> {
        self.columns
            .iter()
            .position(|c| c == column)
            .and_then(|i| self.cells.get(i))
    }

    /// Decode the cell of `column`.
    pub fn get<T: FromValue>(&self, column: &str) -> Result<T, DecodeError> {
        let v = self
            .value(column)
            .ok_or_else(|| DecodeError::MissingColumn(column.to_owned()))?;
        T::from_value(v).map_err(|e| DecodeError::Column {
            column: column.to_owned(),
            source: Box::new(e),
        })
    }

    /// Decode the cell at `index`.
    pub fn get_at<T: FromValue>(&self, index: usize) -> Result<T, DecodeError> {
        let v = self
            .cells
            .get(index)
            .ok_or(DecodeError::MissingIndex(index))?;
        T::from_value(v)
    }

    /// The column names.
    #[must_use]
    pub fn columns(&self) -> &'a [String] {
        self.columns
    }

    /// The cells.
    #[must_use]
    pub fn cells(&self) -> &'a [Value] {
        self.cells
    }
}

/// Decode a row into a Rust type. `#[derive(FromRow)]` implements it by field name; tuples decode
/// positionally.
pub trait FromRow: Sized {
    /// Decode `row`.
    fn from_row(row: &Row<'_>) -> Result<Self, DecodeError>;
}

macro_rules! tuple_from_row {
    ($($t:ident $i:tt),+) => {
        impl<$($t: FromValue),+> FromRow for ($($t,)+) {
            fn from_row(row: &Row<'_>) -> Result<Self, DecodeError> {
                Ok(($(row.get_at::<$t>($i)?,)+))
            }
        }
    };
}
tuple_from_row!(A 0);
tuple_from_row!(A 0, B 1);
tuple_from_row!(A 0, B 1, C 2);
tuple_from_row!(A 0, B 1, C 2, D 3);
tuple_from_row!(A 0, B 1, C 2, D 3, E 4);
tuple_from_row!(A 0, B 1, C 2, D 3, E 4, F 5);
tuple_from_row!(A 0, B 1, C 2, D 3, E 4, F 5, G 6);
tuple_from_row!(A 0, B 1, C 2, D 3, E 4, F 5, G 6, H 7);

/// A JSON object keyed by column name (every cell decoded to JSON: JSON cells parse, blobs become
/// byte arrays).
impl FromRow for serde_json::Map<String, serde_json::Value> {
    fn from_row(row: &Row<'_>) -> Result<Self, DecodeError> {
        let mut m = Self::new();
        for (c, v) in row.columns.iter().zip(row.cells) {
            let j = match v {
                Value::Null => serde_json::Value::Null,
                Value::Boolean(b) => serde_json::Value::Bool(*b),
                Value::Integer(i) => serde_json::Value::from(*i),
                Value::Float(f) => serde_json::Value::from(*f),
                Value::Text(s) => serde_json::Value::String(s.clone()),
                Value::Blob(b) => serde_json::Value::from(b.clone()),
                Value::Json(j) => j.parse().map_err(|e| DecodeError::Invalid {
                    expected: "json",
                    reason: e.to_string(),
                })?,
            };
            m.insert(c.clone(), j);
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows() -> Rows {
        Rows::new(
            vec!["id".into(), "name".into(), "note".into()],
            vec![
                vec![Value::Integer(1), Value::Text("a".into()), Value::Null],
                vec![
                    Value::Integer(2),
                    Value::Text("b".into()),
                    Value::Text("n".into()),
                ],
            ],
        )
    }

    #[test]
    fn rows_decode_by_name_and_position() {
        let r = rows();
        let first = r.first().unwrap();
        assert_eq!(first.get::<i64>("id").unwrap(), 1);
        assert_eq!(first.get::<Option<String>>("note").unwrap(), None);
        assert_eq!(
            first.get::<i64>("missing"),
            Err(DecodeError::MissingColumn("missing".into()))
        );
        let tuples: Vec<(i64, String)> = r.decode().unwrap();
        assert_eq!(tuples, vec![(1, "a".into()), (2, "b".into())]);
        let err = first.get::<i64>("name").unwrap_err();
        assert_eq!(err.to_string(), "column `name`: expected i64, found text");
    }

    #[test]
    fn rows_decode_to_json_objects() {
        let objs: Vec<serde_json::Map<String, serde_json::Value>> = rows().decode().unwrap();
        assert_eq!(
            serde_json::Value::Object(objs[1].clone()),
            serde_json::json!({"id": 2, "name": "b", "note": "n"})
        );
    }
}
