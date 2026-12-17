//! `sql` — raw SQL over the host's `boatramp:handlers/sql-query` interface.
//!
//! Placeholders are **numbered SQLite syntax** (`?1`, `?2`, …) on every backend; the host rewrites
//! them for the bound engine. Each opened database runs in one transaction per invocation,
//! committed on a successful response and rolled back on a trap or error.
//!
//! ```ignore
//! use boatramp_sdk::{params, sql};
//!
//! let db = sql::open("")?;
//! db.execute("INSERT INTO hits (path) VALUES (?1)", params![req.path()])?;
//! let (n,): (i64,) = db.query_one("SELECT count(*) FROM hits", params![])?;
//! ```

use crate::error::{Error, Result};
use crate::row::{FromRow, Rows};
use crate::value::Value;

/// Bound parameters for a statement: `params![a, b, …]` converts each argument with
/// [`ToValue`](crate::value::ToValue).
#[macro_export]
macro_rules! params {
    () => {
        ::std::vec::Vec::<$crate::value::Value>::new()
    };
    ($($p:expr),+ $(,)?) => {
        ::std::vec![$($crate::value::ToValue::to_value(&$p)),+]
    };
}

/// A handle to one of the site's named databases.
pub struct Database {
    #[cfg(target_arch = "wasm32")]
    inner: crate::raw::boatramp::handlers::sql_query::Database,
    #[cfg(not(target_arch = "wasm32"))]
    _off_host: (),
}

#[cfg(not(target_arch = "wasm32"))]
fn off_host<T>() -> Result<T> {
    Err(Error::OffHost {
        capability: "boatramp:handlers/sql-query",
    })
}

/// Open the database the operator bound under `name` (`""` is the default database). Fails if no
/// database was granted under that name.
pub fn open(name: &str) -> Result<Database> {
    #[cfg(target_arch = "wasm32")]
    {
        crate::raw::boatramp::handlers::sql_query::open(name)
            .map(|inner| Database { inner })
            .map_err(|e| Error::Sql(crate::hostconv::sql_error(e)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = name;
        off_host()
    }
}

/// Open the default database (`""`).
pub fn open_default() -> Result<Database> {
    open("")
}

/// Open a database for **read-only** use: routed to a read replica where the operator configured
/// one (reads may lag; `execute` is rejected there). Without a replica it behaves like [`open`].
pub fn open_read_only(name: &str) -> Result<Database> {
    #[cfg(target_arch = "wasm32")]
    {
        crate::raw::boatramp::handlers::sql_query::open_read_only(name)
            .map(|inner| Database { inner })
            .map_err(|e| Error::Sql(crate::hostconv::sql_error(e)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = name;
        off_host()
    }
}

impl Database {
    /// Run a row-returning statement.
    pub fn query(&self, statement: &str, params: impl AsRef<[Value]>) -> Result<Rows> {
        #[cfg(target_arch = "wasm32")]
        {
            let params: Vec<_> = params
                .as_ref()
                .iter()
                .cloned()
                .map(crate::hostconv::value_to_host)
                .collect();
            self.inner
                .query(statement, &params)
                .map(crate::hostconv::rows_from_host)
                .map_err(|e| Error::Sql(crate::hostconv::sql_error(e)))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (statement, params.as_ref());
            off_host()
        }
    }

    /// Run a row-returning statement and decode every row as `T`.
    pub fn query_as<T: FromRow>(
        &self,
        statement: &str,
        params: impl AsRef<[Value]>,
    ) -> Result<Vec<T>> {
        Ok(self.query(statement, params)?.decode()?)
    }

    /// Run a row-returning statement and decode its first row (`None` when there is none).
    pub fn query_optional<T: FromRow>(
        &self,
        statement: &str,
        params: impl AsRef<[Value]>,
    ) -> Result<Option<T>> {
        Ok(self.query(statement, params)?.decode_first()?)
    }

    /// Run a row-returning statement and decode its first row; no row is an error.
    pub fn query_one<T: FromRow>(&self, statement: &str, params: impl AsRef<[Value]>) -> Result<T> {
        self.query_optional(statement, params)?
            .ok_or_else(|| Error::internal("query returned no rows"))
    }

    /// Run a non-row statement (`INSERT`/`UPDATE`/`DELETE`/DDL); the number of affected rows.
    pub fn execute(&self, statement: &str, params: impl AsRef<[Value]>) -> Result<u64> {
        #[cfg(target_arch = "wasm32")]
        {
            let params: Vec<_> = params
                .as_ref()
                .iter()
                .cloned()
                .map(crate::hostconv::value_to_host)
                .collect();
            self.inner
                .execute(statement, &params)
                .map_err(|e| Error::Sql(crate::hostconv::sql_error(e)))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (statement, params.as_ref());
            off_host()
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::value::Value;

    #[test]
    fn params_convert_each_argument() {
        let name = String::from("ada");
        let p = params![1, "x", name, Some(2.5), None::<i64>];
        assert_eq!(
            p,
            vec![
                Value::Integer(1),
                Value::Text("x".into()),
                Value::Text("ada".into()),
                Value::Float(2.5),
                Value::Null
            ]
        );
        assert!(params![].is_empty());
    }

    #[test]
    fn off_host_calls_say_so() {
        let err = super::open("").err().unwrap();
        assert_eq!(
            err.to_string(),
            "`boatramp:handlers/sql-query` is only available inside a boatramp host"
        );
    }
}
