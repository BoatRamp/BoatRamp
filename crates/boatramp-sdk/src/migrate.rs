//! `migrate` — owner-role DDL for an in-app migration **function step**
//! (`boatramp:handlers/migrate-ddl`).
//!
//! The host attaches this capability ONLY while the component runs as a step of a `Project·Admin`
//! migration run; each statement executes on a host-held, orchestrator-owned **owner-role**
//! connection (the guest never sees the credential) and auto-commits. Invoked any other way (a
//! normal request, a consumer, cron), every call returns [`MigrateError::NotAMigration`].
//!
//! ```ignore
//! use boatramp_sdk::{http, migrate, Ctx, Request, Response, Result};
//!
//! #[http(authorize = "public")]
//! fn step(_ctx: Ctx, req: Request) -> Result<Response> {
//!     migrate::exec("ALTER TABLE orders ADD COLUMN note TEXT")?;
//!     let (n,): (i64,) = migrate::query_one("SELECT count(*) FROM orders")?;
//!     Ok(Response::text(format!("migrated {n} rows")))
//! }
//! ```

use crate::error::{Error, Result};
use crate::row::{FromRow, Rows};
use crate::value::{JsonText, Value};

/// Why a `migrate` call was refused or failed (the host's `migrate-error`, every case kept). Each
/// case is self-explaining, so a migration author can tell a context or guard refusal from their
/// own bad DDL.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MigrateError {
    /// The component is NOT running as a migration step: owner DDL is unavailable here.
    NotAMigration,
    /// The statement touched the host-owned migration ledger (`boatramp_migrations`).
    LedgerProtected,
    /// The statement issued its own `BEGIN` / `COMMIT` / `ROLLBACK` (each call auto-commits).
    TxnControl,
    /// The owner connection rejected the statement (sanitized message).
    Sql(String),
    /// The host's query result was not the documented `{columns, rows}` JSON.
    Malformed(String),
}

impl MigrateError {
    /// The stable kebab-case name of the case (`not-a-migration`, `ledger-protected`,
    /// `txn-control`, `sql`, `malformed`) — the same names as the WIT variant.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::NotAMigration => "not-a-migration",
            Self::LedgerProtected => "ledger-protected",
            Self::TxnControl => "txn-control",
            Self::Sql(_) => "sql",
            Self::Malformed(_) => "malformed",
        }
    }
}

impl std::fmt::Display for MigrateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAMigration => write!(f, "not-a-migration: not invoked as a migration step"),
            Self::LedgerProtected => {
                write!(
                    f,
                    "ledger-protected: the migration ledger schema is host-owned"
                )
            }
            Self::TxnControl => write!(
                f,
                "txn-control: a step must not BEGIN/COMMIT/ROLLBACK (each call auto-commits)"
            ),
            Self::Sql(m) => write!(f, "sql: {m}"),
            Self::Malformed(m) => write!(f, "malformed query result: {m}"),
        }
    }
}

impl std::error::Error for MigrateError {}

impl From<MigrateError> for Error {
    fn from(e: MigrateError) -> Self {
        Self::Migrate(e)
    }
}

/// Run a DDL/DML `script` (one or more statements) as the owner role; auto-commits on success.
pub fn exec(script: &str) -> Result<(), MigrateError> {
    host::exec(script)
}

/// Run several scripts in order, each auto-committing.
pub fn exec_batch<I, S>(scripts: I) -> Result<(), MigrateError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    host::exec_batch(scripts.into_iter().map(Into::into).collect())
}

/// Run a read query as the owner role (it sees every row — right for an in-migration check).
/// Each cell is a JSON scalar on the wire: integers, floats, booleans, text and null come back as
/// those [`Value`]s; a JSON document as [`Value::Json`].
pub fn query(sql: &str) -> Result<Rows, MigrateError> {
    parse_rows(&host::query(sql)?)
}

/// [`query`], every row decoded as `T` (a tuple or a `#[derive(FromRow)]` struct).
pub fn query_as<T: FromRow>(sql: &str) -> Result<Vec<T>> {
    Ok(query(sql)?.decode()?)
}

/// [`query`], the first row decoded as `T`; no row is an error.
pub fn query_one<T: FromRow>(sql: &str) -> Result<T> {
    query(sql)?
        .decode_first()?
        .ok_or_else(|| Error::internal("migrate query returned no rows"))
}

/// [`query`]'s raw host result: the `{"columns": [...], "rows": [[...], ...]}` JSON text.
pub fn query_json(sql: &str) -> Result<String, MigrateError> {
    host::query(sql)
}

/// Parse the host's `{columns, rows}` JSON into [`Rows`].
pub(crate) fn parse_rows(json: &str) -> Result<Rows, MigrateError> {
    #[derive(serde::Deserialize)]
    struct Wire {
        columns: Vec<String>,
        rows: Vec<Vec<serde_json::Value>>,
    }
    let wire: Wire =
        serde_json::from_str(json).map_err(|e| MigrateError::Malformed(e.to_string()))?;
    let cell = |v: serde_json::Value| match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Boolean(b),
        serde_json::Value::Number(n) => n
            .as_i64()
            .map(Value::Integer)
            .unwrap_or_else(|| Value::Float(n.as_f64().unwrap_or(f64::NAN))),
        serde_json::Value::String(s) => Value::Text(s),
        doc @ (serde_json::Value::Array(_) | serde_json::Value::Object(_)) => {
            Value::Json(JsonText::from_host(doc.to_string()))
        }
    };
    let width = wire.columns.len();
    let mut rows = Vec::with_capacity(wire.rows.len());
    for r in wire.rows {
        if r.len() != width {
            return Err(MigrateError::Malformed(format!(
                "a row has {} cells for {width} columns",
                r.len()
            )));
        }
        rows.push(r.into_iter().map(cell).collect());
    }
    Ok(Rows::new(wire.columns, rows))
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::MigrateError;
    use crate::raw::boatramp::handlers::migrate_ddl as m;
    use crate::raw::boatramp::handlers::migrate_ddl_types::MigrateError as W;

    fn err(e: W) -> MigrateError {
        match e {
            W::NotAMigration => MigrateError::NotAMigration,
            W::LedgerProtected => MigrateError::LedgerProtected,
            W::TxnControl => MigrateError::TxnControl,
            W::Sql(s) => MigrateError::Sql(s),
        }
    }

    pub(super) fn exec(script: &str) -> Result<(), MigrateError> {
        m::exec(script).map_err(err)
    }
    pub(super) fn exec_batch(scripts: Vec<String>) -> Result<(), MigrateError> {
        m::exec_batch(&scripts).map_err(err)
    }
    pub(super) fn query(sql: &str) -> Result<String, MigrateError> {
        m::query(sql).map_err(err)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::MigrateError;

    /// Off a host there is no migration run.
    pub(super) fn exec(_: &str) -> Result<(), MigrateError> {
        Err(MigrateError::NotAMigration)
    }
    pub(super) fn exec_batch(_: Vec<String>) -> Result<(), MigrateError> {
        Err(MigrateError::NotAMigration)
    }
    pub(super) fn query(_: &str) -> Result<String, MigrateError> {
        Err(MigrateError::NotAMigration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host's `{columns, rows}` shape (boatramp-core `SqlRows::to_json_string`) decodes into
    /// typed rows; a JSON document cell stays a document.
    #[test]
    fn the_host_query_shape_decodes() {
        let rows = parse_rows(
            r#"{"columns":["n","name","ok","score","meta","gone"],
                "rows":[[1,"ada",true,2.5,{"a":1},null]]}"#,
        )
        .unwrap();
        type Cells = (i64, String, bool, f64, serde_json::Value, Option<i64>);
        let (n, name, ok, score, meta, gone): Cells = rows.decode_first().unwrap().unwrap();
        assert_eq!((n, name.as_str(), ok, score), (1, "ada", true, 2.5));
        assert_eq!((meta["a"].as_i64(), gone), (Some(1), None));
        assert!(matches!(
            rows.first().unwrap().value("meta"),
            Some(Value::Json(_))
        ));
        assert!(matches!(
            parse_rows("[[1]]"),
            Err(MigrateError::Malformed(_))
        ));
        assert!(matches!(
            parse_rows(r#"{"columns":["a"],"rows":[[1,2]]}"#),
            Err(MigrateError::Malformed(_))
        ));
    }

    #[test]
    fn off_host_is_not_a_migration() {
        assert_eq!(exec("SELECT 1"), Err(MigrateError::NotAMigration));
        assert_eq!(MigrateError::NotAMigration.kind(), "not-a-migration");
        assert_eq!(MigrateError::Sql("x".into()).kind(), "sql");
    }
}
