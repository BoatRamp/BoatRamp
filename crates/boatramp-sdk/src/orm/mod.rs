//! `orm` — typed, injection-safe queries over the host's `boatramp:handlers/orm` interface.
//!
//! The host compiles each query to `?N` SQL for the bound database's engine and runs it in the
//! same per-invocation transaction as [`crate::sql`] (so a handler may mix the two). The **tenant
//! scope is never an input**: the host injects it.
//!
//! Two layers over one AST:
//! - **untyped** — [`col`], [`val`], [`select`], [`insert`], [`update`], [`delete`], …;
//! - **typed** — `#[derive(Table)]` + [`Col<T>`] (a mismatched comparison type is a compile
//!   error), with `#[derive(FromRow)]` decoding rows by column name.
//!
//! ```ignore
//! use boatramp_sdk::orm::{self, col, related_count, count_star};
//!
//! let db = orm::open_default()?;
//! let rows = orm::select("orders")
//!     .columns([col("id"), col("total")])
//!     .column_as(related_count("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines")
//!     .filter(col("status").eq("open"))
//!     .order_by_desc(col("created_at"))
//!     .limit(20)
//!     .rows(&db)?;
//! ```
//!
//! Nodes that need an optional host feature mark the component's `requires` automatically (see
//! [`expr`]): `related_*`/`in_subquery` → `orm-subquery`, `is_own`/`own_first` → `orm-own-pref`,
//! `count_distinct` → `count-distinct`, `distance`/`vec_literal` → `orm-vector`.
//!
//! **Engine limits (MySQL).** The same query compiles for SQLite, Postgres, and MySQL, except what
//! MySQL cannot run safely, which the host refuses with
//! [`SqlError::Unsupported`](crate::SqlError::Unsupported) (never silently rewritten): `returning`
//! (MySQL has no `RETURNING` — re-read with a `select`), and a tenant-scoped upsert on a table whose
//! unique keys are not tenant-partitioned and whose UPDATE triggers the host cannot rule out.

pub mod arena;
pub mod expr;
mod query;
mod typed;

#[cfg(target_arch = "wasm32")]
mod host;

pub use arena::DistanceMetric;
/// `#[derive(Table)]` (the derive and the trait share the name, like serde's `Serialize`).
pub use boatramp_sdk_macros::Table;
pub use expr::{
    Case, Expr, IntoExpr, Pred, RelAgg, and, avg, case_when, coalesce, col, count, count_distinct,
    count_star, distance, is_own, max, min, not, now, or, related_agg, related_count,
    related_count_distinct, related_scalar, star, sum, val, vec_literal,
};
pub use query::{
    Assign, AttachReference, ColumnName, Delete, DeleteBuilder, Insert, Select, SelectStatement,
    Union, Update, UpdateBuilder, attach_reference, delete, excluded, insert, select, update,
};
pub use typed::{Col, Operand, Table, TextCol};

use crate::error::{Error, Result};
use crate::row::{FromRow, Rows};

/// A handle to one of the site's named databases through the `orm` interface.
pub struct Database {
    #[cfg(target_arch = "wasm32")]
    inner: crate::raw::boatramp::handlers::orm::Database,
    #[cfg(not(target_arch = "wasm32"))]
    _off_host: (),
}

#[cfg(not(target_arch = "wasm32"))]
const CAPABILITY: &str = "boatramp:handlers/orm";

/// Open the database the operator bound under `name` (`""` is the default database).
pub fn open(name: &str) -> Result<Database> {
    #[cfg(target_arch = "wasm32")]
    {
        host::open(name)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = name;
        Err(Error::OffHost {
            capability: CAPABILITY,
        })
    }
}

/// Open the default database (`""`).
pub fn open_default() -> Result<Database> {
    open("")
}

#[cfg(not(target_arch = "wasm32"))]
fn off_host<T>() -> Result<T> {
    Err(Error::OffHost {
        capability: CAPABILITY,
    })
}

impl Database {
    /// Run a select.
    pub fn select(&self, q: &impl SelectStatement) -> Result<Rows> {
        let q = q.lower_select();
        #[cfg(target_arch = "wasm32")]
        {
            host::select(&self.inner, q)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = q;
            off_host()
        }
    }

    /// Run an insert; the number of rows inserted.
    pub fn insert(&self, q: &Insert) -> Result<u64> {
        let q = q.lower();
        #[cfg(target_arch = "wasm32")]
        {
            host::insert(&self.inner, q)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = q;
            off_host()
        }
    }

    /// Run an update; the number of rows updated.
    pub fn update(&self, q: &Update) -> Result<u64> {
        let q = q.lower();
        #[cfg(target_arch = "wasm32")]
        {
            host::update(&self.inner, q)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = q;
            off_host()
        }
    }

    /// Run a delete; the number of rows deleted.
    pub fn delete(&self, q: &Delete) -> Result<u64> {
        let q = q.lower();
        #[cfg(target_arch = "wasm32")]
        {
            host::delete(&self.inner, q)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = q;
            off_host()
        }
    }

    /// Run a delete and return its `RETURNING` rows (the query must have a `returning` list).
    pub fn delete_returning(&self, q: &Delete) -> Result<Rows> {
        let q = q.lower();
        #[cfg(target_arch = "wasm32")]
        {
            host::delete_returning(&self.inner, q)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = q;
            off_host()
        }
    }

    /// Claim the visitor's anonymous-session rows in `table` for their (now authenticated)
    /// tenant. Host-mediated: the guest names neither the tenant nor the session.
    pub fn promote(&self, table: &str) -> Result<u64> {
        #[cfg(target_arch = "wasm32")]
        {
            host::promote(&self.inner, table)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = table;
            off_host()
        }
    }

    /// Run an attach-reference insert (see [`AttachReference`]).
    pub fn attach_reference(&self, q: &AttachReference) -> Result<u64> {
        let q = q.lower();
        #[cfg(target_arch = "wasm32")]
        {
            host::attach_reference(&self.inner, q)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = q;
            off_host()
        }
    }
}

impl<R> Select<R> {
    /// Run it and return the raw rows.
    pub fn rows(&self, db: &Database) -> Result<Rows> {
        db.select(self)
    }

    /// Run it and decode every row as `R`.
    pub fn fetch(&self, db: &Database) -> Result<Vec<R>>
    where
        R: FromRow,
    {
        Ok(db.select(self)?.decode()?)
    }

    /// Run it and decode every row as `T`.
    pub fn fetch_as<T: FromRow>(&self, db: &Database) -> Result<Vec<T>> {
        Ok(db.select(self)?.decode()?)
    }

    /// Run it and decode the first row (`None` when there is none).
    pub fn fetch_optional(&self, db: &Database) -> Result<Option<R>>
    where
        R: FromRow,
    {
        Ok(db.select(self)?.decode_first()?)
    }

    /// Run it and decode the first row; no row is a `404` [`Error::Http`].
    pub fn fetch_one(&self, db: &Database) -> Result<R>
    where
        R: FromRow,
    {
        self.fetch_optional(db)?.ok_or_else(Error::not_found)
    }
}

impl<R> Union<R> {
    /// Run it and return the raw rows.
    pub fn rows(&self, db: &Database) -> Result<Rows> {
        db.select(self)
    }

    /// Run it and decode every row as `R`.
    pub fn fetch(&self, db: &Database) -> Result<Vec<R>>
    where
        R: FromRow,
    {
        Ok(db.select(self)?.decode()?)
    }
}

impl Insert {
    /// Run it; the number of rows inserted.
    pub fn execute(&self, db: &Database) -> Result<u64> {
        db.insert(self)
    }
}

impl Update {
    /// Run it; the number of rows updated.
    pub fn execute(&self, db: &Database) -> Result<u64> {
        db.update(self)
    }
}

impl Delete {
    /// Run it; the number of rows deleted.
    pub fn execute(&self, db: &Database) -> Result<u64> {
        db.delete(self)
    }
}

impl AttachReference {
    /// Run it; the number of child rows inserted (`0` when the parent is out of reach).
    pub fn execute(&self, db: &Database) -> Result<u64> {
        db.attach_reference(self)
    }
}
