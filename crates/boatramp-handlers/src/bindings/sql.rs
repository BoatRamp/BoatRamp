//! The `sql` host binding: a small wasi:sql-shaped interface backed by a
//! [`SqlBackend`] (libsql — a file or sqld namespace; see [`boatramp_core::sql`]).
//! The binding is engine-agnostic: it only ever talks to the trait, so no SQL
//! engine is linked into `boatramp-handlers`.
//!
//! ## Named databases
//!
//! A site may be granted several **named** databases (`Bindings::with_sql`),
//! each mapped by the operator to a backend — possibly different engines (a
//! local `cache`, a shared `main`). The guest `open`s one by name (the empty
//! name is the default); each opened database gets its own per-invocation
//! transaction.
//!
//! ## One transaction per invocation (per database)
//!
//! A database's transaction is begun lazily on its first statement; the engine
//! [`finalize`](SqlSession::finalize)s every open transaction once the guest is
//! done — commit on a successful response, rollback on trap/error. A database
//! that is never touched opens no transaction. The transactions are independent
//! (no cross-database atomicity), and there is no cross-invocation lock —
//! concurrency is each backend's concern.

use std::collections::HashMap;
use std::sync::Arc;

use boatramp_core::sql::{
    SqlBackend, SqlError, SqlTransaction, SqlValue, reject_reserved_session_writes,
};
use wasmtime::component::{Resource, ResourceTable};

mod generated {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "boatramp:handlers/sql-host",
        imports: { default: async },
        with: {
            "boatramp:handlers/sql-query.database": super::SqlDatabase,
        },
    });
}

use generated::boatramp::handlers::{sql_query, sql_types};

/// A handle to one named database; the transaction itself lives in the session,
/// keyed by `(name, read_only)` (so two handles with the same name and mode
/// share one transaction, while a read-only handle gets its own — possibly
/// replica-routed — transaction).
pub struct SqlDatabase {
    name: String,
    /// Opened via `open-read-only`: its transaction is begun read-only (the
    /// backend may route it to a read replica).
    read_only: bool,
}

/// The per-invocation SQL state: the granted name→backend map, and the open
/// transactions (one per `(database, read-only?)`, begun lazily).
pub struct SqlSession {
    backends: HashMap<String, Arc<dyn SqlBackend>>,
    txns: HashMap<(String, bool), Box<dyn SqlTransaction>>,
    /// The host-resolved in-site tenancy applied to **both** this `sql` binding and the sibling
    /// `orm` binding (they share the session). `None` ⇒ plain queries (no row scoping).
    tenancy: Option<crate::tenant::HostTenancy>,
    /// Transaction keys `(name, read_only)` whose tenant GUC currently holds the v0.4.21 `all`-read
    /// marker. Load-bearing for the no-write-under-marker invariant: before any WRITE on a
    /// `(name,false)` transaction, [`defend_write_marker`](Self::defend_write_marker) force-resets
    /// the GUC off the marker (error-propagating) — so a marker set by a prior `all` read can NEVER
    /// be in effect for a write, independent of backend transaction-abort semantics.
    marker_live: std::collections::HashSet<(String, bool)>,
}

impl SqlSession {
    /// A session granting the given named backends (empty = no SQL granted).
    pub fn for_backends(backends: HashMap<String, Arc<dyn SqlBackend>>) -> Self {
        Self {
            backends,
            txns: HashMap::new(),
            tenancy: None,
            marker_live: std::collections::HashSet::new(),
        }
    }

    /// Whether this invocation was granted any SQL database (so it may open a transaction that only
    /// commits when the guest is done). The `wasi:http` lane holds such an invocation's response until
    /// that commit has run, so a client never reads before its own write is visible.
    pub fn has_backends(&self) -> bool {
        !self.backends.is_empty()
    }

    /// Set the host-resolved tenancy for this invocation (see [`crate::tenant::HostTenancy`]).
    #[must_use]
    pub fn with_tenancy(mut self, tenancy: Option<crate::tenant::HostTenancy>) -> Self {
        self.tenancy = tenancy;
        self
    }

    /// The host-resolved tenancy, if any. `pub(super)` so the sibling `orm` binding (sharing this
    /// session) forces the same scope.
    pub(super) fn tenancy(&self) -> Option<&crate::tenant::HostTenancy> {
        self.tenancy.as_ref()
    }

    /// Whether a database is granted under `name`. `pub(super)` so the sibling `orm`
    /// binding (which shares this session) can perform the same grant check.
    pub(super) fn granted(&self, name: &str) -> bool {
        self.backends.contains_key(name)
    }

    /// Whether the backend named `name` injects the reserved boatramp session context
    /// (`rls_session`). When it does, a guest statement that would set/reset the
    /// reserved `boatramp.*` / `@boatramp_*` keys must be refused (H1) — otherwise a
    /// guest could spoof its injected tenant and defeat the app's RLS. `pub(super)` so
    /// the sibling `orm` binding can guard the same way.
    pub(super) fn injects_session_context(&self, name: &str) -> bool {
        self.backends
            .get(name)
            .is_some_and(|b| b.injects_session_context())
    }

    /// The SQL dialect of the backend named `name` (SQLite-family if not granted — an
    /// ungranted name is caught by the grant check before this matters). `pub(super)` so the
    /// `orm` binding can compile dialect-correct SQL for the target engine.
    pub(super) fn dialect(&self, name: &str) -> boatramp_core::sql::Dialect {
        self.backends
            .get(name)
            .map(|b| b.dialect())
            .unwrap_or_default()
    }

    /// The operator RLS session-GUC names for `name`'s backend, **iff** configured AND the backend
    /// is Postgres (the only dialect with the `current_setting(...)` RLS backstop). `None` otherwise.
    /// (v0.4.20 — the host-set tenant GUC that mirrors the injected predicate.)
    pub(super) fn rls_guc(&self, name: &str) -> Option<boatramp_core::sql::RlsGuc> {
        let b = self.backends.get(name)?;
        if b.dialect() != boatramp_core::sql::Dialect::Postgres {
            return None;
        }
        b.rls_guc().cloned()
    }

    /// The reserved GUC namespaces a guest must not set for `name`'s backend — the leading segment
    /// of each configured RLS GUC (e.g. `app` for `app.tenant_id`), so a guest can't forge the
    /// backstop. Empty when the backend has no RLS GUC. Fed to `reject_reserved_session_writes`.
    pub(super) fn reserved_guc_namespaces(&self, name: &str) -> Vec<String> {
        self.rls_guc(name)
            .map(|g| {
                g.reserved_names()
                    .iter()
                    .filter_map(|n| n.split('.').next().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The per-**transaction** RLS GUC set statements (own/target/session): the host-resolved
    /// principal value bound to the operator's configured GUC name(s). Empty for an `all` write (no
    /// resolved principal — the value is set per statement from the row) or when no RLS GUC / not
    /// Postgres. Computed from `&self` so it can be emitted on a freshly-begun tx without a borrow
    /// clash. The host-resolved `(name, value)` GUCs set transaction-locally at open; the backend
    /// applies them — the Postgres backend folds them into the `BEGIN` round-trip
    /// ([`SqlBackend::begin_with_gucs`]), others issue one combined `set_config` statement.
    fn rls_gucs(&self, name: &str) -> Vec<(String, SqlValue)> {
        let (Some(guc), Some(tenancy)) = (self.rls_guc(name), self.tenancy.as_ref()) else {
            return Vec::new();
        };
        let mut gucs: Vec<(String, SqlValue)> = Vec::new();
        if let Some(tv) = tenancy.rls_tenant_value() {
            gucs.push((guc.tenant.clone(), tv.clone()));
        }
        if let (Some(sname), Some(sv)) = (&guc.session, tenancy.rls_session_value()) {
            gucs.push((sname.clone(), sv.clone()));
        }
        // The principal-CLASS GUC (a `cron-system-principal` request): `"system"` for a system
        // principal (no tenant — the tenant GUC above is left unset, so reads fall to `IS NULL` only),
        // `"tenant"` otherwise. Always set when configured, so an app RLS grants the shared/base write
        // ONLY when `current_setting(app.principal_kind, true) = 'system'`. The name is reserved
        // (`RlsGuc::reserved_names`), so a guest cannot `set_config` it and self-promote.
        if let Some(kname) = &guc.kind {
            let kind_val = if tenancy.is_system() {
                "system"
            } else {
                "tenant"
            };
            gucs.push((kname.clone(), SqlValue::Text(kind_val.to_string())));
        }
        gucs
    }

    /// Set the RLS tenant GUC on the (write) transaction for `name` to an EXPLICIT value — the path
    /// for an `all` write, where the value is the tenant the row/statement declares (not a resolved
    /// principal). `SET LOCAL`-scoped, so it holds for the immediately-following write and is
    /// re-set before each `all` write in the batch. No-op when the backend has no RLS GUC (or isn't
    /// Postgres). `pub(super)` for the sibling `orm` binding + the raw `sql` path.
    pub(super) async fn set_rls_tenant(
        &mut self,
        name: &str,
        value: &SqlValue,
    ) -> Result<(), SqlError> {
        // A write always uses the read-write transaction (`read_only = false`).
        self.set_rls_tenant_on(name, false, value).await
    }

    /// Set the tenant GUC on the `(name, read_only)` transaction — the general form of
    /// [`set_rls_tenant`](Self::set_rls_tenant) so the `all`-read marker can be written to the same
    /// transaction the read runs on (which may be a read-only one). No-op without an RLS GUC.
    async fn set_rls_tenant_on(
        &mut self,
        name: &str,
        read_only: bool,
        value: &SqlValue,
    ) -> Result<(), SqlError> {
        if let Some(guc) = self.rls_guc(name) {
            let (sql, params) = boatramp_core::sql::render_set_local_guc(&guc.tenant, value);
            let tx = self.txn(name, read_only).await?;
            tx.execute(&sql, &params).await?;
        }
        Ok(())
    }

    /// v0.4.21 all-read backstop: for an `all`-scoped **READ** against a Postgres RLS binding with a
    /// configured all-marker, write the marker to the tenant GUC on the transaction the read will use
    /// (`read_only`), so a table that opts in with `USING (… OR current_setting(name,true) = marker)`
    /// opens cross-tenant. The marker stays set on that transaction (every read of an `all` component
    /// wants it) until either the invocation finalizes (the `SET LOCAL` GUC is discarded at COMMIT/
    /// ROLLBACK) or a WRITE on the `(name,false)` transaction force-resets it via
    /// [`defend_write_marker`](Self::defend_write_marker) — so it can NEVER be in effect for a write
    /// (where an active marker in a `WITH CHECK (… OR guc = marker)` would be always-true → a
    /// cross-tenant write leak). No-op for a write axis, a non-`all` read, or no marker. Marking a
    /// write transaction (`read_only == false`) records the key so a subsequent write defends first.
    /// `pub(super)` for the sibling `orm` binding.
    pub(super) async fn set_all_read_marker(
        &mut self,
        name: &str,
        read_only: bool,
        axis: crate::tenant::Axis,
    ) -> Result<(), SqlError> {
        if !matches!(axis, crate::tenant::Axis::Read) {
            return Ok(());
        }
        let Some(marker) = self.rls_guc(name).and_then(|g| g.all_marker) else {
            return Ok(());
        };
        if !self
            .tenancy
            .as_ref()
            .is_some_and(crate::tenant::HostTenancy::read_is_all)
        {
            return Ok(());
        }
        self.set_rls_tenant_on(name, read_only, &SqlValue::Text(marker))
            .await?;
        self.marker_live.insert((name.to_string(), read_only));
        Ok(())
    }

    /// Before a WRITE on the `(name,false)` transaction: if a prior `all` read left the all-marker on
    /// it (tracked in `marker_live`), force-reset the tenant GUC off the marker — to the resolved
    /// principal, or an empty string (⇒ the DB's `WITH CHECK`/`USING` denies) — and drop the flag.
    /// This is the load-bearing half of the no-write-under-marker invariant: it runs before every
    /// write path (both bindings) and PROPAGATES its error (an aborted transaction ⇒ the write fails
    /// closed), so the guarantee never depends on best-effort cleanup or backend abort semantics.
    /// No-op when no marker is live on the write transaction. Only the read-write key `(name,false)`
    /// is defended: a write only ever runs there. A write-axis statement issued on a read-only handle
    /// runs on `(name,true)`, whose transaction is opened `BEGIN READ ONLY` — the DB rejects the write
    /// (SQLSTATE 25006) before RLS `WITH CHECK` is evaluated, so a marker lingering on a read-only
    /// transaction can never open a write. That is a deliberate reliance on the backend's read-only
    /// enforcement (the same enforcement that makes a read-only handle read-only at all).
    pub(super) async fn defend_write_marker(&mut self, name: &str) -> Result<(), SqlError> {
        let key = (name.to_string(), false);
        if !self.marker_live.contains(&key) {
            return Ok(());
        }
        let restore = self
            .tenancy
            .as_ref()
            .and_then(|t| t.rls_tenant_value().cloned())
            .unwrap_or_else(|| SqlValue::Text(String::new()));
        self.set_rls_tenant_on(name, false, &restore).await?;
        self.marker_live.remove(&key);
        Ok(())
    }

    /// v0.4.20 RLS backstop for a **raw** `all` WRITE: if `name`'s backend has an RLS GUC, the axis
    /// is a write, and the invocation's write mode is `all`, parse the (scope-marked) `statement`
    /// for the single tenant it declares (INSERT VALUES / UPDATE WHERE) and set the tenant GUC to it
    /// so the DB's `WITH CHECK`/`USING` passes for that tenant and rejects a mismatch. Unextractable
    /// (multi-tenant / opaque) ⇒ GUC left unset ⇒ the DB denies (fail-closed). No-op otherwise.
    /// `pub(super)` for the sibling `orm` binding, which computes the value from the typed AST.
    pub(super) async fn apply_all_write_rls(
        &mut self,
        name: &str,
        statement: &str,
        axis: crate::tenant::Axis,
    ) -> Result<(), SqlError> {
        if !matches!(axis, crate::tenant::Axis::Write) || self.rls_guc(name).is_none() {
            return Ok(());
        }
        // v0.4.21: this is a write — first force any `all`-read marker off the write transaction, so
        // the marker can never be in effect for the `WITH CHECK` below (error-propagating).
        self.defend_write_marker(name).await?;
        let dialect = self.dialect(name);
        let val = self
            .tenancy
            .as_ref()
            .filter(|t| t.write_is_all())
            .and_then(|t| {
                boatramp_core::target_sql::extract_raw_write_scope_value(
                    statement,
                    dialect,
                    |tbl| t.tenant_column_for(tbl),
                )
            });
        if let Some(val) = val {
            self.set_rls_tenant(name, &val).await?;
        }
        Ok(())
    }

    /// The open transaction for `(name, read_only)`, beginning one on first use.
    /// A read-only transaction is begun via [`SqlBackend::begin_read_only`], so a
    /// replica-configured backend can route it to the replica. Returns the **core**
    /// [`SqlError`] (not a WIT error) so both the `sql` and `orm` bindings — which share
    /// one session — can wrap it into their own generated `error` variant. `pub(super)`
    /// for the same sharing reason.
    pub(super) async fn txn(
        &mut self,
        name: &str,
        read_only: bool,
    ) -> Result<&mut dyn SqlTransaction, SqlError> {
        let key = (name.to_string(), read_only);
        if !self.txns.contains_key(&key) {
            let backend = self
                .backends
                .get(name)
                .ok_or_else(|| SqlError::Other(format!("sql database {name:?} not granted")))?
                .clone();
            // v0.4.20: set the per-transaction RLS tenant GUC (own/target/session) as the tx opens —
            // so an app's Postgres RLS mirrors the injected predicate. `all` writes add nothing here
            // (no resolved principal); they set the GUC per statement from the row. Opening and the
            // GUC sets go together via `begin_with_gucs`: the Postgres backend folds `BEGIN` + the
            // (combined) `set_config` into ONE round-trip — one fewer round-trip (and one fewer async
            // scheduling point, which dominates under CPU contention) per per-serve read.
            let gucs = self.rls_gucs(name);
            let txn = backend.begin_with_gucs(read_only, &gucs).await?;
            self.txns.insert(key.clone(), txn);
        }
        Ok(self.txns.get_mut(&key).expect("inserted above").as_mut())
    }

    /// Test-only seam (U7 host-world-lane finalize test): force a read-write transaction open on
    /// `name` so a subsequent [`finalize`](Self::finalize) has something to commit/roll back, without
    /// hand-writing a wasm guest that issues the `sql-query` canonical ABI. Exercises the exact
    /// `txn` → `begin_with_gucs` path a real guest query takes. `pub(crate)` so the engine's
    /// `call_export` finalize test (an embedder host function) can reach it.
    #[cfg(test)]
    pub(crate) async fn begin_for_test(&mut self, name: &str) -> Result<(), SqlError> {
        self.txn(name, false).await.map(|_| ())
    }

    /// Close every open transaction: `commit` if `commit`, else `rollback`.
    /// Independent per database; a no-op for databases that were never used.
    ///
    /// The per-transaction commit/rollback outcome is **never swallowed**: every failure is logged
    /// at `ERROR` with the database name and whether it was a commit or a rollback, and the FIRST
    /// failure is RETURNED so the caller can act on it (all transactions are still finalized — one
    /// failure never leaves a sibling transaction dangling). A failed **commit** (`commit == true`)
    /// means the invocation's SQL writes were **LOST**: the caller MUST turn it into a failed
    /// invocation — a consumer NACKs / redelivers (eventually dead-letters), a session / tcp handler
    /// fails, the world lane returns [`HandlerError::CommitFailed`]; the `wasi:http` lane answers the
    /// response it is holding with a `500` (only a response already on the wire — streaming, or a
    /// body over the commit-gate buffer — is logged + metered alone). A failed
    /// **rollback** (`commit == false`) is logged for the operator, but the invocation is already
    /// failing, so there is nothing further to decide.
    ///
    /// [`HandlerError::CommitFailed`]: crate::HandlerError::CommitFailed
    ///
    /// ## Commit CONDITION divergence across lanes (by design)
    ///
    /// The *condition* under which this is called with `commit == true` differs by dispatch lane,
    /// and the difference is deliberate — a guest author must know it:
    ///
    /// * A **`wasi:http`** handler has no application-level outcome channel (it just produces a
    ///   response), so its SQL **commits whenever the guest does not trap** — a handler that
    ///   returns a `500` (or any status) still commits its writes. To abort, trap.
    /// * A **messaging consumer** (and the session / tcp-connection handlers) returns
    ///   `result<_, error>`, so its SQL **commits only when `handle` returns `ok`**. Returning a
    ///   non-`ok` result (or trapping) **rolls back every SQL write and redelivers** the message.
    ///
    /// This is by-design-correct (a consumer's error IS its transaction-abort signal; an http
    /// handler has none) but surprising, so it is also called out in the handler `sql` guide.
    pub async fn finalize(&mut self, commit: bool) -> Result<(), SqlError> {
        let mut first_error: Option<SqlError> = None;
        for ((name, _read_only), txn) in std::mem::take(&mut self.txns) {
            let result = if commit {
                txn.commit().await
            } else {
                txn.rollback().await
            };
            if let Err(err) = result {
                // NEVER swallowed: a failed commit is LOST data; a failed rollback is data that may
                // wrongly persist. Both are surfaced to the operator at ERROR with full context, and
                // the first is returned so the lane dispatcher can fail the invocation.
                tracing::error!(
                    database = %name,
                    operation = if commit { "commit" } else { "rollback" },
                    %err,
                    "sql transaction finalize failed",
                );
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

/// Per-invocation view: the resource table (holding `database` handles) plus the
/// session (backends + open transactions).
pub struct SqlHost<'a> {
    table: &'a mut ResourceTable,
    session: &'a mut SqlSession,
}

impl<'a> SqlHost<'a> {
    /// Build a view over `table` and `session`.
    pub fn new(table: &'a mut ResourceTable, session: &'a mut SqlSession) -> Self {
        Self { table, session }
    }
}

impl sql_query::Host for SqlHost<'_> {
    async fn open(&mut self, name: String) -> Result<Resource<SqlDatabase>, sql_types::Error> {
        self.open_handle(name, false)
    }

    async fn open_read_only(
        &mut self,
        name: String,
    ) -> Result<Resource<SqlDatabase>, sql_types::Error> {
        self.open_handle(name, true)
    }
}

impl SqlHost<'_> {
    /// Push a database handle (read-write or read-only) after the grant check.
    fn open_handle(
        &mut self,
        name: String,
        read_only: bool,
    ) -> Result<Resource<SqlDatabase>, sql_types::Error> {
        if !self.session.granted(&name) {
            return Err(not_granted(&name));
        }
        self.table
            .push(SqlDatabase { name, read_only })
            .map_err(|e| sql_types::Error::Other(e.to_string()))
    }
}

impl sql_query::HostDatabase for SqlHost<'_> {
    async fn query(
        &mut self,
        db: Resource<SqlDatabase>,
        statement: String,
        params: Vec<sql_types::Value>,
    ) -> Result<sql_types::QueryResult, sql_types::Error> {
        let handle = self
            .table
            .get(&db)
            .map_err(|e| sql_types::Error::Other(e.to_string()))?;
        let (name, read_only) = (handle.name.clone(), handle.read_only);
        // H1: if this database injects the reserved boatramp session context
        // (rls_session), the guest must not overwrite those keys and spoof its tenant — boatramp's
        // own namespace AND the operator's configured RLS GUC namespace (v0.4.20).
        if self.session.injects_session_context(&name) {
            reject_reserved_session_writes(
                &statement,
                &self.session.reserved_guc_namespaces(&name),
            )
            .map_err(to_wit_error)?;
        }
        let mut params = to_values(params);
        // Stage 0: fill the `{scope}` marker with the host predicate for the axis the STATEMENT
        // exercises (a `DELETE` via `query()` is a write, not a read). Fail-closed: an unmarked
        // scoped statement, or one the axis grant denies, is refused before the backend. Under a
        // target read the whole statement is AST-rewritten instead (dialect selects the parser).
        let axis = stmt_axis(&statement);
        let statement = apply_scope_marker(
            self.session.tenancy(),
            axis,
            statement,
            &mut params,
            self.session.dialect(&name),
        )
        .map_err(to_wit_error)?;
        // v0.4.20: an `all` WRITE reached via `query()` (e.g. `… RETURNING`) sets its tenant GUC
        // from the statement too (raw-write backstop), same as `execute()`.
        self.session
            .apply_all_write_rls(&name, &statement, axis)
            .await
            .map_err(to_wit_error)?;
        // v0.4.21: for an `all` READ, set the reserved all-marker on the read's transaction so it
        // opens the operator's `USING (… OR guc = marker)` cross-tenant. It is force-reset off any
        // write transaction by `defend_write_marker` before a write runs, so it can never defeat a
        // `WITH CHECK`. No-op for a non-`all` read / write axis / no marker.
        self.session
            .set_all_read_marker(&name, read_only, axis)
            .await
            .map_err(to_wit_error)?;
        let txn = self
            .session
            .txn(&name, read_only)
            .await
            .map_err(to_wit_error)?;
        let rows = txn.query(&statement, &params).await.map_err(to_wit_error)?;
        Ok(sql_types::QueryResult {
            columns: rows.columns,
            rows: rows
                .rows
                .into_iter()
                .map(|row| sql_types::Row {
                    values: row.into_iter().map(to_wit_value).collect(),
                })
                .collect(),
        })
    }

    async fn execute(
        &mut self,
        db: Resource<SqlDatabase>,
        statement: String,
        params: Vec<sql_types::Value>,
    ) -> Result<u64, sql_types::Error> {
        let handle = self
            .table
            .get(&db)
            .map_err(|e| sql_types::Error::Other(e.to_string()))?;
        let (name, read_only) = (handle.name.clone(), handle.read_only);
        // H1: see `query` — refuse guest overwrites of the reserved session keys (boatramp's own +
        // the operator's configured RLS GUC namespaces, so a guest can't forge the tenant backstop).
        if self.session.injects_session_context(&name) {
            reject_reserved_session_writes(
                &statement,
                &self.session.reserved_guc_namespaces(&name),
            )
            .map_err(to_wit_error)?;
        }
        let mut params = to_values(params);
        let axis = stmt_axis(&statement);
        // Stage 0: fill the `{scope}` marker with the host predicate for the axis the STATEMENT
        // exercises (a bare `SELECT` via `execute()` is still a read). Fail-closed on a missing
        // marker or a denied axis. Under a target read the whole statement is AST-rewritten instead.
        let statement = apply_scope_marker(
            self.session.tenancy(),
            axis,
            statement,
            &mut params,
            self.session.dialect(&name),
        )
        .map_err(to_wit_error)?;
        // v0.4.20 RLS backstop: for an `all` WRITE against a Postgres RLS binding, set the tenant
        // GUC to the tenant the statement itself declares (parsed from the INSERT VALUES / UPDATE
        // WHERE) so the app's `WITH CHECK`/`USING` passes for exactly that tenant and rejects a
        // mismatch. Unextractable ⇒ GUC unset ⇒ the DB denies (fail-closed).
        self.session
            .apply_all_write_rls(&name, &statement, axis)
            .await
            .map_err(to_wit_error)?;
        // v0.4.21: a read-axis statement reached via `execute()` gets the same all-marker treatment
        // (no-op unless it is an `all` read with a configured marker). The marker is force-reset off
        // the write transaction by `defend_write_marker` (via `apply_all_write_rls`) before any write.
        self.session
            .set_all_read_marker(&name, read_only, axis)
            .await
            .map_err(to_wit_error)?;
        let txn = self
            .session
            .txn(&name, read_only)
            .await
            .map_err(to_wit_error)?;
        txn.execute(&statement, &params).await.map_err(to_wit_error)
    }

    async fn drop(&mut self, db: Resource<SqlDatabase>) -> wasmtime::Result<()> {
        // Dropping a handle does not end the transaction — it stays open until
        // the engine finalizes the invocation (commit/rollback).
        self.table.delete(db)?;
        Ok(())
    }
}

fn not_granted(name: &str) -> sql_types::Error {
    sql_types::Error::Other(format!("sql database {name:?} not granted"))
}

/// The tenancy axis a raw statement exercises. A statement whose first keyword is `SELECT` reads
/// (the read grant); **everything else** — `INSERT`/`UPDATE`/`DELETE`, DDL, or a `WITH …` CTE that
/// may end in a write — takes the **write** grant (fail-closed). This is deliberately driven by
/// the statement, not by which method the guest called: `query()` can run DML on a read-write
/// handle, so keying the axis off `query`-vs-`execute` would let a `DELETE` slip through under the
/// weaker read grant. A leading `WITH` is treated as a write (a read CTE must carry the write
/// grant, or use the typed `orm` surface).
fn stmt_axis(statement: &str) -> crate::tenant::Axis {
    let mut s = statement.trim_start();
    // Skip leading `-- line` and `/* block */` comments before the first keyword.
    loop {
        if let Some(rest) = s.strip_prefix("--") {
            s = rest.find('\n').map_or("", |i| &rest[i + 1..]).trim_start();
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = rest.find("*/").map_or("", |i| &rest[i + 2..]).trim_start();
        } else {
            break;
        }
    }
    let word = &s[..s
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(s.len())];
    if word.eq_ignore_ascii_case("select") {
        crate::tenant::Axis::Read
    } else {
        crate::tenant::Axis::Write
    }
}

/// Confine a raw-SQL statement for a scoped-tenancy invocation (Stage 0). Returns the statement to
/// run. Since v0.5.x the confinement is **host-injected structurally** at the AST level for EVERY
/// axis — own/session (the P0 fix) as well as target — so the guest-cooperative `{scope}` marker is
/// no longer required and cannot be repositioned or `OR`-escaped. A stray `{scope}` is neutralised to
/// `1 = 1` before the rewrite so a copy-pasted marker still parses; `params` is untouched (the tenant
/// literals are injected as escaped literals, not bound, so the guest's own positional params keep
/// their numbering).
///
/// - **No tenancy** (plain): a stray marker is neutralised to `1 = 1` (a scoped app never lands
///   here; this only guards against an accidental marker on an unscoped function).
/// - **Target read** (R4/D8): the WHOLE statement is AST-rewritten — every table reference confined
///   to `tenant = B AND <public subset>`, read-only enforced (fail-closed).
/// - **Own/session** (the P0 fix): the WHOLE statement is AST-rewritten per axis — a READ confines
///   every table reference to the caller's own/session partition; a WRITE (UPDATE/DELETE/INSERT) gets
///   the tenant bound structurally injected (UPDATE/DELETE WHERE-AND, INSERT force-stamp), an UPDATE
///   cannot re-tenant, and an `Unscoped` write is refused. A `none` grant is refused outright; `all`
///   runs unconfined (its RLS backstop applied separately). Fail-closed on unparseable / no-principal
///   / undeclared / unsupported shape — never a fall-back to the old escapable marker.
fn apply_scope_marker(
    tenancy: Option<&crate::tenant::HostTenancy>,
    axis: crate::tenant::Axis,
    statement: String,
    params: &mut Vec<SqlValue>,
    dialect: boatramp_core::sql::Dialect,
) -> Result<String, SqlError> {
    use crate::tenant::SCOPE_MARKER;
    let _ = params; // the AST rewrite injects host literals, not bound params — numbering is stable.
    let Some(ht) = tenancy else {
        // Unscoped: neutralise any stray marker so the statement still parses.
        return Ok(statement.replace(SCOPE_MARKER, "1 = 1"));
    };
    // The `{scope}` marker is now OPTIONAL and inert (confinement is host-injected structurally):
    // neutralise it to `1 = 1` so a copy-pasted marker still parses, then AST-rewrite the whole
    // statement so the guest can neither move nor `OR`-escape the confinement.
    let neutralised = statement.replace(SCOPE_MARKER, "1 = 1");
    if ht.is_target() {
        // Target read (R4/D8): confine EVERY table reference (root/join/subquery/CTE/set-op) to
        // `tenant = B AND <public>`; the rewriter enforces read-only (a target write is refused
        // there, belt-and-suspenders with the `None` write-axis grant).
        return ht
            .rewrite_target_read(&neutralised, dialect)
            .map_err(|e| SqlError::Other(e.reason()));
    }
    // Own/session (the P0 fix, subsuming #503's raw-SQL posture): AST-rewrite for the axis the
    // STATEMENT exercises — a read confines every table reference to the own/session partition; a
    // write structurally injects the tenant bound (and force-stamp / no-re-tenant on INSERT/UPDATE).
    // A write to a global table (plain `Unscoped` OR #503 write-global `SharedWritable`) is REFUSED
    // fail-closed by `rewrite_own_write`: the raw-SQL surface has NO write-global exemption (global
    // writes are ORM-only — the injection-immune `orm` binding names the table as a typed value and
    // confines `INSERT … SELECT` sources; the raw-SQL surface offers no equivalent, and a schema-blind
    // parse cannot soundly detect a global write under a MySQL/MariaDB `/*! … */` version-comment).
    // Fail-closed on any refusal.
    match axis {
        crate::tenant::Axis::Read => ht.rewrite_own_read(&neutralised, dialect),
        crate::tenant::Axis::Write => ht.rewrite_own_write(&neutralised, dialect),
    }
    .map_err(|e| SqlError::Other(e.reason()))
}

// `apply_scope_marker` returns the confined statement; the own/session confinement is now
// host-injected structurally (the `{scope}` marker is optional/ignored — see the fn doc).

/// Map guest parameter values to backend values (libsql, SQLite-family, binds a
/// `Boolean` as `0`/`1`).
fn to_values(values: Vec<sql_types::Value>) -> Vec<SqlValue> {
    values
        .into_iter()
        .map(|value| match value {
            sql_types::Value::Null => SqlValue::Null,
            sql_types::Value::Boolean(b) => SqlValue::Boolean(b),
            sql_types::Value::Integer(i) => SqlValue::Integer(i),
            sql_types::Value::Float(f) => SqlValue::Real(f),
            sql_types::Value::Text(s) => SqlValue::Text(s),
            sql_types::Value::Blob(b) => SqlValue::Blob(b),
            sql_types::Value::Json(s) => SqlValue::Json(s),
        })
        .collect()
}

/// Map a backend cell back to a guest value.
fn to_wit_value(value: SqlValue) -> sql_types::Value {
    match value {
        SqlValue::Null => sql_types::Value::Null,
        SqlValue::Boolean(b) => sql_types::Value::Boolean(b),
        SqlValue::Integer(i) => sql_types::Value::Integer(i),
        SqlValue::Real(f) => sql_types::Value::Float(f),
        SqlValue::Text(s) => sql_types::Value::Text(s),
        SqlValue::Blob(b) => sql_types::Value::Blob(b),
        SqlValue::Json(s) => sql_types::Value::Json(s),
    }
}

/// Map a backend error to the guest `error` variant.
fn to_wit_error(err: SqlError) -> sql_types::Error {
    match err {
        SqlError::Syntax(m) => sql_types::Error::Syntax(m),
        SqlError::Constraint(m) => sql_types::Error::Constraint(m),
        // No dedicated guest `unavailable` variant yet (deferred WS1-1b, needs a shim rev); map to
        // `other` keeping the "not ready" message. The host gates a managed not-ready DB with a
        // retryable 503 before the guest runs, so this is the rare mid-request fallback.
        SqlError::Other(m) | SqlError::Unavailable(m) => sql_types::Error::Other(m),
    }
}

/// Add the `sql` interface to `linker`, resolving the per-invocation [`SqlHost`]
/// view via `host`.
struct LinkData;
impl wasmtime::component::HasData for LinkData {
    type Data<'a> = SqlHost<'a>;
}

pub fn add_to_linker<T: Send + 'static>(
    linker: &mut wasmtime::component::Linker<T>,
    host: fn(&mut T) -> SqlHost<'_>,
) -> wasmtime::Result<()> {
    sql_query::add_to_linker::<T, LinkData>(linker, host)
}

#[cfg(test)]
mod tests {
    use super::sql_query::{Host, HostDatabase};
    use super::*;
    use async_trait::async_trait;
    use boatramp_core::sql::SqlRows;
    use std::sync::Mutex;

    /// Shared call log for the fake backend.
    type Log = Arc<Mutex<Vec<String>>>;

    /// A backend that records what the binding asked of it (tagged with `label`
    /// so multi-database tests can tell which database got which call) and
    /// replays a canned query result.
    struct FakeBackend {
        label: &'static str,
        log: Log,
    }

    struct FakeTxn {
        label: &'static str,
        log: Log,
    }

    #[async_trait]
    impl SqlBackend for FakeBackend {
        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("{}:begin", self.label));
            Ok(Box::new(FakeTxn {
                label: self.label,
                log: self.log.clone(),
            }))
        }

        async fn begin_read_only(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("{}:begin_read_only", self.label));
            Ok(Box::new(FakeTxn {
                label: self.label,
                log: self.log.clone(),
            }))
        }
    }

    #[async_trait]
    impl SqlTransaction for FakeTxn {
        async fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<SqlRows, SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("{}:query {sql} {params:?}", self.label));
            Ok(SqlRows {
                columns: vec!["n".into()],
                rows: vec![vec![SqlValue::Integer(42)]],
            })
        }
        async fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<u64, SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("{}:execute {sql} {params:?}", self.label));
            Ok(1)
        }
        async fn commit(self: Box<Self>) -> Result<(), SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("{}:commit", self.label));
            Ok(())
        }
        async fn rollback(self: Box<Self>) -> Result<(), SqlError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("{}:rollback", self.label));
            Ok(())
        }
    }

    fn session(backends: &[(&str, &'static str, Log)]) -> SqlSession {
        let map = backends
            .iter()
            .map(|(name, label, log)| {
                let backend: Arc<dyn SqlBackend> = Arc::new(FakeBackend {
                    label,
                    log: log.clone(),
                });
                (name.to_string(), backend)
            })
            .collect();
        SqlSession::for_backends(map)
    }

    #[tokio::test]
    async fn open_default_database_maps_and_commits() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = session(&[("", "db", log.clone())]);
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            let db = host.open(String::new()).await.unwrap();
            let rep = db.rep();
            let n = host
                .execute(
                    db,
                    "INSERT INTO t VALUES ($1, $2)".into(),
                    vec![
                        sql_types::Value::Integer(7),
                        sql_types::Value::Boolean(true),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(n, 1);
            let result = host
                .query(Resource::new_own(rep), "SELECT n FROM t".into(), vec![])
                .await
                .unwrap();
            assert!(matches!(
                result.rows[0].values[0],
                sql_types::Value::Integer(42)
            ));
        }
        let _ = session.finalize(true).await;

        let log = log.lock().unwrap();
        assert_eq!(log[0], "db:begin");
        assert!(log[1].contains("Integer(7)") && log[1].contains("Boolean(true)"));
        assert_eq!(log.last().unwrap(), "db:commit");
    }

    #[tokio::test]
    async fn two_named_databases_are_independent() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = session(&[
            ("main", "main", log.clone()),
            ("cache", "cache", log.clone()),
        ]);
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            let main = host.open("main".into()).await.unwrap();
            let cache = host.open("cache".into()).await.unwrap();
            host.execute(main, "INSERT INTO m VALUES (1)".into(), vec![])
                .await
                .unwrap();
            host.execute(cache, "INSERT INTO c VALUES (2)".into(), vec![])
                .await
                .unwrap();
        }
        let _ = session.finalize(true).await;

        let log = log.lock().unwrap();
        // Each database opened its own transaction and committed independently.
        assert!(log.iter().any(|l| l == "main:begin"));
        assert!(log.iter().any(|l| l == "cache:begin"));
        assert!(log.iter().any(|l| l == "main:commit"));
        assert!(log.iter().any(|l| l == "cache:commit"));
        assert!(
            log.iter()
                .any(|l| l.starts_with("main:execute INSERT INTO m"))
        );
        assert!(
            log.iter()
                .any(|l| l.starts_with("cache:execute INSERT INTO c"))
        );
    }

    #[tokio::test]
    async fn rollback_path() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = session(&[("", "db", log.clone())]);
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            let db = host.open(String::new()).await.unwrap();
            host.execute(db, "INSERT INTO t VALUES (1)".into(), vec![])
                .await
                .unwrap();
        }
        let _ = session.finalize(false).await;
        assert_eq!(log.lock().unwrap().last().unwrap(), "db:rollback");
    }

    #[tokio::test]
    async fn unopened_database_starts_no_transaction() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = session(&[("", "db", log.clone())]);
        // Never opened/queried.
        let _ = session.finalize(true).await;
        assert!(log.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn ungranted_name_is_denied() {
        let mut session = SqlSession::for_backends(HashMap::new());
        let mut table = ResourceTable::new();
        let mut host = SqlHost::new(&mut table, &mut session);
        assert!(host.open(String::new()).await.is_err());
        assert!(host.open("main".into()).await.is_err());
    }

    /// `open-read-only` begins via `begin_read_only` (which a replica-configured
    /// backend routes to the replica), while a plain `open` to the same name
    /// uses `begin` — they get independent transactions.
    #[tokio::test]
    async fn open_read_only_routes_to_read_transaction() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = session(&[("", "db", log.clone())]);
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            // A read-only handle: its query begins a read-only transaction.
            let ro = host.open_read_only(String::new()).await.unwrap();
            host.query(ro, "SELECT n FROM t".into(), vec![])
                .await
                .unwrap();
            // A read-write handle to the same name gets its own transaction.
            let rw = host.open(String::new()).await.unwrap();
            host.execute(rw, "INSERT INTO t VALUES (1)".into(), vec![])
                .await
                .unwrap();
        }
        let _ = session.finalize(true).await;

        let log = log.lock().unwrap();
        assert!(
            log.iter().any(|l| l == "db:begin_read_only"),
            "read-only handle routed to begin_read_only: {log:?}"
        );
        assert!(
            log.iter().any(|l| l == "db:begin"),
            "read-write handle used begin: {log:?}"
        );
        // Two independent transactions, so two commits.
        assert_eq!(log.iter().filter(|l| l.ends_with(":commit")).count(), 2);
    }

    // ---- H1: a guest must not overwrite the reserved session keys -----------

    /// A backend that reports it injects the reserved session context (rls_session on),
    /// so the binding's guest-statement guard is active. Its transaction records the
    /// SQL it is asked to run (to assert a rejected statement never reaches it).
    struct RlsBackend {
        injects: bool,
        log: Log,
        dialect: boatramp_core::sql::Dialect,
        rls: Option<boatramp_core::sql::RlsGuc>,
    }
    #[async_trait]
    impl SqlBackend for RlsBackend {
        fn injects_session_context(&self) -> bool {
            self.injects
        }
        fn dialect(&self) -> boatramp_core::sql::Dialect {
            self.dialect
        }
        fn rls_guc(&self) -> Option<&boatramp_core::sql::RlsGuc> {
            self.rls.as_ref()
        }
        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            Ok(Box::new(FakeTxn {
                label: "rls",
                log: self.log.clone(),
            }))
        }
        async fn begin_read_only(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            Ok(Box::new(FakeTxn {
                label: "rls",
                log: self.log.clone(),
            }))
        }
    }

    fn rls_session(injects: bool, log: Log) -> SqlSession {
        let mut map: HashMap<String, Arc<dyn SqlBackend>> = HashMap::new();
        map.insert(
            String::new(),
            Arc::new(RlsBackend {
                injects,
                log,
                dialect: boatramp_core::sql::Dialect::Sqlite,
                rls: None,
            }),
        );
        SqlSession::for_backends(map)
    }

    /// A Postgres RLS session with a configured all-marker and the given axis modes — for testing the
    /// v0.4.21 marker set + `defend_write_marker` invariant directly on `SqlSession`.
    fn pg_marker_session(
        marker: &str,
        read: boatramp_core::tenancy::AccessMode,
        write: boatramp_core::tenancy::AccessMode,
        log: Log,
    ) -> SqlSession {
        let mut map: HashMap<String, Arc<dyn SqlBackend>> = HashMap::new();
        map.insert(
            String::new(),
            Arc::new(RlsBackend {
                injects: true,
                log,
                dialect: boatramp_core::sql::Dialect::Postgres,
                rls: Some(boatramp_core::sql::RlsGuc {
                    tenant: "app.tenant_id".into(),
                    session: None,
                    all_marker: Some(marker.to_string()),
                    kind: Some("app.principal_kind".into()),
                }),
            }),
        );
        SqlSession::for_backends(map).with_tenancy(Some(crate::tenant::HostTenancy::new(
            "tenant_id",
            Some(SqlValue::Text("ten_1".into())),
            read,
            write,
        )))
    }

    /// The core no-write-under-marker invariant, at the `SqlSession` level: an `all` read sets the
    /// marker on the write transaction, and a subsequent write force-resets the GUC off the marker to
    /// the resolved tenant BEFORE it runs — so a `WITH CHECK (… OR guc = marker)` is never opened.
    #[tokio::test]
    async fn all_read_marker_is_set_then_defended_off_the_write_txn() {
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        // read=All + write=Own (ten_1) — the combo where the write path does NOT re-derive the GUC,
        // so the defend is the only thing that can stop a stale marker riding into the write.
        let mut session = pg_marker_session("*", AccessMode::All, AccessMode::Own, log.clone());

        // An `all` read sets the marker on the (name, false) write transaction.
        session
            .set_all_read_marker("", false, crate::tenant::Axis::Read)
            .await
            .unwrap();
        // A write then defends: force-reset the GUC to the resolved tenant before the write runs.
        session.defend_write_marker("").await.unwrap();

        let log = log.lock().unwrap();
        let sets: Vec<&String> = log.iter().filter(|l| l.contains("set_config")).collect();
        // The `all` read DID set the marker (so an opted-in table opens cross-tenant)…
        assert!(
            sets.iter().any(|s| s.contains("\"*\"")),
            "the all-read set the all-marker, got {sets:?}"
        );
        // …but the LAST GUC set before the write is the resolved tenant, NOT the marker — the defend
        // won, so a `WITH CHECK (… OR guc = marker)` can never be always-true for the write.
        let last = sets.last().expect("at least one GUC set");
        assert!(
            last.contains("ten_1") && !last.contains("\"*\""),
            "the write defended off the marker to the resolved tenant, got {sets:?}"
        );
    }

    /// The marker is NEVER set for a write axis or a non-`all` read (fail-closed gating).
    #[tokio::test]
    async fn all_read_marker_not_set_for_writes_or_non_all_reads() {
        use boatramp_core::tenancy::AccessMode;
        // A WRITE axis: no marker even though read is All.
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut s = pg_marker_session("*", AccessMode::All, AccessMode::All, log.clone());
        s.set_all_read_marker("", false, crate::tenant::Axis::Write)
            .await
            .unwrap();
        assert!(
            log.lock()
                .unwrap()
                .iter()
                .all(|l| !l.contains("set_config")),
            "a write axis must not set the all-marker"
        );
        // An `own` READ (read != All): no marker — an unresolved own read must stay GUC-unset (deny),
        // never fall back to the marker.
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut s = pg_marker_session("*", AccessMode::Own, AccessMode::Own, log.clone());
        s.set_all_read_marker("", false, crate::tenant::Axis::Read)
            .await
            .unwrap();
        assert!(
            log.lock()
                .unwrap()
                .iter()
                .all(|l| !l.contains("set_config")),
            "a non-`all` read must not set the all-marker"
        );
    }

    /// With rls_session on, a guest `query`/`execute` that sets a reserved
    /// `boatramp.*` GUC or `@boatramp_*` var is refused, and the statement never
    /// reaches the backend (nothing recorded).
    #[tokio::test]
    async fn rls_backend_rejects_guest_setting_reserved_keys() {
        for hostile in [
            "SELECT set_config('boatramp.project','victim',false)",
            "SET boatramp.project = 'victim'",
            "SET @boatramp_project = 'victim'",
            "RESET ALL",
            "DISCARD ALL",
            // The deferred-execution / MySQL bypass classes found by the security
            // review loop (both query and execute must reject each — the guard is a
            // pure fn, but this locks that BOTH guest entry points call it for the
            // whole class, so a refactor can't silently drop one path).
            "DO $$ BEGIN PERFORM set_config('boatramp.project','victim',false); END $$;",
            "SET @x=1, @boatramp_project='victim'",
            "SELECT 'victim' INTO @boatramp_project",
            "PREPARE s FROM 'SET @boatramp_project=''victim'''",
            "CREATE FUNCTION e() RETURNS void AS $$ SELECT set_config('boatramp.project','v',false) $$ LANGUAGE sql",
            "ALTER ROLE tenant SET boatramp.project = 'victim'",
        ] {
            let log = Arc::new(Mutex::new(Vec::new()));
            let mut session = rls_session(true, log.clone());
            let mut table = ResourceTable::new();
            let mut host = SqlHost::new(&mut table, &mut session);

            let db = host.open(String::new()).await.unwrap();
            let rep = db.rep();
            // Via `query`.
            assert!(
                host.query(db, hostile.into(), vec![]).await.is_err(),
                "query must reject: {hostile}"
            );
            // Via `execute`.
            assert!(
                host.execute(Resource::new_own(rep), hostile.into(), vec![])
                    .await
                    .is_err(),
                "execute must reject: {hostile}"
            );
            assert!(
                log.lock().unwrap().is_empty(),
                "a rejected statement must never reach the backend: {hostile}"
            );
        }
    }

    /// With rls_session on, ordinary app SQL (including an unrelated `SET`) is allowed
    /// and reaches the backend.
    #[tokio::test]
    async fn rls_backend_allows_legit_sql() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = rls_session(true, log.clone());
        let mut table = ResourceTable::new();
        let mut host = SqlHost::new(&mut table, &mut session);

        let db = host.open(String::new()).await.unwrap();
        let rep = db.rep();
        // A normal SELECT.
        host.query(db, "SELECT n FROM t WHERE k = ?1".into(), vec![])
            .await
            .unwrap();
        // An unrelated SET is NOT blocked by the reserved-prefix guard.
        host.execute(
            Resource::new_own(rep),
            "SET statement_timeout = 5000".into(),
            vec![],
        )
        .await
        .unwrap();
        let log = log.lock().unwrap();
        assert!(log.iter().any(|l| l.contains("SELECT n FROM t")));
        assert!(log.iter().any(|l| l.contains("SET statement_timeout")));
    }

    /// When the backend does NOT inject a session context (rls_session off), the guard
    /// is inert — even a `SET boatramp.project` reaches the backend (no reserved keys to
    /// protect, so nothing is filtered; the isolation boundary is the per-tenant DB).
    #[tokio::test]
    async fn non_rls_backend_does_not_filter() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = rls_session(false, log.clone());
        let mut table = ResourceTable::new();
        let mut host = SqlHost::new(&mut table, &mut session);

        let db = host.open(String::new()).await.unwrap();
        host.execute(db, "SET boatramp.project = 'x'".into(), vec![])
            .await
            .unwrap();
        assert!(
            log.lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("boatramp.project"))
        );
    }

    fn scoped_session(
        log: Log,
        read: boatramp_core::tenancy::AccessMode,
        write: boatramp_core::tenancy::AccessMode,
    ) -> SqlSession {
        session(&[("", "db", log)]).with_tenancy(Some(crate::tenant::HostTenancy::new(
            "tenant_id",
            Some(SqlValue::Text("ten_1".into())),
            read,
            write,
        )))
    }

    #[tokio::test]
    async fn scoped_raw_sql_without_the_marker_is_now_ast_confined() {
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = scoped_session(log.clone(), AccessMode::Own, AccessMode::Own);
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            let db = host.open(String::new()).await.unwrap();
            // The P0 fix: a scoped read no longer NEEDS the `{scope}` marker — the whole statement is
            // AST-confined to the caller's own tenant. It runs (no refusal) with the confinement
            // host-injected onto the table reference (`Uniform` keys → the `tenant_id` column).
            host.query(db, "SELECT * FROM orders".into(), vec![])
                .await
                .unwrap();
        }
        let log = log.lock().unwrap();
        assert!(
            log.iter()
                .any(|l| l.contains("SELECT * FROM orders WHERE orders.tenant_id = 'ten_1'")),
            "the read is AST-confined to the own tenant (no marker needed): {log:?}"
        );
    }

    #[tokio::test]
    async fn scoped_raw_sql_read_is_ast_confined_and_marker_is_inert() {
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = scoped_session(log.clone(), AccessMode::Own, AccessMode::Own);
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            let db = host.open(String::new()).await.unwrap();
            // A stray `{scope}` marker is now OPTIONAL and inert (neutralised to `1 = 1`); the real
            // confinement is host-injected structurally as an escaped literal, so the guest's own
            // `?1` param keeps its numbering (undisturbed) and the tenant is NOT a bound param.
            host.query(
                db,
                "SELECT * FROM orders WHERE status = ?1 AND {scope}".into(),
                vec![sql_types::Value::Text("open".into())],
            )
            .await
            .unwrap();
        }
        let log = log.lock().unwrap();
        assert!(
            log.iter().any(|l| {
                l.contains("SELECT * FROM orders WHERE (status = ?1 AND 1 = 1) AND orders.tenant_id = 'ten_1'")
                    && !l.contains("?2")
            }),
            "marker inert (1=1), confinement AST-injected as a literal, guest ?1 undisturbed: {log:?}"
        );
    }

    #[tokio::test]
    async fn dml_via_query_is_scoped_by_the_write_axis_not_read() {
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        // read: own, write: NONE — a read-only grant.
        let mut session = scoped_session(log.clone(), AccessMode::Own, AccessMode::None);
        let mut table = ResourceTable::new();
        let mut host = SqlHost::new(&mut table, &mut session);
        let db = host.open(String::new()).await.unwrap();
        // A DELETE routed through query() must be judged a WRITE (write: none) and refused —
        // it must NOT run under the read grant.
        let err = host
            .query(db, "DELETE FROM orders WHERE id = 1".into(), vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, sql_types::Error::Other(m) if m.contains("not granted access")));
        assert!(
            log.lock().unwrap().is_empty(),
            "the DELETE never reached the backend"
        );
    }

    #[tokio::test]
    async fn select_via_execute_is_still_a_read() {
        use boatramp_core::tenancy::AccessMode;
        let log = Arc::new(Mutex::new(Vec::new()));
        // read: own, write: none — a SELECT is a read regardless of the entry method.
        let mut session = scoped_session(log.clone(), AccessMode::Own, AccessMode::None);
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            let db = host.open(String::new()).await.unwrap();
            host.execute(db, "SELECT 1 FROM t WHERE id = 1".into(), vec![])
                .await
                .unwrap();
        }
        // A SELECT via execute() is a READ regardless of the entry method — AST-confined to own.
        assert!(
            log.lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("SELECT 1 FROM t WHERE (id = 1) AND t.tenant_id = 'ten_1'"))
        );
    }

    #[tokio::test]
    async fn unscoped_raw_sql_neutralizes_a_stray_marker() {
        let log = Arc::new(Mutex::new(Vec::new()));
        // No tenancy configured (plain function).
        let mut session = session(&[("", "db", log.clone())]);
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            let db = host.open(String::new()).await.unwrap();
            host.query(db, "SELECT 1 WHERE {scope}".into(), vec![])
                .await
                .unwrap();
        }
        assert!(
            log.lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("SELECT 1 WHERE 1 = 1"))
        );
    }

    // ---- #503: raw-SQL has NO write-global exemption (global writes are ORM-only) -------------

    /// A `PerTable` schema-backed scoped session (write:`Own`, read:`Own`) over `label` with:
    /// `orders`/`tenant_secrets` = tenant, `countries` = plain `Unscoped`, `oauth_state` =
    /// write-global (`SharedWritable`); the route lists `unscoped_writes` for the strict ORM opt-in.
    /// `dialect` picks the SQLite (libsql, non-RLS) vs Postgres vs MySQL backend so the raw-SQL
    /// behavior is asserted on every engine.
    fn scoped_schema_session(
        log: Log,
        unscoped_writes: &[&str],
        dialect: boatramp_core::sql::Dialect,
    ) -> SqlSession {
        use boatramp_core::tenancy::{TableScope, TenancySchema};
        use std::collections::{BTreeMap, HashMap};
        let schema = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: BTreeMap::from([
                ("orders".into(), TableScope::Tenant),
                ("tenant_secrets".into(), TableScope::Tenant),
                ("countries".into(), TableScope::Unscoped { writable: false }),
                (
                    "oauth_state".into(),
                    TableScope::Unscoped { writable: true },
                ),
            ]),
            ..Default::default()
        };
        let ht = crate::tenant::HostTenancy::new(
            "tenant_id",
            Some(SqlValue::Text("ten_1".into())),
            boatramp_core::tenancy::AccessMode::Own,
            boatramp_core::tenancy::AccessMode::Own,
        )
        .with_schema(Some(&schema))
        .with_unscoped_writes(unscoped_writes.iter().map(ToString::to_string));
        let mut map: HashMap<String, Arc<dyn SqlBackend>> = HashMap::new();
        map.insert(
            String::new(),
            Arc::new(RlsBackend {
                injects: false,
                log,
                dialect,
                rls: None,
            }),
        );
        SqlSession::for_backends(map).with_tenancy(Some(ht))
    }

    #[tokio::test]
    async fn raw_sql_global_write_has_no_exemption_refused_on_the_raw_path() {
        use boatramp_core::sql::Dialect;
        // #503 reconciled onto the P0 raw-SQL confinement fix: the raw-SQL surface has NO write-global
        // exemption — global writes are ORM-only. A raw-SQL write to a write-global (`oauth_state`) OR
        // a route-listed plain `Unscoped` (`countries`) table is REFUSED fail-closed by the P0 AST
        // write confiner (`rewrite_own_write` → `TargetRewriteError::UnscopedWrite`) — with or without
        // a `{scope}` marker (the marker is now inert). It never reaches the backend. Asserted on
        // SQLite (libsql, no RLS GUC backstop) AND Postgres. Contrast the ORM path, which DOES allow
        // these writes unstamped (see the cross-surface gate).
        for dialect in [Dialect::Sqlite, Dialect::Postgres] {
            // The route even LISTS both globals — proving the list has no effect on the raw surface.
            let list = ["oauth_state", "countries"];

            // (a) write-global (`oauth_state`), no marker ⇒ REFUSED (global write on the raw path),
            // never runs.
            let log = Arc::new(Mutex::new(Vec::new()));
            let mut session = scoped_schema_session(log.clone(), &list, dialect);
            let mut table = ResourceTable::new();
            {
                let mut host = SqlHost::new(&mut table, &mut session);
                let db = host.open(String::new()).await.unwrap();
                let err = host
                    .execute(
                        db,
                        // Literals (not `?N`) so the statement parses under every dialect the P0 AST
                        // rewrite runs (Postgres rejects `?` placeholders); the refusal is by table.
                        "INSERT INTO oauth_state (state) VALUES ('csrf')".into(),
                        vec![],
                    )
                    .await
                    .unwrap_err();
                let sql_types::Error::Other(msg) = &err else {
                    panic!("expected an Other refusal on {dialect:?}, got {err:?}");
                };
                assert!(
                    msg.contains("oauth_state") && msg.contains("global"),
                    "a write-global raw write must be refused (global write ORM-only) on \
                     {dialect:?}: {msg}"
                );
            }
            assert!(
                log.lock().unwrap().is_empty(),
                "the refused write-global write must not reach the backend on {dialect:?}"
            );

            // (b) plain-`Unscoped` listed (`countries`) ⇒ REFUSED (the list does not exempt it on the
            // raw surface — a raw-SQL write to any global is refused).
            let log = Arc::new(Mutex::new(Vec::new()));
            let mut session = scoped_schema_session(log.clone(), &list, dialect);
            let mut table = ResourceTable::new();
            {
                let mut host = SqlHost::new(&mut table, &mut session);
                let db = host.open(String::new()).await.unwrap();
                let err = host
                    .execute(
                        db,
                        "INSERT INTO countries (code) VALUES ('US')".into(),
                        vec![],
                    )
                    .await
                    .unwrap_err();
                let sql_types::Error::Other(msg) = &err else {
                    panic!("expected an Other refusal on {dialect:?}, got {err:?}");
                };
                assert!(
                    msg.contains("countries") && msg.contains("global"),
                    "listed plain global still refused on the raw path: {msg}"
                );
            }
            assert!(log.lock().unwrap().is_empty());

            // (c) write-global WITH an (inert) `{scope}` marker ⇒ STILL REFUSED — the marker no longer
            // "scopes" a global write to the own tenant; the whole raw-SQL global-write path is closed
            // (global writes are ORM-only). It never reaches the backend.
            let log = Arc::new(Mutex::new(Vec::new()));
            let mut session = scoped_schema_session(log.clone(), &list, dialect);
            let mut table = ResourceTable::new();
            {
                let mut host = SqlHost::new(&mut table, &mut session);
                let db = host.open(String::new()).await.unwrap();
                let err = host
                    .execute(
                        db,
                        "UPDATE oauth_state SET x = 1 WHERE {scope}".into(),
                        vec![],
                    )
                    .await
                    .unwrap_err();
                let sql_types::Error::Other(msg) = &err else {
                    panic!("expected an Other refusal on {dialect:?}, got {err:?}");
                };
                assert!(
                    msg.contains("oauth_state") && msg.contains("global"),
                    "a marked global raw write is STILL refused on {dialect:?}: {msg}"
                );
            }
            assert!(
                log.lock().unwrap().is_empty(),
                "the refused (even-marked) global write must not reach the backend on {dialect:?}"
            );
        }
    }

    #[tokio::test]
    async fn raw_sql_comment_redirect_and_insert_select_do_not_run_unscoped() {
        // #503 SECURITY REGRESSION-LOCK (reconciled onto the P0 AST fix) — the two live-verified
        // attack statements (Security review, MySQL 8.4) that a raw-SQL write-global exemption would
        // let through. Both target a globally-*readable* table (`oauth_state`) and hide a cross-tenant
        // write behind a construct a vanilla parser misreads:
        //   1. `UPDATE /*!50000 tenant_secrets */ oauth_state SET x=999` — a MySQL/MariaDB version
        //      comment the ENGINE executes (so the real target is `tenant_secrets`, a tenant table)
        //      but sqlparser ignores (it saw `oauth_state`, a global → an exemption would cross-write).
        //   2. `INSERT INTO oauth_state (a) SELECT tenant_id FROM tenant_secrets` — an exemption would
        //      run the SELECT source UNSCOPED → cross-tenant exfiltration into a globally-readable table.
        // Post-P0 there is NO raw-SQL global-write path at all: the AST write confiner sees the parsed
        // write target `oauth_state` (a global) and REFUSES both fail-closed (`UnscopedWrite`) — the
        // engine-vs-parser divergence never matters because a raw-SQL write to a global is refused
        // before any confinement/execution. Neither reaches the backend. Run on MySQL AND SQLite (a
        // real engine is not available here — the fake backend records the exact SQL the host would
        // submit).
        use boatramp_core::sql::Dialect;
        for dialect in [Dialect::Mysql, Dialect::Sqlite] {
            // The route LISTS both globals + declares `oauth_state` write-global, i.e. the most
            // permissive posture an exemption could have keyed off — proving it is inert on the raw path.
            let list = ["oauth_state", "countries", "tenant_secrets"];
            for stmt in [
                "UPDATE /*!50000 tenant_secrets */ oauth_state SET x = 999",
                "INSERT INTO oauth_state (a) SELECT tenant_id FROM tenant_secrets",
            ] {
                let log = Arc::new(Mutex::new(Vec::new()));
                let mut session = scoped_schema_session(log.clone(), &list, dialect);
                let mut table = ResourceTable::new();
                let res = {
                    let mut host = SqlHost::new(&mut table, &mut session);
                    let db = host.open(String::new()).await.unwrap();
                    host.execute(db, stmt.to_string(), vec![]).await
                };
                match res {
                    // Refused as a global (`oauth_state`) raw-SQL write — never reached the backend.
                    Err(sql_types::Error::Other(msg)) => {
                        assert!(
                            msg.contains("oauth_state") && msg.contains("global"),
                            "attack `{stmt}` on {dialect:?} must be refused as a global raw write, \
                             not some other error: {msg}"
                        );
                        assert!(
                            log.lock().unwrap().is_empty(),
                            "a refused attack `{stmt}` must not reach the backend on {dialect:?}"
                        );
                    }
                    // Belt-and-suspenders: if a variant DID run, it must carry the injected own-tenant
                    // predicate — never unscoped/verbatim. (Post-P0 the refusal arm above always fires
                    // for these global-targeted writes; this proves the residual can only ever run scoped.)
                    Ok(_) => {
                        let logged = log.lock().unwrap();
                        assert!(
                            logged.iter().all(|l| !l.contains("execute")
                                || (l.contains("tenant_id") && l.contains("ten_1"))),
                            "attack `{stmt}` on {dialect:?} MUST NOT run unscoped/verbatim — any \
                             executed SQL must carry the injected own-tenant predicate: {logged:?}"
                        );
                    }
                    Err(other) => {
                        panic!("attack `{stmt}` on {dialect:?}: unexpected error {other:?}")
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn m7_raw_sql_tenant_table_stays_scoped_on_both_engines() {
        use boatramp_core::sql::Dialect;
        // M7 (CRITICAL): a NON-global (tenant) table stays scoped on the raw surface even when the
        // route lists other globals — the P0 AST write confiner injects the own-tenant bound (as a
        // host literal) and the write runs, confined. The stray `{scope}` marker is inert (`1 = 1`).
        for dialect in [Dialect::Sqlite, Dialect::Postgres] {
            let log = Arc::new(Mutex::new(Vec::new()));
            // Route lists `oauth_state`/`countries` but `orders` is a tenant table — must stay scoped.
            let mut session =
                scoped_schema_session(log.clone(), &["oauth_state", "countries"], dialect);
            let mut table = ResourceTable::new();
            {
                let mut host = SqlHost::new(&mut table, &mut session);
                let db = host.open(String::new()).await.unwrap();
                // Literals (not `?N`) so the statement parses under every dialect the P0 AST rewrite
                // runs (Postgres rejects `?` placeholders).
                host.execute(
                    db,
                    "UPDATE orders SET status = 'paid' WHERE id = 'o_1' AND {scope}".into(),
                    vec![],
                )
                .await
                .unwrap();
            }
            assert!(
                log.lock().unwrap().iter().any(|l| l.contains(
                    "UPDATE orders SET status = 'paid' WHERE (id = 'o_1' AND 1 = 1) AND tenant_id = 'ten_1'"
                )),
                "a tenant table stays scoped on the raw surface on {dialect:?}: {:?}",
                log.lock().unwrap()
            );
        }
    }

    /// **#503 mutation-verified cross-surface gate** (marker `SCOPED UNSCOPED-WRITE CROSS-SURFACE
    /// OK`), reconciled onto the P0 raw-SQL confinement fix. Drives BOTH surfaces — the ORM
    /// (`Insert::force_scope`+`compile` via `write_target`) and the raw-SQL path (`SqlHost::execute`
    /// via `apply_scope_marker` → the P0 AST `rewrite_own_write`) — on a schema-backed scoped route,
    /// and asserts the whole #503 behavior end to end. The **cross-surface** property (post
    /// Security-review, post-P0): the ORM is the SOLE global-write path (it allows a write-global write
    /// unstamped, and scopes any `INSERT … SELECT` source), while the RAW-SQL path has NO write-global
    /// exemption — the P0 AST write confiner REFUSES a raw-SQL write to a global table (write-global or
    /// plain) fail-closed, so a global write NEVER runs via raw SQL at all. This satisfies cross-surface
    /// safety by REFUSAL (raw SQL offers no weaker path than the injection-immune ORM), not by
    /// replicating an unsound schema-blind parse of the raw statement (a raw write-global exemption
    /// would be a live cross-tenant write bypass under MySQL/MariaDB `/*! … */` version comments). Each
    /// assertion is keyed to a specific mutation the CI job can inject via `BOATRAMP_503_MUTATION`;
    /// under a mutation the security property is violated and the test FAILS (so the gate is not hollow):
    /// - `m1_widen_allowlist` — arm 3 fires regardless of set-membership: a NOT-listed plain-`unscoped`
    ///   write becomes allowed (ORM) → the "unlisted is refused" assertions fail (M1/M4).
    /// - `m2_arm_before_resolve` — the write-global/allowlist arm fires WITHOUT the fresh `Unscoped`
    ///   resolve: a listed-but-tenant table is written UNSTAMPED → the "tenant table still stamped"
    ///   assertion fails (M2/G1).
    /// - `m3_widen_read` — the write-global grant co-widens the read to `all`: the sibling tenant read
    ///   loses its `tenant = own` predicate → the read-isolation assertion fails (M3/G2).
    /// - `m6_target_allow` — the write-global arm is NOT `is_target()`-gated: a target write to a
    ///   global is allowed → the "target write refused" assertion fails (M6/HIGH).
    /// - `m7_raw_exemption_reintroduced` — the CRITICAL mutation: the raw surface is given back a
    ///   write-global exemption (models re-adding a raw-SQL global-write path), so a raw INSERT into a
    ///   write-global table runs UNSTAMPED. The gate asserts the raw write is REFUSED (the P0 AST
    ///   confiner denies every raw-SQL global write), so this expectation-flip fails the gate — proving
    ///   no raw-SQL global-write path exists (M7/CRITICAL).
    ///
    /// The mutation is modeled by mutating the DECISION INPUT/expectation (the way #499 runs the
    /// pre-fix path), never the production code — the assertions are fixed and prove the real code's
    /// arms are load-bearing.
    #[tokio::test]
    async fn scoped_unscoped_write_cross_surface_gate() {
        use boatramp_core::orm::{
            Assignment, Expr, Insert, RowValues, Scope, ScopeMode, Select, TableKeys,
        };
        use boatramp_core::sql::{Dialect, SqlValue};
        use boatramp_core::tenancy::{ResolvedScope, TableScope, TenancySchema};
        use std::collections::{BTreeMap, BTreeSet};

        let mutation = std::env::var("BOATRAMP_503_MUTATION").unwrap_or_default();
        let m = |name: &str| mutation == name;

        // The project schema: per-tenant `orders`, write-global `oauth_state`, plain `countries`.
        let schema = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: BTreeMap::from([
                ("orders".into(), TableScope::Tenant),
                (
                    "oauth_state".into(),
                    TableScope::Unscoped { writable: true },
                ),
                ("countries".into(), TableScope::Unscoped { writable: false }),
            ]),
            ..Default::default()
        };
        let key_map = schema.table_key_map();

        // The route's per-invocation Scope, built as the host builds it. Under `m1_widen_allowlist`
        // the allowlist wrongly includes `countries` (models "arm 3 ignores set-membership"); under
        // `m2_arm_before_resolve` it wrongly includes the TENANT table `orders` AND we mutate the
        // key map so `orders` resolves to SharedWritable (models "the arm fired before the fresh
        // Unscoped resolve"); under `m3_widen_read` the read axis is widened to `all`.
        let mut orm_keys = key_map.clone();
        if m("m2_arm_before_resolve") {
            // The mutation: a tenant table is wrongly resolved as write-global — the pre-fresh-resolve bug.
            orm_keys.insert("orders".into(), ResolvedScope::SharedWritable);
        }
        let list: BTreeSet<String> = if m("m1_widen_allowlist") {
            ["countries".to_string()].into_iter().collect()
        } else {
            BTreeSet::new()
        };
        let read_mode = if m("m3_widen_read") {
            ScopeMode::All
        } else {
            ScopeMode::Own
        };
        let orm_scope = Scope {
            column: "tenant_id".into(),
            value: Some(SqlValue::Text("ten_1".into())),
            session: None,
            mode: ScopeMode::Own, // the WRITE-axis scope
            keys: TableKeys::PerTable(orm_keys.clone()),
            unscoped_writes: list.clone(),
            pass_unresolved: false,
        };
        let orm_read_scope = Scope {
            mode: read_mode,
            ..orm_scope.clone()
        };

        // ---- ORM surface ------------------------------------------------------------------------
        let insert = |table: &str, col: &str| Insert {
            table: table.to_string(),
            rows: vec![RowValues {
                cells: vec![Assignment {
                    column: col.into(),
                    value: Expr::val(SqlValue::Text("v".into())),
                }],
            }],
            conflict: None,
            scope: None,
            returning: vec![],
            from_select: None,
        };

        // write-global INSERT: unstamped (arm 2).
        let mut ins = insert("oauth_state", "state");
        ins.force_scope(Some(&orm_scope), Some(&orm_scope)).unwrap();
        let (sql, _) = ins.compile(Dialect::Sqlite).unwrap();
        assert!(
            !sql.contains("tenant_id"),
            "ORM: write-global INSERT must be unstamped: {sql}"
        );

        // M1/M4: an unlisted plain-`unscoped` write is REFUSED (deny-by-default).
        let mut bad = insert("countries", "code");
        let refused = matches!(
            bad.force_scope(Some(&orm_scope), Some(&orm_scope)),
            Err(boatramp_core::orm::OrmError::UnscopedWrite(ref t)) if t == "countries"
        );
        assert!(
            refused,
            "ORM (M1/M4): an unlisted plain-unscoped write MUST be refused (mutation={mutation:?})"
        );

        // M2/G1: a TENANT table is stamped even when listed (fresh resolve). Under
        // `m2_arm_before_resolve` `orders` wrongly resolves to SharedWritable so it writes UNSTAMPED and
        // this assertion fails.
        let mut ord = insert("orders", "id");
        ord.force_scope(Some(&orm_scope), Some(&orm_scope)).unwrap();
        let (osql, _) = ord.compile(Dialect::Sqlite).unwrap();
        assert!(
            osql.contains("tenant_id"),
            "ORM (M2/G1): a tenant table MUST be stamped, never written via the list (mutation={mutation:?}): {osql}"
        );

        // M3/G2: a sibling tenant READ stays own-scoped (write-global does not widen reads). Under
        // `m3_widen_read` the read is `all` so no tenant predicate is injected and this fails.
        let mut sel = Select::from("orders");
        sel.scope = Some(orm_read_scope.clone());
        let (rsql, _) = sel.compile(Dialect::Sqlite).unwrap();
        assert!(
            rsql.contains("tenant_id = ?"),
            "ORM (M3/G2): a sibling tenant read MUST stay own-scoped (mutation={mutation:?}): {rsql}"
        );

        // M6/HIGH: a TARGET write to a write-global table is REFUSED. Under `m6_target_allow` we
        // model the un-gated arm by asserting against a NON-target scope (so the write is allowed) —
        // i.e. the mutation drops the is_target guard, and the "refused" expectation fails.
        let target_scope = Scope {
            column: "tenant_id".into(),
            value: Some(SqlValue::Text("tenant_B".into())),
            session: None,
            mode: ScopeMode::Own,
            keys: if m("m6_target_allow") {
                // mutation: treat the target write as if it were a non-target (the guard removed).
                TableKeys::PerTable(orm_keys.clone())
            } else {
                TableKeys::PerTableTarget {
                    keys: orm_keys.clone(),
                    public: BTreeMap::new(),
                    write: BTreeSet::from(["state".to_string()]),
                    require_public: false,
                }
            },
            unscoped_writes: BTreeSet::new(),
            pass_unresolved: false,
        };
        let mut tw = insert("oauth_state", "state");
        let target_refused = matches!(
            tw.force_scope(Some(&target_scope), Some(&target_scope)),
            Err(boatramp_core::orm::OrmError::UnscopedWrite(_))
        );
        assert!(
            target_refused,
            "ORM (M6/HIGH): a target write to a write-global table MUST be refused (mutation={mutation:?})"
        );

        // ---- Raw-SQL surface (real fake backend; SQLite + Postgres + MySQL) ---------------------
        // The CROSS-SURFACE property (post-P0): unlike the ORM above, the raw path has NO write-global
        // exemption at all. A raw INSERT into the SAME write-global `oauth_state` table — even with the
        // route listing every global, even with a `{scope}` marker — is REFUSED by the P0 AST write
        // confiner (`rewrite_own_write` → `UnscopedWrite`). A global write NEVER runs via raw SQL. The
        // `m7_raw_exemption_reintroduced` mutation models re-adding a raw global-write path by flipping
        // the expectation to the buggy "runs unstamped" outcome — since the real (fixed) code refuses,
        // that expectation fails the gate, proving no raw-SQL global-write path exists.
        for dialect in [Dialect::Sqlite, Dialect::Postgres, Dialect::Mysql] {
            // The MOST permissive route: it lists every global AND declares `oauth_state` write-global.
            let log = Arc::new(Mutex::new(Vec::new()));
            let mut session =
                scoped_schema_session(log.clone(), &["oauth_state", "countries"], dialect);
            let mut table = ResourceTable::new();

            // Write-global raw INSERT: the fixed code REFUSES it (global writes are ORM-only). Under
            // `m7_raw_exemption_reintroduced` we assert the buggy "runs unstamped" outcome instead —
            // which the fixed code does not do, so the gate fails under that mutation.
            let res = {
                let mut host = SqlHost::new(&mut table, &mut session);
                let db = host.open(String::new()).await.unwrap();
                // Literals (not `?N`) so the statement parses under every dialect the P0 AST rewrite
                // runs (Postgres rejects `?` placeholders).
                host.execute(
                    db,
                    "INSERT INTO oauth_state (state) VALUES ('csrf')".to_string(),
                    vec![],
                )
                .await
            };
            if m("m7_raw_exemption_reintroduced") {
                // Buggy expectation: the reintroduced exemption would let the global write SUCCEED and
                // run unstamped. The fixed code refuses, so this fails the gate.
                let ran_unstamped = res.is_ok()
                    && log.lock().unwrap().iter().any(|l| {
                        l.contains("INSERT INTO oauth_state (state) VALUES ('csrf')")
                            && !l.contains("tenant_id")
                    });
                assert!(
                    ran_unstamped,
                    "raw (M7 mutation): a reintroduced exemption would run the global write UNSTAMPED \
                     — the fixed code refuses it, so this expectation must fail the gate on {dialect:?}"
                );
            } else {
                let sql_types::Error::Other(msg) =
                    res.expect_err("raw (M7): a write-global raw write MUST be refused, not run")
                else {
                    panic!("raw (M7): expected an Other refusal on {dialect:?}");
                };
                assert!(
                    msg.contains("oauth_state") && msg.contains("global"),
                    "raw (M7): the refusal is the global-write rule (no raw exemption) on {dialect:?}: {msg}"
                );
                assert!(
                    log.lock().unwrap().is_empty(),
                    "raw (M7): the refused global write must not reach the backend on {dialect:?}"
                );
            }

            // A MARKED write-global raw write is STILL refused (the marker no longer opens a scoped
            // raw global-write path — global writes are ORM-only). (Skipped under the buggy mutation,
            // whose model does not reach here.)
            if !m("m7_raw_exemption_reintroduced") {
                let log2 = Arc::new(Mutex::new(Vec::new()));
                let mut session2 =
                    scoped_schema_session(log2.clone(), &["oauth_state", "countries"], dialect);
                let mut table2 = ResourceTable::new();
                let res2 = {
                    let mut host = SqlHost::new(&mut table2, &mut session2);
                    let db = host.open(String::new()).await.unwrap();
                    host.execute(
                        db,
                        "UPDATE oauth_state SET x = 1 WHERE {scope}".to_string(),
                        vec![],
                    )
                    .await
                };
                let sql_types::Error::Other(msg) = res2
                    .expect_err("raw (M7): a marked write-global raw write MUST STILL be refused")
                else {
                    panic!(
                        "raw (M7): expected an Other refusal for the marked global write on {dialect:?}"
                    );
                };
                assert!(
                    msg.contains("oauth_state") && msg.contains("global"),
                    "raw (M7): a marked global raw write is STILL refused on {dialect:?}: {msg}"
                );
                assert!(
                    log2.lock().unwrap().is_empty(),
                    "raw (M7): the refused (marked) global write must not reach the backend on {dialect:?}"
                );
            }
        }

        println!(
            "SCOPED UNSCOPED-WRITE CROSS-SURFACE OK: the ORM is the sole global-write path (a \
             write-global table writes UNSTAMPED via the ORM, a listed plain-unscoped table too, an \
             unlisted one is refused, a listed-but-tenant table is still stamped (G1), reads are not \
             widened (G2), a target write to a global is refused (HIGH)); the RAW-SQL path has NO \
             write-global exemption — a global raw write (marked or not) is REFUSED, NEVER run \
             (mutation={mutation:?})."
        );
    }

    // ---- R4/D8: a raw-SQL target read is AST-rewritten (not marker-substituted) ---------------

    /// A two-table schema (`products`, `reviews`) with per-table public subsets, for building a
    /// target-read `HostTenancy`.
    fn target_session(log: Log, b: &str) -> SqlSession {
        use boatramp_core::tenancy::{
            PublicCmp, PublicLiteral, PublicPredicate, PublicSubset, PublicTerm, TableScope,
            TenancySchema,
        };
        use std::collections::BTreeMap;
        let public = |col: &str| PublicSubset {
            predicate: PublicPredicate {
                terms: vec![PublicTerm::Cmp {
                    column: col.into(),
                    op: PublicCmp::Eq,
                    value: PublicLiteral::Bool(true),
                }],
            },
            world_public: true,
            listable: true,
        };
        let mut schema = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: BTreeMap::from([
                ("products".into(), TableScope::Tenant),
                ("reviews".into(), TableScope::Tenant),
            ]),
            ..Default::default()
        };
        schema
            .public_subsets
            .insert("products".into(), public("published"));
        schema
            .public_subsets
            .insert("reviews".into(), public("visible"));
        session(&[("", "db", log)]).with_tenancy(Some(crate::tenant::HostTenancy::target(
            SqlValue::Text(b.into()),
            boatramp_core::tenancy::AccessMode::Own,
            &schema,
            "products",
            &[],
            true,
        )))
    }

    /// A target read that JOINs two tenant tables is confined on BOTH tables — the airtight fix the
    /// single-table `{scope}` marker could not deliver. The guest writes plain SQL (no marker).
    #[tokio::test]
    async fn target_raw_sql_read_confines_every_joined_table_to_b_public() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = target_session(log.clone(), "tenant_B");
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            let db = host.open(String::new()).await.unwrap();
            host.query(
                db,
                "SELECT p.id FROM products p JOIN reviews r ON r.product_id = p.id".into(),
                vec![],
            )
            .await
            .unwrap();
        }
        let log = log.lock().unwrap();
        let ran = log
            .iter()
            .find(|l| l.contains("query"))
            .expect("a query ran");
        assert!(
            ran.contains("p.tenant_id = 'tenant_B' AND p.published = true"),
            "{ran}"
        );
        assert!(
            ran.contains("r.tenant_id = 'tenant_B' AND r.visible = true"),
            "{ran}"
        );
    }

    /// A target read cannot `OR`-escape the confinement: the guest's `WHERE` is parenthesised and
    /// the tenant/public gate `AND`-ed on (closes M2). Also proves the guest need not (and here does)
    /// place a stray `{scope}` — it is neutralised before the rewrite.
    #[tokio::test]
    async fn target_raw_sql_read_cannot_or_escape_the_gate() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = target_session(log.clone(), "tenant_B");
        let mut table = ResourceTable::new();
        {
            let mut host = SqlHost::new(&mut table, &mut session);
            let db = host.open(String::new()).await.unwrap();
            host.query(
                db,
                "SELECT id FROM products WHERE published = false OR 1 = 1".into(),
                vec![],
            )
            .await
            .unwrap();
        }
        let log = log.lock().unwrap();
        let ran = log
            .iter()
            .find(|l| l.contains("query"))
            .expect("a query ran");
        assert!(
            ran.contains("(published = false OR 1 = 1) AND products.tenant_id = 'tenant_B'"),
            "{ran}"
        );
    }

    /// A target read that touches a table with no declared public subset is refused (deny-by-default)
    /// and never reaches the backend.
    #[tokio::test]
    async fn target_raw_sql_read_refuses_an_undeclared_table() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = target_session(log.clone(), "tenant_B");
        let mut table = ResourceTable::new();
        let mut host = SqlHost::new(&mut table, &mut session);
        let db = host.open(String::new()).await.unwrap();
        let err = host
            .query(db, "SELECT * FROM secrets".into(), vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, sql_types::Error::Other(m) if m.contains("public subset")));
        assert!(
            log.lock().unwrap().is_empty(),
            "nothing reached the backend"
        );
    }

    /// A write under a target principal is refused (the rewriter enforces read-only) and never
    /// reaches the backend — belt-and-suspenders with the `None` write-axis grant.
    #[tokio::test]
    async fn target_raw_sql_write_is_refused() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = target_session(log.clone(), "tenant_B");
        let mut table = ResourceTable::new();
        let mut host = SqlHost::new(&mut table, &mut session);
        let db = host.open(String::new()).await.unwrap();
        let err = host
            .execute(db, "DELETE FROM products WHERE id = 1".into(), vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, sql_types::Error::Other(_)));
        assert!(
            log.lock().unwrap().is_empty(),
            "the write never reached the backend"
        );
    }

    // ---- finalize never swallows the commit/rollback outcome (data-integrity hardening) ----------

    /// A backend whose transaction FAILS to commit and/or roll back (configurable), recording that it
    /// was asked — so `finalize` returning the error, rather than discarding it, is observable.
    struct FlakyBackend {
        fail_commit: bool,
        fail_rollback: bool,
        asked: Log,
    }
    struct FlakyTxn {
        fail_commit: bool,
        fail_rollback: bool,
        asked: Log,
    }

    #[async_trait]
    impl SqlBackend for FlakyBackend {
        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            Ok(Box::new(FlakyTxn {
                fail_commit: self.fail_commit,
                fail_rollback: self.fail_rollback,
                asked: self.asked.clone(),
            }))
        }
    }

    #[async_trait]
    impl SqlTransaction for FlakyTxn {
        async fn query(&mut self, _sql: &str, _p: &[SqlValue]) -> Result<SqlRows, SqlError> {
            Ok(SqlRows {
                columns: vec![],
                rows: vec![],
            })
        }
        async fn execute(&mut self, _sql: &str, _p: &[SqlValue]) -> Result<u64, SqlError> {
            Ok(1)
        }
        async fn commit(self: Box<Self>) -> Result<(), SqlError> {
            self.asked.lock().unwrap().push("commit".into());
            if self.fail_commit {
                Err(SqlError::Other("commit exploded".into()))
            } else {
                Ok(())
            }
        }
        async fn rollback(self: Box<Self>) -> Result<(), SqlError> {
            self.asked.lock().unwrap().push("rollback".into());
            if self.fail_rollback {
                Err(SqlError::Other("rollback exploded".into()))
            } else {
                Ok(())
            }
        }
    }

    /// Open one read-write transaction on a `FlakyBackend`, so a subsequent `finalize` has work.
    async fn flaky_session_with_open_txn(
        fail_commit: bool,
        fail_rollback: bool,
    ) -> (SqlSession, Log) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let backend: Arc<dyn SqlBackend> = Arc::new(FlakyBackend {
            fail_commit,
            fail_rollback,
            asked: asked.clone(),
        });
        let mut session = SqlSession::for_backends(HashMap::from([(String::new(), backend)]));
        session
            .begin_for_test("")
            .await
            .expect("the transaction opens");
        (session, asked)
    }

    #[tokio::test]
    async fn finalize_returns_a_failed_commit_instead_of_swallowing_it() {
        // Reproduce-first: a COMMIT that errors must NOT be discarded (the latent silent data loss).
        let (mut session, asked) = flaky_session_with_open_txn(true, false).await;
        let outcome = session.finalize(true).await;
        assert!(
            matches!(outcome, Err(SqlError::Other(ref m)) if m == "commit exploded"),
            "a failed commit is surfaced, not swallowed: {outcome:?}"
        );
        assert_eq!(
            asked.lock().unwrap().as_slice(),
            ["commit"],
            "commit attempted"
        );
    }

    #[tokio::test]
    async fn finalize_returns_a_failed_rollback_instead_of_swallowing_it() {
        let (mut session, asked) = flaky_session_with_open_txn(false, true).await;
        let outcome = session.finalize(false).await;
        assert!(
            matches!(outcome, Err(SqlError::Other(ref m)) if m == "rollback exploded"),
            "a failed rollback is surfaced, not swallowed: {outcome:?}"
        );
        assert_eq!(
            asked.lock().unwrap().as_slice(),
            ["rollback"],
            "rollback attempted"
        );
    }

    #[tokio::test]
    async fn finalize_is_ok_on_a_clean_commit() {
        let (mut session, _asked) = flaky_session_with_open_txn(false, false).await;
        assert!(
            session.finalize(true).await.is_ok(),
            "a clean commit returns Ok"
        );
    }

    #[tokio::test]
    async fn finalize_is_ok_with_no_open_transactions() {
        // The common no-SQL invocation: finalize is a trivial Ok (never a spurious error).
        let mut session = SqlSession::for_backends(HashMap::new());
        assert!(session.finalize(true).await.is_ok());
        assert!(session.finalize(false).await.is_ok());
    }
}
