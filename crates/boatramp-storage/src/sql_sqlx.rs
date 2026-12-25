//! [`SqlBackend`] over an **external, operator-configured** Postgres or MySQL,
//! for the handler `sql` binding — the *bring-your-own-database* path.
//!
//! Unlike the libsql backend ([`sql_libsql`](crate::sql_libsql)), which gives
//! every site a **managed per-site database boundary**, an external database is
//! a resource the operator points boatramp at with a connection URL (a secret,
//! via an env var). A function/handler opens it by name through the unchanged
//! guest interface (`sql.open("analytics")`); which name maps to an external
//! database — versus a per-site libsql file/namespace — is server config
//! ([`CompositeSqlBackends`](crate::sql_sqlx::CompositeSqlBackends) selects).
//!
//! **Isolation is the operator's, not boatramp's.** An external database is a
//! single, *shared* endpoint: every site/function granted the `sql` binding and
//! the configured name reaches the same database with whatever privileges the
//! connection URL carries (it can run arbitrary SQL there). That is the same
//! deal every serverless platform offers for an external Postgres — the operator
//! chose the credentials — so this backend deliberately does **not** try to
//! recreate the per-tenant role/`REVOKE` machinery libsql avoids. Reach for it
//! for a single-tenant self-hosted deployment or a genuinely shared database;
//! keep multi-tenant *site data* on the managed libsql default.
//!
//! ## Transaction shape
//! Mirrors [`LibsqlSql`](crate::sql_libsql::LibsqlSql): a transaction **owns** a
//! pooled connection and drives raw `BEGIN [READ ONLY]` / `COMMIT` / `ROLLBACK`,
//! so read-only enforcement is the database's (a `read_only` backend, or the
//! `open-read-only` path, opens the transaction `READ ONLY` and the engine
//! rejects writes). One transaction per invocation; the engine commits on a
//! successful response and rolls back on trap/error.
//!
//! ## Value marshalling
//! The guest value vocabulary is small and engine-agnostic (null/bool/int/
//! float/text/blob). Rich column types are decoded into it by their type name:
//! integers → `integer`, float/double → `float`, `bytea`/`blob` → `blob`, and
//! `numeric`/`uuid`/timestamp/date/time/`json` are **stringified** into `text`
//! (ISO-8601 / canonical form). A column type outside that set is a clear error
//! naming the type and suggesting a `::text` cast — never a silent wrong value.
//!
//! ## Placeholders
//! The `sql` binding's contract is **numbered `?N` placeholders** (`?1`, `?2`, …)
//! on every engine — the SQLite/libsql form the WIT interface documents. This
//! backend rewrites them to the engine's native syntax before execution (Postgres
//! `$N`; MySQL positional `?`), via [`sql_placeholders`](crate::sql_placeholders),
//! which also **validates** the statement fail-closed (rejecting native `$N`, bare
//! `?`, `:name`/`@name`, out-of-range indices, and parameter miscounts) — writing
//! native `$N`/`?` in guest SQL is refused, not silently accepted.
//!
//! ## `NULL` parameter typing
//! A positional `NULL` bind carries no SQL type in the vocabulary. On Postgres it
//! is sent with an **unspecified type (OID 0)**, so the server infers the column
//! type at `Parse` — a `NULL` into any column works with no cast (see
//! `PgUntypedNull`). MySQL coerces a text null fine. Actual (non-null) values bind
//! with their natural type.
//!
//! ## `JSON` binding
//! A `SqlValue::Json` (JSON text) is the portable "JSON document" value; it binds to
//! each engine's canonical document type with no `::` cast in the query: on Postgres
//! as **`jsonb`** (OID 3802 — validated/canonical/operator- and index-capable — see
//! `PgJsonb`), so it type-unifies with a `jsonb` column everywhere (`COALESCE`,
//! comparison, `||`), not only on INSERT, and still assigns into a `json` column via
//! the jsonb→json assignment cast; on MySQL as its binary `JSON` type; on
//! SQLite/libsql as text (json1 operates on text). Postgres's raw-text `json` type
//! (byte/key-order fidelity, no operators) is out of the portable model — reach it
//! with raw SQL + an explicit `::json` cast if you truly need it.

use std::sync::Arc;
use std::time::Duration;

use boatramp_core::sql::SqlError;

/// Which external SQL engine a named database uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalSqlKind {
    /// PostgreSQL (also matches `postgresql` / `pg`). Needs the `sql-postgres`
    /// cargo feature.
    Postgres,
    /// MySQL / MariaDB. Needs the `sql-mysql` cargo feature.
    Mysql,
}

impl ExternalSqlKind {
    /// Parse a config `kind` string (case-insensitive). Returns `None` for an
    /// unrecognised engine so the caller can raise a config error naming it.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Some(Self::Postgres),
            "mysql" | "mariadb" => Some(Self::Mysql),
            _ => None,
        }
    }

    /// The cargo feature that must be compiled in to use this engine.
    pub fn feature(self) -> &'static str {
        match self {
            Self::Postgres => "sql-postgres",
            Self::Mysql => "sql-mysql",
        }
    }
}

/// How many pooled connections an external database opens by default.
const DEFAULT_MAX_CONNECTIONS: u32 = 8;
/// The warm **floor** of pooled connections kept established while the pool is idle, by
/// default. `0` (the historical behavior) leaves sqlx's standard reaper to drain an idle
/// pool all the way to empty, so the next burst re-establishes *every* connection it needs
/// from cold — serially paying a TCP+TLS+auth handshake per connection. That cold
/// re-establishment is the proven public-`/media` storefront saturation shape: a drained
/// managed-pg pool re-opening under a ~48-wide concurrent burst (SQL `serve_us` ~81 ms → ~2.5 s).
/// A non-zero floor keeps that many connections warm (maintained by sqlx's pool-maintenance
/// task against the inherited idle/lifetime reaper), so a *steady-state* burst acquires warm
/// connections instead of paying serial cold re-establishment. Opt-in per pool (the warm
/// connections cost idle DB sessions); the floor is clamped to `max_connections` at build.
const DEFAULT_MIN_CONNECTIONS: u32 = 0;
/// How long to wait for a free/established connection before erroring.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Connection options for one external database. The `url` (and optional
/// read-replica `read_url`) hold credentials and come from the environment, not
/// the config file — see the server wiring.
#[derive(Debug, Clone)]
pub struct ExternalSqlOptions {
    /// The connection URL (e.g. `postgres://user:pw@host/db`). A secret.
    pub url: String,
    /// Optional separate **read** endpoint (a replica). When set,
    /// `open-read-only` routes there; writes always use `url`.
    pub read_url: Option<String>,
    /// Maximum pooled connections.
    pub max_connections: u32,
    /// Warm floor of pooled connections kept established while idle (clamped to
    /// `max_connections` at build). `0` = no floor: the pool drains fully when idle and
    /// re-establishes connections serially on the next burst. See [`DEFAULT_MIN_CONNECTIONS`].
    pub min_connections: u32,
    /// Open every transaction `READ ONLY` (the engine rejects writes). Use for a
    /// database the functions should only read.
    pub read_only: bool,
    /// Timeout acquiring/establishing a connection.
    pub connect_timeout: Duration,
}

impl ExternalSqlOptions {
    /// Options for `url` with the defaults (8 connections, 10s timeout,
    /// read-write, no replica).
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            read_url: None,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            min_connections: DEFAULT_MIN_CONNECTIONS,
            read_only: false,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Route `open-read-only` transactions to `url` (a read replica).
    pub fn with_read_url(mut self, url: Option<String>) -> Self {
        self.read_url = url;
        self
    }

    /// Cap the connection pool (falls back to the default when `None`).
    pub fn with_max_connections(mut self, max: Option<u32>) -> Self {
        if let Some(max) = max.filter(|m| *m > 0) {
            self.max_connections = max;
        }
        self
    }

    /// Keep a warm **floor** of `min` pooled connections established while idle (clamped to
    /// `max_connections` at build). Unlike `with_max_connections`, `Some(0)` is honored — it
    /// means *no* floor (the default): the pool drains fully between bursts and re-establishes
    /// connections serially on the next one. `None` leaves the current value unchanged. Set a
    /// small non-zero floor for a hot **shared** pool (the public storefront / control-plane KV)
    /// so a burst acquires warm connections instead of paying serial cold re-establishment —
    /// the proven public-`/media` saturation shape. Do NOT default a non-zero floor on a
    /// per-tenant-fan-out pool, where it multiplies idle DB sessions across tenants.
    pub fn with_min_connections(mut self, min: Option<u32>) -> Self {
        if let Some(min) = min {
            self.min_connections = min;
        }
        self
    }

    /// Open every transaction `READ ONLY`.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Override the connect/acquire timeout (falls back to the default when
    /// `None`).
    pub fn with_connect_timeout(mut self, timeout: Option<Duration>) -> Self {
        if let Some(timeout) = timeout {
            self.connect_timeout = timeout;
        }
        self
    }
}

/// Connect an external [`SqlBackend`](boatramp_core::sql::SqlBackend) of `kind`.
///
/// The pool connects **lazily** (no I/O here), so a momentarily-unreachable
/// database doesn't block server start — the first `open` that uses it surfaces
/// the connection error as a SQL error. Returns an error if boatramp was built
/// without the cargo feature for `kind`.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub fn connect(
    kind: ExternalSqlKind,
    opts: &ExternalSqlOptions,
) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError> {
    match kind {
        #[cfg(feature = "sql-postgres")]
        ExternalSqlKind::Postgres => Ok(Arc::new(postgres_backend::PgSqlBackend::connect(opts)?)),
        #[cfg(not(feature = "sql-postgres"))]
        ExternalSqlKind::Postgres => Err(SqlError::Other(
            "external database kind `postgres` needs the `sql-postgres` cargo feature".into(),
        )),
        #[cfg(feature = "sql-mysql")]
        ExternalSqlKind::Mysql => Ok(Arc::new(mysql_backend::MySqlSqlBackend::connect(opts)?)),
        #[cfg(not(feature = "sql-mysql"))]
        ExternalSqlKind::Mysql => Err(SqlError::Other(
            "external database kind `mysql` needs the `sql-mysql` cargo feature".into(),
        )),
    }
}

/// Resolves a named binding to the caller's **own tenant's** SQL backend — the
/// per-tenant seam for the managed-database data plane.
///
/// Registered on a [`CompositeSqlBackends`] entry for a compute-backed managed
/// binding (every such binding is per-tenant; only a bring-your-own `url_env`
/// binding stays shared). Given the request's `(project, site)`, the implementation
/// (in `boatramp-node`) derives the tenant, resolves the per-tenant database +
/// credential, and returns a [`SqlBackend`](boatramp_core::sql::SqlBackend) that
/// connects **as that tenant's role to that tenant's database** — the isolation
/// perimeter. The composite caches the returned backend per `(binding, tenant)`.
///
/// Security: an implementation MUST derive names/credentials from `(project, site)`
/// alone (never from guest-controlled request state beyond those already-validated
/// identity parts), so tenant A's request can only ever resolve to tenant A's
/// credential.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[async_trait::async_trait]
pub trait PerTenantSqlResolver: Send + Sync {
    /// The [`SqlBackend`](boatramp_core::sql::SqlBackend) for the tenant identified by
    /// `(project, site)` (per the binding's `tenant`/`tenant_scope`). Returns a fresh
    /// or cached backend that connects as the tenant's role to the tenant's database.
    async fn resolve(
        &self,
        project: &str,
        site: &str,
    ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError>;
}

/// Resolves a **project-declared** (apply-managed) database that the node operator did
/// NOT register statically — the `databases:` entries an `apply` / `db declare` persists
/// to the per-project declarative store (`project/{project}/database/{name}`).
///
/// This is the serve-time bridge for cap-req #28 defect B: a managed DB declared through
/// the manifest front door is provisioned + listed, but until now was NEVER wired as a
/// runtime `sql` binding — a handler's `sql.open("")` fell through to the built-in libsql
/// default instead of reaching the declared Postgres. The composite consults this resolver
/// for a name it has no STATIC binding for, BEFORE falling through to the libsql default,
/// so a declared `default` (or any declared name) resolves to its managed server per the
/// request's `(project, site)` — exactly the per-tenant isolation a static managed binding
/// gets, just sourced from the declarative store.
///
/// `name` arrives default-ALIASED (an empty `sql.open("")` is passed as the reserved
/// [`DEFAULT_DB_NAME`](boatramp_core::project::DEFAULT_DB_NAME), `"default"`), so the
/// implementation looks the declared record up by its stored key directly. `Ok(None)`
/// means "this project declared no managed DB by that name" — the caller then uses the
/// libsql default, isolation intact. The daemon-static merge point still WINS: the
/// composite only reaches this resolver for a name absent from its static maps, and the
/// implementation additionally refuses a name the operator declared statically (so a
/// manifest can never shadow a BYO operator binding through this seam).
///
/// Security: like [`PerTenantSqlResolver`], the implementation MUST derive the
/// endpoint/credential from `(project, site)` + the stored declaration alone, so one
/// tenant's request can only ever resolve to its own managed database.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[async_trait::async_trait]
pub trait DeclaredDbResolver: Send + Sync {
    /// The backend for the declared managed database `name` (already default-aliased) for
    /// the request's `(project, site)`, or `None` if the project declared none by that
    /// name (fall through to the libsql default).
    async fn resolve(
        &self,
        project: &str,
        site: &str,
        name: &str,
    ) -> Result<Option<Arc<dyn boatramp_core::sql::SqlBackend>>, SqlError>;
}

/// A [`SqlBackends`](boatramp_core::sql::SqlBackends) that overlays
/// operator-configured **external** databases on a managed `default` (libsql).
///
/// A guest `open(name)` for a configured name gets that binding's backend; any
/// other name falls through to `default` — the per-site libsql file or namespace,
/// isolation intact. A binding is one of two shapes:
///
/// - **Shared external** ([`with_external`](Self::with_external)) — a bring-your-own
///   `url_env` database: a single *shared* endpoint reached by every project/site
///   that opens the name (isolation is the operator's; see the module docs).
/// - **Per-tenant** ([`with_per_tenant`](Self::with_per_tenant)) — a compute-backed
///   *managed* database: the name resolves, per request `(project, site)`, to the
///   caller's own tenant database via a [`PerTenantSqlResolver`]. The resolved
///   backend is cached per `(name, tenant-cache-key)` so a hot path doesn't
///   re-derive + reconnect each call.
///
/// A preview deployment is refused an external/per-tenant database unless it was
/// registered with `allow_preview`, mirroring the managed backend's safe-by-default
/// preview policy so a preview can't reach live data by accident.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub struct CompositeSqlBackends {
    default: Arc<dyn boatramp_core::sql::SqlBackends>,
    external: std::collections::HashMap<String, ExternalEntry>,
    per_tenant: std::collections::HashMap<String, PerTenantEntry>,
    /// The project-declared (apply-managed) database fallback (cap-req #28 B): consulted
    /// for a name with no STATIC binding, before the libsql default, so a declared managed
    /// DB resolves as the runtime `sql` binding. `None` ⇒ no declarative source wired (the
    /// historical behavior: a non-static name falls straight through to libsql).
    declared: Option<Arc<dyn DeclaredDbResolver>>,
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
struct ExternalEntry {
    backend: Arc<dyn boatramp_core::sql::SqlBackend>,
    allow_preview: bool,
}

/// A per-tenant binding: its resolver plus a cache of already-resolved per-tenant
/// backends keyed by the resolver's tenant-cache key (`"<project>"` or
/// `"<project>/<site>"`). The cache guard is a plain `std::sync::Mutex` held only to
/// read/insert the `Arc` (never across the resolver's `.await`).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
struct PerTenantEntry {
    resolver: Arc<dyn PerTenantSqlResolver>,
    allow_preview: bool,
    /// The tenant grain (`tenant_scope == Site`) — selects the cache key shape.
    site_scoped: bool,
    /// The resolved per-tenant backends, keyed by the tenant-cache key. Each is stamped
    /// with the [`SqlBindingEpochs`](boatramp_core::sql::SqlBindingEpochs) generation it
    /// was resolved at; a lookup whose stamp is behind the binding's current epoch is
    /// treated as a MISS and rebuilt — so a managed-DB re-provision (which bumps the
    /// epoch on the preceding drop) is picked up live, with its fresh credential, on the
    /// next request (papercut-b), with no serve restart.
    cache: EpochStampedTenantCache,
}

/// The per-tenant resolved-backend cache: each resolved backend keyed by the tenant-cache
/// key and stamped with the [`SqlBindingEpochs`](boatramp_core::sql::SqlBindingEpochs)
/// generation it was resolved at (see [`PerTenantEntry::cache`]).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
type EpochStampedTenantCache = std::sync::Mutex<
    std::collections::HashMap<String, (u64, Arc<dyn boatramp_core::sql::SqlBackend>)>,
>;

/// The `(project, site)`-derived key under which a per-tenant binding caches its
/// resolved backend. Mirrors the tenant grain: a project tenant caches by project;
/// a finer site tenant caches by `"<project>/<site>"`. Kept in this crate (not the
/// node) so the composite can key its cache without a node dependency; the node's
/// resolver derives the *same* tenant identity from the same inputs. `site_scoped`
/// selects the grain (the binding's `tenant_scope == Site`).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn tenant_cache_key(project: &str, site: &str, site_scoped: bool) -> String {
    if site_scoped {
        format!("{project}/{site}")
    } else {
        project.to_string()
    }
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
impl CompositeSqlBackends {
    /// Wrap the managed `default` backend; register external databases with
    /// [`with_external`](Self::with_external) and per-tenant managed ones with
    /// [`with_per_tenant`](Self::with_per_tenant).
    pub fn new(default: Arc<dyn boatramp_core::sql::SqlBackends>) -> Self {
        Self {
            default,
            external: std::collections::HashMap::new(),
            per_tenant: std::collections::HashMap::new(),
            declared: None,
        }
    }

    /// Attach the project-declared (apply-managed) database fallback (cap-req #28 B). A
    /// name with no static binding is resolved through `resolver` before the libsql
    /// default, so a managed DB declared via `apply` / `db declare` is reachable as a
    /// runtime `sql` binding (e.g. a declared `default` becomes `sql.open("")`). The
    /// daemon-static maps still win (they are matched first); see [`DeclaredDbResolver`].
    #[must_use]
    pub fn with_declared_fallback(mut self, resolver: Arc<dyn DeclaredDbResolver>) -> Self {
        self.declared = Some(resolver);
        self
    }

    /// Register a named **shared external** backend (built via [`connect`]) — a
    /// bring-your-own `url_env` database, a single shared endpoint. `allow_preview`
    /// permits preview deployments to reach it; naming it the reserved
    /// [`DEFAULT_DB_NAME`](boatramp_core::project::DEFAULT_DB_NAME) (`"default"`) — or,
    /// for back-compat, the empty string `""` — replaces the site's default managed
    /// database with the shared external one, reachable by a guest's `sql.open("")`
    /// via the `"" ⇄ "default"` alias (see the `SqlBackends` impl's `lookup`).
    pub fn with_external(
        mut self,
        name: impl Into<String>,
        backend: Arc<dyn boatramp_core::sql::SqlBackend>,
        allow_preview: bool,
    ) -> Self {
        self.external.insert(
            name.into(),
            ExternalEntry {
                backend,
                allow_preview,
            },
        );
        self
    }

    /// Register a named **per-tenant** managed binding: a `resolver` that maps the
    /// request's `(project, site)` to the caller's own tenant database, plus the
    /// tenant grain (`site_scoped` = the binding's `tenant_scope == Site`), used to
    /// key the resolved-backend cache. `allow_preview` permits preview deployments.
    pub fn with_per_tenant(
        mut self,
        name: impl Into<String>,
        resolver: Arc<dyn PerTenantSqlResolver>,
        site_scoped: bool,
        allow_preview: bool,
    ) -> Self {
        self.per_tenant.insert(
            name.into(),
            PerTenantEntry {
                resolver,
                allow_preview,
                site_scoped,
                cache: std::sync::Mutex::new(std::collections::HashMap::new()),
            },
        );
        self
    }

    /// Whether any external, per-tenant, or declared-DB overlay is registered (else the
    /// composite is a pure pass-through and the caller may use the `default` directly).
    pub fn has_external(&self) -> bool {
        !self.external.is_empty() || !self.per_tenant.is_empty() || self.declared.is_some()
    }

    /// Resolve a per-tenant binding `name` for `(project, site)`, caching the result by
    /// the binding's tenant grain so a hot path re-uses the connection. The lock is held
    /// only for the map read/insert, never across the resolver's `.await`.
    ///
    /// Each cache entry is stamped with the binding's
    /// [`SqlBindingEpochs`](boatramp_core::sql::SqlBindingEpochs) generation: a hit whose
    /// stamp is behind the current epoch is discarded and REBUILT, so a managed-DB
    /// re-provision with a fresh credential (the preceding drop bumped the epoch) is
    /// picked up live on the next request — no serve restart (papercut-b). The rebuild
    /// swaps the whole backend `Arc` atomically under the cache lock, so a caller ever
    /// sees only the old or the fully-rebuilt backend, never a half-updated one. `name`
    /// is normalized to the binding's canonical key (`""` → the reserved default name)
    /// so the epoch matches the one the operator drop bumps.
    async fn resolve_per_tenant(
        &self,
        entry: &PerTenantEntry,
        name: &str,
        project: &str,
        site: &str,
    ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError> {
        let key = tenant_cache_key(project, site, entry.site_scoped);
        let epoch = boatramp_core::sql::sql_binding_epochs().epoch(project, declared_name(name));
        // A hit is only valid while its credential generation is current; a stale stamp
        // (a re-provision bumped the epoch) falls through to a rebuild.
        if let Some((stamp, backend)) = entry
            .cache
            .lock()
            .expect("per-tenant sql cache poisoned")
            .get(&key)
            && *stamp == epoch
        {
            return Ok(Arc::clone(backend));
        }
        let backend = entry.resolver.resolve(project, site).await?;
        entry
            .cache
            .lock()
            .expect("per-tenant sql cache poisoned")
            .insert(key, (epoch, backend.clone()));
        Ok(backend)
    }
}

/// Resolve the lookup key for an external / per-tenant binding, aliasing the guest's
/// empty default-DB name (`sql.open("")`) to the reserved real name `"default"` — and
/// vice-versa — so a default binding registered under either spelling is found either
/// way. This preserves the guest-facing empty-name contract now that the config keys
/// the default binding by its reserved real name
/// ([`DEFAULT_DB_NAME`](boatramp_core::project::DEFAULT_DB_NAME), v0.5.0): a guest
/// still opens `""`, an operator addresses `--db default`, and both reach the SAME
/// registered backend. The managed libsql fall-through is deliberately NOT aliased —
/// it keys its per-site file/namespace off the *original* empty name (`{site}.db`), so
/// renaming there would move physical data (handled by the libsql move tool, a
/// separate deliverable).
/// The name a guest-opened `name` is looked up under in the declarative store: the
/// empty default-DB name (`sql.open("")`) maps to the reserved real name
/// [`DEFAULT_DB_NAME`](boatramp_core::project::DEFAULT_DB_NAME) (`"default"`), under which
/// a declared default database is stored (`project/{project}/database/default`); any other
/// name is used verbatim. The inverse alias (`"default"` → `""`) the static-map [`lookup`]
/// does is unnecessary here because the declarative store always keys by the real name.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn declared_name(name: &str) -> &str {
    if name.is_empty() {
        boatramp_core::project::DEFAULT_DB_NAME
    } else {
        name
    }
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn lookup<'a, V>(map: &'a std::collections::HashMap<String, V>, name: &str) -> Option<&'a V> {
    if let Some(v) = map.get(name) {
        return Some(v);
    }
    let alias = if name.is_empty() {
        boatramp_core::project::DEFAULT_DB_NAME
    } else if name == boatramp_core::project::DEFAULT_DB_NAME {
        ""
    } else {
        return None;
    };
    map.get(alias)
}

#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
#[async_trait::async_trait]
impl boatramp_core::sql::SqlBackends for CompositeSqlBackends {
    async fn database(
        &self,
        project: &str,
        site: &str,
        name: &str,
    ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError> {
        // A per-tenant managed binding resolves to the caller's OWN tenant database
        // (the isolation perimeter), keyed by (project, site) per its grain. The
        // default binding is matched under `""` ⇄ `"default"` (see `lookup`).
        if let Some(entry) = lookup(&self.per_tenant, name) {
            return self.resolve_per_tenant(entry, name, project, site).await;
        }
        // A bring-your-own external database is a single *shared* endpoint by design
        // (see the type docs): every project/site opening the name reaches it.
        if let Some(entry) = lookup(&self.external, name) {
            return Ok(entry.backend.clone());
        }
        // A project-DECLARED (apply-managed) database with no static binding (cap-req #28
        // B): resolve it as this `(project, site)`'s managed server BEFORE falling through
        // to libsql, so a declared `default` becomes the guest's `sql.open("")`. The name
        // is default-aliased for the declarative store lookup (`""` → the reserved
        // `default`). `Ok(None)` ⇒ the project declared no managed DB by that name →
        // libsql default, isolation intact.
        if let Some(declared) = &self.declared
            && let Some(backend) = declared.resolve(project, site, declared_name(name)).await?
        {
            return Ok(backend);
        }
        // Fall-through: the managed `default` (per-site libsql), which qualifies the
        // site by `project` itself. Pass the ORIGINAL `name` (no default-alias) so the
        // libsql path derivation is unchanged.
        self.default.database(project, site, name).await
    }

    async fn preview_database(
        &self,
        project: &str,
        site: &str,
        name: &str,
        preview: &str,
    ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError> {
        if let Some(entry) = lookup(&self.per_tenant, name) {
            if entry.allow_preview {
                // A preview shares its parent tenant's managed database (there is no
                // separate per-preview managed server); the parent's isolation still
                // holds. Gated by `allow_preview` exactly like the shared-external case.
                return self.resolve_per_tenant(entry, name, project, site).await;
            }
            return Err(SqlError::Other(format!(
                "managed database `{name}` is not available to preview deployments \
                 (set `allow_preview` on it to permit that)"
            )));
        }
        if let Some(entry) = lookup(&self.external, name) {
            if entry.allow_preview {
                return Ok(entry.backend.clone());
            }
            return Err(SqlError::Other(format!(
                "external database `{name}` is not available to preview deployments \
                 (set `allow_preview` on it to permit that)"
            )));
        }
        // The project-declared fallback is deliberately NOT consulted for previews: a
        // declared managed DB is never a preview target (it lowers with `allow_preview =
        // false`), so a preview deployment gets an isolated libsql preview database rather
        // than touching the live managed data (cap-req #28 B — the safe-by-default preview
        // posture, matching the per-tenant/external `allow_preview` refusal above).
        self.default
            .preview_database(project, site, name, preview)
            .await
    }

    async fn move_database(
        &self,
        project: &str,
        site: &str,
        from_name: &str,
        to_name: &str,
    ) -> Result<boatramp_core::sql::MoveDatabaseReport, SqlError> {
        // A per-tenant or external binding is a single fixed endpoint (a managed
        // server / a bring-your-own database): its data does not move by renaming a
        // binding, so a move against a configured named binding is refused — only the
        // managed libsql fall-through (`{site}.db` per site) has a relocatable file.
        // Match on the SOURCE name; the fall-through keys its file off the original
        // name, so it (and the `""`/`default` default) is what a move can relocate.
        if lookup(&self.per_tenant, from_name).is_some() {
            return Err(SqlError::Other(format!(
                "database `{from_name}` is a per-tenant managed binding (a fixed server \
                 endpoint), which cannot be relocated by `sql move`"
            )));
        }
        if lookup(&self.external, from_name).is_some() {
            return Err(SqlError::Other(format!(
                "database `{from_name}` is an external (bring-your-own) binding (a fixed \
                 endpoint), which cannot be relocated by `sql move`"
            )));
        }
        // Fall-through: the managed per-site libsql default. Pass the ORIGINAL names
        // (no default-alias) so the libsql move applies its own canonical fold.
        self.default
            .move_database(project, site, from_name, to_name)
            .await
    }
}

// ---------------------------------------------------------------------------
// Shared sqlx helpers (compiled when at least one engine feature is on).
// ---------------------------------------------------------------------------

/// Classify a sqlx error into the guest-facing [`SqlError`] variants using the
/// portable SQLSTATE class (both Postgres and MySQL report one): `23xxx` =
/// integrity-constraint violation, `42xxx` = syntax / access-rule violation,
/// everything else (connection, I/O, decode, ...) is `Other`.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
fn map_err(err: sqlx::Error) -> SqlError {
    if let sqlx::Error::Database(db) = &err {
        if let Some(code) = db.code() {
            if code.starts_with("23") {
                return SqlError::Constraint(db.message().to_string());
            }
            // SQLSTATE class 40 (transaction rollback): a deadlock victim or a serialization
            // conflict — the whole transaction can simply be retried.
            if code.starts_with("40") {
                return SqlError::Other(format!(
                    "{}: {} (SQLSTATE {code})",
                    boatramp_core::sql::SERIALIZATION_FAILURE,
                    db.message()
                ));
            }
            // `42P04` is Postgres `duplicate_database` ("database … already exists"). It lives in
            // SQLSTATE class 42, but it is an ALREADY-EXISTS condition, NOT a syntax/access-rule
            // error — labelling it `Syntax` produces the misleading "sql syntax error: database …
            // already exists" an idempotent provision/deprovision surfaces. Route it to `Other` so
            // the message reads plainly ("sql error: database … already exists"); only our own
            // trusted `CREATE DATABASE` can raise it (a guest has no privilege to create a
            // database), so this never changes a guest-facing error class. The `already exists`
            // substring is preserved, so the provision idempotency tolerance still matches.
            if code == "42P04" {
                return SqlError::Other(db.message().to_string());
            }
            if code.starts_with("42") {
                return SqlError::Syntax(db.message().to_string());
            }
        }
        return SqlError::Other(db.message().to_string());
    }
    SqlError::Other(err.to_string())
}

/// Bind the guest params onto a sqlx query in positional order. See the
/// module-level note on `NULL` parameter typing. `$null` is the value bound for a
/// `SqlValue::Null` — it differs per backend (Postgres wants an unspecified-type
/// null so the server infers the column type; MySQL coerces a text null fine).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
macro_rules! bind_params {
    ($query:expr, $params:expr, $null:expr, $json:expr $(,)?) => {{
        let mut q = $query;
        for value in $params {
            q = match value {
                ::boatramp_core::sql::SqlValue::Null => q.bind($null),
                ::boatramp_core::sql::SqlValue::Boolean(b) => q.bind(*b),
                ::boatramp_core::sql::SqlValue::Integer(i) => q.bind(*i),
                ::boatramp_core::sql::SqlValue::Real(r) => q.bind(*r),
                ::boatramp_core::sql::SqlValue::Text(s) => q.bind(s.as_str()),
                ::boatramp_core::sql::SqlValue::Blob(b) => q.bind(b.as_slice()),
                // JSON differs per engine (`$json` wraps the text with the right
                // column type); see the module note on JSON binding.
                ::boatramp_core::sql::SqlValue::Json(s) => q.bind($json(s.as_str())),
            };
        }
        q
    }};
}

// ---------------------------------------------------------------------------
// PostgreSQL
// ---------------------------------------------------------------------------

#[cfg(feature = "sql-postgres")]
mod postgres_backend {
    use super::{ExternalSqlOptions, map_err};
    use crate::sql_placeholders::PlaceholderDialect;
    use async_trait::async_trait;
    use boatramp_core::sql::{SqlBackend, SqlError, SqlRows, SqlTransaction, SqlValue};
    use sqlx::pool::PoolConnection;
    use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgRow};
    // `ConnectOptions` provides `log_statements` / `log_slow_statements` on the
    // per-connection options (silences credential-DDL logging; see `build_pool`).
    use sqlx::{Column, ConnectOptions, Executor, Postgres, Row, TypeInfo, ValueRef};

    /// A `NULL` bound with an **unspecified** Postgres type (OID 0), so the server
    /// infers the target column's type at `Parse`. Binding `None::<String>` instead
    /// forces `text` affinity, which a strict non-text column (`bigint`, `jsonb`, …)
    /// rejects with no cast — the latent-bug source this fixes. Non-null values are
    /// unaffected; they still bind with their natural type.
    struct PgUntypedNull;

    impl sqlx::Type<Postgres> for PgUntypedNull {
        fn type_info() -> sqlx::postgres::PgTypeInfo {
            sqlx::postgres::PgTypeInfo::with_oid(sqlx::postgres::types::Oid(0))
        }
    }

    impl<'q> sqlx::Encode<'q, Postgres> for PgUntypedNull {
        fn encode_by_ref(
            &self,
            _buf: &mut sqlx::postgres::PgArgumentBuffer,
        ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
            Ok(sqlx::encode::IsNull::Yes)
        }
    }

    /// A JSON document bound as Postgres **`jsonb`** (OID 3802). `jsonb` is the
    /// canonical JSON-document type — validated, canonicalized, operator- and
    /// index-capable — and it is the type boatramp's portable `SqlValue::Json` maps
    /// to on Postgres (the analog of MySQL's `JSON` and SQLite's json1 text). Binding
    /// as `jsonb` (not `json`, OID 114) means a `Json` value **type-unifies** with a
    /// `jsonb` column everywhere — `COALESCE`, `=`/comparison, and `||` concat — not
    /// only on INSERT (where `json` reached `jsonb` via the assignment cast). It still
    /// assigns into a `json`-typed column via the built-in jsonb→json assignment cast.
    /// One consequence: `jsonb` **validates on write**, so malformed JSON text is now
    /// rejected at the server (it was silently stored as raw `json` bytes before).
    ///
    /// The `jsonb` binary wire format is a 1-byte version header (`0x01`) followed by
    /// the JSON text — so the encoder prepends that byte (a bare OID swap would send
    /// the text as-is and Postgres would read `{` as an unsupported version number).
    struct PgJsonb<'a>(&'a str);

    impl sqlx::Type<Postgres> for PgJsonb<'_> {
        fn type_info() -> sqlx::postgres::PgTypeInfo {
            sqlx::postgres::PgTypeInfo::with_oid(sqlx::postgres::types::Oid(3802))
        }
    }

    impl<'q> sqlx::Encode<'q, Postgres> for PgJsonb<'q> {
        fn encode_by_ref(
            &self,
            buf: &mut sqlx::postgres::PgArgumentBuffer,
        ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
            // jsonb send format: version byte (always 1) + the JSON text.
            buf.push(1);
            buf.extend_from_slice(self.0.as_bytes());
            Ok(sqlx::encode::IsNull::No)
        }
    }

    /// An external PostgreSQL [`SqlBackend`] over a lazily-connecting pool.
    pub struct PgSqlBackend {
        pool: PgPool,
        /// Optional read-replica pool for `open-read-only`.
        read_pool: Option<PgPool>,
        read_only: bool,
    }

    impl PgSqlBackend {
        /// Build the (lazy) pools from `opts`. No connection is opened yet.
        pub fn connect(opts: &ExternalSqlOptions) -> Result<Self, SqlError> {
            let pool = build_pool(&opts.url, opts)?;
            let read_pool = match &opts.read_url {
                Some(url) => Some(build_pool(url, opts)?),
                None => None,
            };
            Ok(Self {
                pool,
                read_pool,
                read_only: opts.read_only,
            })
        }
    }

    fn build_pool(url: &str, opts: &ExternalSqlOptions) -> Result<PgPool, SqlError> {
        // sqlx logs every statement (on the `sqlx::query` target, INFO by default).
        // This same connection runs per-tenant provisioning DDL — `CREATE ROLE …
        // PASSWORD '…'` / `ALTER ROLE …` — so statement logging would leak the managed
        // credential into the logs (the password is in the statement text, not a bound
        // parameter). Silence it entirely — statements AND the slow-statement warning —
        // on the connect options every pooled connection is opened with.
        let connect_opts: PgConnectOptions = url
            .parse::<PgConnectOptions>()
            .map_err(map_err)?
            .log_statements(log::LevelFilter::Off)
            .log_slow_statements(log::LevelFilter::Off, std::time::Duration::default());
        // Warm floor (clamped to the cap): a non-zero floor keeps that many connections
        // established while idle so a burst doesn't pay serial cold re-establishment. The
        // inherited idle/max-lifetime reaper still recycles above the floor. Startup stays
        // non-blocking — `connect_lazy_with` opens nothing here; the floor is filled by the
        // pool's maintenance task once the pool is in use.
        Ok(PgPoolOptions::new()
            .max_connections(opts.max_connections)
            .min_connections(opts.min_connections.min(opts.max_connections))
            .acquire_timeout(opts.connect_timeout)
            // Keep `test_before_acquire` ENABLED (sqlx's default, pinned explicit). The consumer-drain
            // timeout-abandon path (engine `dispatch_message`) relies on a connection left
            // protocol-desynced by an abandoned mid-flight ROLLBACK being pinged-and-discarded on the
            // next acquire, never handed back dirty / in-transaction. Do NOT disable for a perf tweak
            // without revisiting that path.
            .test_before_acquire(true)
            .connect_lazy_with(connect_opts))
    }

    /// Acquire a pooled connection and open a transaction (read-only when asked).
    async fn begin_on(pool: &PgPool, read_only: bool) -> Result<Box<dyn SqlTransaction>, SqlError> {
        let mut conn = pool.acquire().await.map_err(map_err)?;
        let stmt = if read_only {
            "BEGIN READ ONLY"
        } else {
            "BEGIN"
        };
        // Transaction-control statements go through the text protocol: MySQL's
        // prepared-statement protocol rejects START TRANSACTION / COMMIT /
        // ROLLBACK ("not supported in the prepared statement protocol yet").
        (&mut *conn).execute(stmt).await.map_err(map_err)?;
        Ok(Box::new(PgTransaction { conn }))
    }

    #[async_trait]
    impl SqlBackend for PgSqlBackend {
        fn dialect(&self) -> boatramp_core::sql::Dialect {
            boatramp_core::sql::Dialect::Postgres
        }

        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            begin_on(&self.pool, self.read_only).await
        }

        async fn begin_read_only(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            let pool = self.read_pool.as_ref().unwrap_or(&self.pool);
            begin_on(pool, true).await
        }

        /// Postgres override: send `BEGIN [READ ONLY]` + the RLS GUC sets as ONE simple-query
        /// round-trip (vs the trait default's BEGIN then a separate `set_config` round-trip). The
        /// pool/read-only selection mirrors `begin`/`begin_read_only`; see `render_begin_with_gucs_pg`
        /// for the injection-safety argument (fixed GUC names, host-resolved validated values, escaped).
        async fn begin_with_gucs(
            &self,
            read_only: bool,
            gucs: &[(String, SqlValue)],
        ) -> Result<Box<dyn SqlTransaction>, SqlError> {
            let (pool, ro) = if read_only {
                (self.read_pool.as_ref().unwrap_or(&self.pool), true)
            } else {
                (&self.pool, self.read_only)
            };
            let mut conn = pool.acquire().await.map_err(map_err)?;
            let sql = boatramp_core::sql::render_begin_with_gucs_pg(ro, gucs);
            // `raw_sql` = the simple-query protocol, so the multi-statement `BEGIN …; SELECT …` runs
            // as ONE round-trip (the extended/prepared path is single-statement). Run it via the
            // connection's `Executor` (same form as `begin_on`'s `BEGIN`) to keep the borrow simple.
            (&mut *conn)
                .execute(sqlx::raw_sql(&sql))
                .await
                .map_err(map_err)?;
            Ok(Box::new(PgTransaction { conn }))
        }

        async fn query_autocommit(
            &self,
            sql: &str,
            params: &[SqlValue],
        ) -> Result<SqlRows, SqlError> {
            // Autocommit single-statement read directly on the (read) pool — no BEGIN/COMMIT
            // round-trips (H1). Same placeholder rewrite + binding as `PgTransaction::query`.
            let pool = self.read_pool.as_ref().unwrap_or(&self.pool);
            let stmt = crate::sql_placeholders::normalize(
                sql,
                PlaceholderDialect::Postgres,
                params.len(),
            )?;
            let bound = stmt.reorder(params);
            let q = bind_params!(
                sqlx::query(stmt.sql.as_ref()),
                bound.as_ref(),
                PgUntypedNull,
                PgJsonb,
            );
            let rows = q.fetch_all(pool).await.map_err(map_err)?;
            rows_to_sql(&rows)
        }

        async fn run_script(&self, sql: &str) -> Result<(), SqlError> {
            // Simple-query protocol on one pooled connection: runs the whole
            // multi-statement script (CREATE EXTENSION + chained DDL) that the
            // parameterized per-statement path can't express — the operator migration
            // path. An error in any statement aborts the batch and surfaces here.
            sqlx::raw_sql(sql)
                .execute(&self.pool)
                .await
                .map(|_| ())
                .map_err(map_err)
        }
    }

    /// One transaction, owning its pooled connection (raw `COMMIT`/`ROLLBACK`).
    struct PgTransaction {
        conn: PoolConnection<Postgres>,
    }

    #[async_trait]
    impl SqlTransaction for PgTransaction {
        async fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<SqlRows, SqlError> {
            // Rewrite the `?N` contract to Postgres `$N` (same numbering ⇒ natural
            // bind order) and reject any non-canonical placeholder / miscount.
            let stmt = crate::sql_placeholders::normalize(
                sql,
                PlaceholderDialect::Postgres,
                params.len(),
            )?;
            let bound = stmt.reorder(params);
            let q = bind_params!(
                sqlx::query(stmt.sql.as_ref()),
                bound.as_ref(),
                PgUntypedNull,
                PgJsonb,
            );
            let rows = q.fetch_all(&mut *self.conn).await.map_err(map_err)?;
            rows_to_sql(&rows)
        }

        async fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<u64, SqlError> {
            let stmt = crate::sql_placeholders::normalize(
                sql,
                PlaceholderDialect::Postgres,
                params.len(),
            )?;
            let bound = stmt.reorder(params);
            let q = bind_params!(
                sqlx::query(stmt.sql.as_ref()),
                bound.as_ref(),
                PgUntypedNull,
                PgJsonb,
            );
            let done = q.execute(&mut *self.conn).await.map_err(map_err)?;
            Ok(done.rows_affected())
        }

        async fn commit(mut self: Box<Self>) -> Result<(), SqlError> {
            (&mut *self.conn).execute("COMMIT").await.map_err(map_err)?;
            Ok(())
        }

        async fn rollback(mut self: Box<Self>) -> Result<(), SqlError> {
            (&mut *self.conn)
                .execute("ROLLBACK")
                .await
                .map_err(map_err)?;
            Ok(())
        }
    }

    fn rows_to_sql(rows: &[PgRow]) -> Result<SqlRows, SqlError> {
        let mut columns = Vec::new();
        if let Some(first) = rows.first() {
            columns.extend(first.columns().iter().map(|c| c.name().to_string()));
        }
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let mut cells = Vec::with_capacity(row.columns().len());
            for i in 0..row.columns().len() {
                cells.push(decode(row, i)?);
            }
            out.push(cells);
        }
        Ok(SqlRows { columns, rows: out })
    }

    /// The value class a Postgres column type name maps to.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum PgClass {
        Bool,
        I16,
        I32,
        I64,
        F32,
        F64,
        Numeric,
        Text,
        Bytea,
        Uuid,
        Timestamp,
        TimestampTz,
        Date,
        Time,
        Json,
        Unsupported,
    }

    /// Map a Postgres type name (sqlx reports the canonical upper-case name) to a
    /// value class. Pure — unit-tested.
    pub(super) fn pg_class(name: &str) -> PgClass {
        match name {
            "BOOL" => PgClass::Bool,
            "INT2" => PgClass::I16,
            "INT4" => PgClass::I32,
            "INT8" => PgClass::I64,
            "FLOAT4" => PgClass::F32,
            "FLOAT8" => PgClass::F64,
            "NUMERIC" => PgClass::Numeric,
            "TEXT" | "VARCHAR" | "BPCHAR" | "CHAR" | "NAME" | "CITEXT" | "UNKNOWN" => PgClass::Text,
            "BYTEA" => PgClass::Bytea,
            "UUID" => PgClass::Uuid,
            "TIMESTAMP" => PgClass::Timestamp,
            "TIMESTAMPTZ" => PgClass::TimestampTz,
            "DATE" => PgClass::Date,
            "TIME" => PgClass::Time,
            "JSON" | "JSONB" => PgClass::Json,
            _ => PgClass::Unsupported,
        }
    }

    fn decode(row: &PgRow, i: usize) -> Result<SqlValue, SqlError> {
        let name = row.column(i).type_info().name();
        if row.try_get_raw(i).map_err(map_err)?.is_null() {
            return Ok(SqlValue::Null);
        }
        let value = match pg_class(name) {
            PgClass::Bool => SqlValue::Boolean(get::<bool>(row, i)?),
            PgClass::I16 => SqlValue::Integer(get::<i16>(row, i)? as i64),
            PgClass::I32 => SqlValue::Integer(get::<i32>(row, i)? as i64),
            PgClass::I64 => SqlValue::Integer(get::<i64>(row, i)?),
            PgClass::F32 => SqlValue::Real(get::<f32>(row, i)? as f64),
            PgClass::F64 => SqlValue::Real(get::<f64>(row, i)?),
            PgClass::Numeric => SqlValue::Text(get::<sqlx::types::BigDecimal>(row, i)?.to_string()),
            PgClass::Text => SqlValue::Text(get::<String>(row, i)?),
            PgClass::Bytea => SqlValue::Blob(get::<Vec<u8>>(row, i)?),
            PgClass::Uuid => SqlValue::Text(get::<sqlx::types::Uuid>(row, i)?.to_string()),
            PgClass::Timestamp => {
                SqlValue::Text(get::<sqlx::types::chrono::NaiveDateTime>(row, i)?.to_string())
            }
            PgClass::TimestampTz => SqlValue::Text(
                get::<sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>>(row, i)?
                    .to_rfc3339(),
            ),
            PgClass::Date => {
                SqlValue::Text(get::<sqlx::types::chrono::NaiveDate>(row, i)?.to_string())
            }
            PgClass::Time => {
                SqlValue::Text(get::<sqlx::types::chrono::NaiveTime>(row, i)?.to_string())
            }
            PgClass::Json => SqlValue::Text(get::<sqlx::types::JsonValue>(row, i)?.to_string()),
            PgClass::Unsupported => {
                return Err(SqlError::Other(format!(
                    "unsupported postgres column type `{name}` (column {i}); \
                     cast it to text in your query, e.g. `SELECT col::text`"
                )));
            }
        };
        Ok(value)
    }

    fn get<'r, T>(row: &'r PgRow, i: usize) -> Result<T, SqlError>
    where
        T: sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres>,
    {
        row.try_get::<T, _>(i).map_err(map_err)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The provisioning pool must build with statement logging disabled so
        /// credential DDL (`CREATE ROLE … PASSWORD '…'`) never reaches the logs. A
        /// lazy pool opens no connection, so this exercises the connect-options build
        /// path (URL parse + `log_statements(Off)`) that carries that setting; the
        /// pool constructing at all proves the logging config is accepted. Runs in a
        /// Tokio context because a lazy pool spawns its idle reaper on build.
        #[tokio::test]
        async fn build_pool_disables_statement_logging() {
            let opts = ExternalSqlOptions::new("postgres://app:s3cret@10.0.0.5:5432/analytics");
            let pool = build_pool(&opts.url, &opts).expect("lazy pool builds");
            // A lazy pool holds no live connections until first use.
            assert_eq!(pool.size(), 0);
        }

        /// A malformed URL still fails cleanly (parsed via `PgConnectOptions`, not
        /// silently ignored) — the credential-silencing path doesn't mask bad config.
        #[test]
        fn build_pool_rejects_a_malformed_url() {
            let opts = ExternalSqlOptions::new("not a url");
            assert!(build_pool(&opts.url, &opts).is_err());
        }

        /// A warm floor keeps the pool from draining to empty between bursts: the built
        /// pool reports the requested `min_connections` (clamped to `max_connections`), so
        /// a steady-state burst acquires warm connections rather than paying serial cold
        /// re-establishment — the public-`/media` saturation fix. Still a lazy pool (it
        /// holds no live connection until first use, so startup stays non-blocking); the
        /// floor is filled by the maintenance task once in use.
        #[tokio::test]
        async fn build_pool_applies_a_clamped_warm_floor() {
            let opts = ExternalSqlOptions::new("postgres://app:s3cret@10.0.0.5:5432/analytics")
                .with_max_connections(Some(8))
                .with_min_connections(Some(2));
            let pool = build_pool(&opts.url, &opts).expect("lazy pool builds");
            assert_eq!(pool.options().get_min_connections(), 2);
            assert_eq!(pool.options().get_max_connections(), 8);
            // Lazy: no live connection until first use (non-blocking startup preserved).
            assert_eq!(pool.size(), 0);

            // A floor above the cap is clamped down to the cap (never exceeds max).
            let opts = ExternalSqlOptions::new("postgres://app:s3cret@10.0.0.5:5432/analytics")
                .with_max_connections(Some(4))
                .with_min_connections(Some(99));
            let pool = build_pool(&opts.url, &opts).expect("lazy pool builds");
            assert_eq!(pool.options().get_min_connections(), 4);
            assert_eq!(pool.options().get_max_connections(), 4);
        }

        /// The default (no `with_min_connections`) is a zero floor — sqlx's historical
        /// behavior, so existing callers are unchanged.
        #[tokio::test]
        async fn build_pool_default_has_no_warm_floor() {
            let opts = ExternalSqlOptions::new("postgres://app:s3cret@10.0.0.5:5432/analytics");
            let pool = build_pool(&opts.url, &opts).expect("lazy pool builds");
            assert_eq!(pool.options().get_min_connections(), 0);
        }
    }
}

// ---------------------------------------------------------------------------
// MySQL
// ---------------------------------------------------------------------------

#[cfg(feature = "sql-mysql")]
mod mysql_backend {
    use super::{ExternalSqlOptions, map_err};
    use crate::sql_placeholders::PlaceholderDialect;
    use async_trait::async_trait;
    use boatramp_core::sql::{SqlBackend, SqlError, SqlRows, SqlTransaction, SqlValue};
    use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions, MySqlRow};
    use sqlx::pool::PoolConnection;
    // `ConnectOptions` provides `log_statements` / `log_slow_statements` on the
    // per-connection options (silences credential-DDL logging; see `build_pool`).
    use sqlx::{Column, ConnectOptions, Executor, MySql, Row, TypeInfo, ValueRef};

    /// MySQL binds a JSON document as its text — a valid JSON string is accepted by
    /// a JSON column directly, no special type. A fn item (not a closure) so it is
    /// higher-ranked over the borrow's lifetime for `bind_params!`.
    fn json_as_text(s: &str) -> &str {
        s
    }

    /// An external MySQL/MariaDB [`SqlBackend`] over a lazily-connecting pool.
    pub struct MySqlSqlBackend {
        pool: MySqlPool,
        read_pool: Option<MySqlPool>,
        read_only: bool,
    }

    impl MySqlSqlBackend {
        /// Build the (lazy) pools from `opts`. No connection is opened yet.
        pub fn connect(opts: &ExternalSqlOptions) -> Result<Self, SqlError> {
            let pool = build_pool(&opts.url, opts)?;
            let read_pool = match &opts.read_url {
                Some(url) => Some(build_pool(url, opts)?),
                None => None,
            };
            Ok(Self {
                pool,
                read_pool,
                read_only: opts.read_only,
            })
        }
    }

    fn build_pool(url: &str, opts: &ExternalSqlOptions) -> Result<MySqlPool, SqlError> {
        // See the Postgres `build_pool`: this connection runs per-tenant provisioning
        // DDL (`CREATE USER … IDENTIFIED BY '…'`), so sqlx's default INFO statement
        // logging would leak the managed credential (the password is in the statement
        // text, not a bound parameter). Silence it — statements AND the slow-statement
        // warning — on the connect options every pooled connection is opened with.
        let connect_opts: MySqlConnectOptions = url
            .parse::<MySqlConnectOptions>()
            .map_err(map_err)?
            .log_statements(log::LevelFilter::Off)
            .log_slow_statements(log::LevelFilter::Off, std::time::Duration::default());
        // Warm floor (clamped to the cap): see the Postgres `build_pool`. A non-zero floor
        // keeps connections established while idle so a burst doesn't pay serial cold
        // re-establishment; startup stays non-blocking (lazy connect opens nothing here).
        Ok(MySqlPoolOptions::new()
            .max_connections(opts.max_connections)
            .min_connections(opts.min_connections.min(opts.max_connections))
            .acquire_timeout(opts.connect_timeout)
            // See the Postgres `build_pool`: `test_before_acquire` stays enabled so the consumer-drain
            // timeout-abandon path discards a connection desynced by an abandoned ROLLBACK rather than
            // reusing it dirty.
            .test_before_acquire(true)
            .connect_lazy_with(connect_opts))
    }

    async fn begin_on(
        pool: &MySqlPool,
        read_only: bool,
    ) -> Result<Box<dyn SqlTransaction>, SqlError> {
        let mut conn = pool.acquire().await.map_err(map_err)?;
        let stmt = if read_only {
            "START TRANSACTION READ ONLY"
        } else {
            "START TRANSACTION"
        };
        // Transaction-control statements go through the text protocol: MySQL's
        // prepared-statement protocol rejects START TRANSACTION / COMMIT /
        // ROLLBACK ("not supported in the prepared statement protocol yet").
        (&mut *conn).execute(stmt).await.map_err(map_err)?;
        Ok(Box::new(MySqlTransaction { conn }))
    }

    #[async_trait]
    impl SqlBackend for MySqlSqlBackend {
        fn dialect(&self) -> boatramp_core::sql::Dialect {
            boatramp_core::sql::Dialect::Mysql
        }

        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            begin_on(&self.pool, self.read_only).await
        }

        async fn begin_read_only(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            let pool = self.read_pool.as_ref().unwrap_or(&self.pool);
            begin_on(pool, true).await
        }

        async fn query_autocommit(
            &self,
            sql: &str,
            params: &[SqlValue],
        ) -> Result<SqlRows, SqlError> {
            // Autocommit single-statement read directly on the (read) pool — no
            // START TRANSACTION/COMMIT round-trips (H1). Mirrors `MySqlTransaction::query`.
            let pool = self.read_pool.as_ref().unwrap_or(&self.pool);
            let stmt =
                crate::sql_placeholders::normalize(sql, PlaceholderDialect::MySql, params.len())?;
            let bound = stmt.reorder(params);
            let q = bind_params!(
                sqlx::query(stmt.sql.as_ref()),
                bound.as_ref(),
                Option::<String>::None,
                json_as_text,
            );
            let rows = q.fetch_all(pool).await.map_err(map_err)?;
            rows_to_sql(&rows)
        }

        async fn run_script(&self, sql: &str) -> Result<(), SqlError> {
            // Text protocol on one pooled connection: runs the whole multi-statement
            // migration script (chained DDL/DML) the parameterized path can't express.
            // An error in any statement aborts the batch and surfaces here.
            sqlx::raw_sql(sql)
                .execute(&self.pool)
                .await
                .map(|_| ())
                .map_err(map_err)
        }
    }

    struct MySqlTransaction {
        conn: PoolConnection<MySql>,
    }

    #[async_trait]
    impl SqlTransaction for MySqlTransaction {
        async fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<SqlRows, SqlError> {
            // Rewrite the `?N` contract to MySQL positional `?`, reordering the
            // bound parameters to the placeholders' appearance order.
            let stmt =
                crate::sql_placeholders::normalize(sql, PlaceholderDialect::MySql, params.len())?;
            let bound = stmt.reorder(params);
            let q = bind_params!(
                sqlx::query(stmt.sql.as_ref()),
                bound.as_ref(),
                Option::<String>::None,
                json_as_text,
            );
            let rows = q.fetch_all(&mut *self.conn).await.map_err(map_err)?;
            rows_to_sql(&rows)
        }

        async fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<u64, SqlError> {
            let stmt =
                crate::sql_placeholders::normalize(sql, PlaceholderDialect::MySql, params.len())?;
            let bound = stmt.reorder(params);
            let q = bind_params!(
                sqlx::query(stmt.sql.as_ref()),
                bound.as_ref(),
                Option::<String>::None,
                json_as_text,
            );
            let done = q.execute(&mut *self.conn).await.map_err(map_err)?;
            Ok(done.rows_affected())
        }

        async fn commit(mut self: Box<Self>) -> Result<(), SqlError> {
            (&mut *self.conn).execute("COMMIT").await.map_err(map_err)?;
            Ok(())
        }

        async fn rollback(mut self: Box<Self>) -> Result<(), SqlError> {
            (&mut *self.conn)
                .execute("ROLLBACK")
                .await
                .map_err(map_err)?;
            Ok(())
        }
    }

    fn rows_to_sql(rows: &[MySqlRow]) -> Result<SqlRows, SqlError> {
        let mut columns = Vec::new();
        if let Some(first) = rows.first() {
            columns.extend(first.columns().iter().map(|c| c.name().to_string()));
        }
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let mut cells = Vec::with_capacity(row.columns().len());
            for i in 0..row.columns().len() {
                cells.push(decode(row, i)?);
            }
            out.push(cells);
        }
        Ok(SqlRows { columns, rows: out })
    }

    /// The value class a MySQL column type name maps to.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum MyClass {
        Bool,
        I8,
        U8,
        I16,
        U16,
        I32,
        U32,
        I64,
        U64,
        F32,
        F64,
        Decimal,
        Text,
        Blob,
        DateTime,
        Timestamp,
        Date,
        Time,
        Json,
        Unsupported,
    }

    /// Map a MySQL type name (sqlx reports the upper-case name, unsigned kinds
    /// suffixed ` UNSIGNED`) to a value class. Pure — unit-tested. `TINYINT(1)`
    /// (the conventional bool) is reported as `TINYINT`, so it decodes to an
    /// integer `0`/`1`.
    pub(super) fn mysql_class(name: &str) -> MyClass {
        match name {
            "BOOLEAN" => MyClass::Bool,
            "TINYINT" => MyClass::I8,
            "TINYINT UNSIGNED" => MyClass::U8,
            "SMALLINT" => MyClass::I16,
            "SMALLINT UNSIGNED" => MyClass::U16,
            "INT" | "MEDIUMINT" => MyClass::I32,
            "INT UNSIGNED" | "MEDIUMINT UNSIGNED" => MyClass::U32,
            "BIGINT" => MyClass::I64,
            "BIGINT UNSIGNED" => MyClass::U64,
            "FLOAT" => MyClass::F32,
            "DOUBLE" => MyClass::F64,
            "DECIMAL" => MyClass::Decimal,
            "VARCHAR" | "CHAR" | "TEXT" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" | "ENUM"
            | "SET" => MyClass::Text,
            "BLOB" | "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB" | "BINARY" | "VARBINARY" => {
                MyClass::Blob
            }
            "DATETIME" => MyClass::DateTime,
            "TIMESTAMP" => MyClass::Timestamp,
            "DATE" => MyClass::Date,
            "TIME" => MyClass::Time,
            "JSON" => MyClass::Json,
            _ => MyClass::Unsupported,
        }
    }

    fn decode(row: &MySqlRow, i: usize) -> Result<SqlValue, SqlError> {
        let name = row.column(i).type_info().name();
        if row.try_get_raw(i).map_err(map_err)?.is_null() {
            return Ok(SqlValue::Null);
        }
        let value = match mysql_class(name) {
            MyClass::Bool => SqlValue::Boolean(get::<bool>(row, i)?),
            MyClass::I8 => SqlValue::Integer(get::<i8>(row, i)? as i64),
            MyClass::U8 => SqlValue::Integer(get::<u8>(row, i)? as i64),
            MyClass::I16 => SqlValue::Integer(get::<i16>(row, i)? as i64),
            MyClass::U16 => SqlValue::Integer(get::<u16>(row, i)? as i64),
            MyClass::I32 => SqlValue::Integer(get::<i32>(row, i)? as i64),
            MyClass::U32 => SqlValue::Integer(get::<u32>(row, i)? as i64),
            MyClass::I64 => SqlValue::Integer(get::<i64>(row, i)?),
            MyClass::U64 => {
                let u = get::<u64>(row, i)?;
                match i64::try_from(u) {
                    Ok(i) => SqlValue::Integer(i),
                    // Values above i64::MAX can't fit the integer variant; keep
                    // full precision as text rather than wrapping.
                    Err(_) => SqlValue::Text(u.to_string()),
                }
            }
            MyClass::F32 => SqlValue::Real(get::<f32>(row, i)? as f64),
            MyClass::F64 => SqlValue::Real(get::<f64>(row, i)?),
            MyClass::Decimal => SqlValue::Text(get::<sqlx::types::BigDecimal>(row, i)?.to_string()),
            MyClass::Text => SqlValue::Text(get::<String>(row, i)?),
            MyClass::Blob => SqlValue::Blob(get::<Vec<u8>>(row, i)?),
            MyClass::DateTime => {
                SqlValue::Text(get::<sqlx::types::chrono::NaiveDateTime>(row, i)?.to_string())
            }
            MyClass::Timestamp => SqlValue::Text(
                get::<sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>>(row, i)?
                    .to_rfc3339(),
            ),
            MyClass::Date => {
                SqlValue::Text(get::<sqlx::types::chrono::NaiveDate>(row, i)?.to_string())
            }
            MyClass::Time => {
                SqlValue::Text(get::<sqlx::types::chrono::NaiveTime>(row, i)?.to_string())
            }
            MyClass::Json => SqlValue::Text(get::<sqlx::types::JsonValue>(row, i)?.to_string()),
            MyClass::Unsupported => {
                return Err(SqlError::Other(format!(
                    "unsupported mysql column type `{name}` (column {i}); \
                     cast it to char/text in your query, e.g. `CAST(col AS CHAR)`"
                )));
            }
        };
        Ok(value)
    }

    fn get<'r, T>(row: &'r MySqlRow, i: usize) -> Result<T, SqlError>
    where
        T: sqlx::Decode<'r, MySql> + sqlx::Type<MySql>,
    {
        row.try_get::<T, _>(i).map_err(map_err)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The provisioning pool must build with statement logging disabled so
        /// credential DDL (`CREATE USER … IDENTIFIED BY '…'`) never reaches the logs.
        /// The lazy pool constructing proves the connect-options path (URL parse +
        /// `log_statements(Off)`) is accepted. Runs in a Tokio context because a lazy
        /// pool spawns its idle reaper on build.
        #[tokio::test]
        async fn build_pool_disables_statement_logging() {
            let opts = ExternalSqlOptions::new("mysql://app:s3cret@10.0.0.5:3306/shop");
            let pool = build_pool(&opts.url, &opts).expect("lazy pool builds");
            assert_eq!(pool.size(), 0);
        }

        #[test]
        fn build_pool_rejects_a_malformed_url() {
            let opts = ExternalSqlOptions::new("not a url");
            assert!(build_pool(&opts.url, &opts).is_err());
        }
    }
}

/// The **login username** a MySQL connection `dsn` authenticates as, parsed with sqlx's own
/// [`MySqlConnectOptions`](sqlx::mysql::MySqlConnectOptions) so it is byte-identical to what the pool
/// would actually connect with (Security review HIGH-1: the DDL-vs-runtime distinctness check is
/// "different login," not "different string" — two equivalent DSNs like `…/db` vs `…/db?charset=utf8`
/// authenticate as the SAME user and must be treated as the same identity).
///
/// A DSN that omits the userinfo parses (per MySQL) as the default `root` login, so two
/// user-omitting DSNs both resolve to `root` and correctly compare equal — the fail-closed direction.
/// Returns `None` if the DSN is malformed (the caller then fails closed).
#[cfg(feature = "sql-mysql")]
pub fn mysql_dsn_username(dsn: &str) -> Option<String> {
    use sqlx::mysql::MySqlConnectOptions;
    use std::str::FromStr;
    MySqlConnectOptions::from_str(dsn)
        .ok()
        .map(|o| o.get_username().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_parses_common_aliases() {
        assert_eq!(
            ExternalSqlKind::parse("postgres"),
            Some(ExternalSqlKind::Postgres)
        );
        assert_eq!(
            ExternalSqlKind::parse("PostgreSQL"),
            Some(ExternalSqlKind::Postgres)
        );
        assert_eq!(
            ExternalSqlKind::parse("  pg "),
            Some(ExternalSqlKind::Postgres)
        );
        assert_eq!(
            ExternalSqlKind::parse("mysql"),
            Some(ExternalSqlKind::Mysql)
        );
        assert_eq!(
            ExternalSqlKind::parse("MariaDB"),
            Some(ExternalSqlKind::Mysql)
        );
        assert_eq!(ExternalSqlKind::parse("oracle"), None);
    }

    #[test]
    fn kind_reports_its_feature() {
        assert_eq!(ExternalSqlKind::Postgres.feature(), "sql-postgres");
        assert_eq!(ExternalSqlKind::Mysql.feature(), "sql-mysql");
    }

    /// [Security review HIGH-1] `mysql_dsn_username` extracts the LOGIN username sqlx would actually
    /// authenticate with, so two byte-different-but-equivalent DSNs resolve to the SAME user (the
    /// distinctness check compares logins, not strings), a distinct user resolves distinctly, and a
    /// user-omitting DSN resolves to MySQL's default `root`.
    #[cfg(feature = "sql-mysql")]
    #[test]
    fn mysql_dsn_username_is_login_equivalent_not_string_equal() {
        // Same user across equivalent DSNs.
        assert_eq!(
            mysql_dsn_username("mysql://app:pw@host:3306/db").as_deref(),
            Some("app")
        );
        assert_eq!(
            mysql_dsn_username("mysql://app:pw@host:3306/db?charset=utf8").as_deref(),
            Some("app")
        );
        assert_eq!(
            mysql_dsn_username("mysql://app:pw@host/db").as_deref(),
            Some("app")
        );
        assert_eq!(
            mysql_dsn_username("mysql://app:pw@host:3306/").as_deref(),
            Some("app")
        );
        // A distinct user resolves distinctly.
        assert_eq!(
            mysql_dsn_username("mysql://root_migrate:pw@host/db").as_deref(),
            Some("root_migrate")
        );
        // A user-omitting DSN is MySQL's default `root` (so two user-less DSNs compare equal — the
        // fail-closed direction for the distinctness check).
        assert_eq!(
            mysql_dsn_username("mysql://host:3306/db").as_deref(),
            Some("root")
        );
        // A malformed DSN yields None (caller falls back to the byte-equality catch / fails closed).
        assert_eq!(mysql_dsn_username("not a url"), None);
    }

    #[test]
    fn options_builder_applies_and_falls_back() {
        let opts = ExternalSqlOptions::new("postgres://localhost/db")
            .with_max_connections(Some(20))
            .with_min_connections(Some(4))
            .read_only(true)
            .with_read_url(Some("postgres://replica/db".into()))
            .with_connect_timeout(Some(Duration::from_secs(3)));
        assert_eq!(opts.max_connections, 20);
        assert_eq!(opts.min_connections, 4);
        assert!(opts.read_only);
        assert_eq!(opts.read_url.as_deref(), Some("postgres://replica/db"));
        assert_eq!(opts.connect_timeout, Duration::from_secs(3));

        // A zero/None max falls back to the default rather than a useless pool.
        let dflt = ExternalSqlOptions::new("x").with_max_connections(Some(0));
        assert_eq!(dflt.max_connections, DEFAULT_MAX_CONNECTIONS);
        let dflt = ExternalSqlOptions::new("x").with_max_connections(None);
        assert_eq!(dflt.max_connections, DEFAULT_MAX_CONNECTIONS);

        // The warm floor defaults to 0 (no floor — historical behavior).
        assert_eq!(
            ExternalSqlOptions::new("x").min_connections,
            DEFAULT_MIN_CONNECTIONS
        );
        assert_eq!(DEFAULT_MIN_CONNECTIONS, 0);
        // Unlike `max`, `Some(0)` is a meaningful floor value (disable), and `None` leaves
        // the current value unchanged.
        assert_eq!(
            ExternalSqlOptions::new("x")
                .with_min_connections(Some(0))
                .min_connections,
            0
        );
        assert_eq!(
            ExternalSqlOptions::new("x")
                .with_min_connections(Some(3))
                .with_min_connections(None)
                .min_connections,
            3
        );
    }

    #[cfg(feature = "sql-postgres")]
    #[test]
    fn postgres_type_classes() {
        use super::postgres_backend::{PgClass, pg_class};
        assert_eq!(pg_class("BOOL"), PgClass::Bool);
        assert_eq!(pg_class("INT4"), PgClass::I32);
        assert_eq!(pg_class("INT8"), PgClass::I64);
        assert_eq!(pg_class("FLOAT8"), PgClass::F64);
        assert_eq!(pg_class("NUMERIC"), PgClass::Numeric);
        assert_eq!(pg_class("TEXT"), PgClass::Text);
        assert_eq!(pg_class("VARCHAR"), PgClass::Text);
        assert_eq!(pg_class("BYTEA"), PgClass::Bytea);
        assert_eq!(pg_class("UUID"), PgClass::Uuid);
        assert_eq!(pg_class("TIMESTAMPTZ"), PgClass::TimestampTz);
        assert_eq!(pg_class("JSONB"), PgClass::Json);
        assert_eq!(pg_class("POINT"), PgClass::Unsupported);
    }

    #[cfg(feature = "sql-mysql")]
    #[test]
    fn mysql_type_classes() {
        use super::mysql_backend::{MyClass, mysql_class};
        assert_eq!(mysql_class("TINYINT"), MyClass::I8);
        assert_eq!(mysql_class("BIGINT UNSIGNED"), MyClass::U64);
        assert_eq!(mysql_class("INT"), MyClass::I32);
        assert_eq!(mysql_class("DOUBLE"), MyClass::F64);
        assert_eq!(mysql_class("DECIMAL"), MyClass::Decimal);
        assert_eq!(mysql_class("VARCHAR"), MyClass::Text);
        assert_eq!(mysql_class("LONGBLOB"), MyClass::Blob);
        assert_eq!(mysql_class("DATETIME"), MyClass::DateTime);
        assert_eq!(mysql_class("JSON"), MyClass::Json);
        assert_eq!(mysql_class("GEOMETRY"), MyClass::Unsupported);
    }

    // A tagged fake backend whose `begin` fails with its tag, so a routing test
    // can tell which backend the composite returned.
    struct TagBackend(&'static str);

    #[async_trait::async_trait]
    impl boatramp_core::sql::SqlBackend for TagBackend {
        async fn begin(
            &self,
        ) -> Result<Box<dyn boatramp_core::sql::SqlTransaction>, boatramp_core::sql::SqlError>
        {
            Err(boatramp_core::sql::SqlError::Other(self.0.to_string()))
        }
    }

    // A fake managed default that hands out a "DEFAULT"-tagged backend for every
    // (site, name) — its default `preview_database` delegates to `database`.
    struct DefaultBackends;

    #[async_trait::async_trait]
    impl boatramp_core::sql::SqlBackends for DefaultBackends {
        async fn database(
            &self,
            _project: &str,
            _site: &str,
            _name: &str,
        ) -> Result<std::sync::Arc<dyn boatramp_core::sql::SqlBackend>, boatramp_core::sql::SqlError>
        {
            Ok(std::sync::Arc::new(TagBackend("DEFAULT")))
        }

        // A distinguishable move so the composite-forwarding test can prove a move
        // reached the managed default (rather than the trait's refusing fallback).
        async fn move_database(
            &self,
            project: &str,
            site: &str,
            from: &str,
            to: &str,
        ) -> Result<boatramp_core::sql::MoveDatabaseReport, boatramp_core::sql::SqlError> {
            Ok(boatramp_core::sql::MoveDatabaseReport {
                project: project.to_string(),
                site: site.to_string(),
                from: format!("DEFAULT:{from}"),
                to: format!("DEFAULT:{to}"),
                integrity: "ok".into(),
            })
        }
    }

    // Which backend did the composite return? Its `begin` fails with the tag
    // (the trait objects aren't `Debug`, so match rather than `unwrap_err`).
    async fn tag(
        result: Result<
            std::sync::Arc<dyn boatramp_core::sql::SqlBackend>,
            boatramp_core::sql::SqlError,
        >,
    ) -> String {
        match result.unwrap().begin().await {
            Ok(_) => panic!("expected the tagged backend's begin to fail"),
            Err(e) => e.to_string(),
        }
    }

    #[tokio::test]
    async fn composite_routes_by_name_and_guards_preview() {
        use boatramp_core::sql::{SqlBackends, SqlError};

        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_external(
                "analytics",
                std::sync::Arc::new(TagBackend("EXTERNAL")),
                false,
            )
            .with_external(
                "shared",
                std::sync::Arc::new(TagBackend("EXTERNAL_PREVIEW")),
                true,
            );
        assert!(composite.has_external());

        // A configured name routes to its external backend; any other name falls
        // through to the managed default.
        assert_eq!(
            tag(composite.database("default", "s", "analytics").await).await,
            "sql error: EXTERNAL"
        );
        assert_eq!(
            tag(composite.database("default", "s", "other").await).await,
            "sql error: DEFAULT"
        );

        // A preview is refused an external database unless it opted in...
        let err = match composite
            .preview_database("default", "s", "analytics", "pr1")
            .await
        {
            Ok(_) => panic!("expected an external database to be refused in preview"),
            Err(e) => e,
        };
        assert!(matches!(err, SqlError::Other(m) if m.contains("not available to preview")));
        // ...allowed when `allow_preview` is set...
        assert_eq!(
            tag(composite
                .preview_database("default", "s", "shared", "pr1")
                .await)
            .await,
            "sql error: EXTERNAL_PREVIEW"
        );
        // ...and a non-external name keeps the managed backend's preview policy.
        assert_eq!(
            tag(composite
                .preview_database("default", "s", "other", "pr1")
                .await)
            .await,
            "sql error: DEFAULT"
        );
    }

    #[tokio::test]
    async fn default_binding_is_reachable_under_both_empty_and_default_names() {
        // The load-bearing v0.5.0 preservation: an external default binding is keyed by
        // its reserved real name `"default"` (config remap), yet a guest still opens it
        // via `sql.open("")` — so `""` must alias to `"default"` at resolution. An
        // operator addressing `--db default` reaches the SAME backend, and a guest that
        // opens `""` reaches it too. A non-default name is NOT aliased (falls through).
        use boatramp_core::sql::SqlBackends;

        // Register the default external binding under the RESERVED name only.
        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_external(
                boatramp_core::project::DEFAULT_DB_NAME,
                std::sync::Arc::new(TagBackend("EXTERNAL_DEFAULT")),
                true,
            );

        // Guest empty-name contract: `sql.open("")` reaches the renamed default binding.
        assert_eq!(
            tag(composite.database("default", "s", "").await).await,
            "sql error: EXTERNAL_DEFAULT",
            "an empty guest name aliases to the reserved `default` binding"
        );
        // Operator addressing `--db default` reaches the SAME backend.
        assert_eq!(
            tag(composite
                .database("default", "s", boatramp_core::project::DEFAULT_DB_NAME)
                .await)
            .await,
            "sql error: EXTERNAL_DEFAULT",
            "the reserved `default` name reaches the same binding"
        );
        // Preview honors the alias too (this binding is allow_preview).
        assert_eq!(
            tag(composite.preview_database("default", "s", "", "pr1").await).await,
            "sql error: EXTERNAL_DEFAULT"
        );

        // The reverse alias also holds: a binding registered under the legacy `""`
        // key is still reachable as `"default"` (back-compat for a runtime that built
        // the composite the old way).
        let legacy = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends)).with_external(
            "",
            std::sync::Arc::new(TagBackend("LEGACY_EMPTY")),
            false,
        );
        assert_eq!(
            tag(legacy
                .database("default", "s", boatramp_core::project::DEFAULT_DB_NAME)
                .await)
            .await,
            "sql error: LEGACY_EMPTY",
            "`default` aliases back to a legacy empty-keyed binding"
        );

        // A NON-default name is never default-aliased — an unregistered name falls
        // through to the managed default (no accidental capture of `""`/`"default"`).
        assert_eq!(
            tag(composite.database("default", "s", "analytics").await).await,
            "sql error: DEFAULT",
            "a non-default unregistered name is not aliased"
        );
    }

    /// A composite `move_database` forwards a default/unregistered source to the
    /// managed backend, but REFUSES a configured external/per-tenant binding (a fixed
    /// endpoint whose data does not move by renaming).
    #[tokio::test]
    async fn composite_move_forwards_default_and_refuses_fixed_bindings() {
        use boatramp_core::sql::{SqlBackends, SqlError};
        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_external(
                "analytics",
                std::sync::Arc::new(TagBackend("EXTERNAL")),
                false,
            );

        // The default (`""` / `"default"`) forwards to the managed backend's move.
        let report = composite
            .move_database("default", "s", "", "renamed")
            .await
            .expect("default move forwards to the managed backend");
        assert_eq!(report.from, "DEFAULT:");
        assert_eq!(report.to, "DEFAULT:renamed");
        // The (project, site) the move ran against is echoed through the composite.
        assert_eq!(report.project, "default");
        assert_eq!(report.site, "s");

        // An unregistered source name likewise forwards to the managed default.
        let report = composite
            .move_database("default", "s", "logs", "logs2")
            .await
            .expect("unregistered source forwards to the managed default");
        assert_eq!(report.from, "DEFAULT:logs");

        // A configured EXTERNAL binding is refused — its data is a fixed endpoint.
        let err = composite
            .move_database("default", "s", "analytics", "elsewhere")
            .await
            .expect_err("an external binding cannot be relocated");
        assert!(
            matches!(err, SqlError::Other(m) if m.contains("external") && m.contains("fixed")),
            "external move must be refused with the fixed-endpoint message"
        );
    }

    // ---- per-tenant seam: routing + caching ------------------------------

    /// A resolver that hands out a `TagBackend` tagged with the tenant it was asked
    /// for, and counts how many times it actually ran (to prove the composite caches).
    struct TenantTagResolver {
        calls: std::sync::Mutex<usize>,
    }
    #[async_trait::async_trait]
    impl PerTenantSqlResolver for TenantTagResolver {
        async fn resolve(
            &self,
            project: &str,
            site: &str,
        ) -> Result<Arc<dyn boatramp_core::sql::SqlBackend>, SqlError> {
            *self.calls.lock().unwrap() += 1;
            // Leak the per-tenant tag so `TagBackend`'s &'static str requirement is met
            // in-test (the composite treats each Arc opaquely; the tag proves identity).
            let tag: &'static str = Box::leak(format!("{project}/{site}").into_boxed_str());
            Ok(std::sync::Arc::new(TagBackend(tag)))
        }
    }

    #[tokio::test]
    async fn per_tenant_routes_by_tenant_and_caches_per_grain() {
        use boatramp_core::sql::SqlBackends;

        let resolver = std::sync::Arc::new(TenantTagResolver {
            calls: std::sync::Mutex::new(0),
        });
        // Site-scoped grain: the cache key is `<project>/<site>`.
        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_per_tenant("data", resolver.clone(), /* site_scoped */ true, false);
        assert!(composite.has_external());

        // Two DIFFERENT tenants resolve to DIFFERENT backends (isolation).
        assert_eq!(
            tag(composite.database("acme", "blog", "data").await).await,
            "sql error: acme/blog"
        );
        assert_eq!(
            tag(composite.database("globex", "shop", "data").await).await,
            "sql error: globex/shop"
        );
        assert_eq!(*resolver.calls.lock().unwrap(), 2, "one resolve per tenant");

        // Re-opening the SAME tenant reuses the cached backend (no extra resolve).
        assert_eq!(
            tag(composite.database("acme", "blog", "data").await).await,
            "sql error: acme/blog"
        );
        assert_eq!(
            *resolver.calls.lock().unwrap(),
            2,
            "same tenant ⇒ cache hit, resolver not called again"
        );

        // A name with no per-tenant/external entry falls through to the managed default.
        assert_eq!(
            tag(composite.database("acme", "blog", "other").await).await,
            "sql error: DEFAULT"
        );
    }

    #[tokio::test]
    async fn per_tenant_project_grain_caches_across_sites() {
        use boatramp_core::sql::SqlBackends;

        let resolver = std::sync::Arc::new(TenantTagResolver {
            calls: std::sync::Mutex::new(0),
        });
        // Project-scoped grain: the cache key is the project alone, so two sites of one
        // project share one resolve.
        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_per_tenant(
                "data",
                resolver.clone(),
                /* site_scoped */ false,
                false,
            );

        let _ = composite.database("acme", "blog", "data").await.unwrap();
        let _ = composite.database("acme", "shop", "data").await.unwrap();
        assert_eq!(
            *resolver.calls.lock().unwrap(),
            1,
            "project grain ⇒ two sites of one project share one cached resolve"
        );
    }

    /// REPRODUCE-FIRST GATE (papercut-b): a managed-DB re-provision mints a FRESH
    /// credential, but the composite caches the resolved per-tenant backend for the
    /// process lifetime — so a running handler kept using the OLD credential until a
    /// serve restart. Bumping the binding's credential epoch (what the drop that precedes
    /// a re-provision does) must INVALIDATE the cached backend so the next `sql.open()`
    /// re-resolves (picks up the new credential), with no restart.
    ///
    /// MUTATION: drop the `*stamp == epoch` guard in `resolve_per_tenant` (always treat a
    /// hit as valid) and the resolver is never called again after the bump → the final
    /// count stays `1` → fail. Uses a project name unique to this test so the
    /// process-global epoch registry can't interfere with a sibling test.
    #[tokio::test]
    async fn per_tenant_cache_rebuilds_on_credential_epoch_bump() {
        use boatramp_core::sql::SqlBackends;

        let project = "acme-reprov-epoch"; // unique: isolates the process-global epoch
        let name = "reprovdb";
        let resolver = std::sync::Arc::new(TenantTagResolver {
            calls: std::sync::Mutex::new(0),
        });
        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_per_tenant(name, resolver.clone(), /* site_scoped */ false, false);

        // First open resolves + caches; a second open is a cache hit (no new resolve).
        let _ = composite.database(project, "s", name).await.unwrap();
        let _ = composite.database(project, "s", name).await.unwrap();
        assert_eq!(
            *resolver.calls.lock().unwrap(),
            1,
            "steady state: the per-tenant backend is cached (one resolve)"
        );

        // A managed-DB drop (then re-provision) bumps this binding's credential epoch.
        boatramp_core::sql::sql_binding_epochs().bump(project, name);

        // The next open now sees a stale stamp → rebuilds → the fresh credential is live,
        // with no serve restart.
        let _ = composite.database(project, "s", name).await.unwrap();
        assert_eq!(
            *resolver.calls.lock().unwrap(),
            2,
            "a credential-epoch bump invalidates the cache ⇒ the next open re-resolves"
        );
        // …and settles: a further open is cached again at the new epoch (no re-resolve).
        let _ = composite.database(project, "s", name).await.unwrap();
        assert_eq!(
            *resolver.calls.lock().unwrap(),
            2,
            "after the rebuild the new-epoch backend is cached (no churn per request)"
        );
    }

    #[tokio::test]
    async fn per_tenant_preview_is_gated() {
        use boatramp_core::sql::{SqlBackends, SqlError};

        let resolver = std::sync::Arc::new(TenantTagResolver {
            calls: std::sync::Mutex::new(0),
        });
        // allow_preview = false ⇒ a preview deployment is refused.
        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_per_tenant("data", resolver, true, false);
        let err = match composite
            .preview_database("acme", "blog", "data", "pr1")
            .await
        {
            Ok(_) => panic!("expected a managed DB to be refused in preview"),
            Err(e) => e,
        };
        assert!(matches!(err, SqlError::Other(m) if m.contains("not available to preview")));
    }

    // A fake declared-DB fallback that resolves ONLY the names it was given (tagged
    // "DECLARED"), and `None` for everything else — so a routing test can prove the
    // composite consults it for an unmatched name before the libsql default, and does NOT
    // for a static-bound name or on the preview path (cap-req #28 B).
    struct DeclaredTagResolver {
        declared: std::collections::HashSet<&'static str>,
    }

    #[async_trait::async_trait]
    impl DeclaredDbResolver for DeclaredTagResolver {
        async fn resolve(
            &self,
            _project: &str,
            _site: &str,
            name: &str,
        ) -> Result<Option<std::sync::Arc<dyn boatramp_core::sql::SqlBackend>>, SqlError> {
            Ok(self
                .declared
                .contains(name)
                .then(|| std::sync::Arc::new(TagBackend("DECLARED")) as _))
        }
    }

    #[tokio::test]
    async fn declared_fallback_backs_the_default_binding_before_libsql() {
        use boatramp_core::sql::SqlBackends;

        // A project-declared `default` managed DB, no static binding (the mailroom case).
        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_declared_fallback(std::sync::Arc::new(DeclaredTagResolver {
                declared: ["default"].into_iter().collect(),
            }));
        // The declared fallback alone is enough to make the composite non-pass-through.
        assert!(composite.has_external());

        // `sql.open("")` default-aliases to the declared `default` → the managed backend,
        // NOT the built-in libsql default (the exact defect-B symptom, now fixed).
        assert_eq!(
            tag(composite.database("default", "s", "").await).await,
            "sql error: DECLARED"
        );
        // `sql.open("default")` reaches the same declared backend.
        assert_eq!(
            tag(composite.database("default", "s", "default").await).await,
            "sql error: DECLARED"
        );
        // A name the project did NOT declare falls through to the libsql default, isolation
        // intact.
        assert_eq!(
            tag(composite.database("default", "s", "other").await).await,
            "sql error: DEFAULT"
        );
    }

    #[tokio::test]
    async fn a_static_binding_wins_over_the_declared_fallback() {
        use boatramp_core::sql::SqlBackends;

        // Both a static external `default` AND a declared fallback claiming `default`: the
        // static (operator) binding must win (daemon-config-wins — a manifest may never
        // shadow a BYO operator binding).
        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_external("default", std::sync::Arc::new(TagBackend("STATIC")), false)
            .with_declared_fallback(std::sync::Arc::new(DeclaredTagResolver {
                declared: ["default"].into_iter().collect(),
            }));
        assert_eq!(
            tag(composite.database("default", "s", "").await).await,
            "sql error: STATIC",
            "a static operator binding must win over a project declaration"
        );
    }

    #[tokio::test]
    async fn declared_fallback_is_not_consulted_on_the_preview_path() {
        use boatramp_core::sql::SqlBackends;

        // A declared managed DB lowers with allow_preview = false, so a preview deployment
        // must get the isolated libsql preview DB, never the live managed data.
        let composite = CompositeSqlBackends::new(std::sync::Arc::new(DefaultBackends))
            .with_declared_fallback(std::sync::Arc::new(DeclaredTagResolver {
                declared: ["default"].into_iter().collect(),
            }));
        assert_eq!(
            tag(composite.preview_database("default", "s", "", "pr1").await).await,
            "sql error: DEFAULT",
            "a preview must not reach the declared managed DB"
        );
    }
}
