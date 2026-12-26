//! The compute **managed-DB DSN** binding resolver (PLAN-compute-managed-db-dsn, Phase 1).
//!
//! A plain container / micro-VM workload cannot import the WASI `sql` host interface a
//! handler uses, and the per-node **sql-shim** ([`crate::sql_shim`]) only speaks libsql's
//! hrana-over-HTTP — which an off-the-shelf Postgres/MySQL driver can't use. So a workload
//! bound to a boatramp-managed **co-located Postgres/MySQL** database gets, instead, a
//! **real `postgres://` / `mysql://` DSN** injected into its env, built from the DB's
//! internal-DNS endpoint + the unsealed per-tenant managed credential. An off-the-shelf
//! app / ORM / migration tool with a standard driver then Just Works — no boatramp shim or
//! token to understand.
//!
//! ## Branch by backend kind (no regression)
//!
//! This resolver takes the `sql` resolver slot and WRAPS the libsql sql-shim. For each
//! `sql` binding it resolves the live [`ExternalDatabaseConfig`] through the SAME merge
//! point the runtime uses ([`resolve_binding`]) and auto-detects the backend:
//!
//! - a **managed co-located Postgres/MySQL** DB (a compute-backed binding an engine
//!   recognizes) → compose + inject a real DSN here;
//! - a **per-site libsql** default (or any other `sql` binding the managed path does not
//!   own) → delegate to the wrapped sql-shim (endpoint + token), exactly as before.
//!
//! Auto-detection is safe: nothing relies on the shim path for a co-located pg/mysql
//! binding (it would hand a libsql client a Postgres backend — a wire/dialect mismatch, and
//! not a documented path), and the site-default libsql binding resolves to no `databases`
//! entry, so it falls through to the shim untouched.
//!
//! ## Operator-templatable env
//!
//! The operator (who manages the workload) decides exactly what env the workload receives.
//! The resolved connection is exposed as template variables the operator references from
//! the workload's own `env:` map:
//!
//! - `{{sql.host}}` `{{sql.port}}` `{{sql.user}}` `{{sql.password}}` `{{sql.database}}`,
//!   the ready-made `{{sql.dsn}}`, and the migration/DDL identity
//!   `{{sql.migration_user}}` `{{sql.migration_password}}` `{{sql.migration_dsn}}`;
//! - a named binding `sql:analytics` also under `{{sql.analytics.*}}`;
//! - a referenced sealed secret `{{secret.<NAME>}}` (unsealed SERVER-SIDE here).
//!
//! An operator writes e.g.
//! `SIMERTEC_DATABASE_URL = "postgres://{{sql.user}}:{{sql.password}}@{{sql.host}}:{{sql.port}}/{{sql.database}}?sslmode=require"`,
//! or discrete `PGHOST={{sql.host}}` … or any mix of DB parts, static params, and a sealed
//! secret. A value containing a `{{…}}` placeholder is rendered here and REPLACES the raw
//! template at launch (see `launch_one`); a hand-set literal is left untouched.
//!
//! ## Default (simple case Just Works)
//!
//! A workload that references no template still gets the binding's `url_env` (the full
//! runtime DSN) + `migration_url_env` (the DDL-identity DSN) injected, so the simple case
//! needs no template. Templating is the general mechanism; these are the defaults.
//!
//! ## Dynamic per-replica credential (Phase 2, now WIRED)
//!
//! For a **Shared**, non-default, project-scoped managed binding served as the owner
//! (`serve_as: owner`) the DSN's RUNTIME identity is a
//! DYNAMIC, per-replica role minted at launch and dropped at stop (anchored to a stable owner
//! role) — [`crate::dynamic_creds`]. The reconcile mints it (via
//! [`ManagedDbEnvResolver::mint_dynamic_db_cred`](boatramp_core::compute::ManagedDbEnvResolver))
//! BEFORE binding resolution; here [`resolve_dynamic_credential`] reads the freshly-sealed role
//! back and the runtime DSN carries IT instead of the static per-tenant credential. Every cell
//! where phase 2 does not apply (the default `serve_as: non-owner` posture, the reserved `default`
//! tenant, `Single` isolation, a `Site` scope, a bring-your-own `url_env` binding) falls back to the static Runtime credential, exactly
//! as before. The migration/DDL identity always stays the static owner-role credential.

#![cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use boatramp_core::compute::{
    BindingKind, ComputeBinding, ComputeBindingResolver, SurfaceContribution, compute_instance_id,
};
use boatramp_core::deploy::DeployStore;
use boatramp_core::envelope::KeyEnvelope;
use boatramp_core::kv::KvStore;
use boatramp_core::secret_store::SecretStore;
use boatramp_storage::ExternalSqlKind;

use crate::config::ExternalDatabaseConfig;
use crate::dynamic_creds::resolve_dynamic_credential;
use crate::managed_db_declare::resolve_binding;
use crate::managed_env_template::apply_env_render;
use crate::tenant_sql::{ConnRole, NodeTenantSqlResolver, SqlConnParts};

/// Resolves a workload's `sql` [`ComputeBinding`]s, injecting a real `postgres://` /
/// `mysql://` DSN for a managed co-located Postgres/MySQL target and delegating every other
/// `sql` binding (per-site libsql, external) to the wrapped sql-shim. See the module docs.
pub struct ManagedDbDsnResolver {
    /// The node-static handler `sql` `databases` map — the daemon side of the
    /// [`resolve_binding`] merge point.
    databases: BTreeMap<String, ExternalDatabaseConfig>,
    deploy: DeployStore,
    kv: Arc<dyn KvStore>,
    /// The `[secrets]` envelope — unseals the per-tenant managed credential AND any
    /// `{{secret.<NAME>}}` the operator references. Server-side only.
    envelope: Arc<dyn KeyEnvelope>,
    /// The project-scoped sealed-secret store for `{{secret.<NAME>}}`. `None` ⇒ secret
    /// references cannot be resolved (the render fails closed for that value).
    secret_store: Option<Arc<SecretStore>>,
    /// The wrapped libsql sql-shim resolver — the fallback for any `sql` binding the managed
    /// path does not own. `None` ⇒ no shim configured (a libsql binding then gets no env).
    shim: Option<Arc<dyn ComputeBindingResolver>>,
    /// The host-side database relay, when this node runs it: a `tenant: shared` binding's DSN then
    /// names `<server>.shared.<domain>:<relay port>` (the relay), never the server itself.
    relay: Option<RelayDsn>,
}

/// Where a shared server's consumers reach it through the database relay.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RelayDsn {
    /// The internal DNS domain (`<alias>.shared.<domain>`).
    pub domain: String,
    /// The relay port range (`compute.db_relay_ports`).
    pub ports: std::ops::RangeInclusive<u16>,
    /// Which ports the relay listens on (a consumer of a server whose port it does not hold gets
    /// no DSN).
    pub availability: crate::db_relay::RelayAvailability,
}

impl RelayDsn {
    /// Consumers reach servers at `<alias>.shared.<domain>` on a port from `ports`, while
    /// `availability` lists it as held.
    #[must_use]
    pub fn new(
        domain: impl Into<String>,
        ports: std::ops::RangeInclusive<u16>,
        availability: crate::db_relay::RelayAvailability,
    ) -> Self {
        Self {
            domain: domain.into(),
            ports,
            availability,
        }
    }
}

/// A managed-DB `sql` binding resolved to its runtime + migration connection parts.
struct ManagedBinding {
    binding: ComputeBinding,
    runtime: SqlConnParts,
    migration: SqlConnParts,
}

impl ManagedDbDsnResolver {
    /// Wrap the libsql sql-shim (`shim`) with the managed-DB DSN path. `databases` is the
    /// node-static handler `sql` config; `secret_store` backs `{{secret.<NAME>}}`
    /// (`None` ⇒ unavailable). An `envelope` is required (it unseals the managed credential).
    pub fn wrap(
        shim: Option<Arc<dyn ComputeBindingResolver>>,
        databases: BTreeMap<String, ExternalDatabaseConfig>,
        deploy: DeployStore,
        kv: Arc<dyn KvStore>,
        envelope: Arc<dyn KeyEnvelope>,
        secret_store: Option<Arc<SecretStore>>,
    ) -> Self {
        Self {
            databases,
            deploy,
            kv,
            envelope,
            secret_store,
            shim,
            relay: None,
        }
    }

    /// Route `tenant: shared` bindings through the database relay (see [`RelayDsn`]).
    #[must_use]
    pub fn with_db_relay(mut self, relay: Option<RelayDsn>) -> Self {
        self.relay = relay;
        self
    }

    /// Resolve `binding` to its managed-DB connection parts (runtime + migration), or
    /// `Ok(None)` when it is NOT a managed co-located Postgres/MySQL binding (so the caller
    /// delegates it to the wrapped shim). `Err` is a resolution failure (surfaced, never
    /// guessed) — the binding is then skipped (its env is not injected) so the workload
    /// fails loudly rather than receiving a half-built DSN.
    /// Whether a `sql` binding is the wrapped shim's (not a managed co-located Postgres/MySQL),
    /// decided from the declaration alone — never provisioning. Unreadable ⇒ `false` (nothing is
    /// handed on for it).
    async fn is_shim_owned(&self, project: &str, binding: &ComputeBinding) -> bool {
        match resolve_binding(&self.databases, &self.deploy, project, &binding.name).await {
            Ok(None) => true,
            Ok(Some(cfg)) => NodeTenantSqlResolver::new(
                self.deploy.clone(),
                self.kv.clone(),
                self.envelope.clone(),
                &cfg,
            )
            .is_none(),
            Err(_) => false,
        }
    }

    async fn resolve_managed(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        binding: &ComputeBinding,
    ) -> Result<Option<ManagedBinding>, String> {
        let cfg = match resolve_binding(&self.databases, &self.deploy, project, &binding.name).await
        {
            Ok(Some(cfg)) => cfg,
            // Not declared (e.g. the site-default libsql database) — shim owns it.
            Ok(None) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        // `NodeTenantSqlResolver::new` returns `Some` IFF the binding is a compute-backed
        // Postgres/MySQL (an engine it recognizes) — which is EXACTLY the managed co-located
        // DSN path. A libsql or external (`url_env`) binding returns `None` → shim owns it.
        let Some(resolver) = NodeTenantSqlResolver::new(
            self.deploy.clone(),
            self.kv.clone(),
            self.envelope.clone(),
            &cfg,
        ) else {
            return Ok(None);
        };
        // The compute binding's tenant is `(project, site = workload)` — the SAME tenant a
        // handler for that workload would resolve (the shim passes `workload` as the site),
        // so a workload can never reach another tenant's database.
        //
        // PROVISION FIRST, then read: the DSN path never mints a credential. Provisioning is the
        // one place a tenant's credential is minted, and it refuses a database / roles /
        // credentials this project incarnation did not create (the adoption guard); the
        // connection parts below then only READ the credential provisioning vouched for.
        crate::tenant_sql::ensure_tenant_provisioned(
            &self.deploy,
            &self.kv,
            &self.envelope,
            &cfg,
            project,
            workload,
        )
        .await?;
        let mut runtime = resolver
            .connection_parts(project, workload, ConnRole::Runtime)
            .await
            .map_err(|e| e.to_string())?;
        let mut migration = resolver
            .connection_parts(project, workload, ConnRole::Migration)
            .await
            .map_err(|e| e.to_string())?;
        // Phase 2: if a DYNAMIC per-replica role was minted for this replica (the reconcile mints
        // it BEFORE binding resolution for a Shared, non-default, project-scoped binding), the
        // runtime identity is that short-lived role — the DSN then carries it instead of the static
        // per-tenant credential. `Ok(None)` (not yet minted, or a cell where phase 2 does not apply)
        // ⇒ keep the static Runtime credential, exactly as Phase 1. A read error is surfaced (the
        // binding is then skipped, fail-closed) rather than silently serving the static cred.
        let instance_id = compute_instance_id(project, workload, replica);
        if let Some(dynamic) =
            resolve_dynamic_credential(&self.kv, &self.envelope, &cfg, project, &instance_id)
                .await?
        {
            // Only the RUNTIME identity rotates; host/port stay the tenant DB's, and the dynamic
            // role's database IS this tenant's database. The MIGRATION/DDL identity stays the
            // static owner-role credential (the dynamic role operates AS the owner).
            runtime.user = dynamic.role;
            runtime.password = dynamic.password;
            runtime.database = dynamic.database;
        }
        // A shared server is reached through the host-side relay (identity + tenancy checked per
        // connection), by a name that resolves to the relay on every backend.
        if let Some(relay) = &self.relay
            && matches!(cfg.tenant, crate::config::TenantIsolation::Shared)
            && let Some(server) = cfg.compute.as_deref().filter(|c| !c.is_empty())
        {
            let port = crate::db_relay::relay_port(&self.kv, server, &relay.ports).await?;
            if !relay.availability.is_available(port) {
                return Err(format!(
                    "the database relay does not hold port {port} for shared server {server:?} \
                     (another process holds it, or the relay is not running): no DSN until it does"
                ));
            }
            if binding.uses_unix_socket() {
                // The project's socket directory, mounted at DB_SOCKET_DIR in its containers.
                let engine = if matches!(runtime.kind, ExternalSqlKind::Postgres) {
                    boatramp_db_relay::Engine::Postgres
                } else {
                    boatramp_db_relay::Engine::Mysql
                };
                let socket = boatramp_db_relay::socket_path(
                    std::path::Path::new(boatramp_core::compute::DB_SOCKET_DIR),
                    engine,
                    port,
                )
                .to_string_lossy()
                .into_owned();
                for parts in [&mut runtime, &mut migration] {
                    parts.host = boatramp_core::compute::DB_SOCKET_DIR.to_string();
                    parts.port = port;
                    parts.socket = Some(socket.clone());
                }
            } else {
                let host = boatramp_core::compute::shared_db_host(server, &relay.domain);
                runtime.host.clone_from(&host);
                runtime.port = port;
                migration.host = host;
                migration.port = port;
            }
        }
        // `require_auth=scram-sha-256` only when this binding opts in.
        runtime.require_auth = binding.requires_auth();
        migration.require_auth = binding.requires_auth();
        Ok(Some(ManagedBinding {
            binding: binding.clone(),
            runtime,
            migration,
        }))
    }

    /// Build this resolver's [`SurfaceContribution`] — the `{{sql.*}}` template variables + the
    /// managed DSN defaults — and MERGE the wrapped shim's contribution for every `sql` binding
    /// the managed path does not own (per-site libsql, external). No rendering / secret unsealing
    /// happens here: the unified render stage ([`apply_env_render`]) renders the operator `env`
    /// once against the UNION of every surface's vars, so a value may interleave `{{sql.*}}` with
    /// `{{kv.*}}`/`{{blob.*}}`/`{{secret.*}}`. The managed path registers no per-replica state (the
    /// dynamic credential is minted by the reconcile's `mint_dynamic_db_cred` hook and read back in
    /// [`resolve_managed`](Self::resolve_managed)); the shim's contribution registers its libsql
    /// token. `workload_env` is unused for the sql surface's own vars but threaded to the shim.
    async fn contribution(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
        workload_env: &BTreeMap<String, String>,
    ) -> SurfaceContribution {
        // 1. Classify each `sql` binding: managed co-located pg/mysql vs shim-owned.
        let mut managed: Vec<ManagedBinding> = Vec::new();
        let mut shim_bindings: Vec<ComputeBinding> = Vec::new();
        for binding in bindings {
            if binding.kind != BindingKind::Sql {
                // Not ours — the chained blob/kv/messaging resolvers own the other kinds.
                continue;
            }
            match self
                .resolve_managed(project, workload, replica, binding)
                .await
            {
                Ok(Some(m)) => managed.push(m),
                Ok(None) => shim_bindings.push(binding.clone()),
                Err(e) => tracing::warn!(
                    %project,
                    %workload,
                    binding = %binding.name,
                    error = %e,
                    "managed-db DSN: binding resolve failed; skipping (no env injected)"
                ),
            }
        }

        let mut out = SurfaceContribution::default();

        // 2. `{{sql.*}}` template variables from the managed bindings.
        let single = managed.len() == 1;
        for m in &managed {
            // `sql.<name>` for a named binding; bare `sql` for the empty-name (site default)
            // binding OR the sole managed binding (the common single case, so `sql:app` still
            // answers `{{sql.host}}`).
            if m.binding.name.is_empty() || single {
                register_parts(&mut out.vars, "sql", &m.runtime, &m.migration);
            }
            if !m.binding.name.is_empty() {
                register_parts(
                    &mut out.vars,
                    &format!("sql.{}", m.binding.name),
                    &m.runtime,
                    &m.migration,
                );
            }
        }

        // 3. Defaults (simple case): the runtime `url_env` DSN is ALWAYS injected. Under the owner
        // serving posture (`serve_as: owner`) it is the phase-2 per-replica dynamic role operating AS
        // the tenant's owner, so a self-migrating app (WordPress-style) can CREATE/ALTER its own
        // schema with it (objects owned by the stable owner) and revoke-on-stop cuts a stopped or
        // compromised replica off. Under the default non-owner posture it is the static NON-OWNER
        // runtime role (plain `ENABLE` RLS binds it): DML only, DDL through the migration DSN. The separate owner-login MIGRATION DSN is OPT-IN:
        // injected ONLY when the workload EXPLICITLY names its `migration_url_env` (i.e. declares it
        // runs a distinct migration step). Off by default (MEDIUM-2) so a never-revoked owner login is
        // not left sitting in every long-running serving replica's env. The render stage still injects
        // each only for a key the operator did not already set.
        for m in &managed {
            out.defaults.push((m.binding.url_env(), m.runtime.dsn()));
            if m.binding.migration_url_env.is_some() {
                out.defaults
                    .push((m.binding.migration_url_env(), m.migration.dsn()));
            }
        }

        // 4. Merge the wrapped sql-shim's contribution for every shim-owned `sql` binding (per-site
        // libsql, external) — endpoint + token, exactly as before (it registers its own token).
        if let Some(shim) = &self.shim
            && !shim_bindings.is_empty()
        {
            out.merge(
                shim.contribute(project, workload, replica, &shim_bindings, workload_env)
                    .await,
            );
        }
        out
    }
}

#[async_trait]
impl ComputeBindingResolver for ManagedDbDsnResolver {
    async fn resolve(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
    ) -> Vec<(String, String)> {
        // No operator env available: the shim's libsql tokens + the managed defaults, without
        // rendering. (A running replica's tokens are re-registered through `reregister`, which
        // never provisions.)
        self.contribution(project, workload, replica, bindings, &BTreeMap::new())
            .await
            .defaults
    }

    async fn resolve_with_env(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
        workload_env: &BTreeMap<String, String>,
    ) -> Vec<(String, String)> {
        // Standalone render (also the direct-test path): gather the sql-surface contribution, then
        // run the SHARED render stage against it. In production the top-level `RenderStageResolver`
        // calls `contribute` across ALL surfaces and renders once; this renders the sql surface
        // alone (its own `secret_store` backs `{{secret.*}}`).
        let contribution = self
            .contribution(project, workload, replica, bindings, workload_env)
            .await;
        apply_env_render(
            project,
            workload,
            workload_env,
            contribution,
            self.secret_store.as_ref(),
        )
        .await
    }

    async fn contribute(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
        workload_env: &BTreeMap<String, String>,
    ) -> SurfaceContribution {
        self.contribution(project, workload, replica, bindings, workload_env)
            .await
    }

    async fn unavailable(
        &self,
        project: &str,
        workload: &str,
        bindings: &[ComputeBinding],
    ) -> Option<String> {
        // A `tenant: shared` binding reaches its server through the relay: unavailable while the
        // relay does not hold the server's port.
        if let Some(relay) = &self.relay {
            for binding in bindings.iter().filter(|b| b.kind == BindingKind::Sql) {
                let Ok(Some(cfg)) =
                    resolve_binding(&self.databases, &self.deploy, project, &binding.name).await
                else {
                    continue;
                };
                if !matches!(cfg.tenant, crate::config::TenantIsolation::Shared)
                    || !cfg.is_managed_credential()
                {
                    continue;
                }
                let Some(server) = cfg.compute.as_deref().filter(|c| !c.is_empty()) else {
                    continue;
                };
                match crate::db_relay::relay_port(&self.kv, server, &relay.ports).await {
                    Ok(port) if relay.availability.is_available(port) => {}
                    Ok(port) => {
                        return Some(format!(
                            "the database relay does not hold port {port} for shared server \
                             {server:?} (another process holds it, or the relay is not running)"
                        ));
                    }
                    Err(e) => return Some(e),
                }
            }
        }
        // The sql-shim serves only the `sql` bindings the managed path does not own (per-site
        // libsql, external): only those wait on its port.
        let Some(shim) = &self.shim else {
            return None;
        };
        let mut shim_owned = Vec::new();
        for binding in bindings {
            if binding.kind == BindingKind::Sql && self.is_shim_owned(project, binding).await {
                shim_owned.push(binding.clone());
            }
        }
        if shim_owned.is_empty() {
            return None;
        }
        shim.unavailable(project, workload, &shim_owned).await
    }

    async fn shared_servers(
        &self,
        default_workloads: &std::collections::BTreeSet<String>,
    ) -> std::collections::BTreeSet<String> {
        // Every `Shared` managed server: a configured binding's `compute`, and the derived server
        // of every `tenant: shared` declaration in any project (registered under `default`).
        let mut out = std::collections::BTreeSet::new();
        for cfg in self.databases.values() {
            if let Some(compute) = cfg.compute.as_deref().filter(|c| !c.is_empty())
                && cfg.is_managed_credential()
                && matches!(cfg.tenant, crate::config::TenantIsolation::Shared)
                && default_workloads.contains(compute)
            {
                out.insert(compute.to_string());
            }
        }
        if let Ok(projects) = self.deploy.list_projects().await {
            for owner in projects {
                let Ok(declarations) = self
                    .deploy
                    .list_project_databases(boatramp_core::project::ProjectRef::new(&owner.name))
                    .await
                else {
                    continue;
                };
                for db in &declarations {
                    let lowered = crate::managed_db_declare::lower(&owner.name, db);
                    let derived =
                        crate::managed_db_declare::derived_workload(&owner.name, &db.name);
                    if matches!(lowered.tenant, crate::config::TenantIsolation::Shared)
                        && default_workloads.contains(&derived)
                    {
                        out.insert(derived);
                    }
                }
            }
        }
        out
    }

    async fn release(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
    ) {
        // The managed-DB DSN path registers no per-replica state (the credential is static
        // and sealed), so there is nothing of ours to release. Delegate to the shim so its
        // libsql tokens are revoked. (Deregistering a token the managed path never
        // registered is a harmless no-op.)
        if let Some(shim) = &self.shim {
            shim.release(project, workload, replica, bindings).await;
        }
    }
    fn token_key_fingerprint(&self) -> Option<String> {
        self.shim
            .as_ref()
            .and_then(|shim| shim.token_key_fingerprint())
    }

    async fn reregister(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
    ) -> boatramp_core::compute::Reregistration {
        // The managed path holds no per-replica registration (its credential is sealed and
        // static), so only the shim's own bindings are handed on — classified WITHOUT provisioning
        // anything (a running replica never triggers a provision from here).
        let Some(shim) = &self.shim else {
            return boatramp_core::compute::Reregistration::NotMine;
        };
        let mut shim_bindings = Vec::new();
        for binding in bindings {
            if binding.kind == BindingKind::Sql && self.is_shim_owned(project, binding).await {
                shim_bindings.push(binding.clone());
            }
        }
        if shim_bindings.is_empty() {
            return boatramp_core::compute::Reregistration::NotMine;
        }
        shim.reregister(project, workload, replica, &shim_bindings)
            .await
    }
}

/// Register a managed binding's parts under a template namespace `ns`: the runtime
/// identity as `<ns>.{host,port,user,password,database,dsn}` and the migration/DDL identity
/// as `<ns>.{migration_user,migration_password,migration_dsn}` (host/port are shared).
fn register_parts(
    vars: &mut BTreeMap<String, String>,
    ns: &str,
    runtime: &SqlConnParts,
    migration: &SqlConnParts,
) {
    vars.insert(format!("{ns}.host"), runtime.host.clone());
    vars.insert(format!("{ns}.port"), runtime.port.to_string());
    vars.insert(format!("{ns}.user"), runtime.user.clone());
    vars.insert(format!("{ns}.password"), runtime.password.clone());
    vars.insert(format!("{ns}.database"), runtime.database.clone());
    vars.insert(format!("{ns}.dsn"), runtime.dsn());
    if let Some(socket) = &runtime.socket {
        vars.insert(format!("{ns}.socket"), socket.clone());
    }
    vars.insert(format!("{ns}.migration_user"), migration.user.clone());
    vars.insert(
        format!("{ns}.migration_password"),
        migration.password.clone(),
    );
    vars.insert(format!("{ns}.migration_dsn"), migration.dsn());
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- end-to-end resolve_with_env over a managed co-located Postgres ----

    use async_trait::async_trait as _async_trait;
    use boatramp_core::envelope::EnvelopeError;
    use boatramp_core::kv::MemoryKv;
    use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};
    use std::sync::Mutex;

    /// A reversible test "envelope" (NOT encryption) — the managed credential round-trips.
    struct RevEnvelope;
    #[_async_trait]
    impl KeyEnvelope for RevEnvelope {
        async fn wrap(&self, p: &[u8]) -> std::result::Result<Vec<u8>, EnvelopeError> {
            Ok(p.iter().rev().copied().collect())
        }
        async fn unwrap(&self, w: &[u8]) -> std::result::Result<Vec<u8>, EnvelopeError> {
            Ok(w.iter().rev().copied().collect())
        }
    }

    /// A no-op object store so a `DeployStore` can be built (only its KV paths are used).
    struct NullStorage;
    #[_async_trait]
    impl Storage for NullStorage {
        async fn get(&self, _: &str) -> std::result::Result<GetObject, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn get_range(
            &self,
            _: &str,
            _: u64,
            _: Option<u64>,
        ) -> std::result::Result<GetObject, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn put(
            &self,
            _: &str,
            _: ByteStream,
            _: PutMeta,
        ) -> std::result::Result<ObjectMeta, StorageError> {
            Err(StorageError::unsupported("null"))
        }
        async fn head(&self, _: &str) -> std::result::Result<ObjectMeta, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn delete(&self, _: &str) -> std::result::Result<(), StorageError> {
            Ok(())
        }
        async fn list(&self, _: &str) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
            Ok(Vec::new())
        }
    }

    /// A fake sql-shim: records the bindings it was asked to resolve and returns a sentinel
    /// env, so a test can prove a non-managed (libsql/external) `sql` binding is delegated to
    /// the shim rather than given a DSN.
    #[derive(Default)]
    struct FakeShim {
        seen: Mutex<Vec<String>>,
        reregistered: Mutex<Vec<String>>,
    }
    #[async_trait]
    impl ComputeBindingResolver for FakeShim {
        async fn resolve(
            &self,
            _project: &str,
            _workload: &str,
            _replica: u32,
            bindings: &[ComputeBinding],
        ) -> Vec<(String, String)> {
            let mut out = Vec::new();
            let mut seen = self.seen.lock().unwrap();
            for b in bindings {
                seen.push(b.name.clone());
                out.push((format!("SHIM_{}", b.name), "shim-endpoint".to_string()));
            }
            out
        }
        /// A shim whose port is not held: every sql binding it is asked about waits.
        async fn unavailable(&self, _: &str, _: &str, b: &[ComputeBinding]) -> Option<String> {
            (!b.is_empty()).then(|| "sql-shim port not held".to_string())
        }
        async fn release(&self, _: &str, _: &str, _: u32, _: &[ComputeBinding]) {}
        async fn reregister(
            &self,
            _project: &str,
            _workload: &str,
            _replica: u32,
            bindings: &[ComputeBinding],
        ) -> boatramp_core::compute::Reregistration {
            self.reregistered
                .lock()
                .unwrap()
                .extend(bindings.iter().map(|b| b.name.clone()));
            boatramp_core::compute::Reregistration::Restored
        }
    }

    /// The sql-shim's unavailability holds back only the bindings it serves: a managed database
    /// consumer (its DSN comes from the managed path) is not blocked by it.
    #[tokio::test]
    async fn an_unheld_sql_shim_port_blocks_only_shim_served_bindings() {
        let (_shim, resolver) = resolver();
        assert_eq!(
            resolver
                .unavailable("acme", "web", &[sql_binding("app")])
                .await,
            None,
            "a managed binding does not wait on the sql-shim"
        );
        assert!(
            resolver
                .unavailable("acme", "web", &[sql_binding("site-libsql")])
                .await
                .is_some(),
            "a shim-served binding does"
        );
        assert!(
            resolver
                .unavailable(
                    "acme",
                    "web",
                    &[sql_binding("app"), sql_binding("site-libsql")]
                )
                .await
                .is_some()
        );
    }

    fn pg_binding_cfg() -> ExternalDatabaseConfig {
        ExternalDatabaseConfig {
            kind: "postgres".into(),
            compute: Some("pg".into()),
            database: Some("appdb".into()),
            user: Some("app".into()),
            tenant: crate::config::TenantIsolation::Single,
            tenant_scope: crate::config::TenantScope::Project,
            ..Default::default()
        }
    }

    /// Build a resolver with one managed Postgres `databases` entry named "app", wrapping a
    /// `FakeShim`.
    fn resolver() -> (Arc<FakeShim>, ManagedDbDsnResolver) {
        let (shim, resolver, _kv) = resolver_with_kv();
        (shim, resolver)
    }

    fn resolver_with_kv() -> (Arc<FakeShim>, ManagedDbDsnResolver, Arc<dyn KvStore>) {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects_blocking(&kv, crate::managed_sql::TEST_PROJECTS);
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let envelope: Arc<dyn KeyEnvelope> = Arc::new(RevEnvelope);
        let shim = Arc::new(FakeShim::default());
        let databases = BTreeMap::from([("app".to_string(), pg_binding_cfg())]);
        let resolver = ManagedDbDsnResolver::wrap(
            Some(shim.clone()),
            databases,
            deploy,
            kv.clone(),
            envelope,
            None,
        );
        (shim, resolver, kv)
    }

    /// Re-registering a running replica hands ONLY the shim's own (libsql / undeclared) `sql`
    /// bindings to the shim, and never provisions the managed one (nothing is written).
    #[tokio::test]
    async fn reregister_hands_only_shim_bindings_on_and_never_provisions() {
        let (shim, resolver, kv) = resolver_with_kv();
        let before = kv.list_prefix("").await.unwrap();
        let out = resolver
            .reregister(
                "acme",
                "simertec",
                0,
                &[sql_binding("app"), sql_binding("logs")],
            )
            .await;
        assert_eq!(out, boatramp_core::compute::Reregistration::Restored);
        assert_eq!(shim.reregistered.lock().unwrap().as_slice(), ["logs"]);
        assert_eq!(
            kv.list_prefix("").await.unwrap(),
            before,
            "re-registration provisions nothing"
        );
        // Only managed bindings: nothing of the shim's.
        let (shim, managed_only) = super::tests::resolver();
        assert_eq!(
            managed_only
                .reregister("acme", "simertec", 0, &[sql_binding("app")])
                .await,
            boatramp_core::compute::Reregistration::NotMine
        );
        assert!(shim.reregistered.lock().unwrap().is_empty());
    }

    fn sql_binding(name: &str) -> ComputeBinding {
        ComputeBinding::new(BindingKind::Sql).with_name(name)
    }

    /// HIGH-1 (round 3): the DSN path never MINTS a credential. It provisions the tenant first
    /// through the guarded path (for a Single tenant: registers its dedicated server, mints its
    /// credential with an ownership marker) and then only reads — and a credential an earlier
    /// project of the same name left behind (no marker for this incarnation) yields NO DSN.
    #[tokio::test]
    async fn the_dsn_path_provisions_first_and_never_adopts_a_foreign_credential() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, crate::managed_sql::TEST_PROJECTS).await;
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let envelope: Arc<dyn KeyEnvelope> = Arc::new(RevEnvelope);
        for name in ["fresh", "reborn"] {
            deploy
                .put_project(&boatramp_core::project::Project {
                    version: 1,
                    name: name.into(),
                    created_at: 1,
                    meta: Default::default(),
                    config: Default::default(),
                    secrets_ref: None,
                })
                .await
                .unwrap();
        }
        let resolver = ManagedDbDsnResolver::wrap(
            None,
            BTreeMap::from([("app".to_string(), pg_binding_cfg())]),
            deploy.clone(),
            kv.clone(),
            envelope.clone(),
            None,
        );
        let env = BTreeMap::new();
        let creds = crate::managed_sql::ManagedSqlCredentials::new(kv.clone(), envelope.clone());

        // A fresh project: provisioned by the DSN resolve, then served.
        let out = resolver
            .resolve_with_env("fresh", "simertec", 0, &[sql_binding("app")], &env)
            .await;
        assert!(get(&out, "BOATRAMP_SQL_URL").is_some(), "{out:?}");
        let wl = format!(
            "pg-{}",
            boatramp_storage::tenant_provision::sanitize_ident("fresh")
        );
        assert_eq!(
            creds.state("fresh", &wl).await.unwrap(),
            crate::managed_sql::CredState::Owned { provisioned: true },
            "the credential was minted by PROVISIONING (marker written, provisioning complete)"
        );

        // A re-created name carrying an earlier incarnation's unmarked credential: refused.
        let wl = format!(
            "pg-{}",
            boatramp_storage::tenant_provision::sanitize_ident("reborn")
        );
        kv.put(&format!("managed-sql-cred/reborn/{wl}"), b"dlo".to_vec())
            .await
            .unwrap();
        let out = resolver
            .resolve_with_env("reborn", "simertec", 0, &[sql_binding("app")], &env)
            .await;
        assert!(
            get(&out, "BOATRAMP_SQL_URL").is_none(),
            "a foreign credential must never yield a DSN: {out:?}"
        );
        assert!(
            kv.get(&format!("managed-sql-owned/reborn/{wl}"))
                .await
                .unwrap()
                .is_none()
        );
    }

    /// A Shared, project-scoped managed Postgres binding — the ONE shape phase 2's dynamic
    /// per-replica role applies to.
    fn shared_pg_binding_cfg() -> ExternalDatabaseConfig {
        ExternalDatabaseConfig {
            kind: "postgres".into(),
            compute: Some("pg".into()),
            database: Some("appdb".into()),
            user: Some("postgres".into()),
            tenant: crate::config::TenantIsolation::Shared,
            tenant_scope: crate::config::TenantScope::Project,
            // Phase 2's operate-as-owner dynamic role applies only under the owner posture.
            serve_as: crate::config::ServeAs::Owner,
            ..Default::default()
        }
    }

    /// A resolver over one Shared managed Postgres `databases` entry named "app", returning the kv +
    /// envelope so a test can seal a dynamic credential the resolver then reads back.
    fn shared_resolver() -> (ManagedDbDsnResolver, Arc<dyn KvStore>, Arc<dyn KeyEnvelope>) {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects_blocking(&kv, crate::managed_sql::TEST_PROJECTS);
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let envelope: Arc<dyn KeyEnvelope> = Arc::new(RevEnvelope);
        let shim = Arc::new(FakeShim::default());
        let databases = BTreeMap::from([("app".to_string(), shared_pg_binding_cfg())]);
        let resolver = ManagedDbDsnResolver::wrap(
            Some(shim),
            databases,
            deploy,
            kv.clone(),
            envelope.clone(),
            None,
        );
        (resolver, kv, envelope)
    }

    /// Provision `acme`'s Shared tenant the way `provision_shared` leaves it (login + owner
    /// credentials minted, provisioning complete) — no live server in a unit test, so the DDL half
    /// is skipped and the DSN path's guarded provisioning finds it done.
    async fn provision_acme_shared(kv: &Arc<dyn KvStore>, envelope: &Arc<dyn KeyEnvelope>) {
        let creds = crate::managed_sql::ManagedSqlCredentials::new(kv.clone(), envelope.clone());
        let ident = boatramp_storage::tenant_provision::sanitize_ident("acme");
        creds
            .mint("acme", &format!("pg/{ident}"), true)
            .await
            .unwrap();
        creds
            .mint("acme", &format!("pg/{ident}/owner"), true)
            .await
            .unwrap();
    }

    fn get<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
        env.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// A managed Postgres binding with a templated `env` value: the template is rendered
    /// SERVER-SIDE to a real DSN, AND the discrete `url_env`/`migration_url_env` defaults are
    /// injected. No shim call (the binding is managed, not libsql).
    #[tokio::test]
    async fn managed_pg_renders_template_and_injects_defaults() {
        let (shim, resolver) = resolver();
        let env = BTreeMap::from([(
            "SIMERTEC_DATABASE_URL".to_string(),
            "postgres://{{sql.user}}:{{sql.password}}@{{sql.host}}:{{sql.port}}/{{sql.database}}?sslmode=require"
                .to_string(),
        )]);
        let out = resolver
            .resolve_with_env("acme", "simertec", 0, &[sql_binding("app")], &env)
            .await;

        // The operator template is rendered to a real DSN (host = the per-tenant managed DB
        // workload's internal-DNS name, `pg-acme_<hash>`).
        let rendered = get(&out, "SIMERTEC_DATABASE_URL").expect("template rendered");
        assert!(rendered.starts_with("postgres://app:"));
        assert!(
            rendered.contains("@pg-acme"),
            "host is the per-tenant DB workload: {rendered}"
        );
        assert!(
            rendered.ends_with(":5432/appdb?sslmode=require"),
            "{rendered}"
        );
        // The discrete defaults are injected too (simple case Just Works).
        let default_url = get(&out, "BOATRAMP_SQL_URL").expect("default url_env injected");
        assert!(default_url.starts_with("postgres://app:"));
        assert!(default_url.contains("@pg-acme"));
        assert!(default_url.ends_with(":5432/appdb"));
        // MEDIUM-2: the separate owner-login migration DSN is OPT-IN (this binding leaves
        // `migration_url_env` unset), so it is NOT injected by default — the runtime DSN above
        // serves a self-migrating app (operate-as-owner), and revoke-on-stop cuts it off.
        assert!(
            get(&out, "BOATRAMP_SQL_URL_MIGRATION").is_none(),
            "the migration DSN is opt-in; an unset migration_url_env must NOT inject it"
        );
        // The managed binding was NEVER delegated to the shim.
        assert!(shim.seen.lock().unwrap().is_empty());
    }

    /// The simple case: no template at all still injects the full runtime DSN + migration DSN.
    #[tokio::test]
    async fn managed_pg_default_injection_with_no_template() {
        let (_shim, resolver) = resolver();
        let out = resolver
            .resolve_with_env(
                "acme",
                "simertec",
                0,
                &[sql_binding("app")],
                &BTreeMap::new(),
            )
            .await;
        let url = get(&out, "BOATRAMP_SQL_URL").expect("default DSN injected");
        assert!(url.contains("@pg-acme"));
        // `require_auth` is opt-in: the default DSN is plain.
        assert!(url.ends_with(":5432/appdb"), "{url}");
        // MEDIUM-2: migration DSN is opt-in; unset `migration_url_env` ⇒ not injected by default.
        assert!(get(&out, "BOATRAMP_SQL_URL_MIGRATION").is_none());
        let templates = BTreeMap::from([
            ("T_DSN".to_string(), "{{sql.dsn}}".to_string()),
            ("T_MIG".to_string(), "{{sql.migration_dsn}}".to_string()),
        ]);
        fn all(out: &[(String, String)]) -> Vec<String> {
            ["BOATRAMP_SQL_URL", "MIGRATE_URL", "T_DSN", "T_MIG"]
                .iter()
                .map(|k| {
                    get(out, k)
                        .unwrap_or_else(|| panic!("{k} injected"))
                        .to_string()
                })
                .collect()
        }
        // Not opted in: every managed DSN — runtime, migration, both templates — stays plain.
        let plain = sql_binding("app").with_migration_url_env(Some("MIGRATE_URL".to_string()));
        let out = resolver
            .resolve_with_env("acme", "simertec", 0, &[plain], &templates)
            .await;
        for dsn in all(&out) {
            assert!(!dsn.contains("require_auth"), "{dsn}");
        }
        // Opted in: every one of them carries it.
        let opted = sql_binding("app")
            .with_require_auth(Some(true))
            .with_migration_url_env(Some("MIGRATE_URL".to_string()));
        let out = resolver
            .resolve_with_env("acme", "simertec", 0, &[opted], &templates)
            .await;
        for dsn in all(&out) {
            assert!(
                dsn.ends_with(":5432/appdb?require_auth=scram-sha-256"),
                "{dsn}"
            );
        }
    }

    /// MEDIUM-2 opt-in: a workload that declares a distinct migration step by NAMING its
    /// `migration_url_env` DOES get the separate owner-login migration DSN injected (under that
    /// name). A self-migrating app leaves it unset (covered above) and uses the runtime DSN.
    #[tokio::test]
    async fn managed_pg_injects_migration_dsn_only_when_opted_in() {
        let (_shim, resolver) = resolver();
        let binding = ComputeBinding::new(BindingKind::Sql)
            .with_name("app")
            .with_migration_url_env(Some("APP_MIGRATE_URL".to_string()));
        let out = resolver
            .resolve_with_env("acme", "simertec", 0, &[binding], &BTreeMap::new())
            .await;
        // Runtime DSN still injected unconditionally.
        assert!(get(&out, "BOATRAMP_SQL_URL").is_some());
        // The migration DSN is now injected, under the workload's declared env var name.
        let migrate = get(&out, "APP_MIGRATE_URL").expect("opted-in migration DSN injected");
        assert!(
            migrate.contains("@pg-acme"),
            "migration DSN points at the managed DB workload: {migrate}"
        );
        // The derived default name is NOT used (the workload named its own).
        assert!(get(&out, "BOATRAMP_SQL_URL_MIGRATION").is_none());
    }

    /// No-regression: a `sql` binding that is NOT a managed co-located pg/mysql DB (here an
    /// undeclared name = the per-site libsql default) is delegated to the shim, and gets NO
    /// DSN env.
    #[tokio::test]
    async fn libsql_or_undeclared_binding_falls_through_to_the_shim() {
        let (shim, resolver) = resolver();
        let out = resolver
            .resolve_with_env(
                "acme",
                "simertec",
                0,
                &[sql_binding("logs")],
                &BTreeMap::new(),
            )
            .await;
        // Delegated to the shim (its sentinel env is present), and no DSN env was composed.
        assert_eq!(get(&out, "SHIM_logs"), Some("shim-endpoint"));
        assert!(get(&out, "BOATRAMP_SQL_URL").is_none());
        assert_eq!(shim.seen.lock().unwrap().as_slice(), ["logs"]);
    }

    /// A hand-set LITERAL env value (no `{{…}}`) is left for the operator — the resolver
    /// neither renders it nor injects a default that would compete with it.
    #[tokio::test]
    async fn literal_operator_value_is_not_overridden() {
        let (_shim, resolver) = resolver();
        let env = BTreeMap::from([(
            "BOATRAMP_SQL_URL".to_string(),
            "postgres://hand:set@elsewhere/db".to_string(),
        )]);
        let out = resolver
            .resolve_with_env("acme", "simertec", 0, &[sql_binding("app")], &env)
            .await;
        // The resolver does not emit BOATRAMP_SQL_URL (the launch fold keeps the literal).
        assert!(
            get(&out, "BOATRAMP_SQL_URL").is_none(),
            "a literal must not be clobbered by the default DSN"
        );
        // MEDIUM-2: the migration DSN is opt-in (this binding leaves migration_url_env unset) ⇒
        // not injected by default; the literal-not-clobbered behavior above is what this asserts.
        assert!(get(&out, "BOATRAMP_SQL_URL_MIGRATION").is_none());
    }

    /// Phase 2: once a per-replica dynamic role is minted (here sealed mint-minus-DDL), the RUNTIME
    /// DSN carries IT instead of the static per-tenant credential — and a replica with no minted
    /// role keeps the static identity (fall-back). (MEDIUM-2: the separate migration DSN is opt-in —
    /// this binding leaves `migration_url_env` unset, so it is not injected here.)
    #[tokio::test]
    async fn dynamic_cred_rotates_the_runtime_dsn_identity() {
        let (resolver, kv, envelope) = shared_resolver();
        provision_acme_shared(&kv, &envelope).await;
        // Before any mint: the runtime DSN carries the STATIC runtime identity.
        let before = resolver
            .resolve_with_env(
                "acme",
                "simertec",
                0,
                &[sql_binding("app")],
                &BTreeMap::new(),
            )
            .await;
        let static_url = get(&before, "BOATRAMP_SQL_URL")
            .expect("static runtime DSN injected")
            .to_string();

        // Seal a dynamic cred for THIS replica (mint minus the live DDL).
        let binding_cfg = shared_pg_binding_cfg();
        let instance_id = boatramp_core::compute::compute_instance_id("acme", "simertec", 0);
        let cred = crate::dynamic_creds::seal_dynamic_credential_for_test(
            &kv,
            &envelope,
            &binding_cfg,
            "acme",
            &instance_id,
        )
        .await
        .expect("phase 2 applies for a Shared project binding");

        // After the mint: the runtime DSN now carries the DYNAMIC role.
        let after = resolver
            .resolve_with_env(
                "acme",
                "simertec",
                0,
                &[sql_binding("app")],
                &BTreeMap::new(),
            )
            .await;
        let dyn_url = get(&after, "BOATRAMP_SQL_URL").expect("dynamic runtime DSN injected");
        assert!(
            dyn_url.contains(&cred.role),
            "the runtime DSN must carry the dynamic role {}: {dyn_url}",
            cred.role
        );
        assert_ne!(
            static_url, dyn_url,
            "the runtime identity must rotate to the dynamic role"
        );
        // MEDIUM-2: the migration DSN is opt-in (this binding leaves migration_url_env unset), so it
        // is NOT injected — the dynamic-role rotation of the RUNTIME DSN above is what this asserts.
        assert!(
            get(&after, "BOATRAMP_SQL_URL_MIGRATION").is_none(),
            "the migration DSN is opt-in; an unset migration_url_env must not inject it"
        );

        // A DIFFERENT replica has no sealed cred → it keeps the static identity (fall-back).
        let other = resolver
            .resolve_with_env(
                "acme",
                "simertec",
                1,
                &[sql_binding("app")],
                &BTreeMap::new(),
            )
            .await;
        assert_eq!(
            get(&other, "BOATRAMP_SQL_URL"),
            Some(static_url.as_str()),
            "a replica with no minted role keeps the static Runtime credential"
        );
    }

    /// A shared server whose relay port the relay does not hold (a squatter on it, or no relay)
    /// renders no DSN at all; once the relay holds it, the DSN names the relay.
    #[tokio::test]
    async fn no_relay_dsn_while_the_relay_does_not_hold_the_port() {
        let (resolver, kv, envelope) = shared_resolver();
        provision_acme_shared(&kv, &envelope).await;
        let availability = crate::db_relay::RelayAvailability::default();
        let resolver = resolver.with_db_relay(Some(RelayDsn {
            domain: "boatramp.internal".into(),
            ports: 20300..=20310,
            availability: availability.clone(),
        }));
        let binding = [sql_binding("app")];
        let env = BTreeMap::new();
        let render = || resolver.resolve_with_env("acme", "simertec", 0, &binding, &env);
        assert!(
            get(&render().await, "BOATRAMP_SQL_URL").is_none(),
            "no answer from the relay yet: no DSN"
        );
        let port = crate::db_relay::relay_port(&kv, "pg", &(20300..=20310))
            .await
            .unwrap();
        availability.set(std::collections::BTreeSet::from([port + 1]));
        assert!(
            get(&render().await, "BOATRAMP_SQL_URL").is_none(),
            "another port held, not this one: no DSN"
        );
        availability.set(std::collections::BTreeSet::from([port]));
        let url = render().await;
        let url = get(&url, "BOATRAMP_SQL_URL")
            .expect("the relay holds the port")
            .to_string();
        assert!(url.contains(&format!(":{port}/")), "{url}");
    }

    /// Tenancy: two projects get DISTINCT DSNs (different per-tenant workload host).
    #[tokio::test]
    async fn dsn_is_tenant_scoped() {
        let (_shim, resolver) = resolver();
        let acme = resolver
            .resolve_with_env(
                "acme",
                "simertec",
                0,
                &[sql_binding("app")],
                &BTreeMap::new(),
            )
            .await;
        let globex = resolver
            .resolve_with_env(
                "globex",
                "simertec",
                0,
                &[sql_binding("app")],
                &BTreeMap::new(),
            )
            .await;
        assert!(get(&acme, "BOATRAMP_SQL_URL").unwrap().contains("@pg-acme"));
        assert!(
            get(&globex, "BOATRAMP_SQL_URL")
                .unwrap()
                .contains("@pg-globex")
        );
        assert_ne!(
            get(&acme, "BOATRAMP_SQL_URL"),
            get(&globex, "BOATRAMP_SQL_URL")
        );
    }
}
