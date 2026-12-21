//! GraphQL federation executor: run a query plan and stitch the results.
//!
//! The planner (`graphql_plan`) produces an ordered list of fetches; this executor runs
//! each — a root fetch, or a dependent `_entities` fetch whose representations are built
//! from an earlier fetch's data — and merges every fetch's result into one response,
//! joining entities by their `@key`. Dispatching a fetch to its subgraph is abstracted
//! behind [`SubgraphFetcher`], so the stitching logic is tested with a mock and reused over
//! the real [`BackendRouter`] in the serving path — which routes each fetch to its
//! subgraph's backend (a wasm function, or the SQL data connector), letting a GraphQL→SQL
//! subgraph and a GraphQL→Wasi subgraph compose in one supergraph.
//!
//! Scope is **core federation**: object- and list-valued join points; entities are
//! stitched by representation order (which `_entities` preserves). Nested jumps work via
//! response paths into the already-stitched tree.

use crate::graphql_plan::QueryPlan;
use serde_json::{Map, Value, json};

/// Dispatches one planned fetch to a subgraph and returns its GraphQL response JSON
/// (an object with a `data` field, or a bare data object). `class` is the fetch's tenancy class
/// (R4/D8) — `Own` (today's behavior) or `Target{..}` (read another tenant's public subset); the
/// router binds the corresponding host scope before the subgraph runs.
#[async_trait::async_trait]
pub(crate) trait SubgraphFetcher: Sync {
    async fn fetch(
        &self,
        subgraph: &str,
        query: &str,
        variables: Value,
        class: &boatramp_core::tenancy::TenancyClass,
    ) -> Value;
}

/// Execute `plan` with `fetcher`, returning the merged `{ "data": … }` response. `variables`
/// is the incoming operation's variables (a JSON object, or null) — forwarded to every root
/// fetch so a field argument bound to `$var` resolves; an `_entities` fetch also receives them
/// alongside its `representations`.
pub(crate) async fn execute(
    plan: &QueryPlan,
    fetcher: &dyn SubgraphFetcher,
    variables: &Value,
) -> Value {
    let mut data = json!({});
    let mut errors: Vec<Value> = Vec::new();
    for fetch in &plan.fetches {
        match &fetch.requires {
            None => {
                let resp = fetcher
                    .fetch(
                        &fetch.subgraph,
                        &fetch.query,
                        variables.clone(),
                        &fetch.class,
                    )
                    .await;
                // A root fetch's errors carry their own path relative to the root.
                collect_errors(&mut errors, &resp, &[]);
                if let Some(d) = fetch_data(&resp) {
                    merge(&mut data, d);
                }
            }
            Some(req) => {
                // Build the entity representations from the already-stitched tree at the
                // provider's response path, run the `_entities` fetch, and stitch the
                // resolved entity fields back in at that path.
                let reprs = representations(&data, &req.path, &req.type_name, &req.key);
                let resp = fetcher
                    .fetch(
                        &fetch.subgraph,
                        &fetch.query,
                        with_representations(variables, reprs),
                        &fetch.class,
                    )
                    .await;
                // An `_entities` fetch's errors are relative to `_entities[i]`; prefix them
                // with the provider path so a client can locate the failing field.
                collect_errors(&mut errors, &resp, &req.path);
                let entities = resp
                    .pointer("/data/_entities")
                    .or_else(|| resp.pointer("/_entities"))
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                stitch(&mut data, &req.path, &entities);
            }
        }
    }
    // Assemble the spec envelope: `errors` is present only when at least one fetch reported
    // one, so a wholly-successful query is byte-identical to before.
    if errors.is_empty() {
        return json!({ "data": data });
    }
    // GraphQL error propagation: when a query fully errors so that **nothing** resolved (every
    // contributing fetch nulled its own data or errored, leaving `data` an empty object), the
    // response `data` is `null`, not `{}` — a fully-errored non-nullable root field nulls the
    // whole `data`. A *partial* success (some field resolved, or a nullable field arrived as
    // `{field: null}`) leaves `data` non-empty and is preserved.
    let data = match &data {
        Value::Object(map) if map.is_empty() => Value::Null,
        _ => data,
    };
    json!({ "data": data, "errors": errors })
}

/// The data of a fetch response's `{ "data": … }` envelope to merge into the composed tree,
/// or `None` when there is nothing to merge. An **error-only** response (the infra-failure
/// paths in this file build `{ "errors": [...] }` with no `data`) and an explicit top-level
/// `{ "data": null }` (a subgraph's non-null field failed) both contribute no data — so a
/// failing subgraph never wipes the other subgraphs' data, and its `{"errors":…}` object is
/// never itself merged in as data. A response with neither key is treated as envelope-less
/// raw data (the lenient path some mocks use).
fn fetch_data(resp: &Value) -> Option<&Value> {
    match resp.get("data") {
        Some(Value::Null) => None,
        Some(d) => Some(d),
        None if resp.get("errors").is_some() => None,
        None => Some(resp),
    }
}

/// Accumulate a fetch response's `errors` into `acc`, prefixing each error's `path` with
/// `base_path` (the fetch's response path — empty for a root fetch, the provider path for an
/// `_entities`/`requires` fetch). `message`, `extensions`, and `locations` are forwarded
/// verbatim. An absent / empty / non-array `errors` contributes nothing, so a legitimately
/// null field with no error stays error-free.
fn collect_errors(acc: &mut Vec<Value>, resp: &Value, base_path: &[String]) {
    let Some(errs) = resp.get("errors").and_then(Value::as_array) else {
        return;
    };
    for err in errs {
        let mut err = err.clone();
        if !base_path.is_empty() {
            let suffix = err
                .get("path")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut full: Vec<Value> = base_path.iter().map(|s| Value::String(s.clone())).collect();
            full.extend(suffix);
            if let Value::Object(m) = &mut err {
                m.insert("path".to_string(), Value::Array(full));
            }
        }
        acc.push(err);
    }
}

/// The variables for an `_entities` fetch: the incoming operation variables (when a JSON object)
/// plus the computed `representations` the `_entities(representations: $representations)` binds.
fn with_representations(variables: &Value, reprs: Value) -> Value {
    let mut map = match variables {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    };
    map.insert("representations".to_string(), reprs);
    Value::Object(map)
}

/// Dispatch one fetch to a subgraph **function** over the in-process invoke path (no network
/// hop, no SSRF surface) — the subgraph name is the function name — mapping the result (or a
/// precise error) to a GraphQL response. An external gateway request is the root of the call
/// chain (`depth` 0); a **guest-initiated** run (via the `graphql` capability) dispatches at the
/// guest's own depth so its sub-fetches count against the shared call-depth cap. Used by the
/// [`BackendRouter`]'s function branch.
///
/// The caller's verified `bearer` is forwarded as the `Authorization` header so a subgraph
/// that authorizes per field sees the same principal on **every** fetch — a root fetch and a
/// dependent `_entities` hydration alike. Without it a subgraph's non-`public` field would see
/// an anonymous caller and refuse. `bearer` is the raw token (the gateway already stripped the
/// `Bearer ` scheme), so re-add it.
async fn invoke_subgraph(
    invoker: &dyn boatramp_handlers::Invoker,
    subgraph: &str,
    query: &str,
    variables: Value,
    bearer: Option<&str>,
    depth: u32,
    // R4/D8 wasm-plane (Gap 1): when `Some`, the fetch is `Target`-class and the callee runs under
    // this host-forced target-tenant confinement (its own declared tenancy is bypassed). `None` ⇒ an
    // `Own` fetch (today's path).
    target_tenancy: Option<boatramp_handlers::HostTenancy>,
) -> Value {
    let body = json!({ "query": query, "variables": variables })
        .to_string()
        .into_bytes();
    let mut headers = vec![("content-type".to_string(), b"application/json".to_vec())];
    if let Some(token) = bearer {
        headers.push((
            "authorization".to_string(),
            format!("Bearer {token}").into_bytes(),
        ));
    }
    let request = boatramp_handlers::InvokeRequest {
        method: "POST".to_string(),
        path: "/".to_string(),
        headers,
        body,
    };
    let result = match target_tenancy {
        Some(tenancy) => {
            invoker
                .invoke_target(subgraph, request, depth, tenancy)
                .await
        }
        None => invoker.invoke(subgraph, request, depth).await,
    };
    match result {
        Ok(resp) => serde_json::from_slice(&resp.body).unwrap_or_else(|_| {
            json!({ "errors": [{ "message": format!("subgraph `{subgraph}` returned invalid JSON") }] })
        }),
        // A registered subgraph with no deployed function of the same name — the registry
        // SDL and the actual subgraph function are decoupled, so surface this precisely
        // rather than as a generic outage (a silently-wrong result would be worse).
        Err(boatramp_handlers::InvokeError::NotFound) => json!({ "errors": [{
            "message": format!(
                "subgraph `{subgraph}` is registered but no function named `{subgraph}` is deployed"
            )
        }] }),
        Err(boatramp_handlers::InvokeError::Failed(msg)) => json!({ "errors": [{
            "message": format!("subgraph `{subgraph}` failed: {msg}")
        }] }),
    }
}

/// Build the request's target-tenant read scope (R4/D8) from the project [`TenancySchema`] and a
/// host-resolved target tenant `B`: for every table that declares a public subset **and** resolves
/// to a tenant column, bind `tenant_column = B` + that table's public predicate (lowered to GDC
/// terms). A table with a public subset but no resolvable tenant column is omitted — so a target
/// read of it is refused (deny-by-default). `B` is host-derived at the edge (terminating domain /
/// verified capability / handle lookup), NEVER guest input.
pub(crate) fn build_target_scope(
    schema: &boatramp_core::tenancy::TenancySchema,
    tenant_value: boatramp_core::sql::SqlValue,
) -> crate::graphql_data::policy::TargetScope {
    use crate::graphql_data::policy::{TargetScope, TargetTable};
    use boatramp_core::tenancy::ResolvedScope;
    let mut tables = std::collections::BTreeMap::new();
    for (table, subset) in &schema.public_subsets {
        // Only a table with a resolvable tenant column is target-readable; anything else is left
        // out of the map, so the GDC refuses a target read of it (deny-by-default).
        let Some(ResolvedScope::Column(tenant_column)) = schema.resolve(table) else {
            continue;
        };
        let public = lower_public_terms_gdc(&subset.predicate);
        // Load-time fail-closed (defense-in-depth, matching the deny-all-on-unreadable-schema
        // contract): an EMPTY public predicate would confine only to `tenant = B` — a match-all over
        // B's rows including its private ones. `set_project_tenancy::validate` already rejects this
        // at the write path; here we ALSO omit such a table (⇒ a target read of it is refused
        // deny-by-default) so a schema authored on an older binary can never leak at read time.
        if public.is_empty() {
            continue;
        }
        tables.insert(
            table.clone(),
            TargetTable {
                tenant_column,
                public,
            },
        );
    }
    TargetScope {
        tenant_value,
        tables,
    }
}

/// The names of `query`'s root fields that resolve to a **target** tenancy class (R4/D8) — the
/// fields whose eligibility the operator's `target_eligible_fields` allowlist gates. Empty when the
/// query has no target root field (or doesn't parse — the planner already validated it). Used at
/// the gateway to refuse, fresh per request, a target field the project hasn't opted in.
pub(crate) fn target_root_fields(
    query: &str,
    sg: &crate::graphql_federation::Supergraph,
) -> Vec<String> {
    use async_graphql_parser::types::DocumentOperations;
    let Ok(doc) = async_graphql_parser::parse_query(query) else {
        return Vec::new();
    };
    let op = match &doc.operations {
        DocumentOperations::Single(op) => &op.node,
        DocumentOperations::Multiple(m) => match m.values().next() {
            Some(o) => &o.node,
            None => return Vec::new(),
        },
    };
    // #495: route through the shared fragment-expanding helper so a **fragment-wrapped** target
    // root field (inline fragment / named spread) is subject to the operator's `target_eligible`
    // ceiling too — a fragment-blind walk historically let it evade the gate. Deduplicated: a field
    // named twice (direct + in a fragment) is reported once.
    let fragments = crate::graphql_root_fields::document_fragments(&doc);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (_, name) in crate::graphql_root_fields::expanded_root_fields(op, &fragments) {
        if sg
            .root_tenancy
            .get(&name)
            .is_some_and(boatramp_core::tenancy::TenancyClass::is_target)
            && seen.insert(name.clone())
        {
            out.push(name);
        }
    }
    out
}

/// Lower a host-held [`PublicPredicate`](boatramp_core::tenancy::PublicPredicate) into GDC
/// [`ResolvedTerm`](crate::graphql_data::policy::ResolvedTerm)s (literals become bound values, never
/// interpolated). The GDC analogue of `boatramp_core::orm::lower_public_terms`.
fn lower_public_terms_gdc(
    pred: &boatramp_core::tenancy::PublicPredicate,
) -> Vec<crate::graphql_data::policy::ResolvedTerm> {
    use crate::graphql_data::policy::{ResolvedTerm, RowOp};
    use boatramp_core::sql::SqlValue;
    use boatramp_core::tenancy::{PublicCmp, PublicLiteral, PublicTerm};
    pred.terms
        .iter()
        .map(|t| match t {
            PublicTerm::Cmp { column, op, value } => ResolvedTerm::Cmp {
                column: column.clone(),
                op: match op {
                    PublicCmp::Eq => RowOp::Eq,
                    PublicCmp::Ne => RowOp::Ne,
                    PublicCmp::Lt => RowOp::Lt,
                    PublicCmp::Le => RowOp::Le,
                    PublicCmp::Gt => RowOp::Gt,
                    PublicCmp::Ge => RowOp::Ge,
                },
                value: match value {
                    PublicLiteral::Bool(b) => SqlValue::Boolean(*b),
                    PublicLiteral::Int(n) => SqlValue::Integer(*n),
                    PublicLiteral::Text(s) => SqlValue::Text(s.clone()),
                },
            },
            PublicTerm::Null { column, negated } => ResolvedTerm::Null {
                column: column.clone(),
                negated: *negated,
            },
        })
        .collect()
}

/// A [`SubgraphFetcher`] that dispatches each fetch to the **right backend**: a SQL-backed
/// subgraph (compiled to SQL against a managed database) or, by default, a wasm function.
/// This is where a GraphQL→SQL subgraph and a GraphQL→Wasi subgraph compose in one
/// supergraph — the gateway plans uniformly and this routes each fetch by its subgraph's
/// registered kind.
pub(crate) struct BackendRouter {
    invoker: std::sync::Arc<dyn boatramp_handlers::Invoker>,
    project: String,
    sql_provider: Option<std::sync::Arc<dyn boatramp_core::sql::SqlBackends>>,
    /// SQL-backed subgraphs: `name → (site, data config)`. A subgraph not here is a function.
    sql_subgraphs: std::collections::BTreeMap<
        String,
        (String, boatramp_core::config::HandlerGraphqlDataConfig),
    >,
    /// The request's verified app bearer token — bound to a SQL subgraph's claim-based
    /// `row_filter`, and forwarded as `Authorization` to a function subgraph so its per-field
    /// authorization sees the same principal.
    bearer: Option<String>,
    /// The call-chain depth at which sub-fetches are invoked. `0` for an external gateway
    /// request (the root); a guest-initiated run sets its own depth so the shared cap counts
    /// its sub-fetches. See [`BackendRouter::at_depth`].
    depth: u32,
    /// Inputs to resolve a `Target`-class fetch's tenant `B` **per fetch** (R4/D8 wasm-plane, Gap 1):
    /// the planner splits fetches by tenancy class, and this router binds the scope per fetch from
    /// the fetch's own `@tenant(via, public, write)` (carried on [`TenancyClass::Target`]) against
    /// these host-trusted inputs. `None`/unset ⇒ a `Target` fetch fails closed. `B` is host-derived
    /// (the routed domain tag / a verified capability / a public handle), NEVER guest input.
    target_inputs: Option<TargetInputs>,
    /// Injectable source for a SQL subgraph's `claims_from_token.jwks_env` host-env lookup.
    /// Defaults to [`SystemEnv`](boatramp_core::env::SystemEnv) (the real process env); the edge
    /// sets the runtime's source via [`with_env_source`](Self::with_env_source) so a test injects
    /// the JWKS without mutating the process environment.
    env_source: std::sync::Arc<dyn boatramp_core::env::EnvSource>,
}

/// Host-trusted inputs the [`BackendRouter`] uses to resolve a target fetch's tenant `B` per fetch
/// (Gap 1). Built by the edge (the federation gateway / a guest `graphql::run`); all fields are
/// host-derived, never guest-supplied.
#[derive(Clone)]
pub(crate) struct TargetInputs {
    /// The project tenancy schema (public subsets, per-table keys, handle registry, world-public
    /// flags). Loaded fresh at the edge so an eligibility/subset change takes effect immediately.
    pub schema: std::sync::Arc<boatramp_core::tenancy::TenancySchema>,
    /// The routed domain's host-stamped context tag (the `domain` source) — unforgeable.
    pub domain_context: Option<String>,
    /// The public handle/slug the request named (`?handle=`, the `handle` source) — read-only,
    /// world-public only, resolved against the operator registry.
    pub target_handle: Option<String>,
    /// The fleet anchor that verifies a `capability` source (the session signer's public half).
    pub capability_anchor: Option<boatramp_core::cose::TokenPublicKey>,
    /// The serving project's current incarnation (host-read at the edge): a `capability` source is
    /// admitted only when that incarnation minted it.
    pub project_incarnation: String,
    /// Whether a capability minted before incarnations existed is still honoured on a pre-0.78
    /// project (the `honour_unbound_tokens` posture knob).
    pub honour_unbound: bool,
}

impl BackendRouter {
    pub(crate) fn new(
        invoker: std::sync::Arc<dyn boatramp_handlers::Invoker>,
        project: String,
        sql_provider: Option<std::sync::Arc<dyn boatramp_core::sql::SqlBackends>>,
        sql_subgraphs: std::collections::BTreeMap<
            String,
            (String, boatramp_core::config::HandlerGraphqlDataConfig),
        >,
        bearer: Option<String>,
    ) -> Self {
        Self {
            invoker,
            project,
            sql_provider,
            sql_subgraphs,
            bearer,
            depth: 0,
            target_inputs: None,
            env_source: std::sync::Arc::new(boatramp_core::env::SystemEnv),
        }
    }

    /// Wire the injectable env source (the runtime's) for a SQL subgraph's `jwks_env` lookup.
    /// Unset ⇒ the real process env ([`SystemEnv`](boatramp_core::env::SystemEnv)).
    #[must_use]
    pub(crate) fn with_env_source(
        mut self,
        env_source: std::sync::Arc<dyn boatramp_core::env::EnvSource>,
    ) -> Self {
        self.env_source = env_source;
        self
    }

    /// Dispatch this router's sub-fetches at call-chain `depth` (default `0`, the external
    /// gateway root). A guest-initiated run sets its own depth so the shared invoke depth cap
    /// counts a guest op → subgraph fetch → guest op chain and stops it looping.
    pub(crate) fn at_depth(mut self, depth: u32) -> Self {
        self.depth = depth;
        self
    }

    /// Bind the host-trusted inputs used to resolve each `Target`-class fetch's tenant `B` **per
    /// fetch** (R4/D8 wasm-plane, Gap 1) — the schema + the domain/handle/capability sources. Absent
    /// ⇒ every `Target` fetch fails closed. Set by the edge (the federation gateway) once it has the
    /// project schema + the request's host-derived target sources.
    pub(crate) fn with_target_inputs(mut self, inputs: Option<TargetInputs>) -> Self {
        self.target_inputs = inputs;
        self
    }

    /// Resolve a fetch for a SQL-backed subgraph: open the site's database, introspect, and
    /// compile + run the fetch (the connector's own path), returning its GraphQL response.
    async fn run_sql(
        &self,
        subgraph: &str,
        site: &str,
        config: &boatramp_core::config::HandlerGraphqlDataConfig,
        query: &str,
        variables: Value,
        target: Option<&crate::graphql_data::policy::TargetScope>,
    ) -> Value {
        let Some(provider) = &self.sql_provider else {
            return json!({ "errors": [{ "message": "the federation gateway has no SQL backend configured" }] });
        };
        let backend = match provider.database(&self.project, site, &config.source).await {
            Ok(backend) => backend,
            Err(err) => {
                return json!({ "errors": [{ "message": format!("subgraph `{subgraph}` database unavailable: {err}") }] });
            }
        };
        let schema = match crate::graphql_data::introspect::introspect_sqlite(backend.as_ref())
            .await
        {
            Ok(schema) => schema,
            Err(err) => {
                return json!({ "errors": [{ "message": format!("subgraph `{subgraph}` introspection failed: {err}") }] });
            }
        };
        let policy = crate::graphql_data::policy_from_config(config);
        let claims = crate::graphql_data::request_claims(
            &self.project,
            self.bearer.as_deref(),
            config,
            self.env_source.as_ref(),
        )
        .await;
        let dialect = crate::graphql_data::dialect::Sqlite;
        let invoker = Some(self.invoker.as_ref());
        // A SQL subgraph resolves both root fetches and — so it's a full federation entity
        // resolver — `_entities` fetches (a keyed SELECT joined back by representation order).
        if crate::graphql_data::compile::is_entities_query(query) {
            crate::graphql_data::runner::execute_entities(
                backend.as_ref(),
                &dialect,
                &schema,
                &policy,
                &claims,
                query,
                &variables,
                invoker,
                self.bearer.as_deref(),
                self.depth,
                target,
            )
            .await
        } else {
            crate::graphql_data::runner::execute(
                backend.as_ref(),
                &dialect,
                &schema,
                &policy,
                &claims,
                query,
                &variables,
                invoker,
                self.bearer.as_deref(),
                self.depth,
                target,
            )
            .await
        }
    }
}

#[async_trait::async_trait]
impl SubgraphFetcher for BackendRouter {
    async fn fetch(
        &self,
        subgraph: &str,
        query: &str,
        variables: Value,
        class: &boatramp_core::tenancy::TenancyClass,
    ) -> Value {
        // Resolve the host scope to bind for this fetch (R4/D8). The planner splits fetches by class,
        // so each fetch is single-class and this binds the scope per fetch (never guest-selectable).
        match class {
            // `Own` ⇒ today's path: SQL runs un-target-scoped (its own GDC row policy governs), a
            // wasm subgraph inherits the caller's principal via the scoped invoker (v0.4.6).
            boatramp_core::tenancy::TenancyClass::Own => {
                if let Some((site, config)) = self.sql_subgraphs.get(subgraph) {
                    return self
                        .run_sql(subgraph, site, config, query, variables, None)
                        .await;
                }
                invoke_subgraph(
                    self.invoker.as_ref(),
                    subgraph,
                    query,
                    variables,
                    self.bearer.as_deref(),
                    self.depth,
                    None,
                )
                .await
            }
            // `Target` ⇒ resolve `B` from THIS fetch's own `@tenant(via, public, write)` against the
            // host-trusted inputs (domain/capability/handle), then confine the fetch. Fail closed on
            // any gap — a target read/write never runs un-confined.
            boatramp_core::tenancy::TenancyClass::Target {
                via,
                public,
                write,
                null_base,
            } => {
                let Some(inputs) = &self.target_inputs else {
                    return json!({ "errors": [{ "message":
                        "target-tenant scope was not resolved for this request (fail-closed)" }] });
                };
                // Ruling A (v0.4.4): the visibility subset is mandatory only for an ANONYMOUS source
                // (`domain`/`handle`) — for `capability`-only the host-verified capability IS the
                // authorization. A missing named subset under an anonymous source ⇒ fail closed.
                // v0.4.8: `null_base` ALSO forces the subset — the shared `NULL`-base rows are not the
                // tenant `B` a capability authorizes (they're a different trust partition), so a
                // `target_or_null` read must visibility-gate the base arm; a subset-less table is
                // refused deny-by-default even under a capability (never expose an unfiltered floor).
                let require_public = *null_base
                    || via.iter().any(|s| {
                        matches!(
                            s,
                            boatramp_core::tenancy::TargetSource::Domain
                                | boatramp_core::tenancy::TargetSource::Handle
                        )
                    });
                if require_public && inputs.schema.public_subset(public).is_none() {
                    return json!({ "errors": [{ "message": format!(
                        "target field names public subset `{public}` which the project schema does \
                         not declare (deny-by-default)") }] });
                }
                let Some(resolved) = crate::tenant_resolve::resolve_target_via(
                    via,
                    public,
                    write,
                    &inputs.schema,
                    inputs.domain_context.as_deref(),
                    self.bearer.as_deref(),
                    inputs.capability_anchor.as_ref(),
                    inputs.target_handle.as_deref(),
                    &self.project,
                    &inputs.project_incarnation,
                    inputs.honour_unbound,
                    boatramp_core::time::now_unix(),
                ) else {
                    return json!({ "errors": [{ "message":
                        "target-tenant could not be resolved (no routed domain, no valid capability, \
                         and no resolvable handle) — fail-closed" }] });
                };
                if let Some((site, config)) = self.sql_subgraphs.get(subgraph) {
                    // `target_or_null` (base⊕B) on a SQL/GDC subgraph is not served in this release —
                    // the GDC row filter is a flat AND of terms with no OR, so the `NULL`-base
                    // disjunct can't be expressed there yet. Refuse fail-closed rather than silently
                    // confine to `B` alone (dropping the base floor). WASM subgraphs are fully
                    // supported below; a SQL-subgraph `target_or_null` awaits a GDC OR term.
                    if *null_base {
                        return json!({ "errors": [{ "message":
                            "scope: target_or_null is not yet supported on a SQL/GDC subgraph \
                             (serve this field from a wasm subgraph) — fail-closed" }] });
                    }
                    // SQL subgraph: confine the GDC compile to `B`'s public subset.
                    let scope = build_target_scope(
                        &inputs.schema,
                        boatramp_core::sql::SqlValue::Text(resolved.value),
                    );
                    return self
                        .run_sql(subgraph, site, config, query, variables, Some(&scope))
                        .await;
                }
                // WASM subgraph (Gap 1): force a `HostTenancy::target` binding onto the invocation so
                // the guest's `sql`/`orm` is confined to `tenant = B AND <public subset>` — identical
                // confinement to a plain-wasm target route, reached over the federated gateway.
                // `target_or_null` (v0.4.8) widens the READ to `(B OR NULL) AND <public>` by binding
                // the `OwnOrNull` read mode (the tenant-axis OR-null falls out of `tenant_pred`); the
                // write axis is untouched (still `B`).
                let read = if *null_base {
                    boatramp_core::tenancy::AccessMode::OwnOrNull
                } else {
                    boatramp_core::tenancy::AccessMode::Own
                };
                let tenancy = boatramp_handlers::HostTenancy::target(
                    boatramp_core::sql::SqlValue::Text(resolved.value),
                    read,
                    &inputs.schema,
                    public,
                    &resolved.write,
                    require_public,
                )
                .with_target_context(resolved.context);
                invoke_subgraph(
                    self.invoker.as_ref(),
                    subgraph,
                    query,
                    variables,
                    self.bearer.as_deref(),
                    self.depth,
                    Some(tenancy),
                )
                .await
            }
            // `TenancyClass` is `#[non_exhaustive]`: any future class the host doesn't yet bind a
            // scope for fails closed rather than running under the own (or no) scope.
            _ => json!({ "errors": [{ "message":
                "unsupported tenancy class for this fetch (fail-closed)" }] }),
        }
    }
}

/// The server's [`SupergraphRunner`](boatramp_handlers::SupergraphRunner): runs a guest's
/// GraphQL operation against the project's composed supergraph in-process — the same planner +
/// executor an external `/graphql` request uses (via [`BackendRouter`]), plus two guest-specific
/// gates: a **forced safelist** (only pre-registered operations run — deny-by-default) and the
/// **shared depth cap** (sub-fetches dispatch at the guest's own depth so a run → subgraph fetch
/// → run chain cannot loop). The caller's own bearer is forwarded and re-verified per subgraph,
/// so a guest cannot escalate by running this.
pub(crate) struct FederationRunner {
    runtime: std::sync::Weak<crate::HandlerRuntimeInner>,
    project: String,
    /// The caller's host-resolved **principal** (the axis-tagged fact set), propagated onto every
    /// federated sub-fetch so a subgraph resolver reached via `graphql::run` inherits the caller's
    /// tenancy — symmetric to how `emit::invoke` inherits it (PLAN-async-lane-propagation). This is
    /// what lets a background `signed_context`-resolved consumer drive a tenant-scoped write through a
    /// `public` resolver on the async lane (no request bearer to carry). Empty ⇒ no inherited
    /// principal (an `own` sub-fetch then fails closed, the pre-v0.4.6 behavior). Host-carried +
    /// axis-preserving (a `Target`/`Session` fact keeps its axis), so it never widens a scope.
    caller_tenant: Vec<boatramp_handlers::ScopeFact>,
    /// The caller's host-verified **sealed principal** (PLAN-async-persona), propagated onto every
    /// federated sub-fetch alongside `caller_tenant` — so a subgraph resolver reached via
    /// `graphql::run` from a `signed_context`-resolved consumer sees the SAME `{tenant, persona}` its
    /// `sealed-principal()` import returns, and can authorize a `role(…)`-gated field as the presenting
    /// caller. `None` ⇒ no sealed principal to inherit (the sync lane). Host-carried, guest-blind.
    sealed_principal: Option<boatramp_handlers::SealedPrincipal>,
    /// A gateway-level `on_unresolved: "pass"` carried onto every federated sub-fetch: when the
    /// caller is unresolved (`caller_tenant` empty) and opted into pass, a subgraph's OWN read
    /// confines to zero rows instead of fail-closing. Read-axis-only, inert once a principal
    /// resolves, writes always deny — so it never widens. `false` on every non-pass runner.
    caller_pass_unresolved: bool,
}

impl FederationRunner {
    /// A runner bound to `runtime`; scope it per request with [`FederationRunner::scoped`].
    pub(crate) fn new(runtime: std::sync::Weak<crate::HandlerRuntimeInner>) -> Self {
        Self {
            runtime,
            project: boatramp_core::project::DEFAULT_PROJECT.to_string(),
            caller_tenant: Vec::new(),
            sealed_principal: None,
            caller_pass_unresolved: false,
        }
    }

    /// Test-only convenience: [`scoped_with_pass`](Self::scoped_with_pass) with the gateway-pass flag
    /// off. Every production caller passes the flag explicitly (the direct-serve + fan-out edges now
    /// use `scoped_with_pass`), so this exists only for tests — `#[cfg(test)]` keeps it out of the
    /// production lib build (no dead-code warning).
    #[cfg(test)]
    pub(crate) fn scoped(
        &self,
        project: boatramp_core::project::ProjectRef<'_>,
        caller_tenant: Vec<boatramp_handlers::ScopeFact>,
        sealed_principal: Option<boatramp_handlers::SealedPrincipal>,
    ) -> std::sync::Arc<dyn boatramp_handlers::SupergraphRunner> {
        self.scoped_with_pass(project, caller_tenant, sealed_principal, false)
    }

    /// A runner scoped to `project` (all registry/plan/execute lookups are project-qualified),
    /// carrying the caller's resolved `caller_tenant` principal + host-verified `sealed_principal` —
    /// so a `graphql::run` sub-fetch inherits the caller's tenancy AND sealed principal like an
    /// `emit::invoke` callee (PLAN-async-persona) — plus the caller's gateway-level
    /// `on_unresolved: "pass"`: when the caller is unresolved and opted into pass, the subgraph's
    /// own-read confines to zero rows rather than fail-closing. Pass is `false` on every non-gateway
    /// edge; read-axis-only, inert once a principal resolves, writes always deny.
    pub(crate) fn scoped_with_pass(
        &self,
        project: boatramp_core::project::ProjectRef<'_>,
        caller_tenant: Vec<boatramp_handlers::ScopeFact>,
        sealed_principal: Option<boatramp_handlers::SealedPrincipal>,
        caller_pass_unresolved: bool,
    ) -> std::sync::Arc<dyn boatramp_handlers::SupergraphRunner> {
        std::sync::Arc::new(Self {
            runtime: self.runtime.clone(),
            project: project.as_str().to_string(),
            caller_tenant,
            sealed_principal,
            caller_pass_unresolved,
        })
    }
}

/// Strip a leading `Bearer ` scheme (case-insensitive) from a forwarded Authorization value,
/// leaving the raw token [`BackendRouter`] expects (it re-adds the scheme per subgraph).
fn strip_bearer(raw: &str) -> &str {
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .unwrap_or(raw)
}

#[async_trait::async_trait]
impl boatramp_handlers::SupergraphRunner for FederationRunner {
    async fn run(
        &self,
        request: boatramp_handlers::GraphqlRequest,
        depth: u32,
    ) -> Result<Vec<u8>, boatramp_handlers::SupergraphRunError> {
        use boatramp_handlers::SupergraphRunError;
        let Some(inner) = self.runtime.upgrade() else {
            return Err(SupergraphRunError::Failed(
                "handler runtime is shutting down".into(),
            ));
        };
        let kv = inner.kv.as_ref();
        let project = self.project.as_str();

        // Deny-by-default operation surface: a guest may run only a pre-registered (safelisted)
        // operation — by its hash for `run-persisted`, or the hash of the supplied `query` for
        // `run`. The subgraph field guards remain the hard enforcement; this is the floor.
        let hash = match (&request.query, &request.persisted_hash) {
            (Some(query), _) => crate::graphql_apq::sha256_hex(query),
            (None, Some(hash)) => hash.clone(),
            (None, None) => {
                return Err(SupergraphRunError::PlanFailed(
                    "no query or persisted hash supplied".into(),
                ));
            }
        };
        let Some(query) = crate::graphql_apq::safelisted_query(kv, project, &hash).await else {
            return Err(SupergraphRunError::NotSafelisted);
        };

        // Query-guard the resolved operation (depth/complexity), exactly as at the edge.
        let limits = crate::graphql_guard::limits_from(
            &boatramp_core::config::HandlerGraphqlConfig::default(),
        );
        if let crate::graphql_guard::GuardVerdict::Reject(reason) =
            crate::graphql_guard::guard_query(&query, &limits)
        {
            return Err(SupergraphRunError::PlanFailed(reason));
        }

        // Compose + plan against the project's registered subgraphs — memoized per project by
        // composition version (and, for the plan, the operation hash `hash`), so an agent turn's
        // N runs don't each re-list, re-parse every SDL, and re-plan a graph that only changes on
        // deploy. Invalidation is the version check inside the cache.
        let cached = inner
            .graphql_cache
            .supergraph(kv, project)
            .await
            .map_err(|e| {
                SupergraphRunError::Failed(format!("supergraph composition failed: {e}"))
            })?;
        // #495: the internal `graphql::run` path hides NOTHING — an edge-hidden root field is still
        // reachable here (the guest floor is the safelist gate above, independent of edge
        // visibility). Pass `Visibility::Internal`, which keys the plan cache distinctly from the
        // external edge's (possibly hidden) plan so the two never collide.
        let plan = inner
            .graphql_cache
            .plan(
                project,
                cached.version,
                // Internal paths compose the FULL project supergraph, independent of any site's
                // per-site subgraph selection — so `graph_id` is the empty (full-project) identity.
                "",
                &hash,
                &query,
                &cached.supergraph,
                crate::graphql_cache::Visibility::Internal,
            )
            .map_err(|_| SupergraphRunError::PlanFailed("the query cannot be planned".into()))?;

        let Some(invoker) = inner.invoker.get() else {
            return Err(SupergraphRunError::Failed("no invoker configured".into()));
        };
        let sql_subgraphs = (*cached.sql_subgraphs).clone();
        // Forward the guest's own bearer (re-verified per subgraph — no escalation), and dispatch
        // sub-fetches at this run's depth so the shared cap counts them.
        let bearer = request
            .authorization
            .as_deref()
            .map(|raw| strip_bearer(raw).to_string());
        let router = BackendRouter::new(
            // Propagate the caller's resolved principal onto federated sub-fetches, so a subgraph
            // resolver reached via `graphql::run` inherits the caller's tenancy (an `own` field runs
            // as the caller's tenant) — symmetric to `emit::invoke`. Empty ⇒ an `own` sub-fetch fails
            // closed (pre-v0.4.6). The GDC's own row policy still governs SQL-backed subgraphs; this
            // only supplies the inherited principal to function subgraphs. Axis-preserving (a target
            // fact stays target), so it never widens a scope. (PLAN-async-lane-propagation.)
            invoker.scoped_with_pass(
                boatramp_core::project::ProjectRef::new(project),
                self.caller_tenant.clone(),
                // Carry the caller's host-verified sealed principal onto the sub-fetch (PLAN-async
                // -persona) so the subgraph's `sealed-principal()` returns the SAME `{tenant, persona}`
                // — the async-lane `role(…)` authorizes as the presenting caller. `None` on the sync
                // lane (the bearer path is unchanged).
                self.sealed_principal.clone(),
                // Gateway-level `on_unresolved: "pass"` (in-process graphql::run twin): an unresolved
                // caller's own sub-fetch confines to zero rows instead of fail-closing. Inert once
                // resolved; never widens.
                self.caller_pass_unresolved,
            ),
            project.to_string(),
            inner.sql.clone(),
            sql_subgraphs,
            bearer,
        )
        .at_depth(depth)
        .with_env_source(inner.env_source_arc());
        // The guest's operation variables (a JSON object string) — forwarded to the fetches so a
        // mutation/field argument bound to `$var` resolves. An unparsable/empty value is `{}`.
        let variables: Value =
            serde_json::from_str(&request.variables).unwrap_or_else(|_| json!({}));
        let response = execute(&plan, &router, &variables).await;
        serde_json::to_vec(&response)
            .map_err(|e| SupergraphRunError::Failed(format!("serializing response: {e}")))
    }
}

/// Deep-merge `src` into `dst`: objects merge key-by-key; anything else overwrites.
fn merge(dst: &mut Value, src: &Value) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                merge(d.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (d, s) => *d = s.clone(),
    }
}

fn navigate<'a>(data: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut cur = data;
    for seg in path {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

fn navigate_mut<'a>(data: &'a mut Value, path: &[String]) -> Option<&'a mut Value> {
    let mut cur = data;
    for seg in path {
        cur = cur.get_mut(seg)?;
    }
    Some(cur)
}

/// The `_entities` representations for the object(s) at `path`: `{ __typename, <key…> }`
/// for each (an object contributes one; an array contributes one per element).
fn representations(data: &Value, path: &[String], type_name: &str, key: &[String]) -> Value {
    let mut out = Vec::new();
    if let Some(node) = navigate(data, path) {
        collect_reprs(node, type_name, key, &mut out);
    }
    Value::Array(out)
}

fn collect_reprs(node: &Value, type_name: &str, key: &[String], out: &mut Vec<Value>) {
    match node {
        Value::Array(items) => {
            for item in items {
                collect_reprs(item, type_name, key, out);
            }
        }
        Value::Object(_) => {
            let mut repr = Map::new();
            repr.insert("__typename".to_string(), json!(type_name));
            for k in key {
                if let Some(v) = node.get(k) {
                    repr.insert(k.clone(), v.clone());
                }
            }
            out.push(Value::Object(repr));
        }
        _ => {}
    }
}

/// Merge the resolved `entities` back into the tree at `path`, by representation order
/// (an object join point takes the first entity; a list join point takes them positionally).
fn stitch(data: &mut Value, path: &[String], entities: &Value) {
    let Some(node) = navigate_mut(data, path) else {
        return;
    };
    let ents = entities.as_array().cloned().unwrap_or_default();
    match node {
        Value::Array(items) => {
            for (item, ent) in items.iter_mut().zip(ents.iter()) {
                merge(item, ent);
            }
        }
        Value::Object(_) => {
            if let Some(ent) = ents.first() {
                merge(node, ent);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `Own` tenancy class — the class every fetch in these (pre-Stage-5) tests runs under.
    const OWN: &boatramp_core::tenancy::TenancyClass = &boatramp_core::tenancy::TenancyClass::Own;
    use crate::graphql_federation::compose;
    use crate::graphql_plan::plan;
    use std::collections::HashMap;

    const ACCOUNTS: &str = r#"
        type Query { me: User }
        type User @key(fields: "id") { id: ID! name: String }
    "#;
    const ACCOUNTS_LIST: &str = r#"
        type Query { users: [User] }
        type User @key(fields: "id") { id: ID! name: String }
    "#;
    const REVIEWS: &str = r#"
        type Query { topReviews: [Review] }
        type Review { id: ID! body: String }
        extend type User @key(fields: "id") { id: ID! @external reviews: [Review] }
    "#;

    /// A mock runner returning a canned response per subgraph. It is **adversarial about its
    /// input**: it asserts the query the gateway sent actually parses as a GraphQL operation
    /// before answering. A mock that ignores its query manufactures confidence — it passes even
    /// when the planner emits garbage (an anonymous mutation, a dropped argument), which is
    /// exactly how a broken planner shipped green. This one cannot.
    struct Mock(HashMap<&'static str, Value>);

    #[async_trait::async_trait]
    impl SubgraphFetcher for Mock {
        async fn fetch(
            &self,
            subgraph: &str,
            query: &str,
            _variables: Value,
            _class: &boatramp_core::tenancy::TenancyClass,
        ) -> Value {
            assert!(
                async_graphql_parser::parse_query(query).is_ok(),
                "gateway sent subgraph `{subgraph}` an unparsable query: {query}"
            );
            self.0.get(subgraph).cloned().unwrap_or_else(|| json!({}))
        }
    }

    /// A runner that honors the real federation contract instead of returning a canned
    /// answer: a root fetch returns its data; an `_entities` fetch reads the
    /// `representations` variable and resolves each representation **by its key, in
    /// order** — exactly what an async-graphql federation subgraph's `_entities` resolver
    /// does. Using it end-to-end exercises the whole representations→`_entities`→stitch
    /// round-trip against a faithful subgraph, not a stub that echoes the expected result.
    struct ContractRunner;

    #[async_trait::async_trait]
    impl SubgraphFetcher for ContractRunner {
        async fn fetch(
            &self,
            subgraph: &str,
            query: &str,
            variables: Value,
            _class: &boatramp_core::tenancy::TenancyClass,
        ) -> Value {
            match subgraph {
                "accounts" => json!({ "data": { "users": [
                    { "__typename": "User", "id": "1", "name": "Alice" },
                    { "__typename": "User", "id": "2", "name": "Bob" },
                ] } }),
                "reviews" => {
                    assert!(
                        query.contains("_entities"),
                        "entity fetch must use _entities"
                    );
                    let reprs = variables
                        .get("representations")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let entities: Vec<Value> = reprs
                        .iter()
                        .map(|r| {
                            let id = r.get("id").and_then(|v| v.as_str()).unwrap_or("");
                            json!({ "reviews": [ { "body": format!("review for {id}") } ] })
                        })
                        .collect();
                    json!({ "data": { "_entities": entities } })
                }
                other => json!({ "errors": [{ "message": format!("unknown subgraph {other}") }] }),
            }
        }
    }

    /// An [`Invoker`](boatramp_handlers::Invoker) with no functions deployed — every
    /// target resolves to `NotFound`, so [`invoke_subgraph`] must report the
    /// registered-but-undeployed subgraph precisely.
    struct MissingInvoker;

    #[async_trait::async_trait]
    impl boatramp_handlers::Invoker for MissingInvoker {
        async fn invoke(
            &self,
            _target: &str,
            _request: boatramp_handlers::InvokeRequest,
            _depth: u32,
        ) -> Result<boatramp_handlers::InvokeResponse, boatramp_handlers::InvokeError> {
            Err(boatramp_handlers::InvokeError::NotFound)
        }
    }

    /// An [`Invoker`](boatramp_handlers::Invoker) that reflects the `Authorization` header it
    /// received back into its response — modelling a subgraph that authorizes per field: with a
    /// forwarded bearer it resolves (echoing the identity), without one it refuses with
    /// `UNAUTHENTICATED`. It lets a test prove the gateway forwards the caller's identity on the
    /// invoke path (root and `_entities` alike) rather than dropping it.
    struct AuthEchoInvoker;

    #[async_trait::async_trait]
    impl boatramp_handlers::Invoker for AuthEchoInvoker {
        async fn invoke(
            &self,
            _target: &str,
            request: boatramp_handlers::InvokeRequest,
            _depth: u32,
        ) -> Result<boatramp_handlers::InvokeResponse, boatramp_handlers::InvokeError> {
            let authz = request
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
            let body = match authz {
                Some(value) => json!({ "data": { "identity": value } }),
                None => json!({ "errors": [
                    { "message": "unauthenticated", "extensions": { "code": "UNAUTHENTICATED" } }
                ] }),
            };
            Ok(boatramp_handlers::InvokeResponse {
                status: 200,
                headers: vec![("content-type".to_string(), b"application/json".to_vec())],
                body: serde_json::to_vec(&body).unwrap(),
            })
        }
    }

    #[tokio::test]
    async fn merges_root_fetches_from_distinct_subgraphs() {
        let sg = compose(&[
            ("accounts".into(), ACCOUNTS.into()),
            ("reviews".into(), REVIEWS.into()),
        ])
        .unwrap();
        let plan = plan("{ me { name } topReviews { body } }", &sg, None).unwrap();
        let mock = Mock(HashMap::from([
            ("accounts", json!({ "data": { "me": { "name": "Alice" } } })),
            (
                "reviews",
                json!({ "data": { "topReviews": [{ "body": "ok" }] } }),
            ),
        ]));
        let out = execute(&plan, &mock, &json!({})).await;
        assert_eq!(out["data"]["me"]["name"], json!("Alice"));
        assert_eq!(out["data"]["topReviews"][0]["body"], json!("ok"));
        // A wholly-successful query carries no `errors` key (byte-identical to before).
        assert!(out.get("errors").is_none(), "no errors on success: {out}");
    }

    #[tokio::test]
    async fn a_fully_errored_root_nulls_data_and_surfaces_the_error() {
        // A subgraph returns a spec-correct `{ data: null, errors: [...] }` and it is the only
        // root fetch, so nothing resolves. The gateway must forward the real message AND, per
        // GraphQL error propagation, null the whole `data` (a fully-errored non-nullable root
        // field nulls `data`) — not leave it a bare `{}`.
        let sg = compose(&[
            ("accounts".into(), ACCOUNTS.into()),
            ("reviews".into(), REVIEWS.into()),
        ])
        .unwrap();
        let plan = plan("{ me { name } }", &sg, None).unwrap();
        let mock = Mock(HashMap::from([(
            "accounts",
            json!({ "data": null, "errors": [{ "message": "boom", "path": ["me"] }] }),
        )]));
        let out = execute(&plan, &mock, &json!({})).await;
        assert_eq!(out["errors"][0]["message"], json!("boom"));
        assert_eq!(out["errors"][0]["path"], json!(["me"]));
        // Nothing resolved → `data` is null (not `{}`), and the `{"errors":…}` object was never
        // merged as data.
        assert_eq!(out["data"], json!(null));
    }

    #[tokio::test]
    async fn partial_success_keeps_the_healthy_subgraph_and_surfaces_the_other_error() {
        // Two root fetches: one succeeds, one errors. The successful field survives in `data`
        // and the failing field's error surfaces — a partial failure is not a total wipe.
        let sg = compose(&[
            ("accounts".into(), ACCOUNTS.into()),
            ("reviews".into(), REVIEWS.into()),
        ])
        .unwrap();
        let plan = plan("{ me { name } topReviews { body } }", &sg, None).unwrap();
        let mock = Mock(HashMap::from([
            ("accounts", json!({ "data": { "me": { "name": "Alice" } } })),
            (
                "reviews",
                json!({ "data": null, "errors": [{ "message": "reviews down", "path": ["topReviews"] }] }),
            ),
        ]));
        let out = execute(&plan, &mock, &json!({})).await;
        // `data` is NOT nulled — a partial success is preserved (contrast the fully-errored case).
        assert!(!out["data"].is_null(), "partial success keeps data: {out}");
        assert_eq!(out["data"]["me"]["name"], json!("Alice"));
        assert_eq!(out["data"]["topReviews"], json!(null));
        assert_eq!(out["errors"][0]["message"], json!("reviews down"));
    }

    #[tokio::test]
    async fn an_entities_fetch_error_is_surfaced_with_the_provider_path() {
        // A dependent `_entities` fetch errors. Its error is surfaced, prefixed with the
        // provider path (`me`), while the root subgraph's data survives.
        let sg = compose(&[
            ("accounts".into(), ACCOUNTS.into()),
            ("reviews".into(), REVIEWS.into()),
        ])
        .unwrap();
        let plan = plan("{ me { name reviews { body } } }", &sg, None).unwrap();
        let mock = Mock(HashMap::from([
            (
                "accounts",
                json!({ "data": { "me": { "name": "Alice", "__typename": "User", "id": "1" } } }),
            ),
            (
                "reviews",
                json!({ "errors": [{ "message": "FORBIDDEN", "path": ["_entities", 0, "reviews"] }] }),
            ),
        ]));
        let out = execute(&plan, &mock, &json!({})).await;
        // Root data intact; the entity error surfaces with the provider path prefixed.
        assert_eq!(out["data"]["me"]["name"], json!("Alice"));
        assert_eq!(out["errors"][0]["message"], json!("FORBIDDEN"));
        assert_eq!(
            out["errors"][0]["path"],
            json!(["me", "_entities", 0, "reviews"])
        );
    }

    #[tokio::test]
    async fn stitches_a_cross_subgraph_entity_field() {
        let sg = compose(&[
            ("accounts".into(), ACCOUNTS.into()),
            ("reviews".into(), REVIEWS.into()),
        ])
        .unwrap();
        let plan = plan("{ me { name reviews { body } } }", &sg, None).unwrap();
        let mock = Mock(HashMap::from([
            (
                "accounts",
                json!({ "data": { "me": { "name": "Alice", "__typename": "User", "id": "1" } } }),
            ),
            (
                "reviews",
                json!({ "data": { "_entities": [{ "reviews": [{ "body": "great" }] }] } }),
            ),
        ]));
        let out = execute(&plan, &mock, &json!({})).await;
        // The `me` object now carries both its accounts fields and the stitched reviews.
        assert_eq!(out["data"]["me"]["name"], json!("Alice"));
        assert_eq!(out["data"]["me"]["reviews"][0]["body"], json!("great"));
    }

    #[tokio::test]
    async fn executes_a_list_entity_fetch_joining_each_element_by_its_key() {
        let sg = compose(&[
            ("accounts".into(), ACCOUNTS_LIST.into()),
            ("reviews".into(), REVIEWS.into()),
        ])
        .unwrap();
        let plan = plan("{ users { name reviews { body } } }", &sg, None).unwrap();
        let out = execute(&plan, &ContractRunner, &json!({})).await;
        // Each list element is joined to *its own* reviews by key — proving the
        // representations→`_entities`→stitch round-trip preserves per-element identity
        // (element 2 gets review-for-2, not review-for-1), which a canned mock can't show.
        assert_eq!(out["data"]["users"][0]["name"], json!("Alice"));
        assert_eq!(
            out["data"]["users"][0]["reviews"][0]["body"],
            json!("review for 1")
        );
        assert_eq!(out["data"]["users"][1]["name"], json!("Bob"));
        assert_eq!(
            out["data"]["users"][1]["reviews"][0]["body"],
            json!("review for 2")
        );
    }

    // A subgraph owning a `Mutation` root field (plus a query, as a subgraph conventionally has).
    const AGENT: &str = r#"
        type Query { ping: String }
        type Mutation { agent(input: String): String }
    "#;

    /// A subgraph fetcher that is **adversarial about a mutation**: it refuses unless the query it
    /// received is a genuine `mutation` operation carrying its argument (and, for the variable
    /// form, the forwarded variable value). This is the regression guard for the shipped bug —
    /// the planner dispatched a Mutation as an anonymous query and dropped arguments/variables, so
    /// the resolver never ran (`data:null`). A test double that echoed a canned answer could not
    /// tell; this one asserts the contract the real subgraph would enforce.
    struct MutationRunner;

    #[async_trait::async_trait]
    impl SubgraphFetcher for MutationRunner {
        async fn fetch(
            &self,
            subgraph: &str,
            query: &str,
            variables: Value,
            _class: &boatramp_core::tenancy::TenancyClass,
        ) -> Value {
            assert_eq!(subgraph, "agent");
            let doc = async_graphql_parser::parse_query(query)
                .unwrap_or_else(|e| panic!("mutation fetch didn't parse: {e}\nquery: {query}"));
            // It MUST be a mutation operation — an anonymous/query op is the shipped bug.
            let op = match &doc.operations {
                async_graphql_parser::types::DocumentOperations::Single(op) => &op.node,
                async_graphql_parser::types::DocumentOperations::Multiple(m) => {
                    &m.values().next().unwrap().node
                }
            };
            assert_eq!(
                op.ty,
                async_graphql_parser::types::OperationType::Mutation,
                "the gateway must dispatch a Mutation as a `mutation`, got: {query}"
            );
            // The argument must have arrived — either an inline value or a forwarded variable.
            let inline = query.contains("agent(input:");
            let via_var = variables.get("input").is_some();
            assert!(
                inline && (query.contains("\"hi\"") || via_var),
                "the mutation argument was dropped; query={query} vars={variables}"
            );
            json!({ "data": { "agent": "ok" } })
        }
    }

    #[tokio::test]
    async fn executes_a_federated_mutation_dispatching_it_as_a_mutation_with_arguments() {
        // The exact class that shipped broken: a federated mutation with an argument, driven
        // through the real plan()→execute() path. MutationRunner asserts the subgraph actually
        // received a `mutation { agent(input: …) }`, so a regression (anonymous op or dropped
        // arg) fails here instead of silently returning data:null in production.
        let sg = compose(&[
            ("accounts".into(), ACCOUNTS.into()),
            ("agent".into(), AGENT.into()),
        ])
        .unwrap();

        // Inline-argument form.
        let plan_inline = plan("mutation { agent(input: \"hi\") }", &sg, None).unwrap();
        let out = execute(&plan_inline, &MutationRunner, &json!({})).await;
        assert_eq!(out["data"]["agent"], json!("ok"), "out: {out}");

        // Variable form — the common client shape; the variable value must be forwarded.
        let plan_var = plan(
            "mutation T($input: String){ agent(input: $input) }",
            &sg,
            None,
        )
        .unwrap();
        let out = execute(&plan_var, &MutationRunner, &json!({ "input": "hi" })).await;
        assert_eq!(out["data"]["agent"], json!("ok"), "out: {out}");
    }

    #[tokio::test]
    async fn a_function_subgraph_that_is_not_deployed_is_reported_precisely() {
        // A router with no SQL subgraphs routes every fetch to the invoke path.
        let router = BackendRouter::new(
            std::sync::Arc::new(MissingInvoker),
            "default".to_string(),
            None,
            std::collections::BTreeMap::new(),
            None,
        );
        let resp = router
            .fetch("accounts", "{ me { id } }", json!({}), OWN)
            .await;
        let msg = resp["errors"][0]["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("no function named `accounts` is deployed"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn target_root_fields_lists_only_the_target_fields_a_query_uses() {
        let sdl = r#"
            type Query {
              me: User
              publicProducts: [Product] @tenant(scope: target, via: [domain], public: "storefront")
            }
            type User { id: ID! }
            type Product { id: ID! }
        "#;
        let sg = crate::graphql_federation::compose(&[("shop".into(), sdl.into())]).unwrap();
        // An own-only query has no target fields; a query using the target field lists it; a mixed
        // query lists only the target one — so the operator gate refuses exactly the offending field.
        assert!(target_root_fields("{ me { id } }", &sg).is_empty());
        assert_eq!(
            target_root_fields("{ publicProducts { id } }", &sg),
            vec!["publicProducts".to_string()]
        );
        assert_eq!(
            target_root_fields("{ me { id } publicProducts { id } }", &sg),
            vec!["publicProducts".to_string()]
        );
        // #495: a FRAGMENT-WRAPPED target field must also be reported (else it evades the operator
        // eligibility ceiling) — inline fragment and named spread both surface it, deduplicated.
        assert_eq!(
            target_root_fields("{ ... on Query { publicProducts { id } } }", &sg),
            vec!["publicProducts".to_string()]
        );
        assert_eq!(
            target_root_fields(
                "query { ...F } fragment F on Query { publicProducts { id } }",
                &sg
            ),
            vec!["publicProducts".to_string()]
        );
        // A field named both directly and in a fragment is reported ONCE (dedup).
        assert_eq!(
            target_root_fields(
                "query { publicProducts { id } ...F } fragment F on Query { publicProducts { id } }",
                &sg
            ),
            vec!["publicProducts".to_string()]
        );
    }

    #[test]
    fn build_target_scope_lowers_schema_public_subsets() {
        use crate::graphql_data::policy::{ResolvedTerm, RowOp};
        use boatramp_core::sql::SqlValue;
        use boatramp_core::tenancy::{
            PublicCmp, PublicLiteral, PublicPredicate, PublicSubset, PublicTerm, TableScope,
            TenancySchema,
        };
        use std::collections::BTreeMap;

        let mut schema = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: BTreeMap::from([
                ("products".into(), TableScope::Tenant),
                // A table with a public subset but NO tenant scope: omitted from the target map
                // (a target read of it is refused, deny-by-default).
                ("countries".into(), TableScope::Unscoped { writable: false }),
                // A Tenant table whose public subset is EMPTY: omitted (load-time fail-closed — an
                // empty predicate would confine only to `tenant = B`, a match-all over B's rows).
                ("legacy".into(), TableScope::Tenant),
            ]),
            ..Default::default()
        };
        let subset = PublicSubset {
            predicate: PublicPredicate {
                terms: vec![
                    PublicTerm::Cmp {
                        column: "published".into(),
                        op: PublicCmp::Eq,
                        value: PublicLiteral::Bool(true),
                    },
                    PublicTerm::Null {
                        column: "deleted_at".into(),
                        negated: false,
                    },
                ],
            },
            world_public: true,
            listable: true,
        };
        schema
            .public_subsets
            .insert("products".into(), subset.clone());
        schema.public_subsets.insert("countries".into(), subset);
        schema.public_subsets.insert(
            "legacy".into(),
            PublicSubset {
                predicate: PublicPredicate { terms: vec![] },
                world_public: true,
                listable: false,
            },
        );

        let scope = build_target_scope(&schema, SqlValue::Text("tenant_B".into()));
        assert_eq!(scope.tenant_value, SqlValue::Text("tenant_B".into()));
        // `products` (Tenant) is target-readable, confined on its tenant column + the lowered public
        // predicate; `countries` (Unscoped, no tenant column) and `legacy` (empty predicate) are
        // both omitted (deny-by-default).
        assert!(!scope.tables.contains_key("countries"));
        assert!(
            !scope.tables.contains_key("legacy"),
            "an empty public predicate is omitted (load-time fail-closed), never a match-all"
        );
        let products = scope.tables.get("products").expect("products confined");
        assert_eq!(products.tenant_column, "tenant_id");
        assert_eq!(
            products.public,
            vec![
                ResolvedTerm::Cmp {
                    column: "published".into(),
                    op: RowOp::Eq,
                    value: SqlValue::Boolean(true),
                },
                ResolvedTerm::Null {
                    column: "deleted_at".into(),
                    negated: false,
                },
            ]
        );
    }

    #[tokio::test]
    async fn a_target_fetch_with_no_resolved_scope_fails_closed() {
        // A Target-class fetch when the request resolved NO target scope (router.target == None) is
        // refused BEFORE any invoke/SQL — a target read never runs un-confined (deny-by-default).
        let router = BackendRouter::new(
            std::sync::Arc::new(MissingInvoker),
            "default".to_string(),
            None,
            std::collections::BTreeMap::new(),
            None,
        );
        let target_class = boatramp_core::tenancy::TenancyClass::Target {
            via: vec![boatramp_core::tenancy::TargetSource::Domain],
            public: "storefront".into(),
            write: vec![],
            null_base: false,
        };
        let resp = router
            .fetch("accounts", "{ me { id } }", json!({}), &target_class)
            .await;
        let msg = resp["errors"][0]["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("target-tenant scope was not resolved"),
            "a target fetch with no resolved scope must fail closed, got: {msg}"
        );
    }

    /// An [`Invoker`](boatramp_handlers::Invoker) that reflects the **host-forced target** binding it
    /// received (Gap 1): `invoke_target` echoes the resolved tenant `B` + the capability app-context,
    /// while a plain `invoke` (an Own fetch) reports it got no forced target. Lets a test prove the
    /// gateway resolves `B` per fetch and forces the confinement onto the wasm subgraph invocation.
    struct TargetEchoInvoker;

    #[async_trait::async_trait]
    impl boatramp_handlers::Invoker for TargetEchoInvoker {
        async fn invoke(
            &self,
            _target: &str,
            _request: boatramp_handlers::InvokeRequest,
            _depth: u32,
        ) -> Result<boatramp_handlers::InvokeResponse, boatramp_handlers::InvokeError> {
            Ok(boatramp_handlers::InvokeResponse {
                status: 200,
                headers: vec![],
                body: br#"{"data":{"forced":false}}"#.to_vec(),
            })
        }
        async fn invoke_target(
            &self,
            _target: &str,
            _request: boatramp_handlers::InvokeRequest,
            _depth: u32,
            tenancy: boatramp_handlers::HostTenancy,
        ) -> Result<boatramp_handlers::InvokeResponse, boatramp_handlers::InvokeError> {
            let b = tenancy
                .facts()
                .iter()
                .find(|f| f.axis == boatramp_core::tenancy::ScopeAxis::TargetTenant)
                .map(|f| match &f.value {
                    boatramp_core::sql::SqlValue::Text(s) => s.clone(),
                    other => format!("{other:?}"),
                })
                .unwrap_or_default();
            let ctx = tenancy
                .target_context()
                .get("sub")
                .cloned()
                .unwrap_or_default();
            Ok(boatramp_handlers::InvokeResponse {
                status: 200,
                headers: vec![],
                body: format!(r#"{{"data":{{"forced":true,"b":{b:?},"ctx":{ctx:?}}}}}"#)
                    .into_bytes(),
            })
        }
    }

    #[tokio::test]
    async fn a_target_fetch_to_a_wasm_subgraph_forces_the_resolved_confinement() {
        use boatramp_core::tenancy::{PublicPredicate, PublicSubset, PublicTerm, TableScope};
        // A schema with a `storefront` world-public subset on a Tenant table.
        let mut schema = boatramp_core::tenancy::TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: std::collections::BTreeMap::from([("items".into(), TableScope::Tenant)]),
            ..Default::default()
        };
        schema.public_subsets.insert(
            "storefront".into(),
            PublicSubset {
                predicate: PublicPredicate {
                    terms: vec![PublicTerm::Null {
                        column: "deleted_at".into(),
                        negated: false,
                    }],
                },
                world_public: true,
                listable: true,
            },
        );
        // The router has target inputs with a `domain` source resolving B = "tenant_b".
        let router = BackendRouter::new(
            std::sync::Arc::new(TargetEchoInvoker),
            "shop".to_string(),
            None,
            std::collections::BTreeMap::new(),
            None,
        )
        .with_target_inputs(Some(TargetInputs {
            schema: std::sync::Arc::new(schema),
            domain_context: Some("tenant_b".into()),
            target_handle: None,
            capability_anchor: None,
            project_incarnation: boatramp_core::project::DEFAULT_INCARNATION.into(),
            honour_unbound: true,
        }));
        let target_class = boatramp_core::tenancy::TenancyClass::Target {
            via: vec![boatramp_core::tenancy::TargetSource::Domain],
            public: "storefront".into(),
            write: vec![],
            null_base: false,
        };
        // A wasm subgraph (not in sql_subgraphs) target fetch: the gateway resolves B and forces the
        // confinement onto the invocation — the echo invoker sees TargetTenant = "tenant_b".
        let resp = router
            .fetch("portal", "{ items { id } }", json!({}), &target_class)
            .await;
        assert_eq!(resp["data"]["forced"], json!(true), "resp: {resp}");
        assert_eq!(resp["data"]["b"], json!("tenant_b"), "resp: {resp}");

        // An Own fetch to the same wasm subgraph carries NO forced target (plain invoke).
        let own_resp = router
            .fetch(
                "portal",
                "{ items { id } }",
                json!({}),
                &boatramp_core::tenancy::TenancyClass::Own,
            )
            .await;
        assert_eq!(own_resp["data"]["forced"], json!(false), "resp: {own_resp}");
    }

    #[tokio::test]
    async fn forwards_the_callers_verified_bearer_to_a_function_subgraph() {
        let router = BackendRouter::new(
            std::sync::Arc::new(AuthEchoInvoker),
            "default".to_string(),
            None,
            std::collections::BTreeMap::new(),
            Some("t-acme".to_string()),
        );
        // A root fetch carries the caller's identity as `Bearer <token>`...
        let root = router
            .fetch("orders", "{ me { id } }", json!({}), OWN)
            .await;
        assert_eq!(root["data"]["identity"], json!("Bearer t-acme"));
        // ...and so does a dependent `_entities` hydration fetch (same dispatch path).
        let entity = router
            .fetch(
                "orders",
                "query($r: [_Any!]!) { _entities(representations: $r) { id } }",
                json!({ "representations": [{ "__typename": "Order", "id": "1" }] }),
                OWN,
            )
            .await;
        assert_eq!(
            entity["data"]["identity"],
            json!("Bearer t-acme"),
            "the bearer must ride the _entities fetch too, or a stitched field would go anonymous"
        );
    }

    #[tokio::test]
    async fn an_anonymous_gateway_call_forwards_no_bearer_so_an_authed_field_is_refused() {
        let router = BackendRouter::new(
            std::sync::Arc::new(AuthEchoInvoker),
            "default".to_string(),
            None,
            std::collections::BTreeMap::new(),
            None,
        );
        let resp = router
            .fetch("orders", "{ me { id } }", json!({}), OWN)
            .await;
        assert_eq!(
            resp["errors"][0]["extensions"]["code"],
            json!("UNAUTHENTICATED"),
            "with no forwarded identity a subgraph's authed field must refuse, not resolve anonymously"
        );
    }

    #[test]
    fn merge_is_a_deep_object_merge() {
        let mut a = json!({ "me": { "name": "x" } });
        merge(&mut a, &json!({ "me": { "age": 3 }, "other": 1 }));
        assert_eq!(a, json!({ "me": { "name": "x", "age": 3 }, "other": 1 }));
    }

    /// An invoker that reflects the call-chain `depth` it was dispatched at back into its
    /// response, so a test can prove `BackendRouter::at_depth` threads the guest's depth through
    /// to the sub-fetch (the recursion-safety guarantee).
    struct DepthEchoInvoker;

    #[async_trait::async_trait]
    impl boatramp_handlers::Invoker for DepthEchoInvoker {
        async fn invoke(
            &self,
            _target: &str,
            _request: boatramp_handlers::InvokeRequest,
            depth: u32,
        ) -> Result<boatramp_handlers::InvokeResponse, boatramp_handlers::InvokeError> {
            Ok(boatramp_handlers::InvokeResponse {
                status: 200,
                headers: vec![("content-type".to_string(), b"application/json".to_vec())],
                body: serde_json::to_vec(&json!({ "data": { "depth": depth } })).unwrap(),
            })
        }
    }

    #[tokio::test]
    async fn at_depth_dispatches_function_fetches_at_that_depth() {
        // The external gateway is the root (depth 0)...
        let root = BackendRouter::new(
            std::sync::Arc::new(DepthEchoInvoker),
            "default".to_string(),
            None,
            std::collections::BTreeMap::new(),
            None,
        );
        assert_eq!(
            root.fetch("s", "{ x }", json!({}), OWN).await["data"]["depth"],
            json!(0)
        );
        // ...a guest-initiated run dispatches its sub-fetches at its own depth, so the shared
        // invoke cap counts a run → subgraph → run chain and stops it looping.
        let scoped = BackendRouter::new(
            std::sync::Arc::new(DepthEchoInvoker),
            "default".to_string(),
            None,
            std::collections::BTreeMap::new(),
            None,
        )
        .at_depth(4);
        assert_eq!(
            scoped.fetch("s", "{ x }", json!({}), OWN).await["data"]["depth"],
            json!(4)
        );
    }
}
