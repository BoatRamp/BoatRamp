//! **Handler-declared triggers, deploy-granted** — the host half (the model, parser and grant
//! check live in [`boatramp_core::declared_trigger`]).
//!
//! A top-level function deploy reads the triggers the component declares in its
//! `boatramp:function-manifest`, REFUSES the deploy unless the deploy config grants every one
//! (per kind and target — `trigger_grants`, or the `webhook` config for a webhook), and after the
//! version activates RECONCILES the function's deploy-managed (`decl-`) stored triggers to exactly
//! that version's declarations: new ones are registered (a blob trigger provisions its watch), the
//! ones no longer declared are unregistered (a blob trigger retracts its pipeline), unchanged ones
//! are left alone (a cron keeps its last-fired stamp). Operator-created triggers are never
//! touched. The same check + reconcile run on every path that changes the ACTIVE version: the
//! synchronous deploy, the async (`?wait=false`) promotion and a rollback; a function removal
//! unregisters everything. (An alias does not change which version the triggers fire.)
//!
//! Ordering (fail closed): the triggers the new version or grants DROP are unregistered BEFORE it
//! activates (a failure refuses the activation); the ones it ADDS are registered after. So a
//! partial failure can only leave a trigger missing, never one firing that should not — and the
//! scheduler's periodic [`resync`] heals any drift (a missing registration, or a prune that a
//! failed later deploy step left behind) against the active version + current config.

use super::*;

use boatramp_core::declared_trigger::{self, DECLARED_ID_PREFIX, DeclaredTrigger};
use boatramp_core::project::ProjectRef;

/// A component's declared triggers (and whether it is an SDK component — it has handler lines).
/// Only a wasm component carries a function-manifest; any other runtime declares nothing.
pub(crate) async fn component_declarations(
    deploy: &DeployStore,
    runtime: &boatramp_core::function::Runtime,
    component: &str,
) -> Result<(Vec<DeclaredTrigger>, bool), String> {
    if !matches!(runtime, boatramp_core::function::Runtime::Wasm) {
        return Ok((Vec::new(), false));
    }
    let sections = crate::manifest_scan::blob_manifest_sections(deploy, component)
        .await
        .map_err(|err| err.to_string())?;
    declared_trigger::parse_declared(&sections)
}

/// The deploy-time admission of `component`'s declared triggers against `config`: `Ok(declared)`
/// to proceed, else the 422 to return — every ungranted / malformed declaration on its own line
/// with the exact grant to add. A cron schedule must parse; a blob trigger needs a backend that
/// can watch (checked here, before activation, rather than failing at registration).
pub(crate) async fn admit_declared(
    handlers: &HandlerRuntime,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    name: &str,
    config: &boatramp_core::function::FunctionConfig,
    component: &str,
) -> Result<Vec<DeclaredTrigger>, Response> {
    let refuse = |lines: Vec<String>| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "function {name:?}: its declared triggers are not admitted:\n{}\n",
                lines
                    .iter()
                    .map(|l| format!("  - {l}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
        )
            .into_response()
    };
    let (declared, sdk) = component_declarations(deploy, &config.runtime, component)
        .await
        .map_err(|err| refuse(vec![err]))?;
    let mut problems = Vec::new();
    if let Err(lines) = declared_trigger::check_declared(
        &declared,
        &config.trigger_grants,
        config.webhook.as_ref(),
        sdk,
    ) {
        problems.extend(lines);
    }
    for t in &declared {
        match t {
            DeclaredTrigger::Cron { schedule }
                if boatramp_core::cron::CronSchedule::parse(schedule).is_err() =>
            {
                problems.push(format!("{}: not a valid cron schedule", t.label()));
            }
            // The webhook's verifying-secret ref passes the SAME secret-ref posture the host applies
            // to every secret ref: a host-env ref (bare / `env:`) is refused under the multi-tenant
            // posture (it would read the operator's environment); `boatramp:<name>` (the project
            // secret store) is always admissible.
            DeclaredTrigger::Webhook { secret_env } => {
                let refs =
                    std::collections::BTreeMap::from([("webhook".to_string(), secret_env.clone())]);
                if let Err(err) = crate::handler_dispatch::admit_secret_refs(
                    &refs,
                    handlers.allow_env_secret_refs(),
                ) {
                    problems.push(format!(
                        "{}: {err} (declare `webhook(\"boatramp:<name>\")` and set it with \
                         `boatramp secrets set <name>`)",
                        t.label()
                    ));
                }
            }
            DeclaredTrigger::Blob { .. } => {
                let watchable = handlers
                    .inner
                    .as_ref()
                    .is_some_and(|inner| inner.blob_backends.backend(project).supports_watch());
                if !watchable {
                    problems.push(format!(
                        "{}: this storage backend does not support blob-change triggers",
                        t.label()
                    ));
                }
            }
            _ => {}
        }
    }
    if problems.is_empty() {
        Ok(declared)
    } else {
        Err(refuse(problems))
    }
}

/// The deploy-managed triggers function `name` should have: each declared trigger that is
/// well-formed and granted by `config`, by its stored id (webhooks are config, not stored).
fn desired<'a>(
    declared: &'a [DeclaredTrigger],
    config: &boatramp_core::function::FunctionConfig,
) -> std::collections::BTreeMap<String, &'a DeclaredTrigger> {
    declared
        .iter()
        .filter(|t| t.to_kind().is_some() && t.malformed().is_none())
        .filter(|t| config.trigger_grants.grants(t, config.webhook.as_ref()))
        .map(|t| (t.stored_id(), t))
        .collect()
}

/// The ids of function `name`'s stored deploy-managed (`decl-`) triggers.
async fn stored_declared_ids(
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    name: &str,
) -> Result<std::collections::BTreeSet<String>, String> {
    Ok(deploy
        .list_triggers(project, name)
        .await
        .map_err(|err| format!("listing triggers: {err}"))?
        .into_iter()
        .map(|t| t.id)
        .filter(|id| id.starts_with(DECLARED_ID_PREFIX))
        .collect())
}

/// BEFORE a version activates: unregister every deploy-managed trigger the new version (under
/// `config`) no longer has — so a trigger the new version or grants drop can never fire against
/// it, even if a later step fails. A failure here refuses the activation (fail closed).
pub(crate) async fn prune(
    inner: Option<&HandlerRuntimeInner>,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    name: &str,
    declared: &[DeclaredTrigger],
    config: &boatramp_core::function::FunctionConfig,
) -> Result<(), String> {
    let want = desired(declared, config);
    for id in stored_declared_ids(deploy, project, name)
        .await?
        .iter()
        .filter(|id| !want.contains_key(*id))
    {
        crate::function_runtime::unregister_trigger(inner, deploy, project, name, id)
            .await
            .map_err(|err| format!("unregistering {id}: {err}"))?;
    }
    Ok(())
}

/// AFTER a version activates: register every granted declaration not yet stored (unchanged ones
/// are left alone, so a cron keeps its last-fired stamp). A failure leaves a trigger missing —
/// never an extra one — and the scheduler's [`resync`] registers it on a later pass.
pub(crate) async fn register_missing(
    inner: Option<&HandlerRuntimeInner>,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    name: &str,
    declared: &[DeclaredTrigger],
    config: &boatramp_core::function::FunctionConfig,
) -> Result<(), String> {
    let want = desired(declared, config);
    let have = stored_declared_ids(deploy, project, name).await?;
    for (id, t) in want.iter().filter(|(id, _)| !have.contains(*id)) {
        let Some(kind) = t.to_kind() else { continue };
        let trigger = boatramp_core::function::FunctionTrigger {
            id: id.clone(),
            kind,
            last_fired_minute: None,
        };
        crate::function_runtime::register_trigger(inner, deploy, project, name, &trigger)
            .await
            .map_err(|(_, msg)| format!("registering {}: {}", t.label(), msg.trim()))?;
    }
    Ok(())
}

/// Per-(project, function, trigger id) retry backoff for the scheduler's re-sync: a declared
/// trigger whose registration failed is not retried every pass (a broken cloud provider would be
/// hammered), but after a delay that doubles per failure — 30 s up to 30 min — and is forgotten on
/// success.
#[derive(Default)]
pub(crate) struct ResyncBackoff {
    entries: std::collections::HashMap<
        (String, String, String),
        (std::time::Instant, std::time::Duration),
    >,
}

impl ResyncBackoff {
    const FIRST: std::time::Duration = std::time::Duration::from_secs(30);
    const MAX: std::time::Duration = std::time::Duration::from_secs(30 * 60);

    fn key(project: ProjectRef<'_>, function: &str, id: &str) -> (String, String, String) {
        (
            project.as_str().to_string(),
            function.to_string(),
            id.to_string(),
        )
    }

    /// Whether `id` may be retried at `now`.
    pub(crate) fn ready(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        id: &str,
        now: std::time::Instant,
    ) -> bool {
        self.entries
            .get(&Self::key(project, function, id))
            .is_none_or(|(until, _)| now >= *until)
    }

    /// Record a failed registration at `now`: the next retry waits the (doubled) delay.
    pub(crate) fn failed(
        &mut self,
        project: ProjectRef<'_>,
        function: &str,
        id: &str,
        now: std::time::Instant,
    ) {
        let key = Self::key(project, function, id);
        let delay = self
            .entries
            .get(&key)
            .map_or(Self::FIRST, |(_, d)| (*d * 2).min(Self::MAX));
        self.entries.insert(key, (now + delay, delay));
        if self.entries.len() > 4096 {
            // Bounded: drop the expired ones (a stale entry only ever delays a retry).
            self.entries.retain(|_, (until, _)| *until > now);
        }
    }

    /// Forget `id` (registered, or no longer wanted).
    pub(crate) fn succeeded(&mut self, project: ProjectRef<'_>, function: &str, id: &str) {
        self.entries.remove(&Self::key(project, function, id));
    }
}

/// Whether function `f` (as this re-sync pass read it) is still the stored one — same ACTIVE version,
/// same config. Checked right before EVERY re-sync write: a deploy / rollback that lands mid-pass
/// owns the triggers from then on, so a stale pass never writes against the new version.
async fn still_current(
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    f: &boatramp_core::function::Function,
) -> bool {
    matches!(
        deploy.get_function(project, &f.name).await,
        Ok(Some(now)) if now.active == f.active && now.config == f.config
    )
}

/// The scheduler's periodic self-heal: make function `f`'s deploy-managed triggers exactly what its
/// ACTIVE version declares under its CURRENT config — removing any that drifted in (a failed prune,
/// a concurrent writer) and registering any missing (a failed post-activation registration, with a
/// per-trigger backoff after a failure). The active component's declarations are cached by content
/// hash, so a steady state costs one trigger listing per pass. Every write is preceded by a re-read
/// of the function: if a deploy / rollback changed its active version or config meanwhile, the pass
/// stops (the deploy path reconciles its own version).
pub(crate) async fn resync(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    f: &boatramp_core::function::Function,
) {
    let Some(component) = f.resolve(&f.active).map(str::to_owned) else {
        return;
    };
    let cached = inner
        .declared_triggers_cache
        .lock()
        .ok()
        .and_then(|c| c.get(&component).cloned());
    let declared = match cached {
        Some(d) => d,
        None => match component_declarations(deploy, &f.config.runtime, &component).await {
            Ok((d, _)) => {
                let d = Arc::new(d);
                if let Ok(mut c) = inner.declared_triggers_cache.lock() {
                    if c.len() >= 1024 {
                        c.clear();
                    }
                    c.insert(component.clone(), d.clone());
                }
                d
            }
            Err(err) => {
                tracing::warn!(function = %f.name, %err, "declared-trigger resync: reading the active component failed");
                return;
            }
        },
    };
    let want = desired(&declared, &f.config);
    let have = match stored_declared_ids(deploy, project, &f.name).await {
        Ok(h) => h,
        Err(err) => {
            tracing::warn!(function = %f.name, %err, "declared-trigger resync failed");
            return;
        }
    };
    if want.keys().eq(have.iter()) {
        return;
    }
    tracing::info!(function = %f.name, "declared-trigger resync: correcting drift");
    for id in have.iter().filter(|id| !want.contains_key(*id)) {
        if !still_current(deploy, project, f).await {
            return;
        }
        if let Err(err) =
            crate::function_runtime::unregister_trigger(Some(inner), deploy, project, &f.name, id)
                .await
        {
            tracing::warn!(function = %f.name, %id, %err, "declared-trigger resync: unregistering failed");
        }
    }
    for (id, t) in want.iter().filter(|(id, _)| !have.contains(*id)) {
        let now = std::time::Instant::now();
        let ready = inner
            .declared_trigger_backoff
            .lock()
            .map(|b| b.ready(project, &f.name, id, now))
            .unwrap_or(true);
        if !ready {
            continue;
        }
        let Some(kind) = t.to_kind() else { continue };
        if !still_current(deploy, project, f).await {
            return;
        }
        let trigger = boatramp_core::function::FunctionTrigger {
            id: id.clone(),
            kind,
            last_fired_minute: None,
        };
        let result = crate::function_runtime::register_trigger(
            Some(inner),
            deploy,
            project,
            &f.name,
            &trigger,
        )
        .await;
        if let Ok(mut b) = inner.declared_trigger_backoff.lock() {
            match &result {
                Ok(()) => b.succeeded(project, &f.name, id),
                Err(_) => b.failed(project, &f.name, id, now),
            }
        }
        if let Err((_, msg)) = result {
            tracing::warn!(function = %f.name, %id, error = %msg.trim(), "declared-trigger resync: registering failed (backing off)");
        }
    }
}

/// Unregister every stored trigger of function `name` (deploy-managed and operator-created) —
/// before a function removal, so a blob trigger's provisioned pipeline is retracted, not leaked.
pub(crate) async fn unregister_all(
    handlers: &HandlerRuntime,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    name: &str,
) -> Result<(), String> {
    let stored = deploy
        .list_triggers(project, name)
        .await
        .map_err(|err| format!("listing triggers: {err}"))?;
    for t in stored {
        crate::function_runtime::unregister_trigger(
            handlers.inner.as_deref(),
            deploy,
            project,
            name,
            &t.id,
        )
        .await
        .map_err(|err| format!("unregistering {}: {err}", t.id))?;
    }
    Ok(())
}

/// The response when unregistering the triggers a new version drops failed BEFORE activation:
/// nothing was activated (the previous version keeps serving).
pub(crate) fn prune_failed(name: &str, err: &str) -> Response {
    tracing::warn!(function = %name, error = %err, "unregistering dropped declared triggers failed; not activating");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        format!(
            "function {name:?}: not activated — unregistering the triggers this version drops \
             failed ({err}); retry the deploy\n"
        ),
    )
        .into_response()
}

/// The response after a version ACTIVATED but registering its added triggers failed: the version
/// serves without them (never with an extra one); the scheduler's resync — or a re-deploy —
/// registers them.
pub(crate) fn reconcile_failed(name: &str, err: &str) -> Response {
    tracing::warn!(function = %name, error = %err, "declared-trigger reconcile failed after activation");
    (
        StatusCode::BAD_GATEWAY,
        format!(
            "function {name:?}: the version is active, but reconciling its declared triggers \
             failed ({err}); the scheduler retries it (or re-deploy)\n"
        ),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRIGGERS_SDK: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/triggers-sdk.wasm");
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    /// A runtime on an in-memory (UNWATCHABLE) store, the fixtures uploaded, and the config that
    /// grants every trigger `triggers-sdk` declares.
    async fn setup() -> (
        HandlerRuntime,
        DeployStore,
        String,
        String,
        boatramp_core::function::FunctionConfig,
    ) {
        use futures::StreamExt as _;
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        let storage: Arc<dyn boatramp_core::Storage> =
            Arc::new(crate::tests::MemStorage::default());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        let engine =
            boatramp_handlers::HandlerEngine::new(boatramp_handlers::Limits::default(), 4).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        let mut hashes = Vec::new();
        for bytes in [TRIGGERS_SDK, HTTP_200] {
            let hash = boatramp_core::deploy::sha256_hex(bytes);
            let stream: boatramp_core::ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from_static(bytes)) }).boxed();
            deploy.put_blob(&hash, stream).await.unwrap();
            hashes.push(hash);
        }
        let config: boatramp_core::function::FunctionConfig = serde_json::from_value(serde_json::json!({
            "trigger_grants": { "cron": ["* * * * *"], "queue": ["jobs"], "blob": ["uploads/*"] },
            "webhook": { "secret_env": "BR_TRIGGERS_WEBHOOK_SECRET" },
        }))
        .unwrap();
        (rt, deploy, hashes.remove(0), hashes.remove(0), config)
    }

    fn function(
        component: &str,
        config: &boatramp_core::function::FunctionConfig,
    ) -> boatramp_core::function::Function {
        boatramp_core::function::Function::new(
            "trig",
            boatramp_core::function::Owner::Project("default".into()),
            component,
            config.clone(),
            boatramp_core::function::Lifecycle::Independent,
            0,
        )
    }

    async fn decl_kinds(deploy: &DeployStore) -> Vec<String> {
        let mut k: Vec<String> = deploy
            .list_triggers(ProjectRef::DEFAULT, "trig")
            .await
            .unwrap()
            .into_iter()
            .filter(|t| t.id.starts_with(DECLARED_ID_PREFIX))
            .map(|t| t.id.split('-').nth(1).unwrap().to_string())
            .collect();
        k.sort();
        k
    }

    /// The delta review's L1: a re-sync pass that read the function BEFORE a concurrent deploy /
    /// rollback never writes against the new state — it re-reads the function before every write.
    #[tokio::test]
    async fn a_stale_resync_pass_never_writes() {
        let (rt, deploy, triggers, raw, config) = setup().await;
        let inner = rt.inner.as_deref().unwrap();
        let p = ProjectRef::DEFAULT;
        // Stored: the raw version (declares nothing). A stale pass still sees the triggers version:
        // it would REGISTER its triggers — it must not.
        let live = function(&raw, &config);
        deploy.put_function(p, &live).await.unwrap();
        let stale = function(&triggers, &config);
        resync(inner, &deploy, p, &stale).await;
        assert!(
            decl_kinds(&deploy).await.is_empty(),
            "registered against a superseded snapshot"
        );
        // A current pass on the triggers version registers them (blob fails: unwatchable store).
        deploy.put_function(p, &stale).await.unwrap();
        resync(inner, &deploy, p, &stale).await;
        assert_eq!(decl_kinds(&deploy).await, ["cron", "queue"]);
        // Stored: back to raw. A stale pass that still sees the triggers version would UNREGISTER
        // nothing here; one that sees raw while triggers is live would prune them — must not.
        let stale_raw = function(&raw, &config);
        resync(inner, &deploy, p, &stale_raw).await;
        assert_eq!(
            decl_kinds(&deploy).await,
            ["cron", "queue"],
            "pruned against a superseded snapshot"
        );
        // A config change is a change too.
        let mut other = config.clone();
        other.trigger_grants.queue.clear();
        resync(inner, &deploy, p, &function(&triggers, &other)).await;
        assert_eq!(decl_kinds(&deploy).await, ["cron", "queue"]);
    }

    /// The delta review's L2: a declared trigger whose registration fails is not retried every pass
    /// but backs off per (function, trigger).
    #[tokio::test]
    async fn a_failing_registration_backs_off() {
        let (rt, deploy, triggers, _raw, config) = setup().await;
        let inner = rt.inner.as_deref().unwrap();
        let p = ProjectRef::DEFAULT;
        let f = function(&triggers, &config);
        deploy.put_function(p, &f).await.unwrap();
        let blob = DeclaredTrigger::Blob {
            source: "uploads/".into(),
        }
        .stored_id();
        resync(inner, &deploy, p, &f).await;
        let delay = |rt: &HandlerRuntime| {
            rt.inner
                .as_deref()
                .unwrap()
                .declared_trigger_backoff
                .lock()
                .unwrap()
                .entries[&ResyncBackoff::key(p, "trig", &blob)]
                .1
        };
        assert_eq!(delay(&rt), ResyncBackoff::FIRST);
        // The next passes within the delay do not retry (a retry would double the delay).
        resync(inner, &deploy, p, &f).await;
        resync(inner, &deploy, p, &f).await;
        assert_eq!(delay(&rt), ResyncBackoff::FIRST);
        assert_eq!(decl_kinds(&deploy).await, ["cron", "queue"]);
    }

    #[test]
    fn resync_backoff_doubles_to_a_cap_and_resets_on_success() {
        let p = ProjectRef::DEFAULT;
        let t0 = std::time::Instant::now();
        let mut b = ResyncBackoff::default();
        assert!(b.ready(p, "f", "decl-blob-1", t0));
        b.failed(p, "f", "decl-blob-1", t0);
        assert!(!b.ready(
            p,
            "f",
            "decl-blob-1",
            t0 + std::time::Duration::from_secs(29)
        ));
        assert!(b.ready(
            p,
            "f",
            "decl-blob-1",
            t0 + std::time::Duration::from_secs(30)
        ));
        // Per (function, trigger): another trigger is unaffected.
        assert!(b.ready(p, "f", "decl-blob-2", t0));
        assert!(b.ready(p, "g", "decl-blob-1", t0));
        // Doubles per failure, capped at 30 min.
        let mut now = t0;
        let mut last = std::time::Duration::ZERO;
        for _ in 0..12 {
            now += std::time::Duration::from_secs(3600);
            b.failed(p, "f", "decl-blob-1", now);
            let (until, delay) = b.entries[&ResyncBackoff::key(p, "f", "decl-blob-1")];
            assert!(delay >= last && delay <= ResyncBackoff::MAX);
            assert_eq!(until, now + delay);
            last = delay;
        }
        assert_eq!(last, ResyncBackoff::MAX);
        b.succeeded(p, "f", "decl-blob-1");
        assert!(b.ready(p, "f", "decl-blob-1", now));
    }
}
