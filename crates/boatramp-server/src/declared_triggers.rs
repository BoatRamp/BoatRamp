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

/// The scheduler's periodic self-heal: make function `f`'s deploy-managed triggers exactly what its
/// ACTIVE version declares under its CURRENT config — removing any that drifted in (a failed prune,
/// a concurrent writer) and registering any missing (a failed post-activation registration). The
/// active component's declarations are cached by content hash, so a steady state costs one trigger
/// listing per pass.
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
    for result in [
        prune(Some(inner), deploy, project, &f.name, &declared, &f.config).await,
        register_missing(Some(inner), deploy, project, &f.name, &declared, &f.config).await,
    ] {
        if let Err(err) = result {
            tracing::warn!(function = %f.name, %err, "declared-trigger resync failed");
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
