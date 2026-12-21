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

/// Reconcile function `name`'s deploy-managed (`decl-`) stored triggers to exactly `declared`
/// (the now-active version's): unregister the ones no longer declared, register the new ones,
/// leave unchanged ones alone. Idempotent — a failed reconcile is retried by re-deploying. `Err`
/// names what failed.
pub(crate) async fn reconcile(
    handlers: &HandlerRuntime,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    name: &str,
    declared: &[DeclaredTrigger],
) -> Result<(), String> {
    let inner = handlers.inner.as_deref();
    let want: std::collections::BTreeMap<String, &DeclaredTrigger> = declared
        .iter()
        .filter(|t| t.to_kind().is_some())
        .map(|t| (t.stored_id(), t))
        .collect();
    let stored = deploy
        .list_triggers(project, name)
        .await
        .map_err(|err| format!("listing triggers: {err}"))?;
    let have: std::collections::BTreeSet<String> = stored
        .iter()
        .map(|t| t.id.clone())
        .filter(|id| id.starts_with(DECLARED_ID_PREFIX))
        .collect();
    for id in have.iter().filter(|id| !want.contains_key(*id)) {
        crate::function_runtime::unregister_trigger(inner, deploy, project, name, id)
            .await
            .map_err(|err| format!("unregistering {id}: {err}"))?;
    }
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

/// The response after a version ACTIVATED but registering its declared triggers failed: the
/// version serves; re-deploying (idempotent) retries the reconcile.
pub(crate) fn reconcile_failed(name: &str, err: &str) -> Response {
    tracing::warn!(function = %name, error = %err, "declared-trigger reconcile failed after activation");
    (
        StatusCode::BAD_GATEWAY,
        format!(
            "function {name:?}: the version is active, but reconciling its declared triggers \
             failed ({err}); re-deploy to retry\n"
        ),
    )
        .into_response()
}
