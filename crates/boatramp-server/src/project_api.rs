//! The **project** control-plane API (0.2.0): CRUD over the [`Project`] entity — the
//! owning Workspace boundary above sites/functions/compute. `GET`/`POST /api/projects`
//! list + create; `GET`/`DELETE /api/projects/{proj}` read + delete. The per-resource
//! `/api/projects/{proj}/sites/…` surface is served by the existing site/function/…
//! handlers via the [`project_scope`](crate::project_scope) rewrite, not here.
//!
//! Pulls the shared response helpers in via `use super::*`.

use super::*;
use boatramp_core::project::{DEFAULT_PROJECT, Project, ProjectConfig, ProjectMeta};
use boatramp_core::time::now_unix;

/// The `POST /api/projects` request body: a new project's identity + optional metadata.
#[derive(Debug, Deserialize)]
pub(super) struct CreateProjectRequest {
    /// The project slug — its stable identity (unique, immutable, no `/`).
    name: String,
    /// Display name (defaults to the slug).
    #[serde(default)]
    display: String,
    /// Free-text description.
    #[serde(default)]
    description: String,
    /// Default region for the project's compute/replicas.
    #[serde(default)]
    region: Option<String>,
}

/// `GET /api/projects` — list every declared project, sorted by name.
pub(super) async fn list_projects(State(deploy): State<DeployStore>) -> Response {
    match deploy.list_projects().await {
        Ok(projects) => Json(projects).into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// `POST /api/projects` — create a project. `409` if one already exists (updates go
/// through the project's own resources, not a re-create), `422` on an invalid slug.
pub(super) async fn create_project(
    State(deploy): State<DeployStore>,
    Json(req): Json<CreateProjectRequest>,
) -> Response {
    let name = req.name.trim();
    if let Err(err) = boatramp_core::project::validate_resource_name("project", name) {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("{err}; {}\n", boatramp_core::project::INVALID_NAME_CURE),
        )
            .into_response();
    }
    // `default` is reserved (the home of the two-segment `default/…` data plane); it always exists
    // and can never be (re-)created or deleted. This is the create-gate half of the v0.31.0 Finding 8
    // disjointness invariant: a named `default` project would re-collide with the reserved default's
    // own `default/{site}` scope.
    //
    // GATE MUTATION SEAM (`DEFAULT-SCOPE RESERVE OK`): drop the reservation (accept `default`) so the
    // reservation gate goes RED. Compiled ONLY under the gate lane.
    #[cfg(feature = "default-scope-gate-mutation")]
    let reservation_active = std::env::var("BOATRAMP_DEFAULTSCOPE_MUTATE_ACCEPT_DEFAULT")
        .map(|v| v.is_empty() || v == "0")
        .unwrap_or(true);
    #[cfg(not(feature = "default-scope-gate-mutation"))]
    let reservation_active = true;
    if reservation_active && name == boatramp_core::project::DEFAULT_PROJECT {
        return (
            StatusCode::CONFLICT,
            format!("project {name:?} is reserved\n"),
        )
            .into_response();
    }
    // Security LOW-1 / LOW-1b: the FIXED data-plane scope-prefix literals (`fn` for functions, `bus`
    // for the project-bus keyspace) are reserved too — each is the first scope segment of a keyspace
    // (`{prefix}/… → hkv/{prefix}/…`, `mq*/{prefix}/…`). A tenant project literally named like one
    // would commingle with every project's `{prefix}/…` keyspace (and, pre-re-home, silently strand
    // the default project's own under the tenant's `{prefix}/` prefix — the Finding-8 class the
    // default-scope disjointness invariant exists to prevent). Reserving them keeps project names
    // disjoint from the reserved scope-prefix literals. Single source: `RESERVED_SCOPE_PREFIXES`.
    if boatramp_core::project::RESERVED_SCOPE_PREFIXES.contains(&name) {
        return (
            StatusCode::CONFLICT,
            format!("project {name:?} is reserved (it is a reserved data-plane scope prefix `{name}/`)\n"),
        )
            .into_response();
    }
    // A project named like an internal-DNS label of its own (`shared`: the database relay's
    // `<server>.shared.<domain>`) would have its workloads' internal names taken over.
    if let Some(resp) = super::reject_reserved_target(name) {
        return resp;
    }
    // Not while a force-delete of the name runs (it would race the cascade's purge).
    if let Some(resp) = reject_deleting_target(&deploy, name).await {
        return resp;
    }
    match deploy.get_project(name).await {
        Ok(Some(_)) => {
            return (
                StatusCode::CONFLICT,
                format!("project `{name}` already exists\n"),
            )
                .into_response();
        }
        Ok(None) => {}
        Err(err) => return deploy_error_response(err),
    }
    let project = Project {
        version: boatramp_core::SCHEMA_VERSION,
        name: name.to_string(),
        created_at: now_unix(),
        meta: ProjectMeta {
            display: req.display,
            description: req.description,
            ..Default::default()
        },
        config: ProjectConfig { region: req.region },
        secrets_ref: None,
    };
    match deploy.put_project(&project).await {
        Ok(_) => (StatusCode::CREATED, Json(project)).into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// `GET /api/projects/{proj}` — read a project, `404` if absent.
pub(super) async fn get_project(
    State(deploy): State<DeployStore>,
    Path(proj): Path<String>,
) -> Response {
    match deploy.get_project(&proj).await {
        Ok(Some(project)) => {
            // The project's incarnation rides in a header (the body stays the plain record every
            // client version decodes): what an offline-minted token for the project binds to.
            let incarnation = match deploy.project_incarnation(&proj).await {
                Ok(i) => i,
                Err(err) => return deploy_error_response(err),
            };
            let mut resp = Json(project).into_response();
            if let Ok(value) = axum::http::HeaderValue::from_str(&incarnation) {
                resp.headers_mut()
                    .insert(boatramp_core::project::INCARNATION_HEADER, value);
            }
            resp
        }
        Ok(None) => (StatusCode::NOT_FOUND, format!("no project `{proj}`\n")).into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// Query parameters for `DELETE /api/projects/{proj}`: the destructive-cascade
/// controls. Both default to `false` (the plain, failsafe delete).
#[derive(Debug, Default, Deserialize)]
pub(super) struct DeleteProjectQuery {
    /// Cascade: tear down everything the project owns, then remove the project.
    #[serde(default)]
    force: bool,
    /// Preview only: report what would be torn down and mutate nothing (`force`
    /// is ignored when this is set).
    #[serde(default)]
    dry_run: bool,
}

/// `DELETE /api/projects/{proj}` — remove a project.
///
/// Behaviour by query:
/// - `?dry_run=true` → `200` + the [`ProjectTeardownPlan`] JSON; **mutates nothing**
///   (`force` is ignored).
/// - neither → the **failsafe** delete: `204` if empty, `409` (with the enumerated
///   list of what remains) while it still owns resources, `404` if it never existed.
/// - `?force=true` → **cascade**: deprovision managed DBs, then delete compute
///   workloads, functions, sites (freeing their global domain claims), secrets, the
///   GraphQL safelist + subgraphs, reclaim the now-orphaned compute volumes, and
///   finally purge any residual state + the project itself; returns `200` + the
///   executed plan JSON. `404` if the project never existed and owns nothing.
///
/// The reserved `default` project is `409` for **every** combination — never deletable.
pub(super) async fn delete_project(
    State(deploy): State<DeployStore>,
    Extension(deprovisioner): Extension<Option<Arc<dyn boatramp_core::sql::TenantDeprovisioner>>>,
    Extension(volumes): Extension<Option<Arc<dyn boatramp_core::compute::ComputeVolumes>>>,
    Extension(snapshot_store): Extension<Option<Arc<dyn boatramp_core::compute::SnapshotStore>>>,
    Path(proj): Path<String>,
    Query(q): Query<DeleteProjectQuery>,
) -> Response {
    // `default` is reserved and can never be deleted — for the failsafe, the dry-run,
    // and the cascade alike.
    if proj == DEFAULT_PROJECT {
        return (
            StatusCode::CONFLICT,
            "the `default` project cannot be deleted\n",
        )
            .into_response();
    }

    // Dry-run: preview the teardown plan and mutate nothing. `force` is ignored.
    if q.dry_run {
        return match deploy.enumerate_project_resources(&proj).await {
            Ok(plan) => (StatusCode::OK, Json(plan)).into_response(),
            Err(err) => deploy_error_response(err),
        };
    }

    if q.force {
        // The cascade runs in its OWN task: a client that gives up (a timeout, a dropped
        // connection) drops this handler, never the cascade half-way through — the replicas'
        // retirement wait alone can take up to a minute. The caller still gets the outcome when it
        // waits; one that gave up re-runs `project rm --force`, which picks up wherever the
        // cascade got to (every step is idempotent) and answers once the project is gone.
        // Single-flight per project: a second force-delete while one runs (a retry after a
        // client timeout, a parallel script) is refused — it would run on a stale plan, and could
        // outlive the first and reach a project re-created after it.
        let lease = match DeleteLease::acquire(&deploy, &proj).await {
            Ok(lease) => lease,
            Err(resp) => return resp,
        };
        let deploy = deploy.clone();
        let cascade = tokio::spawn(async move {
            // Released before answering; on any other end (a panic) by the lease's drop.
            let resp = force_delete_project(
                &deploy,
                &lease,
                deprovisioner,
                volumes,
                snapshot_store,
                &proj,
            )
            .await;
            lease.release().await;
            resp
        });
        return match cascade.await {
            Ok(response) => response,
            Err(err) => {
                tracing::error!(%err, "project force-delete task failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "project force-delete failed; re-run it to finish\n",
                )
                    .into_response()
            }
        };
    }

    // The failsafe path: delete only an empty project. The incarnation is read BEFORE anything is
    // removed, so whatever the deprovision leaves behind stays bound to THIS project; the purge
    // scope is fixed up front too (see `DeployStore::project_purge_scope`).
    let incarnation = match deploy.project_incarnation(&proj).await {
        Ok(i) => i,
        Err(err) => return deploy_error_response(err),
    };
    match deploy.check_project_deletable(&proj).await {
        Ok(true) => {}
        Ok(false) => {
            return (StatusCode::NOT_FOUND, format!("no project `{proj}`\n")).into_response();
        }
        Err(DeployError::Conflict(msg)) => {
            return (StatusCode::CONFLICT, format!("{msg}\n")).into_response();
        }
        Err(err) => return deploy_error_response(err),
    }
    let scope = match deploy.project_purge_scope(&proj).await {
        Ok(scope) => scope,
        Err(DeployError::Conflict(msg)) => {
            return (
                StatusCode::CONFLICT,
                format!("{msg} (nothing was deleted)\n"),
            )
                .into_response();
        }
        Err(err) => return deploy_error_response(err),
    };
    // Best-effort: drop its managed databases + roles + sealed credentials (the tenant's, nothing
    // else). A failure is logged inside the deprovisioner and never affects this response — what
    // it could not drop is recorded against this incarnation.
    if let Some(deprovisioner) = deprovisioner {
        deprovisioner.deprovision_project(&proj, &incarnation).await;
    }
    // Everything else under the NAME goes too — the live managed-database credentials, the data
    // plane outside `project/<p>/` (KV, messaging, sessions, caches, GraphQL registry), the node's
    // blob objects + per-site SQL files, parked snapshots — so a later project of the same name
    // inherits nothing. (Leftover records for databases that still exist are kept.) The data goes
    // FIRST and the project record LAST: a failed purge leaves the project in place for a retry.
    if let Some(snapshot_store) = &snapshot_store
        && let Err(err) = snapshot_store.remove_project(&proj).await
    {
        tracing::warn!(project = %proj, error = %err, "project delete: parked snapshots not swept");
    }
    match deploy.purge_project_scoped(&proj, &scope).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => {
            tracing::error!(
                project = %proj,
                error = %err,
                "project delete: could not purge the project's data; the project is kept — retry"
            );
            deploy_error_response(err)
        }
    }
}

/// How long a project force-delete waits for the reconcile to retire the deleted workloads'
/// replicas before purging their state (a few reconcile ticks).
#[cfg(not(test))]
const REPLICA_RETIRE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
#[cfg(test)]
const REPLICA_RETIRE_WAIT: std::time::Duration = std::time::Duration::from_millis(300);
/// How often that wait looks.
const REPLICA_RETIRE_POLL: std::time::Duration = std::time::Duration::from_millis(250);

/// How long a force-delete's cluster-wide lease holds unless renewed (a node that crashed
/// mid-cascade must not wedge the name). The cascade renews it as it goes (see
/// [`DeleteLease::renew`]), so a long one keeps it; a cascade that still outlives it is stopped by
/// its incarnation check before any step that would touch a re-created project.
const DELETE_LEASE_TTL_SECS: u64 = 900;

/// The key of a project's force-delete lease.
pub(crate) fn delete_lease_key(name: &str) -> String {
    format!(
        "{}{name}",
        boatramp_core::migrate::PROJECT_DELETE_LEASE_PREFIX
    )
}

/// A delete-lease record's holder and expiry.
fn lease_fields(record: &[u8]) -> (String, u64) {
    let v = serde_json::from_slice::<serde_json::Value>(record).unwrap_or_default();
    (
        v.get("holder")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?")
            .to_string(),
        v.get("expires")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    )
}

/// What the takeover of an expired lease logs: whose it was and when it expired.
fn takeover_note(record: &[u8], now: u64) -> String {
    let (holder, expires) = lease_fields(record);
    format!(
        "taking over an expired delete lease (holder {holder}, expired at {expires}, {}s ago)",
        now.saturating_sub(expires)
    )
}

/// Whether a project's force-delete lease is held (unexpired) right now — the project's name is
/// then off limits to anything that would (re-)create it: a create, an import, a clone, a sync.
pub(crate) async fn reject_deleting_target(deploy: &DeployStore, name: &str) -> Option<Response> {
    match deploy.kv().get_fresh(&delete_lease_key(name)).await {
        Ok(Some(record)) if lease_fields(&record).1 > boatramp_core::time::now_unix() => Some(
            (
                StatusCode::CONFLICT,
                format!("project `{name}` is being force-deleted; retry once that has finished\n"),
            )
                .into_response(),
        ),
        Ok(_) => None,
        Err(err) => Some(deploy_error_response(err.into())),
    }
}

/// The single-flight claim on one project's force-delete: in this process (a set of names) and
/// across the cluster (a replicated [`delete_lease_key`] record, taken by compare-and-swap,
/// renewed as the cascade runs, expiring [`DELETE_LEASE_TTL_SECS`] after its last renewal).
/// Released on drop — whatever ends the cascade, a panic included.
struct DeleteLease {
    deploy: DeployStore,
    name: String,
    holder: String,
    record: std::sync::Mutex<Vec<u8>>,
    expires: std::sync::atomic::AtomicU64,
    local: (usize, String),
    /// Set once [`release`](Self::release) has removed the cluster-wide record (the drop then
    /// only clears this process's claim).
    released: std::sync::atomic::AtomicBool,
}

/// The force-deletes this process runs, by (store, project) — the store's identity keeps two
/// stores in one process (tests) apart.
static DELETES_IN_PROGRESS: std::sync::Mutex<std::collections::BTreeSet<(usize, String)>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn lease_record(holder: &str, expires: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "holder": holder, "expires": expires }))
        .unwrap_or_default()
}

impl DeleteLease {
    async fn acquire(deploy: &DeployStore, name: &str) -> Result<Self, Response> {
        let busy = || {
            (
                StatusCode::CONFLICT,
                format!(
                    "a force-delete of project `{name}` is already in progress; re-run once it \
                     has finished (it answers 404 when the project is gone)\n"
                ),
            )
                .into_response()
        };
        let mine = (
            Arc::as_ptr(deploy.kv()).cast::<()>() as usize,
            name.to_string(),
        );
        if !DELETES_IN_PROGRESS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(mine.clone())
        {
            return Err(busy());
        }
        let unmark = || {
            DELETES_IN_PROGRESS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&mine);
        };
        let now = boatramp_core::time::now_unix();
        let mut holder = [0u8; 16];
        let _ = getrandom::getrandom(&mut holder);
        let holder = hex::encode(holder);
        let expires = now + DELETE_LEASE_TTL_SECS;
        let record = lease_record(&holder, expires);
        let key = delete_lease_key(name);
        let kv = deploy.kv();
        let current = match kv.get_fresh(&key).await {
            Ok(c) => c,
            Err(err) => {
                unmark();
                return Err(deploy_error_response(err.into()));
            }
        };
        if let Some(cur) = &current {
            if lease_fields(cur).1 > now {
                unmark();
                return Err(busy());
            }
            tracing::warn!(project = name, "force-delete: {}", takeover_note(cur, now));
        }
        match kv
            .compare_and_swap(&key, current.as_deref(), record.clone())
            .await
        {
            Ok(true) => Ok(Self {
                deploy: deploy.clone(),
                name: name.to_string(),
                holder,
                record: std::sync::Mutex::new(record),
                expires: std::sync::atomic::AtomicU64::new(expires),
                local: mine.clone(),
                released: std::sync::atomic::AtomicBool::new(false),
            }),
            Ok(false) => {
                unmark();
                Err(busy())
            }
            Err(err) => {
                unmark();
                Err(deploy_error_response(err.into()))
            }
        }
    }

    /// Keep the lease ours while the cascade runs: once half its time has passed, extend it by
    /// compare-and-swap on our own record. A lease that is no longer ours (taken over after it
    /// expired) stops the cascade.
    async fn renew(&self) -> Result<(), Response> {
        use std::sync::atomic::Ordering;
        let now = boatramp_core::time::now_unix();
        if now + DELETE_LEASE_TTL_SECS / 2 < self.expires.load(Ordering::SeqCst) {
            return Ok(());
        }
        let expires = now + DELETE_LEASE_TTL_SECS;
        let new = lease_record(&self.holder, expires);
        let old = self
            .record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match self
            .deploy
            .kv()
            .compare_and_swap(&delete_lease_key(&self.name), Some(&old), new.clone())
            .await
        {
            Ok(true) => {
                *self
                    .record
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = new;
                self.expires.store(expires, Ordering::SeqCst);
                Ok(())
            }
            Ok(false) => {
                tracing::warn!(
                    project = %self.name,
                    "force-delete: lost the delete lease (it expired and was taken over); stopping"
                );
                Err((
                    StatusCode::CONFLICT,
                    format!(
                        "the force-delete of project `{}` lost its lease to another one; it \
                         stopped\n",
                        self.name
                    ),
                )
                    .into_response())
            }
            Err(err) => Err(deploy_error_response(err.into())),
        }
    }
}

/// Remove `name`'s lease record if it is still `record` (ours — one taken over after expiry is
/// the new holder's), in ONE guarded step: a takeover between any check and the delete can never
/// lose the new holder's lease.
async fn release_lease_record(deploy: &DeployStore, name: &str, record: &[u8]) {
    let key = delete_lease_key(name);
    let guard = boatramp_core::kv::Guard::new(key.clone(), Some(record.to_vec()));
    match deploy
        .kv()
        .write_batch_if(&[guard], vec![boatramp_core::kv::WriteOp::Delete(key)])
        .await
    {
        Ok(true) => {}
        Ok(false) => tracing::info!(
            project = %name,
            "force-delete: the delete lease is no longer ours (taken over); left in place"
        ),
        Err(err) => {
            tracing::warn!(project = %name, %err, "force-delete: releasing the delete lease");
        }
    }
}

impl DeleteLease {
    /// Release the cluster-wide record now (the cascade's normal end, before it answers, so a
    /// re-run right after is never refused). Whatever else ends the cascade (a panic), the drop
    /// releases it.
    async fn release(&self) {
        let record = self
            .record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        release_lease_record(&self.deploy, &self.name, &record).await;
        self.released
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for DeleteLease {
    fn drop(&mut self) {
        // This process's claim goes at once; the cluster-wide record (only our own — one taken
        // over after expiry is the new holder's) as soon as the runtime runs the release.
        DELETES_IN_PROGRESS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.local);
        let record = std::mem::take(
            &mut *self
                .record
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if self.released.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let (deploy, name) = (self.deploy.clone(), self.name.clone());
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move { release_lease_record(&deploy, &name, &record).await });
        }
    }
}

/// The refusal when the project was deleted and re-created while this cascade ran.
fn recreated_refusal(proj: &str, step: &str) -> Response {
    tracing::warn!(
        project = proj,
        step,
        "force-delete: the project was re-created while this cascade ran; it stops without \
         touching the new project"
    );
    (
        StatusCode::CONFLICT,
        format!(
            "project `{proj}` was deleted and re-created while this force-delete ran; it stopped \
             before `{step}` without touching the new project\n"
        ),
    )
        .into_response()
}

/// The `?force=true` cascade. Enumerates the project's resources once (capturing the
/// volume names before teardown drops them), then tears everything down in a fixed,
/// dependency-safe order and returns the executed plan.
async fn force_delete_project(
    deploy: &DeployStore,
    lease: &DeleteLease,
    deprovisioner: Option<Arc<dyn boatramp_core::sql::TenantDeprovisioner>>,
    volumes: Option<Arc<dyn boatramp_core::compute::ComputeVolumes>>,
    snapshot_store: Option<Arc<dyn boatramp_core::compute::SnapshotStore>>,
    proj: &str,
) -> Response {
    use boatramp_core::project::ProjectRef;

    // 0. Nothing is torn down for a name whose name-keyed data the default project still shares
    //    (its default-scope re-home unfinished): the final purge would refuse anyway, and a
    //    half-deleted project would be the result.
    //    The purge SCOPE is fixed here, while the project's sites still attribute its data to it.
    let scope = match deploy.project_purge_scope(proj).await {
        Ok(scope) => scope,
        Err(DeployError::Conflict(msg)) => {
            return (
                StatusCode::CONFLICT,
                format!("{msg} (nothing was deleted)\n"),
            )
                .into_response();
        }
        Err(err) => return deploy_error_response(err),
    };

    // The incarnation this cascade deletes: re-checked before EVERY destructive step, so a cascade
    // that outlives its own project (the name deleted and re-created meanwhile) stops instead of
    // reaching the new one.
    let incarnation = match deploy.project_incarnation(proj).await {
        Ok(i) => i,
        Err(err) => return deploy_error_response(err),
    };
    let current = |step: &'static str| {
        let incarnation = incarnation.clone();
        async move {
            lease.renew().await?;
            match deploy.project_incarnation(proj).await {
                Ok(now) if now == incarnation => Ok(()),
                Ok(_) => Err(recreated_refusal(proj, step)),
                Err(err) => Err(deploy_error_response(err)),
            }
        }
    };

    // 1. Snapshot the plan up front — volume names must be captured BEFORE the
    //    workloads (and thus their spec pointers) are deleted.
    let plan = match deploy.enumerate_project_resources(proj).await {
        Ok(plan) => plan,
        Err(err) => return deploy_error_response(err),
    };

    // A project that never existed and owns nothing → 404, matching the failsafe.
    let exists = match deploy.get_project(proj).await {
        Ok(p) => p.is_some(),
        Err(err) => return deploy_error_response(err),
    };
    if !exists && plan.is_empty() {
        // Nothing of a live project — but an earlier project of the name may have left data
        // behind (that is what blocks re-creating the name): purge it.
        let leftover = match deploy.project_name_data_leftovers(proj, 1).await {
            Ok(l) => !l.is_empty(),
            Err(err) => return deploy_error_response(err),
        };
        if !leftover {
            return (StatusCode::NOT_FOUND, format!("no project `{proj}`\n")).into_response();
        }
    }

    // An INCOMPLETE plan (a record this build cannot decode — a managed-database declaration whose
    // database cannot be deprovisioned, or a workload whose volumes are unknown) REFUSES the whole
    // cascade before anything is touched: purging such a declaration would orphan its database,
    // roles and data. The keys are the operator's own project's, so they are named.
    // An operator ACKNOWLEDGEMENT (`compute ack-undecodable <key>`, System·Admin, audited) lets the
    // cascade proceed past that one record: it is purged with the project, and whatever it stood
    // for is the operator's to clear.
    let mut blocking = Vec::new();
    for key in &plan.undecodable_records {
        match deploy.undecodable_acknowledged(key).await {
            Ok(true) => tracing::warn!(
                target: "boatramp::audit",
                project = %proj,
                key = %key,
                "project force-delete proceeds past an ACKNOWLEDGED undecodable record"
            ),
            Ok(false) => blocking.push(key.clone()),
            Err(err) => return deploy_error_response(err),
        }
    }
    if !blocking.is_empty() {
        tracing::warn!(
            project = %proj,
            keys = ?blocking,
            "project force-delete refused: records this build cannot decode"
        );
        return (
            StatusCode::CONFLICT,
            format!(
                "project `{proj}` cannot be force-deleted by this server version: {} stored \
                 record(s) cannot be decoded (written by a newer version?), so their databases / \
                 volumes cannot be torn down: {}. Clear what they stand for by hand, then \
                 acknowledge each (`boatramp compute ack-undecodable <key>`) to proceed.\n",
                blocking.len(),
                blocking.join(", ")
            ),
        )
            .into_response();
    }

    let pref = ProjectRef::new(proj);

    // 2. Deprovision managed DBs/roles/creds FIRST (best-effort, logged; a failure
    //    must not abort the cascade — what could not be dropped is recorded against this
    //    project's incarnation, so a later project of the same name can never adopt it).
    if let Some(deprovisioner) = &deprovisioner {
        if let Err(resp) = current("deprovision").await {
            return resp;
        }
        deprovisioner.deprovision_project(proj, &incarnation).await;
    }

    // 3. Compute workloads — then WAIT for the reconcile to retire their replicas (stop each
    //    container / VM, release its tokens, revoke its dynamic credential, forget it) before the
    //    final purge erases the replica states: the states are what the reconcile stops them by.
    //    Bounded: past the wait, whatever is still recorded is purged with the project, and the
    //    node's backstop sweep (a live, labelled instance no replica state or workload claims)
    //    stops it instead.
    for c in &plan.compute {
        if let Err(resp) = current("compute").await {
            return resp;
        }
        if let Err(err) = deploy.delete_compute_workload(pref, &c.name).await {
            return deploy_error_response(err);
        }
    }
    let deadline = std::time::Instant::now() + REPLICA_RETIRE_WAIT;
    loop {
        match deploy.list_project_replica_states(pref).await {
            Ok(left) if left.is_empty() => break,
            Ok(left) if std::time::Instant::now() >= deadline => {
                tracing::warn!(
                    project = proj,
                    replicas = left.len(),
                    "force-delete: replicas not yet retired by the reconcile; purging their state \
                     (the backstop sweep stops what is still running)"
                );
                break;
            }
            Ok(_) => {
                if let Err(resp) = lease.renew().await {
                    return resp;
                }
                tokio::time::sleep(REPLICA_RETIRE_POLL).await;
            }
            Err(err) => return deploy_error_response(err),
        }
    }
    // 4. Functions (each a complete subtree sweep).
    for name in &plan.functions {
        if let Err(resp) = current("functions").await {
            return resp;
        }
        if let Err(err) = deploy.delete_function(pref, name).await {
            return deploy_error_response(err);
        }
    }
    // 5. Sites (each also frees the global domain/wildcard/httpchallenge claims).
    for site in &plan.sites {
        if let Err(resp) = current("sites").await {
            return resp;
        }
        if let Err(err) = deploy.delete_site(pref, site).await {
            return deploy_error_response(err);
        }
    }
    // 6. Secrets, the GraphQL safelist, and subgraphs are all cleared by
    //    `purge_project` (step 8): secrets live under the project resource prefix, and
    //    the safelist (`hapq/<proj>/…`) + subgraph registry (`graphql/<proj>/…`) are
    //    swept explicitly by their prefixes there. None has an external side effect
    //    beyond its KV keys, so the residual purge is the whole delete — no separate
    //    scoped-delete call is needed (and it avoids depending on the feature-gated
    //    graphql/secret modules from this handler).

    // 7. Reclaim the now-orphaned compute volumes. Force to be race-safe (the
    //    workloads that referenced them are gone). If no volume capability is wired,
    //    log and skip — a missing cap must not fail the cascade.
    let orphaned = plan.all_volumes();
    if let Err(resp) = current("volumes").await {
        return resp;
    }
    if !orphaned.is_empty() {
        match &volumes {
            Some(volumes) => {
                for name in &orphaned {
                    if let Err(err) = volumes.remove(name, true).await {
                        tracing::warn!(
                            project = proj,
                            volume = name,
                            error = %err,
                            "force-delete: reclaiming compute volume failed (leaving it orphaned)"
                        );
                    }
                }
            }
            None => tracing::warn!(
                project = proj,
                volumes = ?orphaned,
                "force-delete: no volume-capable backend wired; leaving compute volumes on disk"
            ),
        }
    }

    // 8a. U14 data-retention: sweep any parked cross-node snapshots the tenant's replicas
    //     exported to Storage (`csnap/<project>/…` — raw guest RAM that may hold secrets/PII).
    //     Must run BEFORE `purge_project` nukes the replica-state records, after which the
    //     reconcile's own per-replica cleanup can never Stop them. Best-effort + logged: a
    //     storage hiccup must not abort the cascade (a lingering snapshot is a lesser evil than a
    //     half-deleted project, and the operator's Storage lifecycle still reclaims the orphan).
    if let Err(resp) = current("snapshots").await {
        return resp;
    }
    if let Some(snapshot_store) = &snapshot_store {
        match snapshot_store.remove_project(proj).await {
            Ok(n) if n > 0 => tracing::info!(
                project = proj,
                removed = n,
                "force-delete: swept parked cross-node snapshots"
            ),
            Ok(_) => {}
            Err(err) => tracing::warn!(
                project = proj,
                error = %err,
                "force-delete: sweeping parked snapshots failed (leaving them orphaned)"
            ),
        }
    }

    // 8. Purge any residual KV (incl. the graphql registry/safelist) + the project
    //    pointer/history/reverse-index. The default-scope collision was checked at step 0, while
    //    the project's sites still attributed its data to it.
    if let Err(resp) = current("purge").await {
        return resp;
    }
    if let Err(err) = deploy.purge_project_scoped(proj, &scope).await {
        return deploy_error_response(err);
    }

    (StatusCode::OK, Json(plan)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_core::compute::{
        ComputeSpec, ComputeVolumes, ComputeWorkload, PlacementConstraints, RootSource,
        VolumeError, VolumeRef, VolumeStatus,
    };
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::kv::MemoryKv;
    use boatramp_core::project::{Project, ProjectRef};
    use boatramp_core::sql::TenantDeprovisioner;
    use std::sync::Mutex;

    /// A blob store the project-delete path never touches.
    struct NullStorage;
    #[async_trait::async_trait]
    impl boatramp_core::Storage for NullStorage {
        async fn get(
            &self,
            _: &str,
        ) -> Result<boatramp_core::GetObject, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn get_range(
            &self,
            _: &str,
            _: u64,
            _: Option<u64>,
        ) -> Result<boatramp_core::GetObject, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn put(
            &self,
            _: &str,
            _: boatramp_core::ByteStream,
            _: boatramp_core::PutMeta,
        ) -> Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::unsupported("null"))
        }
        async fn head(
            &self,
            _: &str,
        ) -> Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn delete(&self, _: &str) -> Result<(), boatramp_core::StorageError> {
            Ok(())
        }
        async fn list(
            &self,
            _: &str,
        ) -> Result<Vec<boatramp_core::ObjectMeta>, boatramp_core::StorageError> {
            Ok(Vec::new())
        }
    }

    /// Records each `deprovision_project` call.
    #[derive(Default)]
    struct RecordingDeprovisioner {
        projects: Mutex<Vec<String>>,
    }
    #[async_trait::async_trait]
    impl TenantDeprovisioner for RecordingDeprovisioner {
        async fn deprovision_project(&self, project: &str, _incarnation: &str) {
            self.projects.lock().unwrap().push(project.to_string());
        }
        async fn deprovision_site(&self, _project: &str, _site: &str) {}
    }

    /// Records each volume `remove` call.
    #[derive(Default)]
    struct RecordingVolumes {
        removed: Mutex<Vec<(String, bool)>>,
    }
    #[async_trait::async_trait]
    impl ComputeVolumes for RecordingVolumes {
        async fn list(&self) -> Result<Vec<VolumeStatus>, VolumeError> {
            Ok(Vec::new())
        }
        async fn remove(&self, name: &str, force: bool) -> Result<bool, VolumeError> {
            self.removed.lock().unwrap().push((name.to_string(), force));
            Ok(true)
        }
    }

    /// Records which projects the force-delete cascade swept parked snapshots for (U14).
    #[derive(Default)]
    struct RecordingSnapshotStore {
        swept: Mutex<Vec<String>>,
    }
    #[async_trait::async_trait]
    impl boatramp_core::compute::SnapshotStore for RecordingSnapshotStore {
        async fn export(
            &self,
            _key: &boatramp_core::compute::SnapshotKey,
            _art: &boatramp_core::compute::SnapshotArtifact,
        ) -> Result<(), boatramp_core::compute::SnapshotStoreError> {
            Ok(())
        }
        async fn import(
            &self,
            _key: &boatramp_core::compute::SnapshotKey,
            _art: &boatramp_core::compute::SnapshotArtifact,
        ) -> Result<bool, boatramp_core::compute::SnapshotStoreError> {
            Ok(false)
        }
        async fn remove(
            &self,
            _key: &boatramp_core::compute::SnapshotKey,
        ) -> Result<(), boatramp_core::compute::SnapshotStoreError> {
            Ok(())
        }
        async fn remove_project(
            &self,
            project: &str,
        ) -> Result<usize, boatramp_core::compute::SnapshotStoreError> {
            self.swept.lock().unwrap().push(project.to_string());
            Ok(0)
        }
    }

    fn deploy() -> DeployStore {
        DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()))
    }

    // The `keys` module in boatramp-core is `pub(crate)`, so tests here spell out the
    // documented, stable key formats directly (canonical hosts are lowercase; the
    // seeded hosts already are).
    fn domain_key(host: &str) -> String {
        format!("domain/{host}")
    }
    fn secret_key(project: &str, name: &str) -> String {
        format!("project/{project}/secret/{name}")
    }

    async fn body_json(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
        };
        (status, value)
    }

    /// Seed a project owning a site (+ domain claim), a function, a compute workload
    /// (spec with a named volume), and a secret.
    async fn seed_full_project(deploy: &DeployStore, name: &str) {
        let pref = ProjectRef::new(name);
        deploy
            .put_project(&Project {
                version: boatramp_core::SCHEMA_VERSION,
                name: name.into(),
                created_at: 1,
                meta: Default::default(),
                config: Default::default(),
                secrets_ref: None,
            })
            .await
            .unwrap();

        let mut cfg = boatramp_core::config::SiteConfig::default();
        cfg.domains.primary = Some(format!("{name}.example"));
        deploy.set_site_config(pref, "www", &cfg).await.unwrap();
        deploy
            .kv()
            .put(
                &domain_key(&format!("{name}.example")),
                boatramp_core::project::DomainOwner::new(name, "www").to_bytes(),
            )
            .await
            .unwrap();

        deploy
            .put_function(
                pref,
                &boatramp_core::function::Function::new(
                    "worker",
                    boatramp_core::function::Owner::Project(name.into()),
                    "component-hash",
                    Default::default(),
                    Default::default(),
                    0,
                ),
            )
            .await
            .unwrap();

        let spec = ComputeSpec::builder(RootSource::Rootfs("r".repeat(64)), 1, 256, 8080)
            .kernel("k".repeat(64))
            .entrypoint(vec!["/app".into()])
            .volumes(vec![VolumeRef::new("/data", format!("{name}-data"), 512)])
            .build();
        let hash = deploy.put_compute_spec(&spec).await.unwrap();
        deploy
            .set_compute_workload(
                pref,
                &ComputeWorkload {
                    version: boatramp_core::SCHEMA_VERSION,
                    name: "pg".into(),
                    active: hash,
                    replicas: 1,
                    placement: PlacementConstraints::default(),
                    priority: Default::default(),
                },
            )
            .await
            .unwrap();

        deploy
            .kv()
            .put(&secret_key(name, "api-key"), b"sealed".to_vec())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dry_run_previews_and_mutates_nothing() {
        let deploy = deploy();
        seed_full_project(&deploy, "acme").await;
        let before = deploy.kv().list_prefix("").await.unwrap().len();

        let (st, plan) = body_json(
            delete_project(
                State(deploy.clone()),
                Extension(None),
                Extension(None),
                Extension(None),
                Path("acme".to_string()),
                Query(DeleteProjectQuery {
                    force: false,
                    dry_run: true,
                }),
            )
            .await,
        )
        .await;

        assert_eq!(st, StatusCode::OK);
        assert_eq!(plan["project"], "acme");
        assert_eq!(plan["sites"], serde_json::json!(["www"]));
        assert_eq!(plan["functions"], serde_json::json!(["worker"]));
        assert_eq!(plan["compute"][0]["name"], "pg");
        assert_eq!(
            plan["compute"][0]["volumes"],
            serde_json::json!(["acme-data"])
        );
        assert_eq!(plan["secrets"], serde_json::json!(["api-key"]));

        // Store is byte-unchanged: same key count and the project still present.
        let after = deploy.kv().list_prefix("").await.unwrap().len();
        assert_eq!(before, after, "dry-run mutated the store");
        assert!(deploy.get_project("acme").await.unwrap().is_some());
    }

    /// A managed-database declaration this build cannot decode makes the teardown plan
    /// INCOMPLETE: the dry-run names it, and the force cascade REFUSES (409) before touching
    /// anything — it used to deprovision nothing ("best-effort") and then purge every declaration,
    /// orphaning every managed database, role and its data.
    #[tokio::test]
    async fn force_delete_refuses_on_an_undecodable_database_declaration() {
        let deploy = deploy();
        seed_full_project(&deploy, "acme").await;
        let decl = "project/acme/database/app";
        deploy
            .kv()
            .put(
                decl,
                b"{\"name\":\"app\",\"kind\":\"from-the-future\"}".to_vec(),
            )
            .await
            .unwrap();
        let deprov = Arc::new(RecordingDeprovisioner::default());
        let vols = Arc::new(RecordingVolumes::default());
        let call = |force: bool, dry_run: bool| {
            delete_project(
                State(deploy.clone()),
                Extension(Some(deprov.clone() as Arc<dyn TenantDeprovisioner>)),
                Extension(Some(vols.clone() as Arc<dyn ComputeVolumes>)),
                Extension(None),
                Path("acme".to_string()),
                Query(DeleteProjectQuery { force, dry_run }),
            )
        };
        let (st, plan) = body_json(call(false, true).await).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(plan["undecodable_records"], serde_json::json!([decl]));

        let before = deploy.kv().list_prefix("").await.unwrap().len();
        let resp = call(true, false).await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains(decl));
        assert!(
            deprov.projects.lock().unwrap().is_empty(),
            "nothing deprovisioned"
        );
        assert!(vols.removed.lock().unwrap().is_empty(), "no volume removed");
        assert_eq!(
            deploy.kv().list_prefix("").await.unwrap().len(),
            before,
            "nothing purged — the declaration survives"
        );
        assert!(deploy.kv().get(decl).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn force_cascades_and_leaves_other_projects_untouched() {
        let deploy = deploy();
        seed_full_project(&deploy, "acme").await;
        seed_full_project(&deploy, "keepme").await;

        let deprov = Arc::new(RecordingDeprovisioner::default());
        let vols = Arc::new(RecordingVolumes::default());

        let (st, report) = body_json(
            delete_project(
                State(deploy.clone()),
                Extension(Some(deprov.clone() as Arc<dyn TenantDeprovisioner>)),
                Extension(Some(vols.clone() as Arc<dyn ComputeVolumes>)),
                Extension(None),
                Path("acme".to_string()),
                Query(DeleteProjectQuery {
                    force: true,
                    dry_run: false,
                }),
            )
            .await,
        )
        .await;

        assert_eq!(st, StatusCode::OK);
        assert_eq!(report["project"], "acme");

        // Project + every family gone.
        assert!(deploy.get_project("acme").await.unwrap().is_none());
        assert!(
            deploy
                .kv()
                .list_prefix(&boatramp_core::project::resource_prefix("acme"))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            deploy
                .kv()
                .get(&domain_key("acme.example"))
                .await
                .unwrap()
                .is_none()
        );

        // deprovision_project called exactly once, for acme.
        assert_eq!(*deprov.projects.lock().unwrap(), vec!["acme".to_string()]);
        // The workload's volume was removed, forced.
        assert_eq!(
            *vols.removed.lock().unwrap(),
            vec![("acme-data".to_string(), true)]
        );

        // The second project is untouched.
        assert!(deploy.get_project("keepme").await.unwrap().is_some());
        assert!(
            deploy
                .get_site_config(ProjectRef::new("keepme"), "www")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            deploy
                .kv()
                .get(&domain_key("keepme.example"))
                .await
                .unwrap()
                .is_some()
        );
    }

    fn running_replica(project: &str, workload: &str) -> boatramp_core::compute::ObservedInstance {
        use boatramp_core::compute::{
            Endpoint, InstanceHandle, ObservedInstance, ReplicaPhase, Scheme,
        };
        ObservedInstance {
            handle: InstanceHandle::new(project.into(), workload.into(), 0, "c-0".into()),
            node: 1,
            backend: "docker".to_string(),
            endpoint: Endpoint::new(Scheme::Http, "127.0.0.1".into(), 8080),
            region: None,
            healthy: true,
            started_at: Some(1),
            phase: ReplicaPhase::Running,
            readiness: boatramp_core::compute::Readiness::Provisioned,
            data_dir: None,
            snapshot: None,
            active_spec: None,
            binding_key_fp: None,
        }
    }

    /// The force-delete cascade waits for the reconcile to retire the deleted workloads' replicas
    /// before purging their state (the state is what the reconcile stops them by): a replica the
    /// reconcile retires during the wait is never purged out from under it.
    #[tokio::test]
    async fn force_delete_waits_for_the_replicas_to_be_retired_before_purging() {
        let deploy = deploy();
        seed_full_project(&deploy, "acme").await;
        let pref = ProjectRef::new("acme");
        deploy
            .set_replica_state(pref, &running_replica("acme", "pg"))
            .await
            .unwrap();
        // The "reconcile": retires the replica a moment after its workload is deleted.
        let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reconcile = {
            let deploy = deploy.clone();
            let retired = retired.clone();
            tokio::spawn(async move {
                loop {
                    let gone = deploy
                        .get_compute_workload(ProjectRef::new("acme"), "pg")
                        .await
                        .unwrap()
                        .is_none();
                    if gone {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        // Retired while the project (and so the replica's record) still exists:
                        // the cascade has not purged yet.
                        let before_purge = deploy.get_project("acme").await.unwrap().is_some();
                        deploy
                            .delete_replica_state(ProjectRef::new("acme"), "pg", 0)
                            .await
                            .unwrap();
                        retired.store(before_purge, std::sync::atomic::Ordering::SeqCst);
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
        };
        let resp = delete_project(
            State(deploy.clone()),
            Extension(None),
            Extension(None),
            Extension(None),
            Path("acme".to_string()),
            Query(DeleteProjectQuery {
                force: true,
                dry_run: false,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        reconcile.await.unwrap();
        assert!(
            retired.load(std::sync::atomic::Ordering::SeqCst),
            "the cascade waited for the reconcile to retire the replica"
        );
        assert!(deploy.get_project("acme").await.unwrap().is_none());
    }

    fn force_delete(
        deploy: &DeployStore,
        name: &str,
    ) -> impl std::future::Future<Output = Response> + use<> {
        delete_project(
            State(deploy.clone()),
            Extension(None),
            Extension(None),
            Extension(None),
            Path(name.to_string()),
            Query(DeleteProjectQuery {
                force: true,
                dry_run: false,
            }),
        )
    }

    /// Force-deletes of one project are single-flight: a second one while the first runs is
    /// refused (409), never a second cascade on a stale plan.
    #[tokio::test]
    async fn a_second_force_delete_while_one_runs_is_refused() {
        let deploy = deploy();
        seed_full_project(&deploy, "solo").await;
        // A replica nothing retires: the first cascade sits in its retirement wait.
        deploy
            .set_replica_state(ProjectRef::new("solo"), &running_replica("solo", "pg"))
            .await
            .unwrap();
        let first = tokio::spawn(force_delete(&deploy, "solo"));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Refused at once — not a second cascade that waits, then happens to stop.
        let second = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            force_delete(&deploy, "solo"),
        )
        .await
        .expect("the second force-delete ran a cascade instead of being refused");
        assert_eq!(second.status(), StatusCode::CONFLICT);
        assert!(
            !first.is_finished(),
            "the first cascade had already finished"
        );
        assert_eq!(first.await.unwrap().status(), StatusCode::OK);
        // Once it has finished, a re-run is free (and finds nothing left).
        assert_eq!(
            force_delete(&deploy, "solo").await.status(),
            StatusCode::NOT_FOUND
        );
    }

    /// Another node's live delete lease refuses the force-delete; an expired one (a node that
    /// crashed mid-cascade) is taken over, so the name is never wedged.
    #[tokio::test]
    async fn another_node_s_delete_lease_refuses_until_it_expires() {
        let deploy = deploy();
        seed_full_project(&deploy, "leased").await;
        let lease = |expires: u64| {
            serde_json::to_vec(&serde_json::json!({"holder": "other", "expires": expires})).unwrap()
        };
        let now = boatramp_core::time::now_unix();
        deploy
            .kv()
            .put(&delete_lease_key("leased"), lease(now + 600))
            .await
            .unwrap();
        assert_eq!(
            force_delete(&deploy, "leased").await.status(),
            StatusCode::CONFLICT
        );
        assert!(deploy.get_project("leased").await.unwrap().is_some());
        deploy
            .kv()
            .put(&delete_lease_key("leased"), lease(now - 1))
            .await
            .unwrap();
        assert_eq!(
            force_delete(&deploy, "leased").await.status(),
            StatusCode::OK
        );
        assert!(deploy.get_project("leased").await.unwrap().is_none());
        assert!(
            deploy
                .kv()
                .get(&delete_lease_key("leased"))
                .await
                .unwrap()
                .is_none(),
            "the lease outlived its cascade"
        );
    }

    /// A cascade whose project is deleted and re-created while it waits stops before its next
    /// destructive step: the new project's sites and functions are untouched.
    #[tokio::test]
    async fn a_cascade_never_touches_a_project_re_created_while_it_ran() {
        let deploy = deploy();
        seed_full_project(&deploy, "again").await;
        let pref = ProjectRef::new("again");
        deploy
            .set_replica_state(pref, &running_replica("again", "pg"))
            .await
            .unwrap();
        let old = tokio::spawn(force_delete(&deploy, "again"));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Meanwhile the name is purged by other means and re-created, with a site and a function.
        for site in ["www"] {
            deploy.delete_site(pref, site).await.unwrap();
        }
        deploy.delete_function(pref, "worker").await.unwrap();
        let scope = deploy.project_purge_scope("again").await.unwrap();
        deploy.purge_project_scoped("again", &scope).await.unwrap();
        seed_full_project(&deploy, "again").await;
        let resp = old.await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::CONFLICT,
            "the stale cascade went on"
        );
        assert!(deploy.get_project("again").await.unwrap().is_some());
        assert!(deploy.get_function(pref, "worker").await.unwrap().is_some());
        assert!(deploy.get_site_config(pref, "www").await.unwrap().is_some());
    }

    /// A caller that gives up mid-cascade (a client timeout drops the request) does not leave a
    /// half-deleted project: the cascade finishes on its own, and a re-run answers cleanly.
    #[tokio::test]
    async fn force_delete_finishes_when_the_caller_gives_up() {
        let deploy = deploy();
        seed_full_project(&deploy, "acme").await;
        let pref = ProjectRef::new("acme");
        // A replica nothing retires: the cascade waits out its whole retirement wait.
        deploy
            .set_replica_state(pref, &running_replica("acme", "pg"))
            .await
            .unwrap();
        let call = || {
            delete_project(
                State(deploy.clone()),
                Extension(None),
                Extension(None),
                Extension(None),
                Path("acme".to_string()),
                Query(DeleteProjectQuery {
                    force: true,
                    dry_run: false,
                }),
            )
        };
        // The caller gives up while the cascade is waiting.
        let gave_up = tokio::time::timeout(std::time::Duration::from_millis(50), call()).await;
        assert!(
            gave_up.is_err(),
            "the cascade finished before the caller gave up"
        );
        assert!(deploy.get_project("acme").await.unwrap().is_some());
        // The cascade still completes.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while deploy.get_project("acme").await.unwrap().is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "the cascade stopped when its caller gave up"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // A re-run (the caller retrying) is idempotent: nothing is left, so it says so.
        assert_eq!(call().await.status(), StatusCode::NOT_FOUND);
    }

    /// U14 data-retention: the force-delete cascade sweeps the tenant's parked cross-node
    /// snapshots (`csnap/<project>/`) so a purged tenant's guest-RAM never orphans in Storage.
    #[tokio::test]
    async fn force_delete_sweeps_parked_snapshots() {
        let deploy = deploy();
        seed_full_project(&deploy, "acme").await;
        let snaps = Arc::new(RecordingSnapshotStore::default());

        let resp = delete_project(
            State(deploy.clone()),
            Extension(None),
            Extension(None),
            Extension(Some(
                snaps.clone() as Arc<dyn boatramp_core::compute::SnapshotStore>
            )),
            Path("acme".to_string()),
            Query(DeleteProjectQuery {
                force: true,
                dry_run: false,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        // The cascade asked the snapshot store to purge exactly this project's parked snapshots.
        assert_eq!(*snaps.swept.lock().unwrap(), vec!["acme".to_string()]);
        assert!(deploy.get_project("acme").await.unwrap().is_none());
    }

    /// HIGH-1 (round 3), end to end through the API: deleting a project passes its incarnation to
    /// the deprovisioner (read BEFORE the record goes); a plain delete then drops the live
    /// managed-database state left under the name; and re-creating the name is REFUSED (409) while
    /// a leftover record from the earlier project exists — the new project gets a fresh incarnation
    /// once it is gone.
    #[tokio::test]
    async fn a_deleted_projects_leftovers_block_recreation_and_are_bound_to_its_incarnation() {
        #[derive(Default)]
        struct Seen(Mutex<Vec<(String, String)>>);
        #[async_trait::async_trait]
        impl TenantDeprovisioner for Seen {
            async fn deprovision_project(&self, project: &str, incarnation: &str) {
                self.0
                    .lock()
                    .unwrap()
                    .push((project.to_string(), incarnation.to_string()));
            }
            async fn deprovision_site(&self, _project: &str, _site: &str) {}
        }
        let deploy = deploy();
        let create = |name: &str| {
            create_project(
                State(deploy.clone()),
                Json(CreateProjectRequest {
                    name: name.to_string(),
                    display: String::new(),
                    description: String::new(),
                    region: None,
                }),
            )
        };
        assert_eq!(create("acme").await.status(), StatusCode::CREATED);
        let first = deploy.project_incarnation("acme").await.unwrap();
        let kv = deploy.kv();
        kv.put("managed-sql-cred/acme/pg/x", b"live".to_vec())
            .await
            .unwrap();
        kv.put("managed-sql-orphan/acme/i/db__deleted_1", b"{}".to_vec())
            .await
            .unwrap();

        let seen = Arc::new(Seen::default());
        let resp = delete_project(
            State(deploy.clone()),
            Extension(Some(seen.clone() as Arc<dyn TenantDeprovisioner>)),
            Extension(None),
            Extension(None),
            Path("acme".to_string()),
            Query(DeleteProjectQuery::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            *seen.0.lock().unwrap(),
            vec![("acme".to_string(), first.clone())],
            "the deprovisioner is handed the DELETED project's incarnation"
        );
        assert!(
            kv.get("managed-sql-cred/acme/pg/x")
                .await
                .unwrap()
                .is_none(),
            "live credentials under the name are dropped with the project"
        );

        let resp = create("acme").await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("managed-sql-orphan/acme/"),
            "{}",
            String::from_utf8_lossy(&body)
        );
        kv.delete("managed-sql-orphan/acme/i/db__deleted_1")
            .await
            .unwrap();
        assert_eq!(create("acme").await.status(), StatusCode::CREATED);
        assert_ne!(deploy.project_incarnation("acme").await.unwrap(), first);
    }

    #[tokio::test]
    async fn non_force_nonempty_is_409_with_enumeration() {
        let deploy = deploy();
        seed_full_project(&deploy, "acme").await;

        let resp = delete_project(
            State(deploy.clone()),
            Extension(None),
            Extension(None),
            Extension(None),
            Path("acme".to_string()),
            Query(DeleteProjectQuery {
                force: false,
                dry_run: false,
            }),
        )
        .await;

        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let msg = String::from_utf8_lossy(&bytes);
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(
            msg.contains("still owns resources"),
            "409 body should enumerate: {msg}"
        );
        // The failsafe refused — the project is still there.
        assert!(deploy.get_project("acme").await.unwrap().is_some());
    }

    /// Round 7 (a): the plain delete purges the project's data FIRST and removes the record LAST —
    /// a failing data purge leaves the project in place (an error, never a silent 204), and the
    /// retry succeeds.
    #[tokio::test]
    async fn plain_delete_removes_the_record_only_after_the_data_purge() {
        struct Flaky(std::sync::atomic::AtomicBool);
        #[async_trait::async_trait]
        impl boatramp_core::deploy::ProjectDataPurger for Flaky {
            async fn purge_project_data(
                &self,
                _: &str,
                _: &boatramp_core::deploy::PurgeScope,
            ) -> Result<usize, String> {
                if self.0.load(std::sync::atomic::Ordering::SeqCst) {
                    Err("object store unreachable".into())
                } else {
                    Ok(0)
                }
            }
            async fn project_data_remains(&self, _: &str) -> Result<Vec<String>, String> {
                Ok(Vec::new())
            }
        }
        let deploy = deploy();
        deploy
            .put_project(&Project {
                version: boatramp_core::SCHEMA_VERSION,
                name: "acme".into(),
                created_at: 1,
                meta: Default::default(),
                config: Default::default(),
                secrets_ref: None,
            })
            .await
            .unwrap();
        let flaky = Arc::new(Flaky(std::sync::atomic::AtomicBool::new(true)));
        deploy.set_project_data_purger(flaky.clone());
        let delete = || {
            delete_project(
                State(deploy.clone()),
                Extension(None),
                Extension(None),
                Extension(None),
                Path("acme".to_string()),
                Query(DeleteProjectQuery {
                    force: false,
                    dry_run: false,
                }),
            )
        };
        let resp = delete().await;
        assert!(!resp.status().is_success(), "{}", resp.status());
        assert!(
            deploy.get_project("acme").await.unwrap().is_some(),
            "the project survives a failed data purge"
        );
        flaky.0.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(delete().await.status(), StatusCode::NO_CONTENT);
        assert!(deploy.get_project("acme").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn default_project_with_force_is_409() {
        let deploy = deploy();
        let resp = delete_project(
            State(deploy.clone()),
            Extension(None),
            Extension(None),
            Extension(None),
            Path(DEFAULT_PROJECT.to_string()),
            Query(DeleteProjectQuery {
                force: true,
                dry_run: false,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    /// Regression (v0.31.0 Finding 8): `default` is RESERVED at project-create — it is the
    /// home of the (now two-segment) `default`-project data plane, so a NAMED project can
    /// never be `default`. This is the create-gate half of what makes `qualified(DEFAULT, …)`
    /// == `"default/…"` disjoint from every named project: if `create_project` accepted
    /// `default`, a named `default/<site>` scope could re-collide with the reserved default's
    /// own `default/<site>` scope. The reservation lives ONLY here (project-create) — NOT in
    /// `validate_resource_name`, which MUST keep accepting `default` as a site/database/project
    /// name string (DEFAULT_DB_NAME + role-target/project-scope routing rely on it).
    fn create(name: &str) -> CreateProjectRequest {
        CreateProjectRequest {
            name: name.to_string(),
            display: String::new(),
            description: String::new(),
            region: None,
        }
    }

    /// While a force-delete of a name runs, the name cannot be (re-)created; once its lease has
    /// expired or gone, it can.
    #[tokio::test]
    async fn create_project_refuses_a_name_being_force_deleted() {
        let deploy = deploy();
        let put = |expires: u64| {
            let deploy = deploy.clone();
            async move {
                deploy
                    .kv()
                    .put(
                        &delete_lease_key("reborn"),
                        lease_record("someone", expires),
                    )
                    .await
                    .unwrap();
            }
        };
        let now = boatramp_core::time::now_unix();
        put(now + 600).await;
        let resp = create_project(State(deploy.clone()), Json(create("reborn"))).await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert!(deploy.get_project("reborn").await.unwrap().is_none());
        put(now - 1).await;
        let resp = create_project(State(deploy.clone()), Json(create("reborn"))).await;
        assert!(resp.status().is_success(), "{}", resp.status());
    }

    /// A cascade that panics releases its lease (the guard drops on unwind): the next
    /// force-delete runs instead of being refused for good.
    #[tokio::test]
    async fn a_panicking_cascade_releases_its_lease() {
        struct Panics;
        #[async_trait::async_trait]
        impl TenantDeprovisioner for Panics {
            async fn deprovision_project(&self, _p: &str, _i: &str) {
                panic!("deprovisioner blew up");
            }
            async fn deprovision_site(&self, _p: &str, _s: &str) {}
        }
        let deploy = deploy();
        seed_full_project(&deploy, "boom").await;
        let call = |deprov: Option<Arc<dyn TenantDeprovisioner>>| {
            delete_project(
                State(deploy.clone()),
                Extension(deprov),
                Extension(None),
                Extension(None),
                Path("boom".to_string()),
                Query(DeleteProjectQuery {
                    force: true,
                    dry_run: false,
                }),
            )
        };
        let resp = call(Some(Arc::new(Panics))).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        // The cluster-wide release runs on the runtime right after: give it a moment.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let resp = call(None).await;
            if resp.status() != StatusCode::CONFLICT {
                assert_eq!(resp.status(), StatusCode::OK);
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the panicked cascade's lease is held for good"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(deploy.get_project("boom").await.unwrap().is_none());
    }

    /// The lease is renewed by compare-and-swap on our own record; one taken over by another
    /// holder stops the cascade.
    #[tokio::test]
    async fn a_lease_is_renewed_while_ours_and_lost_when_taken_over() {
        let deploy = deploy();
        let lease = DeleteLease::acquire(&deploy, "long").await.unwrap();
        let key = delete_lease_key("long");
        // Pretend most of its time has passed.
        lease.expires.store(1, std::sync::atomic::Ordering::SeqCst);
        lease.renew().await.unwrap();
        let (holder, expires) = lease_fields(&deploy.kv().get(&key).await.unwrap().unwrap());
        assert_eq!(holder, lease.holder);
        assert!(expires > boatramp_core::time::now_unix() + DELETE_LEASE_TTL_SECS / 2);
        // Taken over (after it expired) by another holder: renewal refuses.
        deploy
            .kv()
            .put(&key, lease_record("other", u64::MAX))
            .await
            .unwrap();
        lease.expires.store(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            lease.renew().await.unwrap_err().status(),
            StatusCode::CONFLICT
        );
        drop(lease);
    }

    /// A lease taken over (another holder's record now) is never deleted by our release.
    #[tokio::test]
    async fn releasing_never_deletes_a_lease_taken_over_meanwhile() {
        let deploy = deploy();
        let lease = DeleteLease::acquire(&deploy, "taken").await.unwrap();
        let key = delete_lease_key("taken");
        let theirs = lease_record("other", u64::MAX);
        deploy.kv().put(&key, theirs.clone()).await.unwrap();
        lease.release().await;
        assert_eq!(
            deploy.kv().get(&key).await.unwrap(),
            Some(theirs.clone()),
            "our release deleted the new holder's lease"
        );
        drop(lease);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(deploy.kv().get(&key).await.unwrap(), Some(theirs));
    }

    #[test]
    fn a_lease_takeover_names_the_expired_holder() {
        let note = takeover_note(&lease_record("abc123", 1_000), 1_060);
        assert!(note.contains("abc123"), "{note}");
        assert!(note.contains("1000"), "{note}");
        assert!(note.contains("60s ago"), "{note}");
    }

    #[tokio::test]
    async fn create_project_reserves_the_relay_dns_label() {
        let deploy = deploy();
        let resp = create_project(
            State(deploy.clone()),
            Json(CreateProjectRequest {
                name: "shared".to_string(),
                display: String::new(),
                description: String::new(),
                region: None,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("reserved"),
            "{:?}",
            String::from_utf8_lossy(&body)
        );
        assert!(
            deploy.get_project("shared").await.unwrap().is_none(),
            "never created"
        );
        // A name merely containing it is fine.
        let ok = create_project(
            State(deploy.clone()),
            Json(CreateProjectRequest {
                name: "shared-tools".to_string(),
                display: String::new(),
                description: String::new(),
                region: None,
            }),
        )
        .await;
        assert!(ok.status().is_success(), "{}", ok.status());
    }

    #[tokio::test]
    async fn create_project_reserves_default() {
        let deploy = deploy();
        // The bare reserved name → 409 with the RESERVED message. Asserting the message (not merely
        // the 409) is what makes the gate load-bearing: `default` always exists as a synthesized
        // project, so dropping the reservation still 409s via the "already exists" path — only the
        // reservation produces the distinct "reserved" body, so the ACCEPT_DEFAULT mutation (which
        // falls through to "already exists") turns this RED.
        let resp = create_project(
            State(deploy.clone()),
            Json(CreateProjectRequest {
                name: DEFAULT_PROJECT.to_string(),
                display: String::new(),
                description: String::new(),
                region: None,
            }),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::CONFLICT,
            "creating the reserved `default` project must be 409"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("reserved"),
            "the 409 must be the RESERVATION ({:?}), not a generic conflict",
            String::from_utf8_lossy(&body)
        );
        // Whitespace-padded `  default  ` is trimmed first, so it is ALSO rejected as reserved.
        let resp = create_project(
            State(deploy.clone()),
            Json(CreateProjectRequest {
                name: "  default  ".to_string(),
                display: String::new(),
                description: String::new(),
                region: None,
            }),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::CONFLICT,
            "a whitespace-padded `default` must still be rejected after the trim"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("reserved"),
            "the trimmed `default` must also hit the RESERVATION, not a generic conflict"
        );

        // A DIFFERENT name still creates (the reservation is only `default`), and a name that
        // merely LOOKS like a default-scope collision target (a plain slug) is accepted — the
        // disjointness is carried by the two-segment scope, not by rejecting ordinary names.
        for ok in ["acme", "blog"] {
            let resp = create_project(
                State(deploy.clone()),
                Json(CreateProjectRequest {
                    name: ok.to_string(),
                    display: String::new(),
                    description: String::new(),
                    region: None,
                }),
            )
            .await;
            assert_eq!(
                resp.status(),
                StatusCode::CREATED,
                "an ordinary project `{ok}` must still be creatable"
            );
        }

        // And the validator itself must NOT have grown a `default` rejection — `default` stays a
        // valid resource-name STRING (the DEFAULT_DB_NAME + routing contract).
        assert!(boatramp_core::project::validate_resource_name("project", "default").is_ok());
        assert!(boatramp_core::project::validate_resource_name("database", "default").is_ok());

        // The `DEFAULT-SCOPE RESERVE OK` gate marker. Mutation-verified:
        // `BOATRAMP_DEFAULTSCOPE_MUTATE_ACCEPT_DEFAULT=1` (under the `default-scope-gate-mutation`
        // feature) drops the reservation, so the two CONFLICT assertions above FAIL — proving the
        // create-gate reservation is load-bearing.
        println!(
            "DEFAULT-SCOPE RESERVE OK: create_project reserves the `default` project name (409), \
             without adding a `default` rejection to validate_resource_name. Mutation-verified: \
             BOATRAMP_DEFAULTSCOPE_MUTATE_ACCEPT_DEFAULT=1 FAILS this gate."
        );
    }
}
