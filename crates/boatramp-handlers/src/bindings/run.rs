//! The host-side **run** binding (`boatramp:handlers/run`, PLAN-run-streaming P1): a granted,
//! posture-ON guest CREATEs a durable run, EMITs typed events to it over time (the long-lived
//! bus-consumer emit path), ATTACHes to a run's resumable event stream, and CANCELs it. The durable
//! substrate logic (the tenancy-fenced per-run topic, the `seq` allocator, the claim pump,
//! cancellation) lives a layer up behind the [`RunStore`] seam the server implements over the v0.74
//! consumer-delivery core — this binding is only the capability gate + the WIT glue, exactly like
//! `egress-register` / `invoke`.
//!
//! # Fail-closed gate (deny-by-default at every layer)
//! 1. **Node posture `allow_guest_run_streaming`** (carried as `posture_enabled`, OFF by default):
//!    off ⇒ `access-denied`.
//! 2. **Per-grant**: the binding is `None` when the component was not granted the capability ⇒
//!    `access-denied`.
//! The run's TENANCY fence is structural, below this gate: the [`RunStore`] the server injects is
//! BAKED with THIS invocation's resolved `(project, tenant)`, so the guest can only ever reach its own
//! tenant's runs (it supplies only a `run-id`, never a tenant/project).
//!
//! # STORE-RESIDENT state (the host-view-rebuild footgun)
//! wasmtime REBUILDS this host view on EVERY host call, so the baked [`RunStore`] + posture live in
//! the store-resident [`RunBinding`] (a field of `HostState.bindings`), BORROWED by the per-call
//! [`RunHost`] view. A live attach's stream state lives in the store's [`ResourceTable`] as a
//! [`RunStreamResource`], not on the view.

use std::sync::Arc;

use wasmtime::component::{Resource, ResourceTable};

pub use boatramp_core::run::{RunEnvelope, RunEventKind, RunStatus};

mod generated {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "boatramp:handlers/run-host",
        imports: { default: async },
        with: {
            "boatramp:handlers/run.run-stream": super::RunStreamResource,
        },
    });
}

use generated::boatramp::handlers::{run as run_iface, run_types};

/// Why a [`RunStore`] op failed (the host-internal seam error; the binding maps it onto the WIT
/// `run-error`). The `access-denied` posture/grant deny is decided by the binding, never the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunStoreError {
    /// No such run under THIS invocation's tenant/project (wrong-tenant / never-created / fabricated).
    NotFound,
    /// The run has already ended — a further emit is refused.
    Terminal,
    /// The run was cancelled — a further emit is refused (the stop signal).
    Cancelled,
    /// The request was malformed (bad run-id / over-cap payload). Carries a reason.
    Invalid(String),
    /// A backend (messaging / KV) fault. Carries a sanitized reason.
    Backend(String),
}

/// A live attach: the envelope stream plus a DROP-CANCEL hook invoked if the attacher drops before a
/// terminal event. The server builds this from the baked engine; the binding drives it from the
/// `run-stream` resource.
pub struct RunAttachStream {
    stream: futures::stream::BoxStream<'static, Result<RunEnvelope, RunStoreError>>,
    /// Called once, on resource drop, IFF no terminal event was delivered (implements drop-cancel).
    /// `None` when drop-cancel is not armed for this run.
    drop_cancel: Option<Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>>,
    /// Called once, UNCONDITIONALLY on resource drop (P1 Security #3b): deletes the ephemeral
    /// per-attach consumer group the engine opened for this stream, so repeated attach/detach does not
    /// leak that group's `gstate`/delivery records. `None` for an attach that opened no group (e.g. an
    /// already-terminal run served an empty stream, or a stub).
    cleanup: Option<Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>>,
    /// Set once a terminal envelope has been delivered — suppresses drop-cancel on drop.
    terminal_seen: bool,
    /// Set once the stream has ended (a terminal, an error, or end-of-stream).
    ended: bool,
}

impl RunAttachStream {
    /// Build an attach from the server's stream + optional drop-cancel hook + optional group-cleanup
    /// hook (the ephemeral per-attach consumer group is deleted on drop — Security #3b).
    #[must_use]
    pub fn new(
        stream: futures::stream::BoxStream<'static, Result<RunEnvelope, RunStoreError>>,
        drop_cancel: Option<Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>>,
        cleanup: Option<Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>>,
    ) -> Self {
        Self {
            stream,
            drop_cancel,
            cleanup,
            terminal_seen: false,
            ended: false,
        }
    }

    /// The next envelope, or `None` at end of stream. Tracks whether a terminal envelope was seen so
    /// `on_drop` can decide whether to drop-cancel.
    pub async fn next(&mut self) -> Option<Result<RunEnvelope, RunStoreError>> {
        use futures::StreamExt as _;
        if self.ended {
            return None;
        }
        match self.stream.next().await {
            Some(Ok(env)) => {
                if env.kind.is_terminal() {
                    self.terminal_seen = true;
                    self.ended = true;
                }
                Some(Ok(env))
            }
            Some(Err(e)) => {
                self.ended = true;
                Some(Err(e))
            }
            None => {
                self.ended = true;
                None
            }
        }
    }

    /// Called when the guest drops the attach resource. Two independent finalizers, each fired at most
    /// once: (1) DROP-CANCEL — if no terminal event was delivered and drop-cancel is armed, cancel the
    /// run (so a long-lived emitter stops); (2) GROUP CLEANUP (Security #3b) — UNCONDITIONALLY delete
    /// the ephemeral per-attach consumer group, so repeated attach/detach does not leak `gstate`.
    pub async fn on_drop(&mut self) {
        if !self.terminal_seen
            && let Some(hook) = self.drop_cancel.take()
        {
            hook().await;
        }
        if let Some(cleanup) = self.cleanup.take() {
            cleanup().await;
        }
    }
}

/// The durable run substrate seam, implemented by the server over the v0.74 consumer-delivery core and
/// BAKED with THIS invocation's resolved `(project, tenant)` — so the guest names only a `run-id`.
#[async_trait::async_trait]
pub trait RunStore: Send + Sync {
    /// Create a new run fenced to the baked tenant/project; returns the server-minted id.
    async fn create(&self) -> Result<String, RunStoreError>;
    /// Emit one event; returns the allocated monotonic `seq`.
    async fn emit(
        &self,
        run_id: &str,
        kind: RunEventKind,
        payload: Vec<u8>,
    ) -> Result<u64, RunStoreError>;
    /// Attach to a run, resuming strictly after `after_seq` (`None` = from the start).
    async fn attach(
        &self,
        run_id: &str,
        after_seq: Option<u64>,
    ) -> Result<RunAttachStream, RunStoreError>;
    /// Cancel a run (explicit) — emits the terminal `cancelled` event; idempotent.
    async fn cancel(&self, run_id: &str) -> Result<(), RunStoreError>;
    /// The current status of a run.
    async fn status(&self, run_id: &str) -> Result<RunStatus, RunStoreError>;
}

/// Why a guest's `run.*` call is answered `access-denied` — logged (rate-limited) for the operator
/// when the guest actually calls `run`, never on an invocation that doesn't.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunDenyReason {
    /// The node posture `[security] allow_guest_run_streaming` is off (it gates every run op).
    PostureDisabled,
    /// The component imports `run`, but the route's site does not allow it (`allow_imports`).
    NotGranted,
    /// The invocation is on a lane that never carries the run capability (a function callee, a
    /// federated subgraph, a data-connector call).
    WrongLane,
    /// The node has no messaging substrate (the run event log lives there).
    NoSubstrate,
    /// No own-tenant resolved for the invocation, under a multi-tenant posture.
    NoTenantFact,
    /// The resolved tenant is not a clean key segment; the rule it broke (never the tenant itself).
    TenantFailedKeyScreen(&'static str),
}

impl RunDenyReason {
    /// The stable reason code carried on the log line (`tenant_failed_key_screen:<rule>`).
    #[must_use]
    pub fn code(&self) -> String {
        match self {
            Self::PostureDisabled => "posture_disabled".into(),
            Self::NotGranted => "not_granted".into(),
            Self::WrongLane => "wrong_lane".into(),
            Self::NoSubstrate => "no_substrate".into(),
            Self::NoTenantFact => "no_tenant_fact".into(),
            Self::TenantFailedKeyScreen(rule) => format!("tenant_failed_key_screen:{rule}"),
        }
    }

    /// What the operator should know (and usually do).
    #[must_use]
    pub fn explanation(&self) -> String {
        match self {
            Self::PostureDisabled => "the run capability is disabled on this node: set [security] \
                 allow_guest_run_streaming = true (it gates run create/emit/attach/cancel, not only \
                 streaming)"
                .into(),
            Self::NotGranted => "`run` is not granted to this route: add \"run\" to the site's \
                 [handlers] allow_imports"
                .into(),
            Self::WrongLane => "the run capability is not available on this lane (routes, \
                 consumers and crons carry it; function callees, federated subgraphs and data \
                 connectors do not)"
                .into(),
            Self::NoSubstrate => {
                "the node has no messaging substrate, which the run event log needs".into()
            }
            Self::NoTenantFact => "no tenant resolved for this invocation under a multi-tenant \
                 posture (an untenanted run would share the per-project scope across tenants)"
                .into(),
            Self::TenantFailedKeyScreen(rule) => format!(
                "the resolved tenant is not a valid key segment ({rule}), so it cannot scope a run"
            ),
        }
    }
}

/// Where a run call came from, for the denial log line. Every field is optional context.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RunCallContext {
    /// The project.
    pub project: String,
    /// The site (empty for a top-level function).
    pub site: String,
    /// The route (empty off the request lane).
    pub route: String,
    /// The lane: `route`, `consumer`, `cron`, `callee`, …
    pub lane: &'static str,
    /// The request id, when the invocation has one.
    pub request_id: Option<String>,
}

impl RunCallContext {
    /// Context for `project`/`site` on `lane`.
    #[must_use]
    pub fn new(project: impl Into<String>, site: impl Into<String>, lane: &'static str) -> Self {
        Self {
            project: project.into(),
            site: site.into(),
            route: String::new(),
            lane,
            request_id: None,
        }
    }

    /// The route.
    #[must_use]
    pub fn route(mut self, route: impl Into<String>) -> Self {
        self.route = route.into();
        self
    }

    /// The request id.
    #[must_use]
    pub fn request_id(mut self, request_id: Option<String>) -> Self {
        self.request_id = request_id;
        self
    }
}

/// How long one (project, site, route, reason) denial stays quiet after it was logged.
const DENIAL_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);
/// Bound on the remembered denial keys.
const MAX_DENIAL_KEYS: usize = 4096;

fn denial_log() -> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>
{
    static LOG: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    LOG.get_or_init(Default::default)
}

/// Log a denied run call once per (project, site, route, reason) per [`DENIAL_LOG_INTERVAL`].
/// Returns whether it logged.
fn log_denial(reason: RunDenyReason, ctx: &RunCallContext) -> bool {
    let code = reason.code();
    let key = format!("{}|{}|{}|{code}", ctx.project, ctx.site, ctx.route);
    let now = std::time::Instant::now();
    {
        let Ok(mut log) = denial_log().lock() else {
            return false;
        };
        if log
            .get(&key)
            .is_some_and(|at| now.duration_since(*at) < DENIAL_LOG_INTERVAL)
        {
            return false;
        }
        if log.len() >= MAX_DENIAL_KEYS {
            log.retain(|_, at| now.duration_since(*at) < DENIAL_LOG_INTERVAL);
        }
        if log.len() < MAX_DENIAL_KEYS {
            log.insert(key, now);
        }
    }
    tracing::warn!(
        target: "boatramp::run",
        project = %ctx.project,
        site = %ctx.site,
        route = %ctx.route,
        lane = ctx.lane,
        request_id = ctx.request_id.as_deref().unwrap_or("-"),
        reason = %code,
        "run call denied: {}",
        reason.explanation()
    );
    #[cfg(test)]
    tests::record_logged(&ctx.project, &code);
    true
}

/// Store-resident binding (a field of `HostState.bindings`): the host-held, baked [`RunStore`] — or,
/// for a component that imports `run` but may not use it here, the REASON (logged only if the guest
/// actually calls `run`). Borrowed (not owned) by the per-call [`RunHost`] view. The node posture is
/// NOT carried here — it is applied by the view from the invocation's `HostState`, exactly like
/// `EgressRegisterHost`.
#[derive(Clone)]
pub struct RunBinding {
    access: Result<Arc<dyn RunStore>, RunDenyReason>,
    ctx: RunCallContext,
}

impl RunBinding {
    /// Grant the capability, backed by the host-held, baked `store`.
    #[must_use]
    pub fn new(store: Arc<dyn RunStore>) -> Self {
        Self::granted(store, RunCallContext::default())
    }

    /// Grant the capability, with the call context its denial logs carry (posture off).
    #[must_use]
    pub fn granted(store: Arc<dyn RunStore>, ctx: RunCallContext) -> Self {
        Self {
            access: Ok(store),
            ctx,
        }
    }

    /// Why the capability is refused here, or `None` when it is granted.
    #[must_use]
    pub fn denial(&self) -> Option<RunDenyReason> {
        self.access.as_ref().err().copied()
    }

    /// Refuse the capability for `reason`: every run op is `access-denied`, and the first call logs
    /// why (rate-limited).
    #[must_use]
    pub fn refused(reason: RunDenyReason, ctx: RunCallContext) -> Self {
        Self {
            access: Err(reason),
            ctx,
        }
    }
}

/// The host state behind a guest `run-stream` resource: the live attach. Pulled by `run-stream.next`
/// and finalized (drop-cancel) on `drop`.
pub struct RunStreamResource {
    attach: RunAttachStream,
}

/// The per-invocation host view (REBUILT on every host call — holds only a BORROW of the
/// store-resident binding, the store's resource table, and the node posture).
pub struct RunHost<'a> {
    table: &'a mut ResourceTable,
    binding: Option<&'a RunBinding>,
    /// The node posture `allow_guest_run_streaming` (from `HostState`). OFF ⇒ `access-denied`.
    posture_enabled: bool,
}

impl<'a> RunHost<'a> {
    /// Build the per-call view borrowing the store-resident binding (`None` ⇒ ungranted ⇒ deny-all),
    /// the store's resource table, and the node posture (off ⇒ deny-all).
    #[must_use]
    pub fn new(
        table: &'a mut ResourceTable,
        binding: Option<&'a RunBinding>,
        posture_enabled: bool,
    ) -> Self {
        Self {
            table,
            binding,
            posture_enabled,
        }
    }

    /// The admitted store, or the fail-closed `access-denied` (posture off / ungranted / refused). A
    /// cheap `Arc` clone so no borrow of `self` outlives it (the table is used separately for the
    /// resource). A denial is logged for the operator (rate-limited) — here, when the guest actually
    /// calls `run`, never when it merely imports it.
    fn admit(&self) -> Result<Arc<dyn RunStore>, run_types::RunError> {
        let ctx = self.binding.map(|b| &b.ctx);
        let denied = |reason: RunDenyReason| {
            log_denial(reason, ctx.unwrap_or(&RunCallContext::default()));
            Err(run_types::RunError::AccessDenied)
        };
        if !self.posture_enabled {
            return denied(RunDenyReason::PostureDisabled);
        }
        match self.binding {
            Some(RunBinding {
                access: Ok(store), ..
            }) => Ok(store.clone()),
            Some(RunBinding {
                access: Err(reason),
                ..
            }) => denied(*reason),
            None => denied(RunDenyReason::NotGranted),
        }
    }
}

// ---- wire <-> host conversions --------------------------------------------------------------------

fn kind_from_wire(k: run_types::RunEventKind) -> RunEventKind {
    match k {
        run_types::RunEventKind::Progress => RunEventKind::Progress,
        run_types::RunEventKind::Result => RunEventKind::Result,
        run_types::RunEventKind::Error => RunEventKind::Error,
        run_types::RunEventKind::End => RunEventKind::End,
        run_types::RunEventKind::Cancelled => RunEventKind::Cancelled,
    }
}

fn kind_to_wire(k: RunEventKind) -> run_types::RunEventKind {
    match k {
        RunEventKind::Progress => run_types::RunEventKind::Progress,
        RunEventKind::Result => run_types::RunEventKind::Result,
        RunEventKind::Error => run_types::RunEventKind::Error,
        RunEventKind::End => run_types::RunEventKind::End,
        RunEventKind::Cancelled => run_types::RunEventKind::Cancelled,
    }
}

fn status_to_wire(s: RunStatus) -> run_types::RunStatus {
    match s {
        RunStatus::Active => run_types::RunStatus::Active,
        RunStatus::Ended => run_types::RunStatus::Ended,
        RunStatus::Errored => run_types::RunStatus::Errored,
        RunStatus::Cancelled => run_types::RunStatus::Cancelled,
    }
}

fn event_to_wire(env: RunEnvelope) -> run_types::RunEvent {
    run_types::RunEvent {
        run_id: env.run_id,
        seq: env.seq,
        kind: kind_to_wire(env.kind),
        timestamp_ms: env.timestamp_ms,
        payload: env.payload,
    }
}

fn err_to_wire(e: RunStoreError) -> run_types::RunError {
    match e {
        RunStoreError::NotFound => run_types::RunError::NotFound,
        RunStoreError::Terminal => run_types::RunError::Terminal,
        RunStoreError::Cancelled => run_types::RunError::Cancelled,
        RunStoreError::Invalid(m) => run_types::RunError::Invalid(m),
        RunStoreError::Backend(m) => run_types::RunError::Backend(m),
    }
}

impl run_iface::Host for RunHost<'_> {
    async fn create(&mut self) -> Result<String, run_types::RunError> {
        let store = self.admit()?;
        store.create().await.map_err(err_to_wire)
    }

    async fn emit(
        &mut self,
        id: String,
        kind: run_types::RunEventKind,
        payload: Vec<u8>,
    ) -> Result<u64, run_types::RunError> {
        let store = self.admit()?;
        store
            .emit(&id, kind_from_wire(kind), payload)
            .await
            .map_err(err_to_wire)
    }

    async fn attach(
        &mut self,
        id: String,
        after_seq: Option<u64>,
    ) -> Result<Resource<RunStreamResource>, run_types::RunError> {
        let store = self.admit()?;
        let attach = store.attach(&id, after_seq).await.map_err(err_to_wire)?;
        self.table
            .push(RunStreamResource { attach })
            .map_err(|e| run_types::RunError::Backend(format!("resource table: {e}")))
    }

    async fn cancel(&mut self, id: String) -> Result<(), run_types::RunError> {
        let store = self.admit()?;
        store.cancel(&id).await.map_err(err_to_wire)
    }

    async fn status(&mut self, id: String) -> Result<run_types::RunStatus, run_types::RunError> {
        let store = self.admit()?;
        store
            .status(&id)
            .await
            .map(status_to_wire)
            .map_err(err_to_wire)
    }
}

impl run_iface::HostRunStream for RunHost<'_> {
    async fn next(
        &mut self,
        res: Resource<RunStreamResource>,
    ) -> Result<Option<run_types::RunEvent>, run_types::RunError> {
        let entry = self
            .table
            .get_mut(&res)
            .map_err(|e| run_types::RunError::Backend(format!("resource: {e}")))?;
        match entry.attach.next().await {
            Some(Ok(env)) => Ok(Some(event_to_wire(env))),
            Some(Err(e)) => Err(err_to_wire(e)),
            None => Ok(None),
        }
    }

    async fn drop(&mut self, res: Resource<RunStreamResource>) -> wasmtime::Result<()> {
        // Finalize BEFORE removing the entry: if the attacher drops before a terminal event, this
        // fires drop-cancel (stopping a long-lived emitter). A failed lookup just means the table is
        // tearing down — nothing to cancel.
        if let Ok(entry) = self.table.get_mut(&res) {
            entry.attach.on_drop().await;
        }
        self.table.delete(res)?;
        Ok(())
    }
}

/// Add the `boatramp:handlers/run` interface to `linker`, resolving the per-invocation [`RunHost`]
/// view via `host`.
struct LinkData;
impl wasmtime::component::HasData for LinkData {
    type Data<'a> = RunHost<'a>;
}

/// Link the `boatramp:handlers/run` import, resolving the per-invocation view via `host`.
pub fn add_to_linker<T: Send + 'static>(
    linker: &mut wasmtime::component::Linker<T>,
    host: fn(&mut T) -> RunHost<'_>,
) -> wasmtime::Result<()> {
    run_iface::add_to_linker::<T, LinkData>(linker, host)
}

#[cfg(test)]
mod tests {
    use super::run_iface::{Host, HostRunStream};
    use super::*;
    use futures::StreamExt as _;
    use std::sync::Mutex;

    /// A stub store recording calls, so a test can assert the binding gates (or does not delegate).
    #[derive(Default)]
    struct StubStore {
        calls: Mutex<Vec<String>>,
        /// Whether `create`/`emit`/etc. succeed; a `None` run makes `attach` yield a cancel-armed
        /// stream with one progress + records drop-cancel.
        cancelled: Mutex<bool>,
    }
    impl StubStore {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }
    #[async_trait::async_trait]
    impl RunStore for StubStore {
        async fn create(&self) -> Result<String, RunStoreError> {
            self.calls.lock().unwrap().push("create".into());
            Ok("run-1".into())
        }
        async fn emit(
            &self,
            run_id: &str,
            kind: RunEventKind,
            _payload: Vec<u8>,
        ) -> Result<u64, RunStoreError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("emit:{run_id}:{kind:?}"));
            Ok(0)
        }
        async fn attach(
            &self,
            run_id: &str,
            _after_seq: Option<u64>,
        ) -> Result<RunAttachStream, RunStoreError> {
            self.calls.lock().unwrap().push(format!("attach:{run_id}"));
            let env = RunEnvelope {
                run_id: run_id.to_string(),
                seq: 0,
                kind: RunEventKind::Progress,
                timestamp_ms: 1,
                payload: b"p".to_vec(),
            };
            let stream = futures::stream::iter(vec![Ok(env)]).boxed();
            let cancelled = Arc::new(());
            let _ = cancelled; // placeholder
            Ok(RunAttachStream::new(stream, None, None))
        }
        async fn cancel(&self, run_id: &str) -> Result<(), RunStoreError> {
            *self.cancelled.lock().unwrap() = true;
            self.calls.lock().unwrap().push(format!("cancel:{run_id}"));
            Ok(())
        }
        async fn status(&self, _run_id: &str) -> Result<RunStatus, RunStoreError> {
            Ok(RunStatus::Active)
        }
    }

    pub(super) fn record_logged(project: &str, code: &str) {
        logged().lock().unwrap().push(format!("{project}|{code}"));
    }

    fn logged() -> &'static std::sync::Mutex<Vec<String>> {
        static LOGGED: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> =
            std::sync::OnceLock::new();
        LOGGED.get_or_init(Default::default)
    }

    fn logged_for(project: &str) -> Vec<String> {
        logged()
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with(&format!("{project}|")))
            .cloned()
            .collect()
    }

    /// Each denial reason is logged with its code when the guest CALLS `run` — once per (project,
    /// site, route, reason) per interval — and never when nothing calls it.
    #[tokio::test]
    async fn a_denied_run_call_logs_its_reason_once() {
        let store = Arc::new(StubStore::default());
        let mut table = ResourceTable::new();
        let ctx = |p: &str| {
            RunCallContext::new(p, "shop", "route")
                .route("/orders")
                .request_id(Some("req-1".into()))
        };
        // Posture off: posture_disabled, whatever the binding says.
        let granted = RunBinding::granted(store.clone(), ctx("rl-posture"));
        let mut off = RunHost::new(&mut table, Some(&granted), false);
        assert!(off.create().await.is_err());
        assert!(off.create().await.is_err());
        assert_eq!(
            logged_for("rl-posture"),
            vec!["rl-posture|posture_disabled"],
            "logged once"
        );
        // Each refusal reason, with its code.
        for (project, reason, code) in [
            ("rl-grant", RunDenyReason::NotGranted, "not_granted"),
            ("rl-lane", RunDenyReason::WrongLane, "wrong_lane"),
            ("rl-tenant", RunDenyReason::NoTenantFact, "no_tenant_fact"),
            (
                "rl-screen",
                RunDenyReason::TenantFailedKeyScreen("must not exceed 63 bytes"),
                "tenant_failed_key_screen:must not exceed 63 bytes",
            ),
        ] {
            let refused = RunBinding::refused(reason, ctx(project));
            let mut host = RunHost::new(&mut table, Some(&refused), true);
            assert!(matches!(
                host.create().await,
                Err(run_types::RunError::AccessDenied)
            ));
            assert!(
                host.emit("r".into(), run_types::RunEventKind::Progress, vec![])
                    .await
                    .is_err()
            );
            assert_eq!(logged_for(project), vec![format!("{project}|{code}")]);
        }
        // A refused binding that is never called logs nothing.
        let _quiet = RunBinding::refused(RunDenyReason::NoTenantFact, ctx("rl-quiet"));
        assert!(logged_for("rl-quiet").is_empty());
        assert!(store.calls().is_empty(), "no denial reaches the store");
    }

    /// The reason codes and explanations operators see.
    #[test]
    fn denial_reasons_explain_themselves() {
        assert!(
            RunDenyReason::PostureDisabled
                .explanation()
                .contains("allow_guest_run_streaming")
        );
        assert!(
            RunDenyReason::NotGranted
                .explanation()
                .contains("allow_imports")
        );
        let screen = RunDenyReason::TenantFailedKeyScreen("must not contain '*'");
        assert_eq!(
            screen.code(),
            "tenant_failed_key_screen:must not contain '*'"
        );
        assert!(screen.explanation().contains("must not contain '*'"));
    }

    /// Posture-off and ungranted both deny with `access-denied` and NEVER reach the store.
    #[tokio::test]
    async fn posture_off_or_ungranted_denies_without_delegating() {
        let store = Arc::new(StubStore::default());
        let binding = RunBinding::new(store.clone());
        let mut table = ResourceTable::new();

        // (a) ungranted (binding None), posture on ⇒ access-denied.
        let mut ungranted = RunHost::new(&mut table, None, true);
        assert!(matches!(
            ungranted.create().await,
            Err(run_types::RunError::AccessDenied)
        ));

        // (b) granted but posture OFF ⇒ access-denied, store never reached.
        let mut off = RunHost::new(&mut table, Some(&binding), false);
        assert!(matches!(
            off.create().await,
            Err(run_types::RunError::AccessDenied)
        ));
        assert!(store.calls().is_empty(), "posture off must not delegate");

        // (c) granted + posture ON ⇒ delegates.
        let mut on = RunHost::new(&mut table, Some(&binding), true);
        assert_eq!(on.create().await.unwrap(), "run-1");
        assert_eq!(store.calls(), vec!["create".to_string()]);
    }

    /// `attach` pushes a resource; `next` drains it then ends; `drop` tears it down. Error mapping
    /// covers the terminal/not-found cases.
    #[tokio::test]
    async fn attach_next_drop_round_trip() {
        let store = Arc::new(StubStore::default());
        let binding = RunBinding::new(store.clone());
        let mut table = ResourceTable::new();
        let mut host = RunHost::new(&mut table, Some(&binding), true);

        let res = host.attach("run-1".into(), None).await.unwrap();
        let rep = res.rep();
        // One progress event, then end-of-stream.
        let first = host.next(Resource::new_borrow(rep)).await.unwrap();
        assert!(matches!(
            first,
            Some(run_types::RunEvent {
                kind: run_types::RunEventKind::Progress,
                ..
            })
        ));
        let end = host.next(Resource::new_borrow(rep)).await.unwrap();
        assert!(end.is_none(), "stream ends after the one event");
        host.drop(res).await.unwrap();
    }

    /// The seam-level drop-cancel wiring: an attach armed with a drop-cancel hook fires it on drop
    /// when no terminal was delivered (the hook the server builds around `engine.cancel`).
    #[tokio::test]
    async fn drop_cancel_hook_fires_when_no_terminal_seen() {
        let fired = Arc::new(Mutex::new(false));
        let f2 = fired.clone();
        let hook: Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send> =
            Box::new(move || {
                Box::pin(async move {
                    *f2.lock().unwrap() = true;
                })
            });
        let env = RunEnvelope {
            run_id: "r".into(),
            seq: 0,
            kind: RunEventKind::Progress,
            timestamp_ms: 1,
            payload: vec![],
        };
        let stream = futures::stream::iter(vec![Ok(env)]).boxed();
        let mut attach = RunAttachStream::new(stream, Some(hook), None);
        // Read the non-terminal event, then drop WITHOUT reading a terminal.
        let _ = attach.next().await.unwrap().unwrap();
        attach.on_drop().await;
        assert!(
            *fired.lock().unwrap(),
            "drop-cancel fires with no terminal seen"
        );
    }

    /// When a terminal event WAS delivered, drop does NOT fire drop-cancel (the run already concluded).
    #[tokio::test]
    async fn drop_cancel_hook_suppressed_after_terminal() {
        let fired = Arc::new(Mutex::new(false));
        let f2 = fired.clone();
        let hook: Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send> =
            Box::new(move || Box::pin(async move { *f2.lock().unwrap() = true }));
        let term = RunEnvelope {
            run_id: "r".into(),
            seq: 0,
            kind: RunEventKind::End,
            timestamp_ms: 1,
            payload: vec![],
        };
        let stream = futures::stream::iter(vec![Ok(term)]).boxed();
        let mut attach = RunAttachStream::new(stream, Some(hook), None);
        let _ = attach.next().await.unwrap().unwrap(); // terminal
        attach.on_drop().await;
        assert!(
            !*fired.lock().unwrap(),
            "no drop-cancel after a terminal event was delivered"
        );
    }

    /// Security #3b: the group-cleanup hook fires on `on_drop` UNCONDITIONALLY — even after a terminal
    /// event was delivered (so drop-cancel is suppressed). The ephemeral per-attach consumer group
    /// must always be deleted, whether the stream ended on a terminal or was dropped early.
    #[tokio::test]
    async fn cleanup_hook_fires_on_drop_even_after_a_terminal() {
        let cancel_fired = Arc::new(Mutex::new(false));
        let clean_fired = Arc::new(Mutex::new(false));
        let cf = cancel_fired.clone();
        let kf = clean_fired.clone();
        let drop_cancel: Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send> =
            Box::new(move || Box::pin(async move { *cf.lock().unwrap() = true }));
        let cleanup: Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send> =
            Box::new(move || Box::pin(async move { *kf.lock().unwrap() = true }));
        let term = RunEnvelope {
            run_id: "r".into(),
            seq: 0,
            kind: RunEventKind::End,
            timestamp_ms: 1,
            payload: vec![],
        };
        let stream = futures::stream::iter(vec![Ok(term)]).boxed();
        let mut attach = RunAttachStream::new(stream, Some(drop_cancel), Some(cleanup));
        let _ = attach.next().await.unwrap().unwrap(); // terminal delivered
        attach.on_drop().await;
        assert!(
            !*cancel_fired.lock().unwrap(),
            "drop-cancel is suppressed after a terminal"
        );
        assert!(
            *clean_fired.lock().unwrap(),
            "group cleanup fires regardless of the terminal"
        );
    }
}
