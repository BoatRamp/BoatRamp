//! Claiming a binding shim's port, and failing closed while it is not held (the same mechanism as
//! the database relay's ports: `boatramp_core::compute::port_claims`).
//!
//! A shim serves only once it holds its port. While another process holds it, the shim's
//! resolver renders nothing and reports every binding of its kind unavailable (so the reconcile
//! launches no workload that would send its token there); the claim is retried at most every
//! [`RECLAIM_EVERY`], from the reconcile's own calls, so the shim starts serving as soon as the
//! port frees.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use boatramp_core::compute::{
    BindingKind, ComputeBinding, ComputeBindingResolver, Reregistration, SurfaceContribution,
    port_claims,
};

/// How often a shim that does not hold its port tries to claim it again.
const RECLAIM_EVERY: Duration = Duration::from_secs(2);

/// Bind `addr` for `owner`, recording the port held — or not held (raising `port_unavailable`).
async fn claim(owner: &str, addr: SocketAddr) -> Result<tokio::net::TcpListener, String> {
    match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => {
            port_claims::set_unbound(owner, []);
            Ok(l)
        }
        Err(e) => {
            port_claims::set_unbound(owner, [addr.port()]);
            Err(format!("the {owner} cannot listen on {addr}: {e}"))
        }
    }
}

/// A shim's resolver that serves only while the shim holds its port (see the module docs).
pub(crate) struct Claimed {
    owner: &'static str,
    kind: BindingKind,
    addr: SocketAddr,
    router: axum::Router,
    inner: Arc<dyn ComputeBindingResolver>,
    /// Set while the serve task runs; cleared when it exits (the port is then no longer held, so
    /// nothing renders until it is claimed again).
    listening: Arc<AtomicBool>,
    /// Stops the serve task (tests: a listener that exits).
    stop: Arc<tokio::sync::Notify>,
    state: Arc<tokio::sync::Mutex<(Option<Instant>, String)>>,
}

impl Claimed {
    /// Claim `addr` for the shim `owner` (serving `router`, resolving through `inner`).
    pub(crate) async fn serve(
        owner: &'static str,
        kind: BindingKind,
        addr: SocketAddr,
        router: axum::Router,
        inner: Arc<dyn ComputeBindingResolver>,
    ) -> Arc<dyn ComputeBindingResolver> {
        Self::claimed(owner, kind, addr, router, inner).await
    }

    async fn claimed(
        owner: &'static str,
        kind: BindingKind,
        addr: SocketAddr,
        router: axum::Router,
        inner: Arc<dyn ComputeBindingResolver>,
    ) -> Arc<Self> {
        let me = Arc::new(Self {
            owner,
            kind,
            addr,
            router,
            inner,
            listening: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(tokio::sync::Notify::new()),
            state: Arc::new(tokio::sync::Mutex::new((None, String::new()))),
        });
        me.try_claim().await;
        me
    }

    /// Whether the shim holds its port (claiming it now if it may try again).
    async fn held(&self) -> bool {
        if self.listening.load(Ordering::SeqCst) {
            return true;
        }
        self.try_claim().await
    }

    async fn try_claim(&self) -> bool {
        let mut st = self.state.lock().await;
        if self.listening.load(Ordering::SeqCst) {
            return true;
        }
        if st.0.is_some_and(|at| at.elapsed() < RECLAIM_EVERY) {
            return false;
        }
        st.0 = Some(Instant::now());
        match claim(self.owner, self.addr).await {
            Ok(listener) => {
                use axum::serve::ListenerExt;
                // TCP_NODELAY: small responses over keep-alive (see `disable_nagle`).
                let listener = listener.tap_io(crate::disable_nagle);
                let router = self.router.clone();
                let owner = self.owner;
                let addr = self.addr;
                let listening = self.listening.clone();
                let state = self.state.clone();
                let stop = self.stop.clone();
                self.listening.store(true, Ordering::SeqCst);
                tokio::spawn(async move {
                    let served = axum::serve(listener, router)
                        .with_graceful_shutdown(async move { stop.notified().await })
                        .await;
                    // The port is no longer held: render nothing (bound workloads wait, the
                    // alert is raised) until a later call claims it again.
                    let why = match served {
                        Ok(()) => format!("the {owner} listener on {addr} stopped"),
                        Err(err) => format!("the {owner} listener on {addr} exited: {err}"),
                    };
                    tracing::error!(%why, "compute {owner}: port no longer held");
                    listening.store(false, Ordering::SeqCst);
                    port_claims::set_unbound(owner, [addr.port()]);
                    *state.lock().await = (Some(Instant::now()), why);
                });
                tracing::info!(addr = %self.addr, "compute {} listening", self.owner);
                true
            }
            Err(why) => {
                if st.1 != why {
                    tracing::error!(%why, "compute {}: port not held; its bound workloads wait", self.owner);
                }
                st.1 = why;
                false
            }
        }
    }

    async fn why(&self) -> String {
        self.state.lock().await.1.clone()
    }
}

#[async_trait]
impl ComputeBindingResolver for Claimed {
    async fn resolve(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
    ) -> Vec<(String, String)> {
        if !self.held().await {
            return Vec::new();
        }
        self.inner
            .resolve(project, workload, replica, bindings)
            .await
    }

    async fn resolve_with_env(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
        workload_env: &BTreeMap<String, String>,
    ) -> Vec<(String, String)> {
        if !self.held().await {
            return Vec::new();
        }
        self.inner
            .resolve_with_env(project, workload, replica, bindings, workload_env)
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
        if !self.held().await {
            return SurfaceContribution::default();
        }
        self.inner
            .contribute(project, workload, replica, bindings, workload_env)
            .await
    }

    async fn shared_servers(&self, default_workloads: &BTreeSet<String>) -> BTreeSet<String> {
        self.inner.shared_servers(default_workloads).await
    }

    async fn unavailable(
        &self,
        project: &str,
        workload: &str,
        bindings: &[ComputeBinding],
    ) -> Option<String> {
        if !bindings.iter().any(|b| b.kind == self.kind) {
            return None;
        }
        if self.held().await {
            return self.inner.unavailable(project, workload, bindings).await;
        }
        Some(self.why().await)
    }

    async fn release(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
    ) {
        self.inner
            .release(project, workload, replica, bindings)
            .await;
    }

    // A running replica's token is re-registered in the shim's registry whether or not the port
    // is held right now: it authenticates once the shim serves again.
    async fn reregister(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
    ) -> Reregistration {
        self.inner
            .reregister(project, workload, replica, bindings)
            .await
    }

    fn token_key_fingerprint(&self) -> Option<String> {
        self.inner.token_key_fingerprint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A resolver that renders one variable per call.
    struct One;
    #[async_trait]
    impl ComputeBindingResolver for One {
        async fn resolve(
            &self,
            _: &str,
            _: &str,
            _: u32,
            _: &[ComputeBinding],
        ) -> Vec<(String, String)> {
            vec![("X_URL".into(), "http://shim".into())]
        }
        async fn release(&self, _: &str, _: &str, _: u32, _: &[ComputeBinding]) {}
        async fn reregister(
            &self,
            _: &str,
            _: &str,
            _: u32,
            _: &[ComputeBinding],
        ) -> Reregistration {
            Reregistration::Restored
        }
        fn token_key_fingerprint(&self) -> Option<String> {
            Some("fp".into())
        }
    }

    /// The wrapper hands a running replica's re-registration and the token-key fingerprint to the
    /// shim's own resolver (a no-op default would lose every replica's tokens at a node restart).
    #[tokio::test]
    async fn reregistration_reaches_the_shim_through_the_port_wrapper() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let claimed = Claimed::serve(
            "test-shim-rereg",
            BindingKind::Kv,
            addr,
            axum::Router::new(),
            Arc::new(One),
        )
        .await;
        let bindings = vec![ComputeBinding::new(BindingKind::Kv)];
        assert_eq!(
            claimed.reregister("p", "w", 0, &bindings).await,
            Reregistration::Restored
        );
        assert_eq!(claimed.token_key_fingerprint().as_deref(), Some("fp"));
    }

    /// A shim whose listener exits no longer counts as holding its port: it renders nothing, its
    /// bindings wait and the alert is raised, until it claims the port again.
    #[tokio::test]
    async fn a_listener_that_exits_stops_rendering_until_reclaimed() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let claimed = Claimed::claimed(
            "test-shim",
            BindingKind::Kv,
            addr,
            axum::Router::new(),
            Arc::new(One),
        )
        .await;
        let bindings = vec![ComputeBinding::new(BindingKind::Kv)];
        assert!(
            !claimed.resolve("p", "w", 0, &bindings).await.is_empty(),
            "serving"
        );
        claimed.stop.notify_one();
        let mut stopped = false;
        for _ in 0..50 {
            if !claimed.listening.load(Ordering::SeqCst) {
                stopped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(stopped, "the exit is noticed");
        // Another process takes the port in the meantime: nothing renders, the bindings wait.
        let squatter = tokio::net::TcpListener::bind(addr).await.unwrap();
        assert!(claimed.resolve("p", "w", 0, &bindings).await.is_empty());
        assert!(claimed.unavailable("p", "w", &bindings).await.is_some());
        assert!(port_claims::unbound("test-shim").contains(&addr.port()));
        drop(squatter);
    }
}
