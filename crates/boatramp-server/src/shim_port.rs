//! Claiming a binding shim's port, and failing closed when it cannot be claimed (the same
//! mechanism as the database relay's ports: `boatramp_core::compute::port_claims`).

use async_trait::async_trait;
use boatramp_core::compute::{BindingKind, ComputeBinding, ComputeBindingResolver, port_claims};

/// Bind the shim `owner`'s listener on `addr`, recording the port held — or not held, with the
/// reason (raising the `port_unavailable` alert).
pub(crate) async fn claim(
    owner: &str,
    addr: std::net::SocketAddr,
) -> Result<tokio::net::TcpListener, String> {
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

/// The resolver of a shim whose port is not held: it renders nothing, and reports every binding
/// of its kind unavailable, so such a workload waits instead of launching.
pub(crate) struct Unavailable {
    kind: BindingKind,
    why: String,
}

impl Unavailable {
    pub(crate) fn new(kind: BindingKind, why: String) -> Self {
        Self { kind, why }
    }
}

#[async_trait]
impl ComputeBindingResolver for Unavailable {
    async fn resolve(
        &self,
        _project: &str,
        _workload: &str,
        _replica: u32,
        _bindings: &[ComputeBinding],
    ) -> Vec<(String, String)> {
        Vec::new()
    }

    async fn unavailable(
        &self,
        _project: &str,
        _workload: &str,
        bindings: &[ComputeBinding],
    ) -> Option<String> {
        bindings
            .iter()
            .any(|b| b.kind == self.kind)
            .then(|| self.why.clone())
    }

    async fn release(
        &self,
        _project: &str,
        _workload: &str,
        _replica: u32,
        _bindings: &[ComputeBinding],
    ) {
    }
}
