//! What the relay reports to the node: per-tenant counters and audit records (portable data; the
//! relay itself runs on Unix).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Counters for one `(project, server)` pair.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantStats {
    /// The project (`?` for an unidentified source).
    pub project: String,
    /// The server (`?` for a port with no server).
    pub server: String,
    /// Sessions admitted.
    pub accepted: u64,
    /// Refusals by reason.
    pub refused: BTreeMap<String, u64>,
    /// Sessions reset because the tenancy went away.
    pub revoked: u64,
    /// Bytes client → server.
    pub bytes_up: u64,
    /// Bytes server → client.
    pub bytes_down: u64,
    /// Sessions open now.
    pub active: u64,
    /// MySQL sessions whose login the relay could not read (the client switched to TLS).
    pub uninspected: u64,
}

/// One audit record (an admission, a refusal, a revocation).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Seconds since the Unix epoch.
    pub at: u64,
    /// `accept`, `refuse` or `revoke`.
    pub event: String,
    /// The refusal reason, when refused.
    pub reason: Option<String>,
    /// The client's address.
    pub source: String,
    /// The identified project, when identified.
    pub project: Option<String>,
    /// The identified workload, when identified.
    pub workload: Option<String>,
    /// The server, when the port names one.
    pub server: Option<String>,
}
