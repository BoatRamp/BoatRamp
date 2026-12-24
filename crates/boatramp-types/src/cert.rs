//! Certificate **wire structs** shared across boatramp.
//!
//! Only the key-free [`CertStatus`] view (for the `cert status` endpoint) is a
//! pure serde wire type and lives here so the server, CLI, and web console
//! share one definition (wasm-clean). The cluster cert *store* — `StoredCert`,
//! `CertStore`/`KvCertStore`, and `ensure_cert` — depends on the KV backend and
//! stays in `boatramp-core::cert`.

use serde::{Deserialize, Serialize};

/// A safe, key-free view of a stored cert (for the `cert status` endpoint):
/// which domain and when it expires, never the chain or private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertStatus {
    /// The domain the cert covers.
    pub domain: String,
    /// `notAfter` as a Unix timestamp (seconds).
    pub not_after_unix: u64,
}

/// How many names the on-demand TLS engine has issued certificates for under one DNS-verified zone,
/// against the node's per-zone cap (`GET /api/sites/{site}/domain-ondemand`, shown by
/// `boatramp domain ls`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct OnDemandZoneUsage {
    /// The DNS-verified zone.
    pub zone: String,
    /// Distinct names under it the engine issued a certificate for.
    pub issued: u64,
    /// The per-zone cap (`[serve.on_demand_tls] max_names_per_zone`); `None` when on-demand TLS
    /// is not configured on the node, `Some(0)` when the cap is off.
    pub cap: Option<u64>,
}

impl OnDemandZoneUsage {
    /// One zone's usage.
    #[must_use]
    pub fn new(zone: impl Into<String>, issued: u64, cap: Option<u64>) -> Self {
        Self {
            zone: zone.into(),
            issued,
            cap,
        }
    }

    /// Whether the zone has reached its cap (new names under it are refused).
    #[must_use]
    pub fn at_cap(&self) -> bool {
        matches!(self.cap, Some(cap) if cap > 0 && self.issued >= cap)
    }
}
