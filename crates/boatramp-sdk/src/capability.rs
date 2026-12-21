//! `capability` — mint a fleet-signed TARGET capability (`boatramp:handlers/capability-minter`).
//!
//! A project hands a bounded slice of its own authority to a third party (an embed, a share link):
//! the token's audience is host-forced to THIS project (never redeemable elsewhere), its lifetime is
//! clamped to the operator ceiling, and what it can reach is decided at redeem time by the project's
//! own target-eligible routes. The token grants access to ONE tenant's data, which you name with a
//! [`Tenant`] — typically the caller's own, host-verified tenant — so the code says where the tenant
//! came from. The guest never sees the signing key.
//!
//! ```ignore
//! use boatramp_sdk::capability::{self, Grant};
//!
//! let tenant = ctx.require_caller()?.verified_tenant().ok_or_else(Error::not_found)?;
//! let token = capability::mint(Grant::new(&tenant, "orders-readonly").context("sub", "client-7"))?;
//! ```

use crate::error::Error;
use crate::secret::SecretString;
use crate::tenancy::Tenant;

/// Why a mint failed (the host's `mint-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CapabilityError {
    /// Not granted, or the `allow_guest_mint_capability` posture is off.
    AccessDenied,
    /// Malformed (empty tenant/subset, zero TTL, over-bounded context; client-safe reason).
    InvalidRequest(String),
    /// The host failed to sign.
    Failed(String),
}

impl std::fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "capability minting not granted"),
            Self::InvalidRequest(m) => write!(f, "invalid request: {m}"),
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CapabilityError {}

impl From<CapabilityError> for Error {
    fn from(e: CapabilityError) -> Self {
        Self::Capability(e)
    }
}

/// What a minted capability grants.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Grant {
    /// The tenant whose data the capability reaches (within this project only).
    pub tenant: Tenant,
    /// The public-subset name a redeeming route must declare.
    pub public_subset: String,
    /// Opaque app context handed back to the resolver ([`target_context`](crate::target_context)).
    pub context: Vec<(String, String)>,
    /// Requested lifetime in seconds (clamped by the host).
    pub ttl_seconds: u64,
}

impl Grant {
    /// A grant on `tenant`'s data for routes declaring `public_subset`, for one hour.
    #[must_use]
    pub fn new(tenant: &Tenant, public_subset: impl Into<String>) -> Self {
        Self {
            tenant: tenant.clone(),
            public_subset: public_subset.into(),
            context: Vec::new(),
            ttl_seconds: 3600,
        }
    }

    /// Attach an app-context entry.
    #[must_use]
    pub fn context(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.context.push((key.into(), value.into()));
        self
    }

    /// Request a lifetime.
    #[must_use]
    pub fn ttl_seconds(mut self, ttl: u64) -> Self {
        self.ttl_seconds = ttl;
        self
    }
}

/// Mint the capability; the token (a bearer: redacted in `Debug`) to hand to the client.
pub fn mint(grant: Grant) -> Result<SecretString, CapabilityError> {
    host::mint(grant)
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{CapabilityError, Grant};
    use crate::raw::boatramp::handlers::capability_minter as m;
    use crate::raw::boatramp::handlers::capability_types as t;
    use crate::secret::SecretString;

    pub(super) fn mint(g: Grant) -> Result<SecretString, CapabilityError> {
        m::mint(&t::MintRequest {
            target_tenant: g.tenant.id().to_string(),
            public_subset: g.public_subset,
            app_context: g.context,
            ttl_seconds: g.ttl_seconds,
        })
        .map(SecretString::new)
        .map_err(|e| match e {
            t::MintError::AccessDenied => CapabilityError::AccessDenied,
            t::MintError::InvalidRequest(m) => CapabilityError::InvalidRequest(m),
            t::MintError::Failed(m) => CapabilityError::Failed(m),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{CapabilityError, Grant};
    use crate::secret::SecretString;

    pub(super) fn mint(_: Grant) -> Result<SecretString, CapabilityError> {
        Err(CapabilityError::Failed(
            "boatramp:handlers/capability-minter is only available inside a boatramp host".into(),
        ))
    }
}
