//! `sealed_state` — mint an AEAD-sealed OAuth/OIDC `state` token (`boatramp:handlers/sealed-state`).
//!
//! The host binds the seal to THIS invocation's resolved project, site and tenant — none is a
//! parameter — and carries the app's PKCE verifier and nonce opaquely. Send the returned token as
//! the IdP `state` and bind it to the browser with your own signed cookie; boatramp stores no
//! per-login state. A login start with no single resolved tenant or site fails closed.
//!
//! ```ignore
//! use boatramp_sdk::sealed_state::{self, StateRequest};
//!
//! let state = sealed_state::mint(StateRequest::new().pkce(verifier).nonce(nonce))?;
//! let url = format!("{authorize}?state={}", state.expose());
//! ```

use crate::error::Error;
use crate::secret::SecretString;

/// Why a mint failed (the host's `mint-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StateError {
    /// `sealed-state:mint` is not granted.
    AccessDenied,
    /// No single resolved tenant: run the login start under a per-tenant route.
    NoResolvedTenant,
    /// No single resolved site.
    NoResolvedSite,
    /// The node has no `[secrets]` envelope.
    NotConfigured,
    /// The seal failed (generic).
    Failed(String),
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "sealed-state:mint not granted"),
            Self::NoResolvedTenant => write!(f, "no resolved tenant for this invocation"),
            Self::NoResolvedSite => write!(f, "no resolved site for this invocation"),
            Self::NotConfigured => write!(f, "no sealing envelope on this node"),
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<StateError> for Error {
    fn from(e: StateError) -> Self {
        Self::SealedState(e)
    }
}

/// What to seal. The PKCE verifier and nonce are carried opaquely (and never printed).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct StateRequest {
    /// The PKCE verifier (or its S256 hash).
    pub pkce: Option<SecretString>,
    /// The OIDC nonce.
    pub nonce: Option<SecretString>,
    /// Requested lifetime in seconds (`0`: the host default; clamped to the operator ceiling).
    pub ttl_seconds: u64,
}

impl StateRequest {
    /// An empty request (no PKCE, no nonce, the default lifetime).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Carry the PKCE verifier.
    #[must_use]
    pub fn pkce(mut self, verifier: impl Into<SecretString>) -> Self {
        self.pkce = Some(verifier.into());
        self
    }

    /// Carry the OIDC nonce.
    #[must_use]
    pub fn nonce(mut self, nonce: impl Into<SecretString>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// Request a lifetime.
    #[must_use]
    pub fn ttl_seconds(mut self, ttl: u64) -> Self {
        self.ttl_seconds = ttl;
        self
    }
}

/// Mint a sealed state token (redacted in `Debug`; read it with [`SecretString::expose`]).
pub fn mint(request: StateRequest) -> Result<SecretString, StateError> {
    host::mint(request)
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{StateError, StateRequest};
    use crate::raw::boatramp::handlers::sealed_state as s;
    use crate::raw::boatramp::handlers::sealed_state_types as t;
    use crate::secret::SecretString;

    pub(super) fn mint(r: StateRequest) -> Result<SecretString, StateError> {
        let req = t::MintRequest {
            pkce: r.pkce.as_ref().map(|p| p.expose().to_string()),
            nonce: r.nonce.as_ref().map(|n| n.expose().to_string()),
            ttl_seconds: r.ttl_seconds,
        };
        let out = s::mint(&req);
        drop(req.pkce.map(SecretString::new));
        drop(req.nonce.map(SecretString::new));
        out.map(SecretString::new).map_err(|e| match e {
            t::MintError::AccessDenied => StateError::AccessDenied,
            t::MintError::NoResolvedTenant => StateError::NoResolvedTenant,
            t::MintError::NoResolvedSite => StateError::NoResolvedSite,
            t::MintError::NotConfigured => StateError::NotConfigured,
            t::MintError::Failed(m) => StateError::Failed(m),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{StateError, StateRequest};
    use crate::secret::SecretString;

    pub(super) fn mint(_: StateRequest) -> Result<SecretString, StateError> {
        Err(StateError::Failed(
            "boatramp:handlers/sealed-state is only available inside a boatramp host".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pkce_and_nonce_never_print() {
        let r = super::StateRequest::new()
            .pkce("verifier-xyz")
            .nonce("nonce-abc");
        let d = format!("{r:?}");
        assert!(
            !d.contains("verifier-xyz") && !d.contains("nonce-abc"),
            "{d}"
        );
    }
}
