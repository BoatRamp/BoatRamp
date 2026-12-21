//! `secrets` — per-tenant sealed secrets (`boatramp:handlers/tenant-secrets`).
//!
//! Every call acts on secrets sealed to THIS invocation's host-resolved tenant: the host keys each
//! one `(project, resolved tenant, name)`, and there is no tenant parameter to pass — a handler can
//! neither name nor reach another tenant's secret. A handler with no single resolved tenant (an
//! `all`-scoped or anonymous route) gets [`SecretError::NoResolvedTenant`] from every call, never a
//! "first" tenant. Read and admin rights (`tenant-secrets:read`, `tenant-secrets:admin`) are granted
//! separately, and a per-component `tenant_secret_names` allowlist limits the names.
//!
//! Values come back as [`SecretBytes`] (never printed, zeroed on drop). This store is per TENANT;
//! the per-PROJECT secrets the operator binds into a handler's environment are read with
//! [`env`](crate::env).
//!
//! ```ignore
//! use boatramp_sdk::secrets;
//!
//! if let Some(key) = secrets::get("oauth_client_secret")? {
//!     exchange(key.expose_str()?)?;
//! }
//! secrets::set("oauth_client_secret", new_value)?;
//! ```

use crate::error::Error;
use crate::secret::SecretBytes;

/// Why a tenant-secret operation was refused (the host's `secret-error`, every case kept). There
/// is no "not found": an unset name is `get` ⇒ `Ok(None)`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretError {
    /// The read/admin right is not granted, or the name is outside the allowlist.
    AccessDenied,
    /// This invocation has no single resolved tenant: put the handler behind a per-tenant route.
    NoResolvedTenant,
    /// The node has no `[secrets]` envelope: the store does not exist.
    NotConfigured,
    /// The name is not a valid key segment (client-safe message).
    InvalidName(String),
    /// The value exceeds the per-secret cap (client-safe message).
    ValueTooLarge(String),
    /// Any other host failure (generic).
    Other(String),
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "tenant-secrets access denied"),
            Self::NoResolvedTenant => write!(f, "no resolved tenant for this invocation"),
            Self::NotConfigured => write!(f, "no sealed secret store on this node"),
            Self::InvalidName(m) => write!(f, "invalid secret name: {m}"),
            Self::ValueTooLarge(m) => write!(f, "secret too large: {m}"),
            Self::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SecretError {}

impl From<SecretError> for Error {
    fn from(e: SecretError) -> Self {
        Self::Secret(e)
    }
}

/// Value-free metadata for one secret.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecretMeta {
    /// The name.
    pub name: String,
    /// First set (unix seconds; kept across rotations).
    pub created_at: u64,
    /// Last set (unix seconds).
    pub updated_at: u64,
    /// Write counter (a rotation is observable without reading the value).
    pub revision: u32,
}

/// The current tenant's secret `name` (`None` when unset).
pub fn get(name: &str) -> Result<Option<SecretBytes>, SecretError> {
    host::get(name)
}

/// Set the current tenant's secret `name` (needs `tenant-secrets:admin`).
pub fn set(name: &str, value: impl AsRef<[u8]>) -> Result<SecretMeta, SecretError> {
    host::set(name, value.as_ref())
}

/// Delete the current tenant's secret `name`; whether it existed.
pub fn delete(name: &str) -> Result<bool, SecretError> {
    host::delete(name)
}

/// The current tenant's secrets (metadata only — values never leave except through [`get`]).
pub fn list() -> Result<Vec<SecretMeta>, SecretError> {
    host::list()
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{SecretError, SecretMeta};
    use crate::raw::boatramp::handlers::tenant_secrets as s;
    use crate::raw::boatramp::handlers::tenant_secrets_types as t;
    use crate::secret::SecretBytes;

    fn err(e: t::SecretError) -> SecretError {
        match e {
            t::SecretError::AccessDenied => SecretError::AccessDenied,
            t::SecretError::NoResolvedTenant => SecretError::NoResolvedTenant,
            t::SecretError::NotConfigured => SecretError::NotConfigured,
            t::SecretError::InvalidName(m) => SecretError::InvalidName(m),
            t::SecretError::ValueTooLarge(m) => SecretError::ValueTooLarge(m),
            t::SecretError::Other(m) => SecretError::Other(m),
        }
    }
    fn meta(m: t::SecretMeta) -> SecretMeta {
        SecretMeta {
            name: m.name,
            created_at: m.created_at,
            updated_at: m.updated_at,
            revision: m.revision,
        }
    }
    pub(super) fn get(name: &str) -> Result<Option<SecretBytes>, SecretError> {
        s::get(name).map(|v| v.map(SecretBytes::new)).map_err(err)
    }
    pub(super) fn set(name: &str, value: &[u8]) -> Result<SecretMeta, SecretError> {
        s::set(name, value).map(meta).map_err(err)
    }
    pub(super) fn delete(name: &str) -> Result<bool, SecretError> {
        s::delete(name).map_err(err)
    }
    pub(super) fn list() -> Result<Vec<SecretMeta>, SecretError> {
        s::list()
            .map(|v| v.into_iter().map(meta).collect())
            .map_err(err)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{SecretError, SecretMeta};
    use crate::secret::SecretBytes;

    fn off<T>() -> Result<T, SecretError> {
        Err(SecretError::Other(
            "boatramp:handlers/tenant-secrets is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn get(_: &str) -> Result<Option<SecretBytes>, SecretError> {
        off()
    }
    pub(super) fn set(_: &str, _: &[u8]) -> Result<SecretMeta, SecretError> {
        off()
    }
    pub(super) fn delete(_: &str) -> Result<bool, SecretError> {
        off()
    }
    pub(super) fn list() -> Result<Vec<SecretMeta>, SecretError> {
        off()
    }
}
