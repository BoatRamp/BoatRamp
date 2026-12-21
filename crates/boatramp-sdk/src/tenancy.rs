//! `tenancy` — the host-verified tenant of an invocation (`boatramp:handlers/tenancy`), and the
//! [`Tenant`] type the SDK's tenant-taking calls accept.
//!
//! The host decides tenancy; a guest only reads facts the host verified. On the async lane
//! (consumers, durable work) [`current_principal`] is the principal the host verified from the
//! producer's seal. An emitter that verified a tenant credential itself hands the credential to the
//! host with [`present_token`]; the host RE-verifies it against the component's declared
//! `token_claims` and stamps the tenant onto what this invocation publishes — the guest never names
//! a tenant value.
//!
//! [`Tenant`] is built from a host-verified source ([`Principal::tenant`],
//! [`Caller::verified_tenant`](crate::Caller::verified_tenant)) or, when the app itself decided
//! which tenant to act for, explicitly with [`Tenant::chosen_by_app`] — so a call that targets a
//! tenant always says where the tenant came from. It records provenance for the reader of the code;
//! it is not an authorization (the host enforces tenancy on every call regardless).
//!
//! ```ignore
//! use boatramp_sdk::tenancy;
//!
//! if let Some(p) = tenancy::current_principal()? {
//!     let tenant = p.tenant();
//! }
//! ```

use crate::error::Error;

/// A tenant id, with where it came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tenant {
    id: String,
    verified: bool,
}

impl Tenant {
    pub(crate) fn verified(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            verified: true,
        }
    }

    /// A tenant the APPLICATION chose (e.g. an app-level tenant tag it authorized itself). Use a
    /// host-verified source instead whenever the tenant is "the caller's own".
    #[must_use]
    pub fn chosen_by_app(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            verified: false,
        }
    }

    /// The tenant id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether the host verified it (not [`chosen_by_app`](Self::chosen_by_app)).
    #[must_use]
    pub fn is_host_verified(&self) -> bool {
        self.verified
    }
}

/// Why presenting a token failed (the host's `tenancy-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TenancyError {
    /// Not granted, or the component declares no `token_claims` to verify against.
    AccessDenied,
    /// The token did not verify, or carried no tenant claim (client-safe reason).
    InvalidToken(String),
    /// The host failed to seal the producer context.
    Failed(String),
}

impl std::fmt::Display for TenancyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "tenancy capability not granted"),
            Self::InvalidToken(m) => write!(f, "invalid token: {m}"),
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for TenancyError {}

impl From<TenancyError> for Error {
    fn from(e: TenancyError) -> Self {
        Self::Tenancy(e)
    }
}

/// The host-verified principal of this invocation (async lane).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Principal {
    tenant: String,
    persona: Option<String>,
}

impl Principal {
    /// The producer's host-sealed own tenant, as a host-verified [`Tenant`].
    #[must_use]
    pub fn tenant(&self) -> Tenant {
        Tenant::verified(self.tenant.clone())
    }

    /// The tenant id.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant
    }

    /// The host-verified persona/role, when one was sealed.
    #[must_use]
    pub fn persona(&self) -> Option<&str> {
        self.persona.as_deref()
    }
}

/// Whether a sealed principal's roles come from exactly one issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Trust {
    /// One issuer: a role is unambiguous.
    Single,
    /// Several issuers could mint the role (no persona is sealed under this).
    Multi,
}

/// The verified issuer behind [`current_principal`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Issuer {
    /// The verified `iss`.
    pub issuer: String,
    /// The trust verdict.
    pub trust: Trust,
}

/// Hand a tenant credential (a bearer the guest received) to the host to RE-verify; on success the
/// host stamps the tenant onto every message this invocation publishes afterwards. The token is
/// held as a [`SecretString`](crate::secret::SecretString) (a `&str` or `String` converts).
pub fn present_token(token: impl Into<crate::secret::SecretString>) -> Result<(), TenancyError> {
    host::present_token(token.into().expose())
}

/// The host-verified principal of this invocation, on the async lane (`None` on the HTTP lane, or
/// when nothing verified was sealed). Requires the host's `tenancy-persona` feature.
pub fn current_principal() -> crate::Result<Option<Principal>> {
    host::current_principal()
}

/// The verified issuer of [`current_principal`] (`None` when unknown — then deny issuer-scoped
/// roles). Requires the host's `tenancy-persona-issuer` feature.
pub fn current_principal_issuer() -> crate::Result<Option<Issuer>> {
    host::current_principal_issuer()
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{Issuer, Principal, TenancyError, Trust};
    use crate::raw::boatramp::handlers::tenancy as t;

    pub(super) fn present_token(token: &str) -> Result<(), TenancyError> {
        t::present_token(token).map_err(|e| match e {
            t::TenancyError::AccessDenied => TenancyError::AccessDenied,
            t::TenancyError::InvalidToken(m) => TenancyError::InvalidToken(m),
            t::TenancyError::Failed(m) => TenancyError::Failed(m),
        })
    }
    pub(super) fn current_principal() -> crate::Result<Option<Principal>> {
        Ok(t::current_principal().map(|p| Principal {
            tenant: p.tenant,
            persona: p.persona,
        }))
    }
    pub(super) fn current_principal_issuer() -> crate::Result<Option<Issuer>> {
        Ok(t::current_principal_issuer().map(|i| Issuer {
            issuer: i.issuer,
            trust: match i.trust {
                t::IssuerTrust::Single => Trust::Single,
                t::IssuerTrust::Multi => Trust::Multi,
            },
        }))
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{Issuer, Principal, TenancyError};

    pub(super) fn present_token(_: &str) -> Result<(), TenancyError> {
        Err(TenancyError::Failed(
            "boatramp:handlers/tenancy is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn current_principal() -> crate::Result<Option<Principal>> {
        Err(crate::Error::OffHost {
            capability: "boatramp:handlers/tenancy",
        })
    }
    pub(super) fn current_principal_issuer() -> crate::Result<Option<Issuer>> {
        Err(crate::Error::OffHost {
            capability: "boatramp:handlers/tenancy",
        })
    }
}
