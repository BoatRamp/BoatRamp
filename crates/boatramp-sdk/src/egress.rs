//! `egress` — register the outbound destinations this workload may dial
//! (`boatramp:handlers/egress-register`).
//!
//! The guest REQUESTS and the host applies and gates: [`set`] replaces this workload's runtime
//! egress overlay with exactly `hosts` (`host:port`, `ip:port` or `CIDR:port`). The host scopes the
//! write to THIS invocation's own workload key — the guest names no workload — validates every entry
//! (grammar + the SSRF floor) before persisting any, and applies it from the next invocation on.
//! Off by default (node posture `allow_guest_egress_register`).
//!
//! ```ignore
//! boatramp_sdk::egress::set(&["api.partner.example:443"])?;
//! ```

use crate::error::Error;

/// Why a register was refused (the host's error, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegisterError {
    /// Not granted, or the posture is off.
    AccessDenied,
    /// An entry is malformed or fails the SSRF floor (it is named); nothing was written.
    InvalidEntry(String),
    /// The host could not persist the overlay (retryable; nothing partial was written).
    Backend(String),
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "egress-register not granted or posture off"),
            Self::InvalidEntry(e) => write!(f, "invalid egress entry: {e}"),
            Self::Backend(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for RegisterError {}

impl From<RegisterError> for Error {
    fn from(e: RegisterError) -> Self {
        Self::EgressRegister(e)
    }
}

/// Replace this workload's runtime egress overlay with exactly `hosts` (empty clears it).
pub fn set<S: AsRef<str>>(hosts: &[S]) -> Result<(), RegisterError> {
    let hosts: Vec<String> = hosts.iter().map(|h| h.as_ref().to_string()).collect();
    host::set(hosts)
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::RegisterError;
    use crate::raw::boatramp::handlers::egress_register as e;

    pub(super) fn set(hosts: Vec<String>) -> Result<(), RegisterError> {
        e::set_egress(&hosts).map_err(|x| match x {
            e::EgressRegisterError::AccessDenied => RegisterError::AccessDenied,
            e::EgressRegisterError::InvalidEntry(m) => RegisterError::InvalidEntry(m),
            e::EgressRegisterError::Backend(m) => RegisterError::Backend(m),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::RegisterError;

    pub(super) fn set(_: Vec<String>) -> Result<(), RegisterError> {
        Err(RegisterError::Backend(
            "boatramp:handlers/egress-register is only available inside a boatramp host".into(),
        ))
    }
}
