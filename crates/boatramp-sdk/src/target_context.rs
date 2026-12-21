//! `target_context` — the app context a verified capability TARGET carried
//! (`boatramp:handlers/target-context`).
//!
//! When a request was authorized by a capability minted with [`capability::mint`](crate::capability::mint),
//! the resolver can read back the opaque app context the minter attached (e.g. a per-client `sub`)
//! and apply its OWN within-tenant filter. The host-forced target tenant itself is never exposed.
//!
//! ```ignore
//! let client = boatramp_sdk::target_context::get()?.get("sub").cloned();
//! ```

use std::collections::BTreeMap;

/// The app context of the current request's capability target (empty when the request was not
/// resolved through a capability).
pub fn get() -> crate::Result<BTreeMap<String, String>> {
    Ok(crate::caller::target_context()?.into_iter().collect())
}
