//! # boatramp-sdk
//!
//! The boatramp handler-authoring SDK: one ergonomic Rust layer over every native
//! `boatramp:handlers` capability, for `wasm32-wasip2` component guests.
//!
//! **Status: P0 (scaffolding).** This release carries the foundations the ergonomic modules are
//! built on:
//!
//! - [`manifest`] — the `boatramp:function-manifest` custom section as a typed, documented format;
//! - [`requires`] — the table that derives a component's `requires` from what it actually uses;
//! - [`manifest!`] — embed a manifest line in the guest (compile-time validated);
//! - [`raw`] (wasm32 only) — the generated bindings for the whole host surface, an escape hatch.
//!
//! The handler macros (`#[handler]`, `export_handlers!`), `Request`/`Response`, `Ctx`, and the
//! capability modules (`orm`, `sql`, `env`, ...) arrive from P1 on.
//!
//! The wasm-only half is gated on `cfg(target_arch = "wasm32")`; on a native target the crate
//! builds (for unit tests and tooling) and off-host calls return [`Error::OffHost`].

pub mod manifest;
pub mod requires;

pub use boatramp_sdk_macros::manifest;

/// The `boatramp:handlers` surface revision (`HOST_HANDLERS_VERSION`, `boatramp capabilities`)
/// this SDK release was reviewed against. A host bump without a matching bump here fails the
/// workspace sentinel test, forcing the "does the SDK need a wrapper?" question in the same change.
pub const ACKNOWLEDGED_HOST_HANDLERS_VERSION: (u64, u64, u64) = (0, 16, 0);

/// An SDK error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A host capability was called outside a boatramp host (a native build or test).
    OffHost {
        /// The capability interface that was called.
        capability: &'static str,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OffHost { capability } => {
                write!(f, "`{capability}` is only available inside a boatramp host")
            }
        }
    }
}

impl std::error::Error for Error {}

/// `Result<T, boatramp_sdk::Error>`.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// The generated bindings for the SDK's maximal `handler` world: every `boatramp:handlers`
/// import plus the standard WASI capability interfaces, and the `wasi:http` incoming-handler
/// export. An escape hatch below the ergonomic modules; only interfaces a component actually
/// calls end up imported by it (`SPIKES.md`, spike a).
#[cfg(target_arch = "wasm32")]
#[allow(missing_docs, clippy::all, clippy::pedantic)]
pub mod raw {
    wit_bindgen::generate!({
        world: "boatramp:sdk/handler",
        path: ["wit", "sdk-wit"],
        generate_all,
        pub_export_macro: true,
        default_bindings_module: "boatramp_sdk::raw",
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_macro_and_type_agree_on_the_section_name() {
        // `boatramp-sdk-macros` cannot depend on this crate (it is a dependency of it), so it
        // carries its own copy of the name; this keeps the two in lockstep.
        let src = include_str!("../../boatramp-sdk-macros/src/lib.rs");
        assert!(src.contains(&format!(
            "const SECTION: &str = \"{}\";",
            crate::manifest::SECTION
        )));
    }
}
