//! # boatramp-sdk
//!
//! The boatramp handler-authoring SDK: one ergonomic Rust layer over the native
//! `boatramp:handlers` capabilities, for `wasm32-wasip2` component guests.
//!
//! ```ignore
//! use boatramp_sdk::{handler, orm, Ctx, Request, Response, Result};
//!
//! #[handler(route = "GET /orders/:id", authorize = "public")]
//! fn get_order(ctx: Ctx, req: Request) -> Result<Response> {
//!     let db = orm::open_default()?;
//!     let id: i64 = req.param("id").unwrap_or("").parse().map_err(|_| boatramp_sdk::Error::not_found())?;
//!     let rows = orm::select("orders").filter(orm::col("id").eq(id)).rows(&db)?;
//!     Ok(Response::json(&rows))
//! }
//!
//! #[handler(route = "POST /orders", caller = required, authorize = "role(staff)")]
//! fn create_order(ctx: Ctx, req: Request) -> Result<Response> { /* … */ }
//! ```
//!
//! Handlers **register themselves** (no list to maintain); `boatramp function build` checks that
//! every `#[handler]` in the source made it into the component's route table, and
//! `boatramp function routes` prints that table.
//!
//! Modules: [`orm`] (typed query builder), [`sql`] (raw SQL), [`migrate`] (in-app migration
//! steps), [`kv`], [`blob`], [`messaging`] (publish, [`macro@consumer`], stats), [`http`] (outbound,
//! plus [`http::dynamic`]), [`email`], [`invoke`], [`graphql`], [`run`] (durable event streams),
//! [`session`] ([`macro@session`]), [`tcp`] ([`macro@tcp_connection`], dialing, [`io`] streams),
//! [`dns`] (resolve + [`dns::publish`]), [`secrets`] (per-tenant), [`sealed_state`], [`capability`],
//! [`blob_upload`], [`admin`], [`egress`], [`tenancy`], [`target_context`], [`env`], [`id`],
//! [`log`], [`secret`] (redacted, zeroed values), the caller/policy layer ([`caller`]), and the
//! foundations: [`manifest`] (the
//! `boatramp:function-manifest` format) and [`requires`] (deriving a component's `requires` from
//! what it actually uses). [`raw`] (wasm32 only) is the generated bindings for the whole host
//! surface — the escape hatch.
//!
//! **Entry points follow use too.** A component exposes `wasi:http/incoming-handler` only when it
//! declares a `#[handler]`/`#[http]`, `boatramp:handlers/messaging-handler` only for a
//! `#[consumer]`, `boatramp:handlers/session-handler` only for a `#[session]`, and
//! `boatramp:handlers/tcp-connection-handler` only for a `#[tcp_connection]` — never an entry point
//! its code does not implement.
//!
//! The wasm-only half is gated on `cfg(target_arch = "wasm32")`; on a native target the crate
//! builds (for unit tests and tooling) and host calls return [`Error::OffHost`].

pub mod admin;
pub mod blob;
pub mod blob_upload;
pub mod caller;
pub mod capability;
pub mod connect;
mod ctx;
pub mod dns;
pub mod egress;
pub mod email;
pub mod env;
mod error;
pub mod graphql;
pub mod http;
pub mod id;
pub mod invoke;
pub mod io;
pub mod kv;
pub mod log;
pub mod manifest;
pub mod messaging;
pub mod migrate;
pub mod orm;
mod redact;
pub mod requires;
mod router;
pub mod row;
pub mod run;
pub mod sealed_state;
pub mod secret;
pub mod secrets;
pub mod session;
pub mod sql;
pub mod subgraph;
pub mod target_context;
pub mod tcp;
pub mod tenancy;
#[cfg(not(target_arch = "wasm32"))]
pub mod testing;
pub mod value;
mod web;

#[cfg(target_arch = "wasm32")]
mod export;
#[cfg(target_arch = "wasm32")]
mod hostconv;

pub use boatramp_sdk_macros::{
    FromRow, Table, consumer, handler, http, manifest, session, tcp_connection,
};
pub use caller::{Authenticator, Caller, Criterion, Decision, DefaultPolicy, IssuerTrust, Policy};
pub use ctx::Ctx;
pub use error::{Error, Result, SqlError};
pub use router::{
    CallerRule, HandlerDef, MAX_PATH_BYTES, Pattern, method_matches, path_is_canonical, registered,
};
pub use row::{FromRow, Row, Rows};
pub use value::{FromValue, ToValue, Value};
pub use web::{IntoResponse, Request, Response, ResponseStream};

/// The `boatramp:handlers` surface revision (`HOST_HANDLERS_VERSION`, `boatramp capabilities`)
/// this SDK release was reviewed against. A host bump without a matching bump here fails the
/// workspace sentinel test, forcing the "does the SDK need a wrapper?" question in the same change.
pub const ACKNOWLEDGED_HOST_HANDLERS_VERSION: (u64, u64, u64) = (0, 17, 0);

/// The generated bindings for the SDK's maximal `all` world: every `boatramp:handlers` import plus
/// the standard WASI capability interfaces, and every entry-point export. An escape hatch below the
/// ergonomic modules; only interfaces a component actually calls end up imported by it
/// (`SPIKES.md`, spike a), and only the entry points it declares are exposed (spike h: the world
/// section embedded here has its exports removed — `pub_export_macro` — and each `#[handler]` /
/// `#[consumer]` embeds its own entry-point world). The SDK implements the exports itself (it
/// dispatches to the registered handlers).
#[cfg(target_arch = "wasm32")]
#[allow(missing_docs, clippy::all, clippy::pedantic)]
pub mod raw {
    wit_bindgen::generate!({
        world: "boatramp:sdk/all",
        path: ["wit", "sdk-wit"],
        generate_all,
        pub_export_macro: true,
        default_bindings_module: "boatramp_sdk::raw",
    });
}

/// Items the macros expand to. Not a stable API.
#[doc(hidden)]
pub mod __private {
    pub use crate::router::{Entry, respond};

    /// The one constructor of a [`HandlerDef`](crate::HandlerDef) — for `#[handler]` / `#[http]`
    /// only, which also emit the route's manifest line and registration marker.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn handler_def(
        route: &'static str,
        methods: &'static [&'static str],
        name: &'static str,
        caller: crate::CallerRule,
        authorize: &'static str,
        entry: Entry,
        catch_all: bool,
        file: &'static str,
        line: u32,
    ) -> crate::HandlerDef {
        crate::HandlerDef::new(
            route, methods, name, caller, authorize, entry, catch_all, file, line,
        )
    }
    pub use inventory;

    /// The one constructor of a [`ConsumerDef`](crate::messaging::ConsumerDef) — for
    /// `#[consumer]` only.
    #[must_use]
    pub const fn consumer_def(
        topic: Option<&'static str>,
        name: &'static str,
        entry: crate::messaging::ConsumerFn,
        file: &'static str,
        line: u32,
    ) -> crate::messaging::ConsumerDef {
        crate::messaging::ConsumerDef::new(topic, name, entry, file, line)
    }

    /// Copy a `&str` into a fixed-size byte array (for a `#[link_section]` manifest static whose
    /// text is built with `concat!`).
    #[must_use]
    pub const fn bytes<const N: usize>(s: &str) -> [u8; N] {
        let b = s.as_bytes();
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            out[i] = b[i];
            i += 1;
        }
        out
    }

    /// Reference a handler's registration marker (see `requires::HANDLER_MARKER_PREFIX`).
    #[inline]
    pub fn mark_handler(marker: &'static str) {
        std::hint::black_box(marker.as_ptr());
    }

    /// The encoded `boatramp:sdk/http-entry` world (`component-type` metadata): `#[handler]` /
    /// `#[http]` embed it in the guest crate so the component exposes `wasi:http/incoming-handler`.
    pub const ENTRY_HTTP: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/entry-http.bin"));

    /// The encoded `boatramp:sdk/session-entry` world: `#[session]` embeds it so the component
    /// exposes `boatramp:handlers/session-handler`.
    pub const ENTRY_SESSION: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/entry-session.bin"));

    /// The encoded `boatramp:sdk/tcp-listener-entry` world: `#[tcp_connection]` embeds it so the
    /// component exposes `boatramp:handlers/tcp-connection-handler`.
    pub const ENTRY_TCP: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/entry-tcp.bin"));

    /// The one constructor of a [`SessionDef`](crate::session::SessionDef) — for `#[session]` only.
    #[must_use]
    pub const fn session_def(
        name: &'static str,
        entry: crate::session::SessionFn,
    ) -> crate::session::SessionDef {
        crate::session::SessionDef::new(name, entry)
    }

    /// The one constructor of a [`TcpConnectionDef`](crate::tcp::TcpConnectionDef) — for
    /// `#[tcp_connection]` only.
    #[must_use]
    pub const fn tcp_def(
        name: &'static str,
        entry: crate::tcp::TcpConnectionFn,
    ) -> crate::tcp::TcpConnectionDef {
        crate::tcp::TcpConnectionDef::new(name, entry)
    }

    /// The encoded `boatramp:sdk/consumer-entry` world: `#[consumer]` embeds it so the component
    /// exposes `boatramp:handlers/messaging-handler`.
    pub const ENTRY_CONSUMER: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/entry-consumer.bin"));

    /// Copy a byte slice into a fixed-size array (for an entry-world `#[link_section]` static).
    #[must_use]
    pub const fn array<const N: usize>(b: &[u8]) -> [u8; N] {
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            out[i] = b[i];
            i += 1;
        }
        out
    }

    /// Reference the streaming usage marker.
    #[inline]
    pub fn mark_streaming() {
        crate::requires::mark(&crate::requires::STREAMING);
    }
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

    #[test]
    fn the_macro_and_requires_agree_on_the_handler_marker() {
        let src = include_str!("../../boatramp-sdk-macros/src/lib.rs");
        let escaped = crate::requires::HANDLER_MARKER_PREFIX.replace('\0', "\\0");
        assert!(
            src.contains(&format!("const HANDLER_MARKER: &str = \"{escaped}\";")),
            "boatramp-sdk-macros must emit `{escaped}`"
        );
    }
}
