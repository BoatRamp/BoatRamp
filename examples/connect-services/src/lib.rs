//! Generated Connect / gRPC-web **services** for the boatramp handler SDK — the vendored output of
//! `just codegen`. Each proto package is included at the module path of its package (prost's
//! convention, which the generated `serve_*!` macros rely on): the messages, their proto3-JSON
//! serde impls, a `boatramp_sdk::connect::Message` impl per message, and per service a trait plus a
//! `serve_<service>!(impl)` macro declaring one SDK handler per RPC.
//!
//! Do not hand-edit `src/generated/`: change the `.proto` under `proto/` and rerun `just codegen`.

//! `authorize` is required — a service is never public by omission:
//!
//! ```
//! use boatramp_connect_services::connect::greeter::v1::{Greeter, SayHelloRequest, SayHelloResponse};
//! struct S;
//! impl Greeter for S {
//!     fn say_hello(&self, _: &boatramp_sdk::Ctx, _: SayHelloRequest)
//!         -> Result<SayHelloResponse, boatramp_sdk::connect::Status> { Ok(SayHelloResponse::default()) }
//! }
//! boatramp_connect_services::serve_connect_greeter_v1_greeter!(S, authorize = "public");
//! ```
//!
//! ```compile_fail
//! use boatramp_connect_services::connect::greeter::v1::{Greeter, SayHelloRequest, SayHelloResponse};
//! struct S;
//! impl Greeter for S {
//!     fn say_hello(&self, _: &boatramp_sdk::Ctx, _: SayHelloRequest)
//!         -> Result<SayHelloResponse, boatramp_sdk::connect::Status> { Ok(SayHelloResponse::default()) }
//! }
//! boatramp_connect_services::serve_connect_greeter_v1_greeter!(S); // error: `authorize` is required
//! ```

#![allow(clippy::all)]

/// `connect.*` packages.
pub mod connect {
    /// `connect.greeter.*`.
    pub mod greeter {
        /// `connect.greeter.v1` — the unary greeter (`Greeter/SayHello`).
        pub mod v1 {
            include!("generated/connect.greeter.v1.rs");
            include!("generated/connect.greeter.v1.serde.rs");
        }
    }
    /// `connect.ticker.*`.
    pub mod ticker {
        /// `connect.ticker.v1` — the server-streaming ticker (`Ticker/Subscribe`).
        pub mod v1 {
            include!("generated/connect.ticker.v1.rs");
            include!("generated/connect.ticker.v1.serde.rs");
        }
    }
}
