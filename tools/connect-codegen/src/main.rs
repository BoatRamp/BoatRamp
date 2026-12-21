//! The repo's Connect / gRPC-web codegen (PLAN-connect-grpc §9 / IU-5), run via `just codegen`.
//!
//! A thin driver over the published `boatramp-sdk-build` crate — the ONE implementation of the
//! boatramp Connect codegen (what a component's own `build.rs` uses too). It compiles the `.proto`
//! files under `proto/` into the VENDORED/committed Rust:
//!
//! - `examples/connect-clients/src/generated/`: the `prost` message structs plus a typed
//!   `boatramp-connect-client` CLIENT per service (`Builder::clients`, no services);
//! - `examples/connect-services/src/generated/`: the SERVING side for the boatramp handler SDK —
//!   messages with proto3-JSON serde impls + `boatramp_sdk::connect::Message`, a service trait and
//!   a `serve_<package>_<service>!` macro per service — formatted with the devshell's rustfmt.
//!
//! The output is committed, so the normal build never runs this.

use std::path::PathBuf;

fn main() {
    // `CARGO_MANIFEST_DIR` is `tools/connect-codegen`; the repo root is two levels up.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("resolve repo root");
    let proto_dir = root.join("proto");
    let protos = [
        "connect/greeter/v1/greeter.proto",
        "connect/ticker/v1/ticker.proto",
    ];
    let protos: Vec<PathBuf> = protos.iter().map(|p| proto_dir.join(p)).collect();

    let clients = root.join("examples/connect-clients/src/generated");
    let written = boatramp_sdk_build::Builder::new()
        .include(&proto_dir)
        .protos(&protos)
        .out_dir(&clients)
        .services(false)
        .clients(true)
        .compile()
        .unwrap_or_else(|e| panic!("client codegen failed: {e}"));
    eprintln!(
        "connect-codegen: clients done ({} file(s) -> {})",
        written.len(),
        clients.display()
    );

    let services = root.join("examples/connect-services/src/generated");
    let written = boatramp_sdk_build::Builder::new()
        .include(&proto_dir)
        .protos(&protos)
        .out_dir(&services)
        .rustfmt(true)
        .compile()
        .unwrap_or_else(|e| panic!("SDK service codegen failed: {e}"));
    eprintln!(
        "connect-codegen: SDK services done ({} file(s) -> {})",
        written.len(),
        services.display()
    );
}
