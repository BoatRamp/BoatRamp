//! Generate the greeter's Connect service (trait + `serve_*!` macro + messages) from its `.proto`.
fn main() -> Result<(), boatramp_sdk_build::Error> {
    boatramp_sdk_build::Builder::new()
        .include("../../../proto")
        .proto("../../../proto/connect/greeter/v1/greeter.proto")
        // The packages are included under `crate::proto` (see src/lib.rs).
        .module_prefix("proto")
        .compile()?;
    Ok(())
}
