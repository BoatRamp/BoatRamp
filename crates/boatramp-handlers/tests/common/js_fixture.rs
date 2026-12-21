//! Shared by the JS-SDK twins of the engine / server / node gates (PLAN-first-party-ergonomic-sdk
//! P2 JS acceptance): load a component built from `examples/handlers/<name>` by the REAL
//! `boatramp function build` (the `@boatramp/sdk` pipeline — derived world, `-d stdio`, `requires`
//! stamp), so each existing gate runs unchanged against the JavaScript build of its guest.
//!
//! The components are ~12 MB StarlingMonkey builds and are not committed: CI's
//! `live gate (js-sdk-data-plane)` builds them into `$BOATRAMP_JS_SDK_FIXTURES` first; locally:
//!
//! ```sh
//! for n in kv-counter-js event-consumer-js migrate-fn-js; do
//!   (cd examples/handlers/$n && npm ci) && boatramp function build --dir "$PWD/examples/handlers/$n"
//!   cp examples/handlers/$n/$n.wasm "$BOATRAMP_JS_SDK_FIXTURES/"
//! done
//! ```
//!
//! The tests using it are `#[ignore]`d (they need the built components) and FAIL — never skip —
//! when the directory or a component is missing.

use std::path::PathBuf;

/// The environment variable naming the directory holding the built `<name>.wasm` components.
pub const JS_SDK_FIXTURES_ENV: &str = "BOATRAMP_JS_SDK_FIXTURES";

/// The bytes of the JS-SDK build of `examples/handlers/<name>` (e.g. `kv-counter-js`).
pub fn js_sdk_fixture(name: &str) -> Vec<u8> {
    let dir = std::env::var_os(JS_SDK_FIXTURES_ENV).unwrap_or_else(|| {
        panic!(
            "{JS_SDK_FIXTURES_ENV} is not set: build the JS SDK examples with `boatramp function \
             build` into a directory and point it there (see crates/boatramp-handlers/tests/common/js_fixture.rs)"
        )
    });
    let path = PathBuf::from(dir).join(format!("{name}.wasm"));
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("read the JS SDK component {}: {e}", path.display()));
    assert!(
        bytes.len() > 4 * 1024 * 1024,
        "{} is not a StarlingMonkey component ({} bytes)",
        path.display(),
        bytes.len()
    );
    bytes
}
