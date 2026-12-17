# boatramp-sdk

The boatramp handler-authoring SDK for Rust: ergonomic bindings for every native
`boatramp:handlers` capability, for components built for `wasm32-wasip2`.

**Status: early (P0 scaffolding).** This release provides the typed
`boatramp:function-manifest` format, the `requires` derivation table, the `manifest!` macro,
and the raw generated bindings (`boatramp_sdk::raw`) for the whole host surface. The ergonomic
handler API and capability modules follow in later releases.

The crate carries the exact host WIT of its boatramp release under `wit/`, plus its own worlds
under `sdk-wit/`.

Licensed under either of Apache License 2.0 or MIT, at your option.
