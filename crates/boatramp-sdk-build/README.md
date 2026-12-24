# boatramp-sdk-build

`build.rs` codegen for the [boatramp](https://boatramp.dev) handler SDK (`boatramp-sdk`): serve
your own `.proto` services over Connect / gRPC-web from a boatramp component.

From your `.proto` files it generates, per proto package:

- the `prost` messages with proto3-JSON serde impls (`pbjson`) and a
  `boatramp_sdk::connect::Message` impl each;
- per service, a **trait** (one method per RPC) and a `serve_<package>_<service>!` macro that
  declares one SDK handler per RPC — `authorize` is required, as on every SDK route;
- optionally (`Builder::clients(true)`), a typed `boatramp-connect-client` client per service.

Pure Rust: `.proto` files are parsed with `protox`, so there is no `protoc` to install.

```sh
cargo add boatramp-sdk prost@0.14 serde serde_json
cargo add --build boatramp-sdk-build
# and `cargo add pbjson@0.9` if a message has a numeric or `bytes` field (the generated serde
# code uses it only then), `cargo add pbjson-types@0.9` if your protos import google.protobuf
# well-known types
```

```rust
// build.rs
fn main() -> Result<(), boatramp_sdk_build::Error> {
    boatramp_sdk_build::Builder::new()
        .include("proto")
        .proto("proto/greeter/v1/greeter.proto")
        .compile()?;
    Ok(())
}
```

```rust
// src/lib.rs
#[macro_use]
pub mod greeter {
    #[macro_use]
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/greeter.v1.rs"));
        include!(concat!(env!("OUT_DIR"), "/greeter.v1.serde.rs"));
    }
}

struct Hello;
impl greeter::v1::Greeter for Hello {
    fn say_hello(
        &self,
        _ctx: &boatramp_sdk::Ctx,
        req: greeter::v1::HelloRequest,
    ) -> Result<greeter::v1::HelloReply, boatramp_sdk::connect::Status> {
        Ok(greeter::v1::HelloReply { message: format!("hello, {}", req.name) })
    }
}

serve_greeter_v1_greeter!(Hello, authorize = "public");
```

Build the component with `boatramp function build`. See *Serve Connect RPCs* in the SDK guide
(`docs/src/how-to/author-with-the-sdk.md`) and the `examples/handlers/connect-greeter-build`
example.

Licensed under MIT or Apache-2.0, at your option.
