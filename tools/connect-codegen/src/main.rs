//! The boatramp Connect / gRPC-web **client** codegen (PLAN-connect-grpc §9 / IU-5).
//!
//! Compiles the `.proto` files under `proto/` into VENDORED/committed Rust under
//! `examples/connect-clients/src/generated/`: the `prost` message structs, plus — via
//! [`ConnectClientGenerator`] — a typed CLIENT per service. Each client method is a one-liner over
//! [`boatramp_connect_client::call_unary`] / [`call_server_stream`], the unary-vs-server-stream kind
//! derived from the proto `stream` keyword. This is the client-direction analog of the shim repo's
//! server codegen (which emits a `boatramp_connect::ConnectService` serving impl instead).
//!
//! It also compiles the SAME `.proto` files for the SERVING side — the boatramp handler SDK's
//! `connect` module — into `examples/connect-services/src/generated/`: the `prost` messages with
//! their proto3-JSON serde impls (`pbjson`), a `boatramp_sdk::connect::Message` impl per message, a
//! service TRAIT per service, and a `serve_<service>!(impl)` macro that declares one SDK handler
//! per RPC ([`SdkServiceGenerator`]). Include each package's `<package>.rs` and `<package>.serde.rs`
//! at the module path of its proto package (`connect.greeter.v1` ⇒ `connect::greeter::v1`, prost's
//! own convention — the serve macro names the trait by that path).
//!
//! Run only via `just codegen` inside `nix develop` (which supplies the nixpkgs-pinned `protoc`
//! that `prost-build` shells out to). The output is committed, so the normal build never runs this.
//!
//! [`call_server_stream`]: boatramp_connect_client::call_server_stream

use std::path::{Path, PathBuf};

use prost::Message as _;
use prost_build::{Method, Service, ServiceGenerator};
use prost_types::{DescriptorProto, FileDescriptorSet};

fn main() {
    // `CARGO_MANIFEST_DIR` is `tools/connect-codegen`; the repo root is two levels up.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("resolve repo root");
    let proto_dir = root.join("proto");
    let out_dir = root.join("examples/connect-clients/src/generated");

    // All client services share one output directory; prost-build names each file by its proto
    // package (`connect.greeter.v1.rs`, `connect.ticker.v1.rs`).
    let protos = [
        "connect/greeter/v1/greeter.proto",
        "connect/ticker/v1/ticker.proto",
    ];

    std::fs::create_dir_all(&out_dir).expect("create out dir");
    generate(&proto_dir, &protos, &out_dir);
    eprintln!(
        "connect-codegen: done ({} proto(s) -> {})",
        protos.len(),
        out_dir.display()
    );

    let sdk_dir = root.join("examples/connect-services/src/generated");
    std::fs::create_dir_all(&sdk_dir).expect("create sdk out dir");
    generate_sdk(&proto_dir, &protos, &sdk_dir);
    eprintln!(
        "connect-codegen: SDK services done ({} proto(s) -> {})",
        protos.len(),
        sdk_dir.display()
    );
}

/// The SERVING side for the boatramp handler SDK (see the module docs).
fn generate_sdk(proto_dir: &Path, protos: &[&str], out_dir: &Path) {
    let descriptors = out_dir.join("descriptors.bin");
    let mut cfg = prost_build::Config::new();
    cfg.service_generator(Box::new(SdkServiceGenerator));
    // Formatted with the devshell's pinned rustfmt below instead of prettyplease, which flattens the
    // `serve_*!` macro bodies into one unreadable line.
    cfg.format(false);
    cfg.out_dir(out_dir);
    cfg.file_descriptor_set_path(&descriptors);
    // pbjson supplies the (proto3-JSON) serde impls; prost must not derive conflicting ones.
    cfg.compile_well_known_types();
    cfg.extern_path(".google.protobuf", "::pbjson_types");
    let inputs: Vec<PathBuf> = protos.iter().map(|p| proto_dir.join(p)).collect();
    cfg.compile_protos(&inputs, &[proto_dir])
        .unwrap_or_else(|e| panic!("sdk codegen failed: {e}"));

    let bytes = std::fs::read(&descriptors).expect("read descriptor set");
    pbjson_build::Builder::new()
        .register_descriptors(&bytes)
        .expect("register descriptors")
        .out_dir(out_dir)
        .build(&["."])
        .expect("pbjson codegen");

    // One `boatramp_sdk::connect::Message` impl per message, appended to its package's file.
    let set = FileDescriptorSet::decode(bytes.as_slice()).expect("decode descriptor set");
    for file in &set.file {
        let package = file.package();
        let mut impls = String::from(
            "\n// ---- boatramp_sdk::connect::Message (binary protobuf via prost; proto3 JSON via pbjson) ----\n",
        );
        for msg in &file.message_type {
            emit_message_impls(&mut impls, "", msg);
        }
        let path = out_dir.join(format!("{package}.rs"));
        let mut text = std::fs::read_to_string(&path).expect("read package file");
        text.push_str(&impls);
        std::fs::write(&path, text).expect("write package file");
    }
    std::fs::remove_file(&descriptors).expect("remove the descriptor set");
    let mut files: Vec<PathBuf> = std::fs::read_dir(out_dir)
        .expect("list sdk out dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .collect();
    files.sort();
    let status = std::process::Command::new("rustfmt")
        .args(["--edition", "2021"])
        .args(&files)
        .status()
        .expect("run rustfmt (inside `nix develop`)");
    assert!(status.success(), "rustfmt failed on the generated SDK services");
    for p in protos {
        eprintln!("connect-codegen (sdk): {p}");
    }
}

/// Emit the `Message` impl for `msg` (a path under its package module) and its nested messages
/// (prost nests them in a snake_case module named after the parent).
fn emit_message_impls(buf: &mut String, prefix: &str, msg: &DescriptorProto) {
    let name = msg.name();
    if msg.options.as_ref().is_some_and(|o| o.map_entry()) {
        return; // a map entry is not a standalone type
    }
    let ty = format!("{prefix}{name}");
    buf.push_str(&format!(
        "impl ::boatramp_sdk::connect::Message for {ty} {{\n\
         \x20   fn decode_proto(bytes: &[u8]) -> ::core::result::Result<Self, ::boatramp_sdk::connect::CodecError> {{\n\
         \x20       <Self as ::prost::Message>::decode(bytes)\n\
         \x20           .map_err(|e| ::boatramp_sdk::connect::CodecError::Malformed(e.to_string()))\n\
         \x20   }}\n\
         \x20   fn encode_proto(&self) -> ::std::vec::Vec<u8> {{\n\
         \x20       ::prost::Message::encode_to_vec(self)\n\
         \x20   }}\n\
         \x20   fn decode_json(bytes: &[u8]) -> ::core::result::Result<Self, ::boatramp_sdk::connect::CodecError> {{\n\
         \x20       ::serde_json::from_slice(bytes)\n\
         \x20           .map_err(|e| ::boatramp_sdk::connect::CodecError::Malformed(e.to_string()))\n\
         \x20   }}\n\
         \x20   fn encode_json(&self) -> ::core::result::Result<::std::vec::Vec<u8>, ::boatramp_sdk::connect::CodecError> {{\n\
         \x20       ::serde_json::to_vec(self)\n\
         \x20           .map_err(|e| ::boatramp_sdk::connect::CodecError::Malformed(e.to_string()))\n\
         \x20   }}\n\
         }}\n"
    ));
    let nested_mod = format!("{prefix}{}::", snake(name));
    for nested in &msg.nested_type {
        emit_message_impls(buf, &nested_mod, nested);
    }
}

/// prost's module name for a message's nested types.
fn snake(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Emits, per service, a boatramp-SDK service TRAIT (one method per RPC) and a
/// `serve_<service>!(impl)` macro declaring one `#[boatramp_sdk::handler]` per RPC on its Connect
/// route `POST /<package>.<Service>/<Method>` (server-streaming RPCs as `stream` handlers).
struct SdkServiceGenerator;

impl ServiceGenerator for SdkServiceGenerator {
    fn generate(&mut self, service: Service, buf: &mut String) {
        let fq_name = format!("{}.{}", service.package, service.name);
        let trait_name = &service.name;
        let module = service.package.replace('.', "::");
        let snake_service = snake(&service.name);
        let _ = &snake_service;
        // `#[macro_export]` puts it at the crate root, so the name carries the package. (A macro
        // defined in an `include!`d file cannot be re-exported by path from its own crate, so there is
        // no shorter alias: import it from the services crate, optionally renaming it.)
        let macro_name = format!(
            "serve_{}_{snake_service}",
            service.package.replace('.', "_")
        );

        buf.push_str(&format!(
            "\n"
        ));
        for line in service.comments.leading.iter() {
            buf.push_str(&format!("///{line}\n"));
        }
        buf.push_str(&format!(
            "///\n/// The `{fq_name}` service for the boatramp handler SDK (generated — see `just codegen`):\n\
             /// implement it and declare it with `{macro_name}!(impl, authorize = \"…\")`.\n"
        ));
        buf.push_str(&format!("pub trait {trait_name} {{\n"));
        for m in &service.methods {
            if m.client_streaming {
                panic!(
                    "{}: client-streaming is out of scope for the Connect transport (PLAN §1)",
                    m.proto_name
                );
            }
            for line in m.comments.leading.iter() {
                buf.push_str(&format!("    ///{line}\n"));
            }
            let (input, output, name) = (&m.input_type, &m.output_type, &m.name);
            if m.server_streaming {
                buf.push_str(&format!(
                    "    /// Server-streaming RPC `{}`: send each `{output}` through `out`.\n\
                     \x20   fn {name}(\n\
                     \x20       &self,\n\
                     \x20       ctx: &::boatramp_sdk::Ctx,\n\
                     \x20       request: {input},\n\
                     \x20       out: &mut ::boatramp_sdk::connect::Sender<'_, {output}>,\n\
                     \x20   ) -> ::core::result::Result<(), ::boatramp_sdk::connect::Status>;\n",
                    m.proto_name
                ));
            } else {
                buf.push_str(&format!(
                    "    /// Unary RPC `{}`.\n\
                     \x20   fn {name}(\n\
                     \x20       &self,\n\
                     \x20       ctx: &::boatramp_sdk::Ctx,\n\
                     \x20       request: {input},\n\
                     \x20   ) -> ::core::result::Result<{output}, ::boatramp_sdk::connect::Status>;\n",
                    m.proto_name
                ));
            }
        }
        buf.push_str("}\n");

        // The serve macro: one handler per RPC, in a `const _` block so several services coexist.
        buf.push_str(&format!(
            "\n/// Serve `{fq_name}` with `$service` (an expression implementing [`{trait_name}`]): declares\n\
             /// one boatramp-SDK handler per RPC on its Connect route. Invoke it once, at module level of\n\
             /// the component crate. `authorize` is REQUIRED (`\"public\"` for an open service: a\n\
             /// service is never public by omission) and applies to every RPC; other route arguments\n\
             /// follow it, as on `#[handler]`: `{macro_name}!(impl, authorize = \"role(staff)\", caller = required)`.\n\
             #[macro_export]\n\
             macro_rules! {macro_name} {{\n\
             \x20   ($service:expr, authorize = $authorize:literal $(, $key:ident = $value:tt)* $(,)?) => {{\n\
             \x20       const _: () = {{\n"
        ));
        for m in &service.methods {
            let route = format!("POST /{fq_name}/{}", m.proto_name);
            let handler = format!(
                "{}_{snake_service}_{}",
                service.package.replace('.', "_"),
                m.name
            );
            let name = &m.name;
            if m.server_streaming {
                buf.push_str(&format!(
                    "            #[::boatramp_sdk::handler(route = \"{route}\", stream, authorize = $authorize $(, $key = $value)*)]\n\
                     \x20           fn {handler}(\n\
                     \x20               ctx: ::boatramp_sdk::Ctx,\n\
                     \x20               req: ::boatramp_sdk::Request,\n\
                     \x20               out: &mut ::boatramp_sdk::ResponseStream,\n\
                     \x20           ) -> ::boatramp_sdk::Result<()> {{\n\
                     \x20               ::boatramp_sdk::connect::server_stream(&ctx, &req, out, |ctx, request, tx| {{\n\
                     \x20                   $crate::{module}::{trait_name}::{name}(&$service, ctx, request, tx)\n\
                     \x20               }})\n\
                     \x20           }}\n"
                ));
            } else {
                buf.push_str(&format!(
                    "            #[::boatramp_sdk::handler(route = \"{route}\", authorize = $authorize $(, $key = $value)*)]\n\
                     \x20           fn {handler}(ctx: ::boatramp_sdk::Ctx, req: ::boatramp_sdk::Request) -> ::boatramp_sdk::Response {{\n\
                     \x20               ::boatramp_sdk::connect::unary(&ctx, &req, |ctx, request| {{\n\
                     \x20                   $crate::{module}::{trait_name}::{name}(&$service, ctx, request)\n\
                     \x20               }})\n\
                     \x20           }}\n"
                ));
            }
        }
        buf.push_str(&format!(
            "        }};\n\
             \x20   }};\n\
             \x20   ($($rest:tt)*) => {{\n\
             \x20       ::core::compile_error!(\"{macro_name}!(impl, authorize = \\\"…\\\", …): `authorize` is required (\\\"public\\\" for an open service)\");\n\
             \x20   }};\n\
             }}\n"
        ));

    }
}

fn generate(proto_dir: &Path, protos: &[&str], out_dir: &Path) {
    let mut cfg = prost_build::Config::new();
    cfg.service_generator(Box::new(ConnectClientGenerator::default()));
    cfg.out_dir(out_dir);
    let inputs: Vec<PathBuf> = protos.iter().map(|p| proto_dir.join(p)).collect();
    cfg.compile_protos(&inputs, &[proto_dir])
        .unwrap_or_else(|e| panic!("codegen failed: {e}"));
    for p in protos {
        eprintln!("connect-codegen: {p}");
    }
}

/// Emits a typed `boatramp_connect_client` client per service: `pub struct <Service>Client`, its
/// fully-qualified `SERVICE` name, and one method per RPC that calls the shared unary /
/// server-stream primitive with the generated request/response message types.
#[derive(Default)]
struct ConnectClientGenerator;

impl ServiceGenerator for ConnectClientGenerator {
    fn generate(&mut self, service: Service, buf: &mut String) {
        let fq_name = format!("{}.{}", service.package, service.name);
        let client = format!("{}Client", service.name);
        buf.push_str(&format!(
            "\n/// Connect / gRPC-web client for `{fq_name}` (generated — see `just codegen`).\n"
        ));
        buf.push_str("///\n");
        buf.push_str(&format!(
            "/// Each method invokes the RPC over a [`boatramp_connect_client::Transport`] at an\n\
             /// [`boatramp_connect_client::Endpoint`]; the request/response types are the generated\n\
             /// `prost` messages above.\n"
        ));
        buf.push_str(&format!("pub struct {client};\n"));
        buf.push_str(&format!("impl {client} {{\n"));
        buf.push_str(&format!(
            "    /// The fully-qualified Connect service name (the `{{package}}.{{Service}}` path segment).\n"
        ));
        buf.push_str(&format!(
            "    pub const SERVICE: &'static str = \"{fq_name}\";\n"
        ));
        for method in &service.methods {
            emit_method(buf, method);
        }
        buf.push_str("}\n");
    }
}

/// Emit one client method. Client- and bidi-streaming are out of scope on this transport (PLAN §1);
/// codegen refuses them loudly rather than emit an uncallable stub.
fn emit_method(buf: &mut String, method: &Method) {
    if method.client_streaming {
        panic!(
            "{}: client-streaming is out of scope for the Connect transport (PLAN §1)",
            method.proto_name
        );
    }
    let fn_name = &method.name; // prost already lower-snake-cases the Rust method name.
    let proto_name = &method.proto_name; // the wire `Method` path segment.
    let input = &method.input_type;
    let output = &method.output_type;

    // A short doc line for the method (its leading proto comment, if any).
    for line in method.comments.leading.iter() {
        buf.push_str(&format!("    ///{line}\n"));
    }

    if method.server_streaming {
        buf.push_str(&format!(
            "    /// Server-streaming RPC `{proto_name}` — returns a [`boatramp_connect_client::ServerStream`]\n    /// yielding each `{output}` and, at the end, the terminal status.\n"
        ));
        buf.push_str(&format!(
            "    pub fn {fn_name}<__T: ::boatramp_connect_client::Transport>(\n\
             \x20       transport: &__T,\n\
             \x20       endpoint: &::boatramp_connect_client::Endpoint,\n\
             \x20       request: {input},\n\
             \x20   ) -> ::core::result::Result<\n\
             \x20       ::boatramp_connect_client::ServerStream<{output}>,\n\
             \x20       ::boatramp_connect_client::ConnectClientError,\n\
             \x20   > {{\n\
             \x20       ::boatramp_connect_client::call_server_stream(transport, endpoint, Self::SERVICE, \"{proto_name}\", &request)\n\
             \x20   }}\n"
        ));
    } else {
        buf.push_str(&format!(
            "    /// Unary RPC `{proto_name}` — one `{input}` in, one `{output}` out.\n"
        ));
        buf.push_str(&format!(
            "    pub fn {fn_name}<__T: ::boatramp_connect_client::Transport>(\n\
             \x20       transport: &__T,\n\
             \x20       endpoint: &::boatramp_connect_client::Endpoint,\n\
             \x20       request: {input},\n\
             \x20   ) -> ::core::result::Result<{output}, ::boatramp_connect_client::ConnectClientError> {{\n\
             \x20       ::boatramp_connect_client::call_unary(transport, endpoint, Self::SERVICE, \"{proto_name}\", &request)\n\
             \x20   }}\n"
        ));
    }
}
