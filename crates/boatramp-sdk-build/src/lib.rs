//! `build.rs` codegen for the boatramp handler SDK: serve your own `.proto` services.
//!
//! From your component's `.proto` files this generates, per proto package, a `<package>.rs`:
//!
//! - the `prost` message structs with their proto3-JSON serde impls (`pbjson`, in
//!   `<package>.serde.rs`, which `<package>.rs` does not include — include both),
//! - a `boatramp_sdk::connect::Message` impl per message (binary protobuf and proto3 JSON),
//! - per service, a **trait** (one method per RPC) and a `serve_<package>_<service>!` macro that
//!   declares one SDK handler per RPC on its Connect route `POST /<package>.<Service>/<Method>`
//!   (server-streaming RPCs as streaming handlers) — `authorize` is required, as on `#[handler]`,
//! - optionally ([`Builder::clients`]) a typed `boatramp-connect-client` client per service.
//!
//! Pure Rust: `.proto` files are parsed with `protox` (no `protoc` to install), and generated with
//! `prost-build` + `pbjson-build`. Identical inputs generate identical bytes.
//!
//! # Use it from `build.rs`
//!
//! ```sh
//! cargo add boatramp-sdk prost@0.14 serde serde_json
//! cargo add --build boatramp-sdk-build
//! # and `cargo add pbjson@0.9` if a message has a numeric or `bytes` field (the generated serde
//! # code uses it only then), `cargo add pbjson-types@0.9` if your protos import google.protobuf
//! # well-known types
//! ```
//!
//! ```no_run
//! // build.rs
//! fn main() -> Result<(), boatramp_sdk_build::Error> {
//!     boatramp_sdk_build::Builder::new()
//!         .include("proto")
//!         .proto("proto/greeter/v1/greeter.proto")
//!         .compile()?;
//!     Ok(())
//! }
//! ```
//!
//! Include each package at the module path of its proto package (`greeter.v1` ⇒ `greeter::v1`,
//! prost's convention — the serve macro names the trait by that path; [`Builder::module_prefix`]
//! when you nest them under a module). Mark the modules `#[macro_use]` and invoke the generated
//! `serve_*!` macro by name after them: a `#[macro_export]` macro that comes from an `include!`
//! cannot be invoked by a `crate::` path within its own crate.
//!
//! ```ignore
//! #[macro_use]
//! pub mod greeter {
//!     #[macro_use]
//!     pub mod v1 {
//!         include!(concat!(env!("OUT_DIR"), "/greeter.v1.rs"));
//!         include!(concat!(env!("OUT_DIR"), "/greeter.v1.serde.rs"));
//!     }
//! }
//!
//! struct Hello;
//! impl greeter::v1::Greeter for Hello {
//!     fn say_hello(
//!         &self,
//!         _ctx: &boatramp_sdk::Ctx,
//!         req: greeter::v1::HelloRequest,
//!     ) -> Result<greeter::v1::HelloReply, boatramp_sdk::connect::Status> {
//!         Ok(greeter::v1::HelloReply { message: format!("hello, {}", req.name) })
//!     }
//! }
//! serve_greeter_v1_greeter!(Hello, authorize = "public");
//! ```

use std::fmt;
use std::path::{Path, PathBuf};

use prost::Message as _;
use prost_build::{Method, Service, ServiceGenerator};
use prost_types::{DescriptorProto, FileDescriptorSet};

/// Why code generation failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A `.proto` file did not parse or resolve (the compiler's message).
    Proto(String),
    /// The protos use something the Connect transport does not serve (client or bidirectional
    /// streaming), or the builder was configured wrongly.
    Unsupported(String),
    /// No output directory: [`Builder::out_dir`] was not set and `OUT_DIR` is unset (not a build
    /// script).
    NoOutDir,
    /// Reading or writing the generated files failed.
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// `prost-build` or `pbjson-build` failed.
    Codegen(String),
    /// [`Builder::rustfmt`] was requested and `rustfmt` failed.
    Rustfmt(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proto(m) => write!(f, "proto: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::NoOutDir => f.write_str("no output directory: set Builder::out_dir (OUT_DIR is unset outside a build script)"),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Codegen(m) => write!(f, "codegen: {m}"),
            Self::Rustfmt(m) => write!(f, "rustfmt: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Configures and runs the code generation (see the [crate docs](crate)).
#[derive(Debug, Clone)]
#[must_use]
pub struct Builder {
    protos: Vec<PathBuf>,
    includes: Vec<PathBuf>,
    out_dir: Option<PathBuf>,
    module_prefix: Vec<String>,
    services: bool,
    clients: bool,
    rustfmt: bool,
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

impl Builder {
    /// Services on (traits + serve macros), clients off, output to `OUT_DIR`.
    pub fn new() -> Self {
        Self {
            protos: Vec::new(),
            includes: Vec::new(),
            out_dir: None,
            module_prefix: Vec::new(),
            services: true,
            clients: false,
            rustfmt: false,
        }
    }

    /// A `.proto` file to compile (under one of the [`include`](Self::include) directories).
    pub fn proto(mut self, path: impl AsRef<Path>) -> Self {
        self.protos.push(path.as_ref().to_path_buf());
        self
    }

    /// Several `.proto` files.
    pub fn protos<P: AsRef<Path>>(mut self, paths: impl IntoIterator<Item = P>) -> Self {
        self.protos
            .extend(paths.into_iter().map(|p| p.as_ref().to_path_buf()));
        self
    }

    /// An import root (`import "a/b.proto"` resolves under it). Default: the crate directory.
    pub fn include(mut self, dir: impl AsRef<Path>) -> Self {
        self.includes.push(dir.as_ref().to_path_buf());
        self
    }

    /// Where to write the generated files. Default: `OUT_DIR` (set for a build script).
    pub fn out_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.out_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// The module path, from your crate root, under which you `include!` the package modules
    /// (`"proto"` when `connect::greeter::v1` lives at `crate::proto::connect::greeter::v1`). The
    /// serve macros name each service trait by `$crate::<prefix>::<package path>`. Default: the
    /// crate root.
    pub fn module_prefix(mut self, path: &str) -> Self {
        self.module_prefix = path
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        self
    }

    /// Generate the SDK serving side: messages with proto3-JSON + `Message` impls, a trait and a
    /// `serve_*!` macro per service (default: on).
    pub fn services(mut self, on: bool) -> Self {
        self.services = on;
        self
    }

    /// Generate a typed `boatramp-connect-client` client per service (default: off).
    pub fn clients(mut self, on: bool) -> Self {
        self.clients = on;
        self
    }

    /// Format the generated services with `rustfmt` (must be on `PATH`; default: off — the output
    /// compiles either way).
    pub fn rustfmt(mut self, on: bool) -> Self {
        self.rustfmt = on;
        self
    }

    /// Generate. Returns the `.rs` files written, sorted. In a build script this also prints the
    /// `cargo:rerun-if-changed` lines for the protos and import roots.
    pub fn compile(self) -> Result<Vec<PathBuf>, Error> {
        if !self.services && !self.clients {
            return Err(Error::Unsupported(
                "neither services nor clients are enabled".into(),
            ));
        }
        if self.protos.is_empty() {
            return Err(Error::Unsupported("no .proto files given".into()));
        }
        for seg in &self.module_prefix {
            if !is_ident(seg) {
                return Err(Error::Unsupported(format!(
                    "module_prefix segment `{seg}` is not a Rust identifier"
                )));
            }
        }
        let in_build_script = self.out_dir.is_none();
        let out_dir = match &self.out_dir {
            Some(d) => d.clone(),
            None => std::env::var_os("OUT_DIR")
                .map(PathBuf::from)
                .ok_or(Error::NoOutDir)?,
        };
        std::fs::create_dir_all(&out_dir).map_err(io(&out_dir))?;
        let includes = if self.includes.is_empty() {
            vec![
                std::env::var_os("CARGO_MANIFEST_DIR")
                    .map_or_else(|| PathBuf::from("."), PathBuf::from),
            ]
        } else {
            self.includes.clone()
        };
        if in_build_script {
            for p in self.protos.iter().chain(&includes) {
                println!("cargo:rerun-if-changed={}", p.display());
            }
        }
        let fds =
            protox::compile(&self.protos, &includes).map_err(|e| Error::Proto(e.to_string()))?;
        reject_client_streaming(&fds)?;

        if self.services {
            self.generate_services(&fds, &out_dir)?;
        } else {
            generate_clients(&fds, &out_dir)?;
        }
        // The files of the packages we compiled (prost's `<package>.rs`, pbjson's
        // `<package>.serde.rs`); extern well-known types generate nothing.
        let mut written: Vec<PathBuf> = fds
            .file
            .iter()
            .map(|f| f.package().to_string())
            .filter(|p| !p.starts_with("google.protobuf"))
            .flat_map(|p| [format!("{p}.rs"), format!("{p}.serde.rs")])
            .map(|f| out_dir.join(f))
            .filter(|p| p.is_file())
            .collect();
        written.sort();
        written.dedup();
        for path in &written {
            allow_generated_lints(path)?;
        }
        if self.rustfmt && self.services {
            let status = std::process::Command::new("rustfmt")
                .args(["--edition", "2021"])
                .args(&written)
                .status()
                .map_err(|e| Error::Rustfmt(e.to_string()))?;
            if !status.success() {
                return Err(Error::Rustfmt(format!("exited with {status}")));
            }
        }
        Ok(written)
    }

    fn generate_services(&self, fds: &FileDescriptorSet, out_dir: &Path) -> Result<(), Error> {
        let mut cfg = prost_build::Config::new();
        cfg.service_generator(Box::new(SdkServiceGenerator {
            prefix: self.module_prefix.clone(),
            clients: self.clients,
        }));
        // Formatted by `rustfmt` on request instead of prettyplease, which flattens the
        // `serve_*!` macro bodies into one unreadable line.
        cfg.format(false);
        cfg.out_dir(out_dir);
        // pbjson supplies the (proto3-JSON) serde impls; prost must not derive conflicting ones.
        cfg.compile_well_known_types();
        cfg.extern_path(".google.protobuf", "::pbjson_types");
        cfg.compile_fds(fds.clone())
            .map_err(|e| Error::Codegen(e.to_string()))?;

        let bytes = fds.encode_to_vec();
        pbjson_build::Builder::new()
            .register_descriptors(&bytes)
            .map_err(|e| Error::Codegen(e.to_string()))?
            .out_dir(out_dir)
            .build(&["."])
            .map_err(|e| Error::Codegen(e.to_string()))?;

        // One `boatramp_sdk::connect::Message` impl per message, appended to its package's file
        // (packages prost did not generate — extern well-known types — are skipped).
        for file in &fds.file {
            let package = file.package();
            let path = out_dir.join(format!("{package}.rs"));
            if !path.is_file() || package.starts_with("google.protobuf") {
                continue;
            }
            let mut impls = String::from(
                "\n// ---- boatramp_sdk::connect::Message (binary protobuf via prost; proto3 JSON via pbjson) ----\n",
            );
            for msg in &file.message_type {
                emit_message_impls(&mut impls, "", msg);
            }
            let mut text = std::fs::read_to_string(&path).map_err(io(&path))?;
            text.push_str(&impls);
            std::fs::write(&path, text).map_err(io(&path))?;
        }
        Ok(())
    }
}

/// The lints generated code must never trip in the user's crate, whatever it denies: `include!`d
/// files cannot carry an inner `#![allow]`, so every generated top-level item gets this outer one
/// (and each `serve_*!` expansion carries it too). Groups, not single lints, so a lint a newer
/// toolchain adds is covered without naming it (and an older toolchain never sees an unknown one).
const GENERATED_ALLOW: &str = "#[allow(warnings, unused, nonstandard_style, rust_2018_idioms, \
deprecated, missing_docs, missing_debug_implementations, unreachable_pub, unused_qualifications, \
unused_results, clippy::all, clippy::pedantic, clippy::nursery, clippy::restriction, clippy::cargo)]";

/// Put [`GENERATED_ALLOW`] in front of every top-level item of a generated file (prost's messages
/// and modules, pbjson's serde impls, the SDK's traits, macros, `Message` impls and clients).
fn allow_generated_lints(path: &Path) -> Result<(), Error> {
    let text = std::fs::read_to_string(path).map_err(io(path))?;
    let file =
        syn::parse_file(&text).map_err(|e| Error::Codegen(format!("{}: {e}", path.display())))?;
    // The 1-based line each item starts on (its first outer attribute or doc comment included).
    let starts: std::collections::BTreeSet<usize> = file
        .items
        .iter()
        .map(|item| syn::spanned::Spanned::span(item).start().line)
        .collect();
    let mut out = String::with_capacity(text.len() + starts.len() * (GENERATED_ALLOW.len() + 1));
    for (i, line) in text.split_inclusive('\n').enumerate() {
        if starts.contains(&(i + 1)) {
            out.push_str(GENERATED_ALLOW);
            out.push('\n');
        }
        out.push_str(line);
    }
    std::fs::write(path, out).map_err(io(path))
}

/// One-call form of [`Builder`]: services for `protos` resolved under `includes`, into `OUT_DIR`.
pub fn compile_protos(
    protos: &[impl AsRef<Path>],
    includes: &[impl AsRef<Path>],
) -> Result<(), Error> {
    let mut b = Builder::new().protos(protos);
    for i in includes {
        b = b.include(i);
    }
    b.compile().map(|_| ())
}

fn is_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
        && cs.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Client- and bidirectional streaming are out of scope for the Connect transport: refuse them
/// up front (a `ServiceGenerator` cannot return an error).
fn reject_client_streaming(fds: &FileDescriptorSet) -> Result<(), Error> {
    for file in &fds.file {
        for svc in &file.service {
            for m in &svc.method {
                if m.client_streaming() {
                    return Err(Error::Unsupported(format!(
                        "{}.{}/{}: client-streaming RPCs are not served by the Connect transport",
                        file.package(),
                        svc.name(),
                        m.name()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Emit the `Message` impl for `msg` (a path under its package module) and its nested messages
/// (prost nests them in a snake_case module named after the parent).
fn emit_message_impls(buf: &mut String, prefix: &str, msg: &DescriptorProto) {
    let name = msg.name();
    if msg
        .options
        .as_ref()
        .is_some_and(prost_types::MessageOptions::map_entry)
    {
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
/// `serve_<package>_<service>!(impl, authorize = "…")` macro declaring one
/// `#[boatramp_sdk::handler]` per RPC on its Connect route (server-streaming RPCs as `stream`
/// handlers); with `clients`, also the typed client.
struct SdkServiceGenerator {
    prefix: Vec<String>,
    clients: bool,
}

impl ServiceGenerator for SdkServiceGenerator {
    fn generate(&mut self, service: Service, buf: &mut String) {
        let fq_name = format!("{}.{}", service.package, service.name);
        let trait_name = &service.name;
        let module = self
            .prefix
            .iter()
            .map(String::as_str)
            .chain(service.package.split('.'))
            .collect::<Vec<_>>()
            .join("::");
        let snake_service = snake(&service.name);
        // `#[macro_export]` puts it at the crate root, so the name carries the package. (A macro
        // defined in an `include!`d file cannot be re-exported by path from its own crate, so there
        // is no shorter alias: import it from the services crate, optionally renaming it.)
        let macro_name = format!(
            "serve_{}_{snake_service}",
            service.package.replace('.', "_")
        );

        buf.push('\n');
        for line in &service.comments.leading {
            buf.push_str(&format!("///{line}\n"));
        }
        buf.push_str(&format!(
            "///\n/// The `{fq_name}` service for the boatramp handler SDK (generated — see `just codegen`):\n\
             /// implement it and declare it with `{macro_name}!(impl, authorize = \"…\")`.\n"
        ));
        buf.push_str(&format!("pub trait {trait_name} {{\n"));
        for m in &service.methods {
            for line in &m.comments.leading {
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
             \x20       {GENERATED_ALLOW}\n\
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
        if self.clients {
            emit_client(&service, buf);
        }
    }
}

/// The client-only generation (no pbjson / `Message` impls): plain `prost` messages plus a typed
/// client per service, formatted by prost-build.
fn generate_clients(fds: &FileDescriptorSet, out_dir: &Path) -> Result<(), Error> {
    let mut cfg = prost_build::Config::new();
    cfg.service_generator(Box::new(ConnectClientGenerator));
    cfg.out_dir(out_dir);
    cfg.compile_fds(fds.clone())
        .map_err(|e| Error::Codegen(e.to_string()))
}

/// Emits a typed `boatramp_connect_client` client per service: `pub struct <Service>Client`, its
/// fully-qualified `SERVICE` name, and one method per RPC that calls the shared unary /
/// server-stream primitive with the generated request/response message types.
struct ConnectClientGenerator;

impl ServiceGenerator for ConnectClientGenerator {
    fn generate(&mut self, service: Service, buf: &mut String) {
        emit_client(&service, buf);
    }
}

fn emit_client(service: &Service, buf: &mut String) {
    let fq_name = format!("{}.{}", service.package, service.name);
    let client = format!("{}Client", service.name);
    buf.push_str(&format!(
        "\n/// Connect / gRPC-web client for `{fq_name}` (generated — see `just codegen`).\n"
    ));
    buf.push_str("///\n");
    buf.push_str(
        "/// Each method invokes the RPC over a [`boatramp_connect_client::Transport`] at an\n\
         /// [`boatramp_connect_client::Endpoint`]; the request/response types are the generated\n\
         /// `prost` messages above.\n",
    );
    buf.push_str(&format!("pub struct {client};\n"));
    buf.push_str(&format!("impl {client} {{\n"));
    buf.push_str(
        "    /// The fully-qualified Connect service name (the `{package}.{Service}` path segment).\n",
    );
    buf.push_str(&format!(
        "    pub const SERVICE: &'static str = \"{fq_name}\";\n"
    ));
    for method in &service.methods {
        emit_method(buf, method);
    }
    buf.push_str("}\n");
}

/// Emit one client method.
fn emit_method(buf: &mut String, method: &Method) {
    let fn_name = &method.name; // prost already lower-snake-cases the Rust method name.
    let proto_name = &method.proto_name; // the wire `Method` path segment.
    let input = &method.input_type;
    let output = &method.output_type;

    for line in &method.comments.leading {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("br-sdk-build-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(dir: &Path, rel: &str, text: &str) -> PathBuf {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    }

    const SVC: &str = r#"syntax = "proto3";
package demo.v1;
message Ping { string text = 1; message Inner { int32 n = 1; } Inner inner = 2; map<string, int32> tags = 3; }
message Pong { string text = 1; }
service Echo {
  rpc Say(Ping) returns (Pong);
  rpc Watch(Ping) returns (stream Pong);
}
"#;

    #[test]
    fn services_generate_trait_serve_macro_and_message_impls() {
        let root = tmp("svc");
        let proto = write(&root, "proto/demo/v1/demo.proto", SVC);
        let out = root.join("out");
        let written = Builder::new()
            .include(root.join("proto"))
            .proto(&proto)
            .out_dir(&out)
            .module_prefix("generated")
            .compile()
            .unwrap();
        let names: Vec<_> = written
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["demo.v1.rs", "demo.v1.serde.rs"]);
        let rs = std::fs::read_to_string(out.join("demo.v1.rs")).unwrap();
        assert!(rs.contains("pub trait Echo {"), "{rs}");
        assert!(rs.contains("macro_rules! serve_demo_v1_echo"), "{rs}");
        // `authorize` is required by the serve macro (the fallback arm is a compile error).
        assert!(rs.contains("authorize = $authorize:literal"), "{rs}");
        assert!(rs.contains("`authorize` is required"), "{rs}");
        // Routes, streaming, the module prefix in the trait path.
        assert!(
            rs.contains(r#"route = \"POST /demo.v1.Echo/Say\""#)
                || rs.contains(r#"route = "POST /demo.v1.Echo/Say""#),
            "{rs}"
        );
        assert!(
            rs.contains(r#"route = "POST /demo.v1.Echo/Watch", stream"#),
            "{rs}"
        );
        assert!(
            rs.contains("$crate::generated::demo::v1::Echo::say"),
            "{rs}"
        );
        // A Message impl per message, nested messages by prost's module path; map entries skipped.
        for ty in ["Ping", "Pong", "ping::Inner"] {
            assert!(
                rs.contains(&format!(
                    "impl ::boatramp_sdk::connect::Message for {ty} {{"
                )),
                "{ty}: {rs}"
            );
        }
        assert!(!rs.contains("Message for ping::TagsEntry"), "{rs}");
        // No client unless asked.
        assert!(!rs.contains("pub struct EchoClient"), "{rs}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Generated code never fails a user's lints: every top-level item of every generated file
    /// (prost, pbjson, the SDK's own emitters; services and clients) carries the allow, and so
    /// does each `serve_*!` expansion.
    #[test]
    fn every_generated_item_carries_the_lint_allow() {
        let root = tmp("allow");
        let proto = write(&root, "p/demo.proto", SVC);
        for (dir, services) in [("both", true), ("clients", false)] {
            let written = Builder::new()
                .include(root.join("p"))
                .proto(&proto)
                .out_dir(root.join(dir))
                .services(services)
                .clients(true)
                .compile()
                .unwrap();
            assert!(!written.is_empty());
            for path in &written {
                let text = std::fs::read_to_string(path).unwrap();
                let file = syn::parse_file(&text).unwrap();
                assert!(!file.items.is_empty(), "{}", path.display());
                for item in &file.items {
                    let attrs = match item {
                        syn::Item::Struct(i) => &i.attrs,
                        syn::Item::Enum(i) => &i.attrs,
                        syn::Item::Impl(i) => &i.attrs,
                        syn::Item::Mod(i) => &i.attrs,
                        syn::Item::Trait(i) => &i.attrs,
                        syn::Item::Macro(i) => &i.attrs,
                        syn::Item::Const(i) => &i.attrs,
                        syn::Item::Fn(i) => &i.attrs,
                        syn::Item::Use(i) => &i.attrs,
                        _ => panic!("{}: an unexpected kind of generated item", path.display()),
                    };
                    let allowed = attrs.iter().any(|a| {
                        a.path().is_ident("allow") && {
                            let t = a.meta.require_list().unwrap().tokens.to_string();
                            t.contains("clippy :: all") && t.contains("warnings")
                        }
                    });
                    assert!(allowed, "{}: an item without the allow", path.display());
                }
            }
        }
        let rs = std::fs::read_to_string(root.join("both/demo.v1.rs")).unwrap();
        assert!(
            rs.contains(&format!("{GENERATED_ALLOW}\n        const _: () = {{")),
            "{rs}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn clients_only_and_both() {
        let root = tmp("cli");
        let proto = write(&root, "p/demo.proto", SVC);
        let out = root.join("c");
        Builder::new()
            .include(root.join("p"))
            .proto(&proto)
            .out_dir(&out)
            .services(false)
            .clients(true)
            .compile()
            .unwrap();
        let rs = std::fs::read_to_string(out.join("demo.v1.rs")).unwrap();
        assert!(rs.contains("pub struct EchoClient;"), "{rs}");
        assert!(rs.contains("call_server_stream"), "{rs}");
        assert!(!rs.contains("serve_demo_v1_echo"), "{rs}");
        assert!(!out.join("demo.v1.serde.rs").exists());
        let both = root.join("b");
        Builder::new()
            .include(root.join("p"))
            .proto(&proto)
            .out_dir(&both)
            .clients(true)
            .compile()
            .unwrap();
        let rs = std::fs::read_to_string(both.join("demo.v1.rs")).unwrap();
        assert!(
            rs.contains("pub struct EchoClient;") && rs.contains("serve_demo_v1_echo"),
            "{rs}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn identical_inputs_generate_identical_bytes() {
        let root = tmp("det");
        let proto = write(&root, "p/demo.proto", SVC);
        let generate = |dir: &str| {
            let out = root.join(dir);
            Builder::new()
                .include(root.join("p"))
                .proto(&proto)
                .out_dir(&out)
                .compile()
                .unwrap()
                .iter()
                .map(|p| std::fs::read(p).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(generate("a"), generate("b"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refusals() {
        let root = tmp("ref");
        let cs = write(
            &root,
            "p/cs.proto",
            "syntax = \"proto3\"; package x; message M {} service S { rpc Up(stream M) returns (M); }",
        );
        let err = Builder::new()
            .include(root.join("p"))
            .proto(&cs)
            .out_dir(root.join("o"))
            .compile()
            .unwrap_err();
        assert!(
            matches!(err, Error::Unsupported(ref m) if m.contains("client-streaming")),
            "{err}"
        );
        let bad = write(&root, "p/bad.proto", "syntax = \"proto3\"; message {");
        let err = Builder::new()
            .include(root.join("p"))
            .proto(&bad)
            .out_dir(root.join("o"))
            .compile()
            .unwrap_err();
        assert!(matches!(err, Error::Proto(_)), "{err}");
        let err = Builder::new()
            .out_dir(root.join("o"))
            .compile()
            .unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
        let err = Builder::new()
            .proto(&cs)
            .out_dir(root.join("o"))
            .services(false)
            .compile()
            .unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
        let err = Builder::new()
            .include(root.join("p"))
            .proto(&cs)
            .out_dir(root.join("o"))
            .module_prefix("a::1b")
            .compile()
            .unwrap_err();
        assert!(
            matches!(err, Error::Unsupported(ref m) if m.contains("1b")),
            "{err}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
