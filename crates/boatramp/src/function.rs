//! The `function` subcommand — the FaaS **function** surface (PLAN-faas).
//!
//! FA-1 shipped the read view: list/show the derived site-scoped functions a site's
//! handlers/consumers/crons desugar to. FA-2 adds the write view for **top-level**
//! functions — `deploy` a component version, `rollback`, `alias`, and `rm` — each
//! carrying its own independent version line. `function invoke` lands in FA-3.

use boatramp_core::function::FunctionSummary;
use serde::{Deserialize, Serialize};

use crate::client;
use crate::config::ProjectConfig;

mod build;
mod inspect;
mod scaffold;

use build::{build_project, locate_rust_component};
use scaffold::init_project;
// `sanitize_crate_name` is exercised only by the unit tests below.
#[cfg(test)]
use scaffold::sanitize_crate_name;

/// A failure in the `function` subcommand.
#[derive(Debug, thiserror::Error)]
pub enum FunctionError {
    /// Resolving the target or a control-plane call failed.
    #[error(transparent)]
    Client(#[from] crate::client::ClientError),
    /// A control-plane HTTP request failed.
    #[error("control-plane request: {0}")]
    Http(#[from] reqwest::Error),
    /// Reading the invoke request body (a file or stdin) failed.
    #[error("reading request body: {0}")]
    Io(#[from] std::io::Error),
    /// `function trigger add` needs exactly one of `--cron` / `--queue` / `--blob`.
    #[error("specify exactly one of --cron, --queue, or --blob")]
    BadTrigger,
    /// `function init --lang` named an unknown template.
    #[error("unknown template language {0:?} (supported: rust, js, python)")]
    UnknownLang(String),
    /// `function init` target directory already exists.
    #[error("{0} already exists")]
    AlreadyExists(std::path::PathBuf),
    /// `function init --sdk-path` does not point at a boatramp checkout.
    #[error("--sdk-path is not a boatramp checkout: {0} is missing")]
    SdkPath(std::path::PathBuf),
    /// A `function deploy --grant-trigger` value is malformed.
    #[error("{0}")]
    GrantTrigger(String),
    /// The `@boatramp/sdk` JS/TS build (bundle → completeness check → derived world →
    /// componentize → `requires` stamp) refused the project; the message says why.
    #[error("{0}")]
    JsBuild(String),
    /// `function build` (the language's componentize invocation) failed.
    #[error("build failed (Rust: wasm32-wasip2 target; JS: node/npx; Python: uv/componentize-py)")]
    BuildFailed,
    /// `function build` produced no component `.wasm`.
    #[error("no component produced under target/wasm32-wasip2/release")]
    NoComponent,
    /// The built component could not be inspected (not a decodable component).
    #[error("inspecting the component: {0}")]
    Inspect(String),
    /// The handler-registration completeness check failed (a declared `#[handler]` is not
    /// registered in the built component, or the handler set is misconfigured).
    #[error("{0}")]
    Incomplete(String),
    /// The local harness (`function test`/`dev`) failed to run the component.
    #[cfg(feature = "handlers")]
    #[error("running the component: {0}")]
    Harness(String),
    /// A `function test` assertion (status / body) failed.
    #[cfg(feature = "handlers")]
    #[error("function test assertion failed")]
    HarnessFailed,
}

type Result<T> = std::result::Result<T, FunctionError>;

/// `function` — inspect the functions a site runs.
#[derive(Debug, clap::Args)]
pub struct FunctionArgs {
    #[command(subcommand)]
    command: FunctionCommand,
}

#[derive(Debug, clap::Subcommand)]
enum FunctionCommand {
    /// List functions (optionally for one site).
    Ls {
        /// Only this site.
        #[arg(long)]
        site: Option<String>,
        /// Server base URL (overrides config/env).
        #[arg(long)]
        server: Option<String>,
    },
    /// Show one function by its `<site>/<name>`.
    Get {
        /// The `<site>/<name>` shown by `function ls`.
        name: String,
        /// Server base URL (overrides config/env).
        #[arg(long)]
        server: Option<String>,
    },
    /// Deploy a version of a top-level function from a component `.wasm`.
    Deploy {
        /// Function name.
        name: String,
        /// Path to the component `.wasm` (uploaded as a content-addressed blob).
        #[arg(long)]
        component: std::path::PathBuf,
        /// Execution substrate: `wasm` (default), `microvm`, or `container`.
        #[arg(long)]
        runtime: Option<String>,
        /// Enable a signed webhook: a REFERENCE to the HMAC-SHA256 verifying secret (never the
        /// secret itself) — `boatramp:NAME` (a project secret, `boatramp secret set`; the
        /// multi-tenant-safe form), or a host env var (bare / `env:VAR`), which is refused under the
        /// multi-tenant posture because it reads the operator's environment.
        #[arg(long)]
        webhook_secret_env: Option<String>,
        /// Opt-in replay protection: require an `x-boatramp-timestamp` header (Unix seconds) within
        /// this many seconds of the server's clock, and verify the signature over
        /// `"<timestamp>.<body>"` instead of the body alone. Needs `--webhook-secret-env`.
        #[arg(long)]
        webhook_timestamp_tolerance_secs: Option<u64>,
        /// Make the webhook an **ingress**: a verified request publishes its body
        /// onto the project bus at this topic (a consumer subscribes with
        /// `bus:<topic>`) and returns 202 — no component runs. Needs
        /// `--webhook-secret-env`.
        #[arg(long)]
        webhook_publish: Option<String>,
        /// Grant a trigger the component DECLARES (`triggers = […]` on an SDK handler), so the
        /// deploy registers it: `<kind>` for any target, or `<kind>:<target>` — a cron target is an
        /// EXACT schedule (`'cron:*/5 * * * *'`; `*` is cron syntax, never a wildcard), a queue /
        /// blob target takes `*` wildcards (`queue:bus:*`, `blob:uploads/*`). Repeatable. A
        /// declared trigger the deploy does not grant refuses the deploy (`function build` lists
        /// the grants needed); a webhook is granted by `--webhook-secret-env`.
        #[arg(long = "grant-trigger", value_name = "KIND[:TARGET]")]
        grant_triggers: Vec<String>,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
    /// Roll a function's active version back to `--to <version>`.
    Rollback {
        /// Function name.
        name: String,
        /// The version id to activate.
        #[arg(long)]
        to: String,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
    /// Point an alias label at a version.
    Alias {
        /// Function name.
        name: String,
        /// The alias label (e.g. `prod`, `staging`).
        label: String,
        /// The version id the alias points at.
        version: String,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove a top-level function.
    Rm {
        /// Function name.
        name: String,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
    /// Invoke a function. Reads the request body from `--data`, `--data-file`, or
    /// stdin; prints the function's response body.
    Invoke {
        /// Function name.
        name: String,
        /// Inline request body (mutually exclusive with `--data-file`).
        #[arg(long, conflicts_with = "data_file")]
        data: Option<String>,
        /// Read the request body from this file (`-` = stdin).
        #[arg(long)]
        data_file: Option<std::path::PathBuf>,
        /// Content type of the request body.
        #[arg(long)]
        content_type: Option<String>,
        /// Deliver asynchronously: enqueue + print the invocation id to poll.
        #[arg(long)]
        r#async: bool,
        /// Idempotency key — a repeat with the same key replays the first outcome.
        #[arg(long)]
        idempotency_key: Option<String>,
        /// Invoke a specific version/alias instead of the active version.
        #[arg(long)]
        version: Option<String>,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
    /// Show a durable (async) invocation's status/result by id.
    Invocation {
        /// Function name.
        name: String,
        /// The invocation id from `function invoke --async`.
        id: String,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
    /// Show a function's usage aggregate (invocations, duration, bytes).
    Usage {
        /// Function name.
        name: String,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
    /// Manage a function's scheduled / event triggers (cron, queue).
    Trigger(TriggerArgs),
    /// Scaffold a new function project from a language template.
    Init {
        /// Function/project name (also the Rust crate name).
        name: String,
        /// Language template: `rust` (default), `js`, or `python`.
        #[arg(long, default_value = "rust")]
        lang: String,
        /// Parent directory to create the project under (default: cwd).
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
        /// Build against the SDK of a boatramp checkout at this path (path / `file:`
        /// dependencies) instead of the published SDK at this CLI's version.
        #[arg(long, value_name = "CHECKOUT")]
        sdk_path: Option<std::path::PathBuf>,
    },
    /// Build a function project to a component — Rust: `cargo build --release
    /// --target wasm32-wasip2`; TypeScript/JS on `@boatramp/sdk`: the SDK package's
    /// pipeline (bundle, derived world, `jco componentize`); raw JS / Python: jco /
    /// componentize-py — check that every declared SDK handler is registered in it,
    /// and stamp its `requires` (derived from what it uses). Prints the produced
    /// `.wasm` path and the deploy `imports` grants the component needs.
    Build {
        /// The project directory (default: cwd).
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
    },
    /// List the handlers a built component registers (route, methods, source,
    /// caller/authorize, streaming) with a completeness column, plus its derived
    /// `requires`.
    Routes {
        /// The component `.wasm` (default: the release build of the project in
        /// `--dir`).
        component: Option<std::path::PathBuf>,
        /// The project directory (default: cwd), when no component is given.
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
        /// Compare the component's declared triggers with what the deployed function of this
        /// name has registered (its deploy-managed triggers).
        #[arg(long)]
        function: Option<String>,
        /// Server base URL (with `--function`).
        #[arg(long)]
        server: Option<String>,
    },
    /// Run a component locally against one request and assert on the response
    /// (the local single-function harness).
    #[cfg(feature = "handlers")]
    Test {
        /// Path to the component `.wasm`.
        #[arg(long)]
        component: std::path::PathBuf,
        /// Request path (default `/`).
        #[arg(long, default_value = "/")]
        path: String,
        /// Request method (default `GET`).
        #[arg(long, default_value = "GET")]
        method: String,
        /// Inline request body.
        #[arg(long)]
        data: Option<String>,
        /// Request content type.
        #[arg(long)]
        content_type: Option<String>,
        /// Assert the response status equals this.
        #[arg(long)]
        expect_status: Option<u16>,
        /// Assert the response body contains this substring.
        #[arg(long)]
        expect_body: Option<String>,
    },
    /// Serve a component locally on an HTTP port (the local dev harness).
    #[cfg(feature = "handlers")]
    Dev {
        /// Path to the component `.wasm`.
        #[arg(long)]
        component: std::path::PathBuf,
        /// Port to listen on (127.0.0.1).
        #[arg(long, default_value = "8787")]
        port: u16,
    },
}

/// `function trigger` — cron + queue triggers the server dispatches.
#[derive(Debug, clap::Args)]
struct TriggerArgs {
    #[command(subcommand)]
    command: TriggerCommand,
}

#[derive(Debug, clap::Subcommand)]
enum TriggerCommand {
    /// Add/replace a trigger. Exactly one of `--cron` / `--queue` / `--blob`.
    Add {
        /// Function name.
        name: String,
        /// Trigger id (unique within the function).
        id: String,
        /// A cron schedule (`min hour dom month dow`) — a scheduled invoke.
        #[arg(long, conflicts_with_all = ["queue", "blob"])]
        cron: Option<String>,
        /// A queue topic — invoke the function per message on `fn/<name>/<topic>`.
        #[arg(long, conflicts_with = "blob")]
        queue: Option<String>,
        /// A blobstore prefix — invoke the function when an object under
        /// `fn/<name>/<prefix>` changes (needs a watch-capable storage backend).
        #[arg(long)]
        blob: Option<String>,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
    /// List a function's triggers.
    Ls {
        /// Function name.
        name: String,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove a trigger by id.
    Rm {
        /// Function name.
        name: String,
        /// Trigger id.
        id: String,
        /// Server base URL.
        #[arg(long)]
        server: Option<String>,
    },
}

/// A stored trigger as `/triggers` reports it (id + kind).
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct TriggerView {
    id: String,
    kind: serde_json::Value,
}

/// The stored `Function` a mutating call (`deploy`/`rollback`) echoes back — the
/// full record, of which we only surface the name, active version, and runtime.
#[derive(Debug, Deserialize)]
struct StoredFunction {
    name: String,
    active: String,
    #[serde(default)]
    config: StoredConfig,
}

#[derive(Debug, Default, Deserialize)]
struct StoredConfig {
    #[serde(default)]
    runtime: String,
}

/// A durable invocation record as `/invoke` (async) and `/invocations/:id`
/// report it — the fields the CLI surfaces.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct InvocationRecord {
    id: String,
    status: String,
    #[serde(default)]
    attempts: u32,
    #[serde(default)]
    result: Option<InvocationResultView>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct InvocationResultView {
    status: u16,
}

/// A function's usage aggregate as `/usage` reports it (FA-4).
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct UsageView {
    function: String,
    #[serde(default)]
    invocations: u64,
    #[serde(default)]
    successes: u64,
    #[serde(default)]
    failures: u64,
    #[serde(default)]
    duration_ms_total: u64,
    #[serde(default)]
    bytes_in_total: u64,
    #[serde(default)]
    bytes_out_total: u64,
}

/// The result of a `function` subcommand, rendered by [`crate::output`].
// `Get`/`List` carry the full `FunctionSummary`; a larger result variant is fine
// and clearer than boxing every data payload.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum FunctionOutput {
    /// `function ls` — the functions view.
    List { functions: Vec<FunctionSummary> },
    /// `function get` — one function's detail.
    Get { function: FunctionSummary },
    /// `function get` — no function by that name.
    GetNotFound { name: String },
    /// A function version was deployed.
    Deployed {
        name: String,
        runtime: String,
        /// The full active version id (shortened in the human view).
        version: String,
    },
    /// A function's active version was rolled back.
    RolledBack {
        name: String,
        /// The full active version id (shortened in the human view).
        version: String,
    },
    /// An alias label was pointed at a version.
    Aliased {
        name: String,
        label: String,
        /// The full target version id (shortened in the human view).
        version: String,
    },
    /// A top-level function was removed.
    Removed { name: String },
    /// A synchronous invoke's response: the HTTP status and the raw response
    /// body (written verbatim to stdout for humans; a lossy string in JSON).
    Invoked {
        status: u16,
        #[serde(serialize_with = "serialize_body_lossy")]
        body: Vec<u8>,
    },
    /// An async invoke was queued.
    Queued { id: String, status: String },
    /// `function invocation` — a durable invocation's status/result.
    Invocation { invocation: InvocationRecord },
    /// `function usage` — a function's usage aggregate.
    Usage { usage: UsageView },
    /// A trigger was added.
    TriggerAdded { name: String, id: String },
    /// `function trigger ls` — a function's triggers.
    Triggers { triggers: Vec<TriggerView> },
    /// A trigger was removed.
    TriggerRemoved { name: String, id: String },
    /// `function init` — a project was scaffolded.
    Scaffolded {
        crate_name: String,
        dir: std::path::PathBuf,
    },
    /// `function build` — a component was produced, checked and stamped.
    Built {
        component: std::path::PathBuf,
        /// The `requires` derived from what the component uses (stamped into it).
        requires: Vec<String>,
        /// The SDK handlers it registers.
        handlers: usize,
        /// The deploy `imports` its imports need granted (what its project-config entry lists).
        imports: Vec<String>,
        /// The triggers it declares (a `function deploy` must grant each).
        triggers: Vec<boatramp_core::declared_trigger::DeclaredTrigger>,
    },
    /// `function routes` — the handlers a component registers.
    Routes(RoutesView),
    /// `function test` — the harness ran one request and the assertions passed.
    #[cfg(feature = "handlers")]
    TestResult { status: u16, body: String },
}

impl crate::output::Rendered for FunctionOutput {
    fn render_human(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        match self {
            Self::List { functions } => {
                if functions.is_empty() {
                    return writeln!(w, "no functions");
                }
                for f in functions {
                    writeln!(
                        w,
                        "{}  [{}]  {}  {}",
                        f.name,
                        f.runtime,
                        short(&f.version),
                        f.triggers.join(", ")
                    )?;
                }
                Ok(())
            }
            Self::Get { function } => write_function(function, w),
            Self::GetNotFound { name } => writeln!(w, "no function {name:?}"),
            Self::Deployed {
                name,
                runtime,
                version,
            } => writeln!(w, "deployed {name}  [{runtime}]  {}", short(version)),
            Self::RolledBack { name, version } => {
                writeln!(w, "rolled {name} back to {}", short(version))
            }
            Self::Aliased {
                name,
                label,
                version,
            } => writeln!(w, "aliased {name}:{label} -> {}", short(version)),
            Self::Removed { name } => writeln!(w, "removed {name}"),
            // Write the function's response body verbatim (status rides the JSON shape).
            Self::Invoked { body, .. } => w.write_all(body),
            Self::Queued { id, status } => writeln!(w, "queued {id} [{status}]"),
            Self::Invocation { invocation } => {
                writeln!(
                    w,
                    "{}  [{}]  attempts={}",
                    invocation.id, invocation.status, invocation.attempts
                )?;
                if let Some(result) = &invocation.result {
                    writeln!(w, "  result: HTTP {}", result.status)?;
                }
                Ok(())
            }
            Self::Usage { usage } => {
                writeln!(w, "{}", usage.function)?;
                writeln!(
                    w,
                    "  invocations: {} ({} ok, {} failed)",
                    usage.invocations, usage.successes, usage.failures
                )?;
                writeln!(w, "  duration:    {} ms total", usage.duration_ms_total)?;
                writeln!(
                    w,
                    "  bytes:       {} in / {} out",
                    usage.bytes_in_total, usage.bytes_out_total
                )
            }
            Self::TriggerAdded { name, id } => writeln!(w, "added trigger {name}/{id}"),
            Self::Triggers { triggers } => {
                if triggers.is_empty() {
                    return writeln!(w, "no triggers");
                }
                for t in triggers {
                    let kind = t.kind.get("type").and_then(|v| v.as_str()).unwrap_or("?");
                    writeln!(w, "{}  [{}]", t.id, kind)?;
                }
                Ok(())
            }
            Self::TriggerRemoved { name, id } => {
                writeln!(w, "removed trigger {name}/{id}")
            }
            Self::Scaffolded { crate_name, dir } => {
                writeln!(w, "scaffolded {crate_name} in {}", dir.display())?;
                if dir.join("package.json").is_file() {
                    writeln!(
                        w,
                        "  next: cd {} && npm install && boatramp function build\n  \
                         (commit the package-lock.json npm install writes; use `npm ci` in CI)",
                        dir.display()
                    )
                } else {
                    writeln!(w, "  next: cd {} && boatramp function build", dir.display())
                }
            }
            Self::Built {
                component,
                requires,
                handlers,
                imports,
                triggers,
            } => {
                writeln!(w, "built {}", component.display())?;
                if *handlers > 0 {
                    writeln!(
                        w,
                        "  handlers: {handlers} registered (all declared handlers present)"
                    )?;
                }
                writeln!(
                    w,
                    "  requires: {}",
                    if requires.is_empty() {
                        "(none)".to_string()
                    } else {
                        requires.join(", ")
                    }
                )?;
                writeln!(
                    w,
                    "  imports: {}",
                    if imports.is_empty() {
                        "(none to grant)".to_string()
                    } else {
                        format!(
                            "{} — list these in the component's `imports` (sync refuses an entry that does not)",
                            imports.join(", ")
                        )
                    }
                )?;
                if !triggers.is_empty() {
                    writeln!(
                        w,
                        "  triggers: {} — granted at deploy, or the deploy is refused",
                        triggers
                            .iter()
                            .map(boatramp_core::declared_trigger::DeclaredTrigger::label)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )?;
                }
                writeln!(
                    w,
                    "  deploy: boatramp function deploy <name> --component {}{}",
                    component.display(),
                    triggers
                        .iter()
                        .map(|t| format!(" {}", t.grant_hint()))
                        .collect::<String>()
                )
            }
            Self::Routes(view) => view.render(w),
            #[cfg(feature = "handlers")]
            Self::TestResult { status, body } => {
                writeln!(w, "HTTP {status}")?;
                write!(w, "{body}")?;
                if !body.ends_with('\n') {
                    writeln!(w)?;
                }
                writeln!(w, "ok")
            }
        }
    }
}

/// Serialize a raw response body as a (lossy) UTF-8 string for JSON consumers.
fn serialize_body_lossy<S>(body: &[u8], s: S) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    s.serialize_str(&String::from_utf8_lossy(body))
}

/// Write one function's detail view (`function get`).
fn write_function(f: &FunctionSummary, w: &mut dyn std::io::Write) -> std::io::Result<()> {
    writeln!(w, "{}", f.name)?;
    writeln!(w, "  runtime: {}", f.runtime)?;
    writeln!(w, "  version: {}", f.version)?;
    // The effective in-site tenancy so an operator can confirm pass-vs-deny without
    // probing. `None` ⇒ the route declares no tenancy (inherits the site decision).
    match &f.tenancy {
        Some(t) => {
            let mut parts = vec![format!("mode={}", t.mode)];
            if let Some(c) = &t.column {
                parts.push(format!("column={c}"));
            }
            if let Some(r) = &t.read {
                parts.push(format!("read={r}"));
            }
            if let Some(wr) = &t.write {
                parts.push(format!("write={wr}"));
            }
            if let Some(u) = &t.on_unresolved {
                parts.push(format!("on_unresolved={u}"));
            }
            writeln!(w, "  tenancy: {}", parts.join(" "))?;
        }
        None => writeln!(w, "  tenancy: (none — inherits the site decision)")?,
    }
    for t in &f.triggers {
        writeln!(w, "  trigger: {t}")?;
    }
    Ok(())
}

/// Run the `function` subcommand.
pub async fn run(args: FunctionArgs, config: &ProjectConfig) -> Result<FunctionOutput> {
    // Honor `--project`: every function URL is scoped to the collection segment
    // (`functions` for default, else `projects/<proj>/functions`), so `--project` is
    // no longer silently dropped on the deploy/config path.
    let seg = client::project_seg(&client::resolve_project(config), "functions");
    let out = match args.command {
        FunctionCommand::Ls { site, server } => {
            let funcs = fetch(server, site, config).await?;
            FunctionOutput::List { functions: funcs }
        }
        FunctionCommand::Get { name, server } => {
            let funcs = fetch(server, None, config).await?;
            match funcs.into_iter().find(|f| f.name == name) {
                Some(f) => FunctionOutput::Get { function: f },
                None => FunctionOutput::GetNotFound { name },
            }
        }
        FunctionCommand::Deploy {
            name,
            component,
            runtime,
            webhook_secret_env,
            webhook_publish,
            grant_triggers,
            webhook_timestamp_tolerance_secs,
            server,
        } => {
            let mut grants = boatramp_core::declared_trigger::TriggerGrants::default();
            for g in &grant_triggers {
                grants.add(g).map_err(FunctionError::GrantTrigger)?;
            }
            let (server, http) = client::connect(server, config)?;
            let cp = client::ControlPlane::new(
                server.clone(),
                http.clone(),
                client::resolve_project(config),
            );
            // Upload the component first; the server rejects a deploy whose blob is
            // absent, so this is content-addressed staging, not a second round-trip.
            // A component built without `function build` (bare `cargo build` / `npm run
            // build`) carries no derived `requires` yet: stamp it now (after the same
            // handler-registration check) so the host's deploy admission sees its needs.
            let bytes = tokio::fs::read(&component).await?;
            let hash = match inspect::inspect(&bytes) {
                Ok(insp) if insp.stamped_requires().is_none() => {
                    let (stamped, requires, _) = check_and_stamp(&bytes)?;
                    tracing::info!(
                        "stamped derived requires [{}] into the uploaded component",
                        requires.join(", ")
                    );
                    cp.put_bytes_blob(stamped).await?
                }
                Ok(_) => cp.put_file_blob(&component).await?,
                Err(why) => {
                    tracing::warn!(
                        "not stamping requires: {why} (uploading {} as-is)",
                        component.display()
                    );
                    cp.put_file_blob(&component).await?
                }
            };
            let mut cfg = serde_json::Map::new();
            if let Some(r) = &runtime {
                cfg.insert("runtime".to_string(), serde_json::json!(r));
            }
            if let Some(secret_env) = &webhook_secret_env {
                let mut webhook = serde_json::Map::new();
                webhook.insert("secret_env".to_string(), serde_json::json!(secret_env));
                if let Some(topic) = &webhook_publish {
                    webhook.insert("publish".to_string(), serde_json::json!(topic));
                }
                if let Some(tolerance) = webhook_timestamp_tolerance_secs {
                    webhook.insert(
                        "timestamp_tolerance_secs".to_string(),
                        serde_json::json!(tolerance),
                    );
                }
                cfg.insert("webhook".to_string(), serde_json::Value::Object(webhook));
            }
            if !grants.is_empty() {
                cfg.insert(
                    "trigger_grants".to_string(),
                    serde_json::to_value(&grants).unwrap_or_default(),
                );
            }
            // Top-level functions carry their own version line (decision 3).
            let body = serde_json::json!({
                "component": hash,
                "config": serde_json::Value::Object(cfg),
                "lifecycle": "independent",
            });
            let resp = http
                .put(format!("{server}/api/{seg}/{name}"))
                .json(&body)
                .send()
                .await?;
            // A refusal (e.g. a capability the host does not implement) carries the host's own
            // explanation: surface it instead of a bare HTTP status.
            if resp.status().is_client_error() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(FunctionError::Client(client::ClientError::Refused(
                    format!("deploy refused ({status}): {}", text.trim()),
                )));
            }
            let f: StoredFunction = resp.error_for_status()?.json().await?;
            FunctionOutput::Deployed {
                name: f.name,
                runtime: f.config.runtime,
                version: f.active,
            }
        }
        FunctionCommand::Rollback { name, to, server } => {
            let (server, http) = client::connect(server, config)?;
            let f: StoredFunction = http
                .post(format!("{server}/api/{seg}/{name}/rollback"))
                .json(&serde_json::json!({ "to": to }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            FunctionOutput::RolledBack {
                name: f.name,
                version: f.active,
            }
        }
        FunctionCommand::Alias {
            name,
            label,
            version,
            server,
        } => {
            let (server, http) = client::connect(server, config)?;
            http.put(format!("{server}/api/{seg}/{name}/aliases/{label}"))
                .json(&serde_json::json!({ "version": version }))
                .send()
                .await?
                .error_for_status()?;
            FunctionOutput::Aliased {
                name,
                label,
                version,
            }
        }
        FunctionCommand::Rm { name, server } => {
            let (server, http) = client::connect(server, config)?;
            http.delete(format!("{server}/api/{seg}/{name}"))
                .send()
                .await?
                .error_for_status()?;
            FunctionOutput::Removed { name }
        }
        FunctionCommand::Invoke {
            name,
            data,
            data_file,
            content_type,
            r#async,
            idempotency_key,
            version,
            server,
        } => {
            let (server, http) = client::connect(server, config)?;
            let body = read_invoke_body(data, data_file).await?;
            let mut qs: Vec<String> = Vec::new();
            if r#async {
                qs.push("mode=async".to_string());
            }
            if let Some(v) = &version {
                qs.push(format!("version={v}"));
            }
            let url = if qs.is_empty() {
                format!("{server}/api/{seg}/{name}/invoke")
            } else {
                format!("{server}/api/{seg}/{name}/invoke?{}", qs.join("&"))
            };
            let mut req = http.post(url).body(body);
            if let Some(ct) = &content_type {
                req = req.header("content-type", ct.as_str());
            }
            if let Some(key) = &idempotency_key {
                req = req.header("idempotency-key", key.as_str());
            }
            let resp = req.send().await?;
            let status = resp.status();
            let bytes = resp.bytes().await?;
            if r#async {
                // 202 + a JSON invocation record: surface the id to poll.
                match serde_json::from_slice::<InvocationRecord>(&bytes) {
                    Ok(inv) => FunctionOutput::Queued {
                        id: inv.id,
                        status: inv.status,
                    },
                    Err(_) => {
                        // The 202 body was not a parseable record: surface it as a
                        // diagnostic (was an stderr print); nothing structured follows.
                        tracing::warn!("{}", String::from_utf8_lossy(&bytes));
                        FunctionOutput::Invoked {
                            status: status.as_u16(),
                            body: Vec::new(),
                        }
                    }
                }
            } else {
                // The response body is the result (rendered verbatim to stdout). Note a
                // non-success status on stderr (a control-plane 404/401, or the guest's own).
                if !status.is_success() {
                    tracing::warn!("invoke returned HTTP {}", status.as_u16());
                }
                FunctionOutput::Invoked {
                    status: status.as_u16(),
                    body: bytes.to_vec(),
                }
            }
        }
        FunctionCommand::Invocation { name, id, server } => {
            let (server, http) = client::connect(server, config)?;
            let inv: InvocationRecord = http
                .get(format!("{server}/api/{seg}/{name}/invocations/{id}"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            FunctionOutput::Invocation { invocation: inv }
        }
        FunctionCommand::Usage { name, server } => {
            let (server, http) = client::connect(server, config)?;
            let usage: UsageView = http
                .get(format!("{server}/api/{seg}/{name}/usage"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            FunctionOutput::Usage { usage }
        }
        FunctionCommand::Trigger(args) => run_trigger(args, config).await?,
        FunctionCommand::Init {
            name,
            lang,
            dir,
            sdk_path,
        } => {
            let sdk = match sdk_path {
                Some(p) => scaffold::SdkSource::Checkout(std::fs::canonicalize(&p).unwrap_or(p)),
                None => scaffold::SdkSource::Published,
            };
            let scaffolded = init_project(&name, &lang, dir, &sdk)?;
            FunctionOutput::Scaffolded {
                crate_name: scaffolded.crate_name,
                dir: scaffolded.dir,
            }
        }
        FunctionCommand::Build { dir } => {
            let component = build_project(dir).await?;
            let bytes = tokio::fs::read(&component).await?;
            let (stamped, requires, handlers) = check_and_stamp(&bytes)?;
            let insp = inspect::inspect(&stamped).map_err(FunctionError::Inspect)?;
            let imports = insp.grant_tokens();
            let triggers = insp.declared_triggers;
            // Replace atomically (a new inode: never write through a hard link into cargo's deps/).
            let tmp = component.with_extension("wasm.stamping");
            tokio::fs::write(&tmp, &stamped).await?;
            tokio::fs::rename(&tmp, &component).await?;
            FunctionOutput::Built {
                component,
                requires,
                handlers,
                imports,
                triggers,
            }
        }
        FunctionCommand::Routes {
            component,
            dir,
            function,
            server,
        } => {
            let component = match component {
                Some(c) => c,
                None => {
                    locate_rust_component(&dir.unwrap_or_else(|| std::path::PathBuf::from(".")))
                        .await?
                }
            };
            let bytes = tokio::fs::read(&component).await?;
            let mut view = RoutesView::of(component, &bytes)?;
            if let Some(name) = function {
                let (server, http) = client::connect(server, config)?;
                let stored: Vec<StoredTrigger> = http
                    .get(format!("{server}/api/{seg}/{name}/triggers"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                view.mark_registered(&stored);
            }
            FunctionOutput::Routes(view)
        }
        #[cfg(feature = "handlers")]
        FunctionCommand::Test {
            component,
            path,
            method,
            data,
            content_type,
            expect_status,
            expect_body,
        } => {
            harness::test_component(
                component,
                &path,
                &method,
                data,
                content_type,
                expect_status,
                expect_body,
            )
            .await?
        }
        #[cfg(feature = "handlers")]
        FunctionCommand::Dev { component, port } => {
            // A long-running local dev server: it only ever returns on error.
            match harness::dev_serve(component, port).await? {}
        }
    };
    Ok(out)
}

/// The handler-registration completeness check, then the `requires` stamp: the stamped bytes,
/// the derived tokens, and the number of SDK handlers.
fn check_and_stamp(bytes: &[u8]) -> Result<(Vec<u8>, Vec<String>, usize)> {
    let insp = inspect::inspect(bytes).map_err(FunctionError::Inspect)?;
    let check = insp.completeness();
    if !check.ok() {
        return Err(FunctionError::Incomplete(check.message()));
    }
    let handlers = insp.declared().len();
    let (stamped, requires) = inspect::stamp(bytes).map_err(FunctionError::Inspect)?;
    Ok((stamped, requires, handlers))
}

/// One handler row of `function routes`.
#[derive(Debug, Serialize)]
pub struct RouteRow {
    /// `module::fn`.
    pub function: String,
    /// Source location.
    pub file: String,
    pub line: u32,
    /// The route pattern (`None` for `#[http]`, which receives every request).
    pub route: Option<String>,
    /// Allowed methods (empty = any).
    pub methods: Vec<String>,
    /// A `#[consumer]`'s topic pattern (`""` = the topic-less one, which takes what no pattern
    /// claims); `None` for an HTTP handler.
    pub consumer: Option<String>,
    /// A `#[session]` handler.
    pub session: bool,
    /// A `#[tcp_connection]` handler.
    pub tcp: bool,
    /// `required` / `optional`.
    pub caller: String,
    pub authorize: Option<String>,
    pub streaming: bool,
    /// The handler's registration marker is in the component (it will be dispatched to).
    pub registered: bool,
}

/// `function routes`: a component's declared handlers vs what it registers, plus its `requires`.
#[derive(Debug, Serialize)]
pub struct RoutesView {
    pub component: std::path::PathBuf,
    /// The entry points the component exposes (its exported interfaces, unversioned) — exactly the
    /// kinds of handler it declares.
    pub entry_points: Vec<String>,
    pub routes: Vec<RouteRow>,
    /// Registration markers with no manifest declaration.
    pub undeclared: Vec<String>,
    /// Other handler-set problems (e.g. `#[http]` mixed with routes).
    pub problems: Vec<String>,
    /// Declared == registered and no problems.
    pub complete: bool,
    /// The `requires` derived from what the component uses now.
    pub derived_requires: Vec<String>,
    /// The `requires` a build stamped into it (`None`: not stamped yet).
    pub stamped_requires: Option<Vec<String>>,
    /// The deploy `imports` its imports need granted.
    pub imports: Vec<String>,
    /// The triggers the component declares, each with the grant a deploy needs.
    pub triggers: Vec<TriggerRow>,
}

/// One declared trigger of `function routes`.
#[derive(Debug, Serialize)]
pub struct TriggerRow {
    /// `cron */5 * * * *`, `queue bus:orders`, …
    pub trigger: String,
    /// The `function deploy` argument that grants it.
    pub grant: String,
    /// With `--function`: whether the deployed function has it registered (`None`: not checked,
    /// or a webhook — granted by the function's webhook config, not a stored trigger).
    pub registered: Option<bool>,
    #[serde(skip)]
    stored_id: Option<String>,
}

/// A stored trigger as `GET /api/functions/:name/triggers` lists it (the id is all we compare).
#[derive(Debug, Deserialize)]
struct StoredTrigger {
    id: String,
}

impl RoutesView {
    /// Mark each declared trigger registered (or not) on the deployed function.
    fn mark_registered(&mut self, stored: &[StoredTrigger]) {
        for row in &mut self.triggers {
            if let Some(id) = &row.stored_id {
                row.registered = Some(stored.iter().any(|s| &s.id == id));
            }
        }
    }

    fn of(component: std::path::PathBuf, bytes: &[u8]) -> Result<Self> {
        let insp = inspect::inspect(bytes).map_err(FunctionError::Inspect)?;
        let check = insp.completeness();
        let mut routes: Vec<RouteRow> = insp
            .declared()
            .into_iter()
            .map(|(h, line)| RouteRow {
                function: h.function.clone(),
                file: h.file.clone(),
                line: h.line,
                route: h.route.clone(),
                methods: h.methods.clone(),
                consumer: h.consumer.clone(),
                session: h.session,
                tcp: h.tcp,
                caller: h.caller.clone(),
                authorize: line.authorize.clone(),
                streaming: line.streaming,
                registered: insp.registered.contains(&h.function),
            })
            .collect();
        routes.sort_by(|a, b| (&a.route, &a.function).cmp(&(&b.route, &b.function)));
        Ok(Self {
            component,
            entry_points: insp.exports.iter().cloned().collect(),
            routes,
            undeclared: check.undeclared.clone(),
            problems: check.problems.clone(),
            complete: check.ok(),
            derived_requires: insp.derived_requires(),
            stamped_requires: insp.stamped_requires(),
            imports: insp.grant_tokens(),
            triggers: insp
                .declared_triggers
                .iter()
                .map(|t| TriggerRow {
                    trigger: t.label(),
                    grant: t.grant_hint(),
                    registered: None,
                    stored_id: t.to_kind().map(|_| t.stored_id()),
                })
                .collect(),
        })
    }

    fn render(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(w, "component: {}", self.component.display())?;
        writeln!(
            w,
            "entry points: {}",
            if self.entry_points.is_empty() {
                "(none)".to_string()
            } else {
                self.entry_points.join(", ")
            }
        )?;
        if self.routes.is_empty() && self.undeclared.is_empty() {
            writeln!(
                w,
                "  no SDK handlers (#[handler] / #[http] / #[consumer]) declared"
            )?;
        } else {
            let rows: Vec<[String; 7]> = self
                .routes
                .iter()
                .map(|r| {
                    [
                        match (&r.consumer, &r.route) {
                            _ if r.session => "(session)".to_string(),
                            _ if r.tcp => "(tcp connection)".to_string(),
                            (Some(t), _) if t.is_empty() => "consume (any topic)".to_string(),
                            (Some(t), _) => format!("consume {t}"),
                            (None, Some(route)) => route.clone(),
                            (None, None) => "(every request)".to_string(),
                        },
                        if r.consumer.is_some() || r.session || r.tcp {
                            "-".to_string()
                        } else {
                            inspect::method_list(&r.methods)
                        },
                        format!("{}  {}:{}", r.function, r.file, r.line),
                        r.caller.clone(),
                        r.authorize.clone().unwrap_or_else(|| "-".into()),
                        if r.streaming { "stream" } else { "-" }.to_string(),
                        if r.registered { "✓" } else { "✗" }.to_string(),
                    ]
                })
                .collect();
            let head = [
                "ROUTE",
                "METHODS",
                "HANDLER",
                "CALLER",
                "AUTHORIZE",
                "STREAM",
                "REGISTERED",
            ];
            let mut width = head.map(|h| h.chars().count());
            for r in &rows {
                for (i, c) in r.iter().enumerate() {
                    width[i] = width[i].max(c.chars().count());
                }
            }
            let line = |cells: Vec<String>| {
                cells
                    .iter()
                    .enumerate()
                    .map(|(i, c)| format!("{c:<w$}", w = width[i]))
                    .collect::<Vec<_>>()
                    .join("  ")
                    .trim_end()
                    .to_string()
            };
            writeln!(
                w,
                "  {}",
                line(head.iter().map(|h| (*h).to_string()).collect())
            )?;
            for r in rows {
                writeln!(w, "  {}", line(r.to_vec()))?;
            }
            for f in &self.undeclared {
                writeln!(w, "  ✗ registered but not declared in the manifest: {f}")?;
            }
            for p in &self.problems {
                writeln!(w, "  ✗ {p}")?;
            }
            let ok = self.routes.iter().filter(|r| r.registered).count();
            if self.complete {
                writeln!(
                    w,
                    "✓ every declared handler is registered ({ok}/{})",
                    self.routes.len()
                )?;
            } else {
                let missing: Vec<_> = self
                    .routes
                    .iter()
                    .filter(|r| !r.registered)
                    .map(|r| r.function.as_str())
                    .collect();
                writeln!(
                    w,
                    "✗ declared != registered ({ok}/{} registered){}",
                    self.routes.len(),
                    if missing.is_empty() {
                        String::new()
                    } else {
                        format!("; never dispatched: {}", missing.join(", "))
                    }
                )?;
            }
        }
        let list = |t: &[String]| {
            if t.is_empty() {
                "(none)".to_string()
            } else {
                t.join(", ")
            }
        };
        writeln!(w, "imports to grant: {}", list(&self.imports))?;
        if self.triggers.is_empty() {
            writeln!(w, "triggers declared: (none)")?;
        } else {
            writeln!(
                w,
                "triggers declared (granted at deploy, or the deploy is refused):"
            )?;
            for t in &self.triggers {
                let state = match t.registered {
                    Some(true) => "  ✓ registered",
                    Some(false) => "  ✗ not registered",
                    None => "",
                };
                writeln!(w, "  {}  grant: {}{state}", t.trigger, t.grant)?;
            }
        }
        writeln!(w, "requires (derived): {}", list(&self.derived_requires))?;
        match &self.stamped_requires {
            Some(s) if *s == self.derived_requires => {
                writeln!(w, "requires (stamped): {}", list(s))
            }
            Some(s) => writeln!(
                w,
                "requires (stamped): {}  ✗ differs from the derivation — rebuild with `boatramp function build`",
                list(s)
            ),
            None => writeln!(
                w,
                "requires (stamped): not stamped — `boatramp function build` (or `function deploy`) stamps it"
            ),
        }
    }
}

/// Run the `function trigger` subcommand.
async fn run_trigger(args: TriggerArgs, config: &ProjectConfig) -> Result<FunctionOutput> {
    let seg = client::project_seg(&client::resolve_project(config), "functions");
    let out = match args.command {
        TriggerCommand::Add {
            name,
            id,
            cron,
            queue,
            blob,
            server,
        } => {
            let (server, http) = client::connect(server, config)?;
            let kind = match (cron, queue, blob) {
                (Some(schedule), None, None) => {
                    serde_json::json!({ "type": "cron", "schedule": schedule })
                }
                (None, Some(topic), None) => {
                    serde_json::json!({ "type": "queue", "topic": topic })
                }
                (None, None, Some(prefix)) => {
                    serde_json::json!({ "type": "blob", "prefix": prefix })
                }
                _ => return Err(FunctionError::BadTrigger),
            };
            http.put(format!("{server}/api/{seg}/{name}/triggers/{id}"))
                .json(&kind)
                .send()
                .await?
                .error_for_status()?;
            FunctionOutput::TriggerAdded { name, id }
        }
        TriggerCommand::Ls { name, server } => {
            let (server, http) = client::connect(server, config)?;
            let list: Vec<TriggerView> = http
                .get(format!("{server}/api/{seg}/{name}/triggers"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            FunctionOutput::Triggers { triggers: list }
        }
        TriggerCommand::Rm { name, id, server } => {
            let (server, http) = client::connect(server, config)?;
            http.delete(format!("{server}/api/{seg}/{name}/triggers/{id}"))
                .send()
                .await?
                .error_for_status()?;
            FunctionOutput::TriggerRemoved { name, id }
        }
    };
    Ok(out)
}

/// Read the invoke request body: `--data` inline, `--data-file <path>` (`-` =
/// stdin), or empty when neither is given.
async fn read_invoke_body(
    data: Option<String>,
    data_file: Option<std::path::PathBuf>,
) -> Result<Vec<u8>> {
    if let Some(inline) = data {
        return Ok(inline.into_bytes());
    }
    let Some(path) = data_file else {
        return Ok(Vec::new());
    };
    if path.as_os_str() == "-" {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        tokio::io::stdin().read_to_end(&mut buf).await?;
        Ok(buf)
    } else {
        Ok(tokio::fs::read(&path).await?)
    }
}

/// The local single-function harness (FA-7): run a scaffolded component through
/// the engine in-process — `function test` (one request + asserts) and
/// `function dev` (a local HTTP server). Only the no-capability request path is
/// wired (the template's shape); capability-backed local testing is future.
#[cfg(feature = "handlers")]
mod harness {
    use super::{FunctionError, FunctionOutput, Result};
    use boatramp_handlers::{Bindings, HandlerEngine, Limits};
    use http_body_util::{BodyExt, Full};

    /// The engine's compile-cache key for a locally-run component (one per run).
    const LOCAL_HASH: &str = "function-local";

    /// Run `component` against one request; assert, and return the response for
    /// rendering. Assertion failures are reported as diagnostics (stderr) and
    /// turn into a [`FunctionError::HarnessFailed`].
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn test_component(
        component: std::path::PathBuf,
        path: &str,
        method: &str,
        data: Option<String>,
        content_type: Option<String>,
        expect_status: Option<u16>,
        expect_body: Option<String>,
    ) -> Result<FunctionOutput> {
        let wasm = tokio::fs::read(&component).await?;
        let engine = HandlerEngine::new(Limits::default(), 4).map_err(harness_err)?;
        let (status, body) = run_once(
            &engine,
            &wasm,
            method,
            path,
            content_type.as_deref(),
            data.unwrap_or_default().into_bytes(),
        )
        .await?;
        let text = String::from_utf8_lossy(&body);

        let mut ok = true;
        if let Some(exp) = expect_status
            && status != exp
        {
            tracing::warn!("FAIL: expected status {exp}, got {status}");
            ok = false;
        }
        if let Some(sub) = &expect_body
            && !text.contains(sub.as_str())
        {
            tracing::warn!("FAIL: body does not contain {sub:?}");
            ok = false;
        }
        if ok {
            Ok(FunctionOutput::TestResult {
                status,
                body: text.into_owned(),
            })
        } else {
            Err(FunctionError::HarnessFailed)
        }
    }

    /// Serve `component` locally on `127.0.0.1:<port>` until interrupted. Each
    /// request runs the component; the response is buffered (fine for local dev).
    /// Only ever returns on error (hence the uninhabited `Ok` type).
    pub(super) async fn dev_serve(
        component: std::path::PathBuf,
        port: u16,
    ) -> Result<std::convert::Infallible> {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::sync::Arc;

        let wasm = Arc::new(tokio::fs::read(&component).await?);
        let engine = Arc::new(HandlerEngine::new(Limits::default(), 16).map_err(harness_err)?);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
        tracing::info!(
            "serving {} on http://127.0.0.1:{port}  (Ctrl-C to stop)",
            component.display()
        );

        loop {
            let (stream, _) = listener.accept().await?;
            let io = TokioIo::new(stream);
            let engine = engine.clone();
            let wasm = wasm.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let engine = engine.clone();
                    let wasm = wasm.clone();
                    async move {
                        let response = match engine
                            .serve(LOCAL_HASH, &wasm, req, Bindings::new("fn/local"))
                            .await
                        {
                            Ok(resp) => {
                                let (parts, body) = resp.into_parts();
                                let bytes = body
                                    .collect()
                                    .await
                                    .map(http_body_util::Collected::to_bytes)
                                    .unwrap_or_default();
                                http::Response::from_parts(parts, Full::new(bytes))
                            }
                            Err(err) => http::Response::builder()
                                .status(500)
                                .body(Full::new(bytes::Bytes::from(format!(
                                    "function error: {err:?}\n"
                                ))))
                                .unwrap(),
                        };
                        Ok::<_, std::convert::Infallible>(response)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    }

    /// Run one request through the engine → (status, body bytes).
    async fn run_once(
        engine: &HandlerEngine,
        wasm: &[u8],
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>)> {
        let mut builder = http::Request::builder()
            .method(method)
            .uri(format!("http://localhost{path}"));
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        let request = builder
            .body(Full::new(bytes::Bytes::from(body)))
            .map_err(harness_err)?;
        let response = engine
            .serve(LOCAL_HASH, wasm, request, Bindings::new("fn/local"))
            .await
            .map_err(|e| FunctionError::Harness(format!("{e:?}")))?;
        let status = response.status().as_u16();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| FunctionError::Harness(format!("{e:?}")))?
            .to_bytes();
        Ok((status, bytes.to_vec()))
    }

    fn harness_err<E: std::fmt::Display>(err: E) -> FunctionError {
        FunctionError::Harness(err.to_string())
    }
}

/// Fetch the functions view (all sites, or one with `?site=`).
async fn fetch(
    server: Option<String>,
    site: Option<String>,
    config: &ProjectConfig,
) -> Result<Vec<FunctionSummary>> {
    let server = client::resolve_server(server, config)?;
    let http = client::http_client(client::token(config).as_deref());
    let seg = client::project_seg(&client::resolve_project(config), "functions");
    let url = match &site {
        Some(s) => format!("{server}/api/{seg}?site={s}"),
        None => format!("{server}/api/{seg}"),
    };
    Ok(http
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

/// Shorten a version id for display (drop the `sha256:` tag, keep 12 chars).
fn short(id: &str) -> &str {
    let id = id.strip_prefix("sha256:").unwrap_or(id);
    &id[..id.len().min(12)]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `function routes` renders the route table with a registration column and the derived vs
    /// stamped `requires`, and shows the diff when a declared handler is not registered.
    #[test]
    fn routes_view_renders_the_table_and_the_diff() {
        const ORDERS: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/orders.wasm");
        let render = |bytes: &[u8]| {
            let view = RoutesView::of("orders.wasm".into(), bytes).unwrap();
            let mut out = Vec::new();
            view.render(&mut out).unwrap();
            (view, String::from_utf8(out).unwrap())
        };
        let (view, text) = render(ORDERS);
        assert!(view.complete);
        assert_eq!(view.routes.len(), 7);
        assert!(text.contains("ROUTE"), "{text}");
        assert!(
            text.lines().any(|l| l.contains("/orders/:id/pay")
                && l.contains("POST")
                && l.contains("required")
                && l.contains("role(staff)")
                && l.ends_with('✓')),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|l| l.contains("/orders/:id/events") && l.contains("stream")),
            "{text}"
        );
        assert!(
            text.contains("✓ every declared handler is registered (7/7)"),
            "{text}"
        );
        assert!(text.contains("requires (derived): orm-own-pref, orm-subquery, streaming"));
        assert!(text.contains("requires (stamped): orm-own-pref, orm-subquery, streaming"));

        let mut dropped = ORDERS.to_vec();
        let from = b"\0BRHANDLER:boatramp_example_orders::pay\0";
        let at = dropped.windows(from.len()).position(|w| w == from).unwrap();
        dropped[at + 1] = b'X';
        let (view, text) = render(&dropped);
        assert!(!view.complete);
        assert!(
            text.lines()
                .any(|l| l.contains("/orders/:id/pay") && l.ends_with('✗')),
            "{text}"
        );
        assert!(
            text.contains("✗ declared != registered (6/7 registered); never dispatched: boatramp_example_orders::pay"),
            "{text}"
        );
    }

    #[test]
    fn sanitizes_crate_names() {
        assert_eq!(sanitize_crate_name("My Cool Fn"), "my-cool-fn");
        assert_eq!(sanitize_crate_name("resize_images"), "resize-images");
        assert_eq!(sanitize_crate_name("  --Foo.Bar--  "), "foo-bar");
        assert_eq!(sanitize_crate_name("!!!"), "function");
    }

    #[test]
    fn init_scaffolds_a_buildable_tree() {
        let root = std::env::temp_dir().join(format!("boatramp-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        init_project(
            "My Cool Fn",
            "rust",
            Some(root.clone()),
            &scaffold::SdkSource::Published,
        )
        .unwrap();
        let proj = root.join("my-cool-fn");

        // The manifest is written (not the `.tmpl`), with the name substituted.
        let cargo = std::fs::read_to_string(proj.join("Cargo.toml")).unwrap();
        assert!(cargo.contains("name = \"my-cool-fn\""));
        assert!(!cargo.contains("BOATRAMP_FUNCTION_NAME"));
        assert!(!proj.join("Cargo.toml.tmpl").exists());
        // An SDK project: the published SDK at this CLI's version, no hand-copied WIT.
        assert!(
            cargo.contains(&format!("boatramp-sdk = \"{}\"", env!("CARGO_PKG_VERSION"))),
            "{cargo}"
        );
        assert!(
            std::fs::read_to_string(proj.join("src/lib.rs"))
                .unwrap()
                .contains("#[boatramp_sdk::handler")
        );
        assert!(!proj.join("wit").exists());
        assert!(proj.join(".gitignore").exists());
        // `--sdk-path` points the dependency at a checkout's SDK (and must be one).
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let repo = std::fs::canonicalize(repo).unwrap();
        init_project(
            "local",
            "rust",
            Some(root.clone()),
            &scaffold::SdkSource::Checkout(repo.clone()),
        )
        .unwrap();
        let local = std::fs::read_to_string(root.join("local/Cargo.toml")).unwrap();
        assert!(
            local.contains(&format!(
                "boatramp-sdk = {{ path = {:?} }}",
                repo.join("crates/boatramp-sdk").display().to_string()
            )),
            "{local}"
        );
        assert!(matches!(
            init_project(
                "nope",
                "rust",
                Some(root.clone()),
                &scaffold::SdkSource::Checkout(root.clone())
            ),
            Err(FunctionError::SdkPath(_))
        ));

        // Refuses an unknown language and an existing directory.
        assert!(matches!(
            init_project(
                "x",
                "cobol",
                Some(root.clone()),
                &scaffold::SdkSource::Published
            ),
            Err(FunctionError::UnknownLang(_))
        ));
        assert!(matches!(
            init_project(
                "My Cool Fn",
                "rust",
                Some(root.clone()),
                &scaffold::SdkSource::Published
            ),
            Err(FunctionError::AlreadyExists(_))
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn init_scaffolds_a_js_tree() {
        let root = std::env::temp_dir().join(format!("boatramp-initjs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        init_project(
            "My JS Fn",
            "js",
            Some(root.clone()),
            &scaffold::SdkSource::Published,
        )
        .unwrap();
        let proj = root.join("my-js-fn");

        // The manifest is written (not the `.tmpl`), name substituted.
        let pkg = std::fs::read_to_string(proj.join("package.json")).unwrap();
        assert!(pkg.contains("\"name\": \"my-js-fn\""));
        assert!(!pkg.contains("BOATRAMP_FUNCTION_NAME"));
        assert!(!proj.join("package.json.tmpl").exists());
        // An SDK project: `@boatramp/sdk` at this CLI's version, the TS entry, no WIT copies.
        assert!(
            pkg.contains(&format!(
                "\"@boatramp/sdk\": \"{}\"",
                env!("CARGO_PKG_VERSION")
            )),
            "{pkg}"
        );
        assert!(pkg.contains("\"entry\": \"src/index.ts\""));
        assert!(
            std::fs::read_to_string(proj.join("src/index.ts"))
                .unwrap()
                .contains("handler(")
        );
        assert!(!proj.join("wit").exists());
        assert!(proj.join(".gitignore").exists());
        // `javascript` is an accepted alias for `js`.
        assert!(
            init_project(
                "Other",
                "javascript",
                Some(root.clone()),
                &scaffold::SdkSource::Published
            )
            .is_ok()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn init_scaffolds_a_python_tree() {
        let root = std::env::temp_dir().join(format!("boatramp-initpy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        init_project(
            "My Py Fn",
            "python",
            Some(root.clone()),
            &scaffold::SdkSource::Published,
        )
        .unwrap();
        let proj = root.join("my-py-fn");

        let pyproject = std::fs::read_to_string(proj.join("pyproject.toml")).unwrap();
        assert!(pyproject.contains("name = \"my-py-fn\""));
        assert!(!pyproject.contains("BOATRAMP_FUNCTION_NAME"));
        assert!(!proj.join("pyproject.toml.tmpl").exists());
        assert!(proj.join("app.py").exists());
        assert!(proj.join("wit/handler.wit").exists());
        // `py` is an accepted alias.
        assert!(
            init_project(
                "Other",
                "py",
                Some(root.clone()),
                &scaffold::SdkSource::Published
            )
            .is_ok()
        );
        // An unknown language is still rejected.
        assert!(matches!(
            init_project(
                "x",
                "ruby",
                Some(root.clone()),
                &scaffold::SdkSource::Published
            ),
            Err(FunctionError::UnknownLang(_))
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    /// The local harness runs a component through the engine: a matching assertion
    /// passes, a wrong one fails. Uses a prebuilt fixture (no `cargo build`), so
    /// it is fast; needs `--features handlers` (the engine).
    #[cfg(feature = "handlers")]
    #[tokio::test]
    async fn harness_runs_a_component_and_asserts() {
        const HTTP_200: &[u8] =
            include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
        let tmp =
            std::env::temp_dir().join(format!("boatramp-harness-{}.wasm", std::process::id()));
        std::fs::write(&tmp, HTTP_200).unwrap();

        // A matching status + body assertion passes.
        harness::test_component(
            tmp.clone(),
            "/",
            "GET",
            None,
            None,
            Some(200),
            Some("hello from boatramp".into()),
        )
        .await
        .unwrap();

        // A wrong status assertion fails.
        assert!(matches!(
            harness::test_component(tmp.clone(), "/", "GET", None, None, Some(404), None).await,
            Err(FunctionError::HarnessFailed)
        ));

        let _ = std::fs::remove_file(&tmp);
    }

    // The scaffolded Rust and JS templates are built, deployed and SERVED by the live gate
    // `crates/boatramp/tests/function_roundtrip_live.rs` (`just function-roundtrip` /
    // `-js`, wired into CI).

    /// The scaffolded Python template compiles to a component via `componentize-py`
    /// (run through `uvx`). `#[ignore]`d — fetches `componentize-py` (network) and
    /// runs CPython (slow). Run with `--ignored` / `just function-roundtrip-py`
    /// (needs `uv` from `nix develop`).
    #[tokio::test]
    #[ignore = "runs componentize-py via uvx (network + slow); run with --ignored"]
    async fn init_then_build_python_produces_a_component() {
        let root =
            std::env::temp_dir().join(format!("boatramp-pyroundtrip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        init_project(
            "py roundtrip",
            "python",
            Some(root.clone()),
            &scaffold::SdkSource::Published,
        )
        .unwrap();
        let proj = root.join("py-roundtrip");
        build_project(Some(proj.clone())).await.unwrap();
        let wasm = proj.join("py-roundtrip.wasm");
        assert!(wasm.exists(), "expected a built component at {wasm:?}");
        let bytes = std::fs::read(&wasm).unwrap();
        assert_eq!(&bytes[..4], b"\0asm");
        let _ = std::fs::remove_dir_all(&root);
    }
}
