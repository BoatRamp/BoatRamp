//! The `gateway` subcommand: publish a private service through the edge.
//! Declares upstreams + routes in the site's `SiteConfig.gateway`
//! via the control-plane API. Per-route header rewrites are richer than the CLI
//! exposes — set those through the site config API directly.

use boatramp_core::gateway::{
    ActiveHealth, Discovery, GatewayConfig, GatewayRoute, GatewaySiteCaps, LbPolicy, PassiveHealth,
    Upstream, validate_site_gateway,
};
use clap::{Subcommand, ValueEnum};
use std::path::PathBuf;

/// The declarative document for `gateway apply` / `gateway export` (0.37.0): a site's full gateway —
/// its upstreams + routes, plus the site-operator ceilings on the project tier (`GatewaySiteCaps`).
/// One round-trippable file so a site operator can version-control + `apply` the whole gateway, the
/// declarative analogue of the imperative `upstream add` / `route add` + the caps.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct GatewayDoc {
    /// Upstreams + routes (+ reserved_paths) — the `SiteConfig.gateway`.
    gateway: GatewayConfig,
    /// Site-operator ceilings on what the project tier may declare — the `SiteConfig.gateway_caps`.
    caps: GatewaySiteCaps,
}

/// CLI spelling of [`LbPolicy`].
#[derive(Debug, Clone, Copy, ValueEnum)]
enum LbArg {
    RoundRobin,
    Random,
    /// Route to the nearest healthy backend by region (FA-8); pair with
    /// `--client-region-header` + `--region URL=REGION`.
    Nearest,
}

impl From<LbArg> for LbPolicy {
    fn from(a: LbArg) -> Self {
        match a {
            LbArg::RoundRobin => Self::RoundRobin,
            LbArg::Random => Self::Random,
            LbArg::Nearest => Self::Nearest,
        }
    }
}

/// Parse a `--region URL=REGION` tag into a `(url, region)` pair.
fn parse_region_tag(tag: &str) -> Result<(String, String)> {
    let (url, region) = tag
        .split_once('=')
        .ok_or_else(|| Error::BadRegion(tag.to_string()))?;
    if url.is_empty() || region.is_empty() {
        return Err(Error::BadRegion(tag.to_string()));
    }
    Ok((url.to_string(), region.to_string()))
}

use crate::client;
use crate::config::ProjectConfig;

/// A failure running a `boatramp gateway` subcommand.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Resolving the server/site target or a control-plane call failed.
    #[error(transparent)]
    Client(#[from] crate::client::ClientError),
    /// `upstream add` was given no backend source.
    #[error("give a positional target, one or more --backend, --discover-host, or --compute")]
    NoBackendSource,
    /// Only one of the two passive-health flags was given.
    #[error("passive health needs both --health-max-fails and --health-timeout-ms")]
    PassiveHealthIncomplete,
    /// `upstream rm` named an upstream that doesn't exist.
    #[error("no upstream named {0}")]
    NoUpstream(String),
    /// `route add` referenced an upstream that doesn't exist.
    #[error("no upstream named {0}; add it first")]
    UpstreamMissing(String),
    /// `route rm` named a route that doesn't exist.
    #[error("no route matching {0}")]
    NoRoute(String),
    /// A `--region` tag was not `URL=REGION`.
    #[error("bad --region {0:?}; expected URL=REGION")]
    BadRegion(String),
    /// Reading/writing a `gateway apply`/`export` file failed.
    #[error("gateway file I/O: {0}")]
    Io(#[from] std::io::Error),
    /// Decoding a `gateway apply` file failed.
    #[error("gateway file parse: {0}")]
    Parse(String),
    /// Serializing a `gateway export` document failed.
    #[error("gateway export encode: {0}")]
    Encode(String),
    /// The site config kept changing concurrently; the change was not written.
    #[error("site {0:?}: its config kept changing concurrently; try again")]
    ConcurrentChange(String),
    /// The gateway config (from `apply` or an imperative mutation) failed validation.
    #[error("invalid gateway config: {0}")]
    Validate(#[from] boatramp_core::ConfigError),
}

/// `gateway` module result; `Err` is [`Error`].
type Result<T> = std::result::Result<T, Error>;

/// Arguments for `boatramp gateway`.
#[derive(Debug, clap::Args)]
pub struct GatewayArgs {
    /// boatramp server base URL (overrides [deploy].server).
    #[arg(long, env = "BOATRAMP_SERVER", global = true)]
    server: Option<String>,
    /// Site to configure (overrides [deploy].site).
    #[arg(long, global = true)]
    site: Option<String>,

    #[command(subcommand)]
    command: GatewayCommand,
}

#[derive(Debug, Clone, Subcommand)]
// `Upstream` carries the full upstream-args variant; a large CLI command enum is
// fine and clearer than boxing a clap subcommand.
#[allow(clippy::large_enum_variant)]
enum GatewayCommand {
    /// List declared upstreams and routes.
    Ls,
    /// Manage upstreams (declared backends).
    #[command(subcommand)]
    Upstream(UpstreamCommand),
    /// Manage routes (path → upstream).
    #[command(subcommand)]
    Route(RouteCommand),
    /// Declaratively apply a whole gateway (upstreams + routes + project ceilings) from a file,
    /// REPLACING the site's current gateway. The declarative analogue of the imperative commands.
    Apply {
        /// Path to the gateway document (RON or JSON — auto-detected by extension).
        #[arg(short = 'f', long, default_value = "gateway.cfg")]
        file: PathBuf,
        /// File format override (`.json` ⇒ JSON, else RON).
        #[arg(long, value_enum)]
        format: Option<crate::config::ConfigFormat>,
        /// Validate + show what would change, but do NOT write it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Export the site's current gateway (upstreams + routes + project ceilings) as a declarative
    /// document, to a file or stdout — round-trips with `apply`.
    Export {
        /// Write to this path; omit for stdout.
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        /// Output format (`.json` path ⇒ JSON, else RON; defaults to RON for stdout).
        #[arg(long, value_enum)]
        format: Option<crate::config::ConfigFormat>,
    },
}

#[derive(Debug, Clone, Subcommand)]
// The `Add` variant carries the full upstream config (pool, LB, health,
// discovery, timeouts); a large CLI-args variant is fine and clearer than boxing.
#[allow(clippy::large_enum_variant)]
enum UpstreamCommand {
    /// Declare or replace an upstream. Give a single positional `target`, a pool
    /// of `--backend` URLs, `--discover-host`/`--discover-port` for a
    /// DNS-discovered pool, or `--compute <workload>` to route to a compute
    /// workload's live replicas.
    Add {
        /// Upstream name (referenced by routes).
        name: String,
        /// Single backend `scheme://host:port[/base]` (host may be private).
        /// Omit when using `--backend` or `--discover-host`.
        target: Option<String>,
        /// Pool backend URL (repeatable) — load-balanced across the pool.
        /// Supersedes the positional `target`.
        #[arg(long = "backend", value_name = "URL")]
        backends: Vec<String>,
        /// Load-balancing policy across the pool.
        #[arg(long, value_enum, default_value_t = LbArg::RoundRobin)]
        lb: LbArg,
        /// Extra backends to try on a connect failure (body-less requests only).
        #[arg(long, default_value_t = 0)]
        max_retries: u32,
        /// Eject a backend after this many consecutive failures (with
        /// `--health-timeout-ms`).
        #[arg(long)]
        health_max_fails: Option<u32>,
        /// How long an ejected backend stays out (milliseconds).
        #[arg(long)]
        health_timeout_ms: Option<u64>,
        /// Enable **active** health probing with this probe path (e.g.
        /// `/healthz`); the other `--probe-*` flags tune it.
        #[arg(long)]
        probe_path: Option<String>,
        /// Active-probe interval (ms).
        #[arg(long)]
        probe_interval_ms: Option<u64>,
        /// Active-probe timeout (ms).
        #[arg(long)]
        probe_timeout_ms: Option<u64>,
        /// Consecutive failed probes before a backend leaves rotation.
        #[arg(long)]
        probe_unhealthy_threshold: Option<u32>,
        /// Consecutive OK probes before a down backend returns.
        #[arg(long)]
        probe_healthy_threshold: Option<u32>,
        /// HTTP status a healthy probe must return.
        #[arg(long)]
        probe_expected_status: Option<u16>,
        /// DNS-discover the pool: resolve this host's A/AAAA records.
        #[arg(long, requires = "discover_port")]
        discover_host: Option<String>,
        /// Port for DNS-discovered backends.
        #[arg(long)]
        discover_port: Option<u16>,
        /// Route to a compute workload's live, healthy replicas (its `port`), resolved on every
        /// request — replicas come and go with the reconcile loop, and a parked (scaled-to-zero)
        /// workload is woken. Replaces the positional target, `--backend` and `--discover-host`.
        #[arg(
            long,
            value_name = "WORKLOAD",
            conflicts_with_all = ["target", "backends", "discover_host"]
        )]
        compute: Option<String>,
        /// Scheme for DNS-discovered backends.
        #[arg(long, default_value = "http")]
        discover_scheme: String,
        /// Re-resolve the discovered pool at most this often (seconds).
        #[arg(long, default_value_t = 30)]
        discover_refresh_secs: u64,
        /// Override the `Host` header sent upstream.
        #[arg(long)]
        host_header: Option<String>,
        /// Forward the client's ORIGINAL `Host` to the upstream unchanged, for a backend
        /// that virtual-host-routes by the real request domain (e.g. one loopback origin
        /// fronting many published domains). Mutually exclusive with `--host-header`; the
        /// default (neither) rewrites `Host` to the upstream's own authority.
        #[arg(long, conflicts_with = "host_header")]
        preserve_host: bool,
        /// Strip this path prefix before forwarding (`/app` → upstream `/`).
        #[arg(long)]
        strip_prefix: Option<String>,
        /// Connect timeout (milliseconds).
        #[arg(long)]
        connect_timeout_ms: Option<u64>,
        /// Overall request timeout (milliseconds).
        #[arg(long)]
        request_timeout_ms: Option<u64>,
        /// Accept a self-signed / invalid upstream TLS certificate.
        #[arg(long)]
        tls_insecure: bool,
        /// Cap the per-connection upstream read buffer (bytes); default 32768.
        /// Higher trades memory for fewer read syscalls (throughput on large
        /// responses); lower trades syscalls for less memory. Matters most at high
        /// proxy concurrency.
        #[arg(long)]
        read_buffer_bytes: Option<u64>,
        /// Buffer a length-unknown request body (an HTTP/2 or inbound-chunked body with no
        /// Content-Length) to a bounded temp file and forward it with a Content-Length,
        /// instead of chunked. OFF by default. Enable it ONLY for a backend that rejects
        /// chunked uploads — notably a Docker/OCI container registry (Gitea, Harbor) whose
        /// blob PUT answers `400 missing content-length header`. The buffered body is capped
        /// by `--max-buffer-bytes` (a body over the cap is rejected 413 Payload Too Large).
        #[arg(long)]
        buffer_requests: bool,
        /// With `--buffer-requests`: the maximum buffered request-body size in bytes before a
        /// 413 (default 1073741824 = 1 GiB). Size it to your largest length-unknown upload
        /// (a registry layer) and the spill store's free space × expected concurrency.
        #[arg(long, requires = "buffer_requests")]
        max_buffer_bytes: Option<u64>,
        /// With `--buffer-requests`: read-idle timeout (ms) while buffering — the longest a single
        /// inbound body read may stall before the upload is aborted with 408 (default 30000). Bounds
        /// the body read (which `--request-timeout-ms` does not), so a fully-stalled client cannot pin
        /// a connection slot + its temp file. A real upload streams continuously and never idles this
        /// long.
        #[arg(long, requires = "buffer_requests")]
        buffer_read_timeout_ms: Option<u64>,
        /// With `--buffer-requests`: minimum sustained inbound throughput (bytes/sec) a buffered body
        /// must hold — if its average rate over the trailing `--buffer-min-rate-window-ms` window
        /// drops below this, it is aborted with 408 (default 1024 = 1 KiB/s). This is the throughput
        /// backstop the read-idle timeout cannot provide: it cuts a drip-feed that never idles, while
        /// letting a steadily-progressing upload of ANY size finish (a flat time cap wrongly 408s a
        /// slow-but-large upload). Set `0` to disable it — permitted ONLY alongside an explicit
        /// positive `--buffer-total-timeout-ms` (disabling both the floor and the ceiling is refused
        /// at declare: it would leave buffering bounded only by the read-idle timeout).
        #[arg(long, requires = "buffer_requests")]
        buffer_min_rate_bytes_per_sec: Option<u64>,
        /// With `--buffer-requests`: the trailing window (ms) over which
        /// `--buffer-min-rate-bytes-per-sec` is averaged (default 30000). A longer window tolerates
        /// burstier uploads; a shorter one reacts to a rate drop sooner.
        #[arg(long, requires = "buffer_requests")]
        buffer_min_rate_window_ms: Option<u64>,
        /// With `--buffer-requests`: the absolute whole-phase wall-clock ceiling (ms) — a hard cap on
        /// total buffering time regardless of throughput, as defense-in-depth (default 3600000 = 1 h,
        /// ON). Restores a per-connection time bound the throughput floor alone cannot (a client
        /// dripping just over the floor never idles, so with no ceiling it could hold a slot + its
        /// spill for days). Set `0` to DISABLE it (opt-out for a rare genuinely-huge/slow-link
        /// upstream) — permitted only while the throughput floor stays on. Set HIGH enough never to
        /// cut a legitimate upload (at the floor rate a body up to `--max-buffer-bytes` can
        /// legitimately take a long time).
        #[arg(long, requires = "buffer_requests")]
        buffer_total_timeout_ms: Option<u64>,
        /// For `--lb nearest`: the request header carrying the client's region
        /// (set by the CDN/edge, e.g. `fly-region`, `cf-ipcountry`).
        #[arg(long)]
        client_region_header: Option<String>,
        /// For `--lb nearest`: tag a backend with a region as `URL=REGION`
        /// (repeatable). Untagged backends are region-neutral.
        #[arg(long = "region", value_name = "URL=REGION")]
        regions: Vec<String>,
    },
    /// Remove an upstream (and any routes that reference it).
    Rm {
        /// Upstream name.
        name: String,
    },
}

#[derive(Debug, Clone, Subcommand)]
enum RouteCommand {
    /// Add (or move to the end) a route forwarding `match` to `upstream`.
    Add {
        /// Path glob (e.g. `/api/**`).
        #[arg(value_name = "MATCH")]
        matches: String,
        /// Upstream name to forward to.
        upstream: String,
    },
    /// Remove the route with this `match`.
    Rm {
        /// Path glob to remove.
        #[arg(value_name = "MATCH")]
        matches: String,
    },
}

/// Entry point for `boatramp gateway`.
/// The result of a `gateway` subcommand, rendered by [`crate::output`].
#[derive(Debug, serde::Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum GatewayOutput {
    /// `gateway ls` — the site's current gateway (upstreams + routes).
    Show { gateway: GatewayConfig },
    /// An upstream was created or replaced.
    UpstreamSet { name: String },
    /// An upstream (and any routes that referenced it) was removed.
    UpstreamRemoved { name: String },
    /// A route was added (any existing route with the same match was replaced).
    RouteAdded { matches: String, upstream: String },
    /// A route was removed.
    RouteRemoved { matches: String },
    /// `gateway export` — written to a file (`path`), or returned for stdout (`rendered` = the
    /// serialized doc, in the chosen `--format`; emitted verbatim in human mode).
    Exported {
        path: Option<PathBuf>,
        #[serde(skip)]
        rendered: String,
    },
    /// `gateway apply` — the declarative doc was applied to the site.
    Applied { site: String },
    /// `gateway apply --dry-run` — the would-be gateway (+ project ceilings), nothing written.
    DryRun { doc: GatewayDoc },
}

impl crate::output::Rendered for GatewayOutput {
    fn render_human(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        match self {
            Self::Show { gateway } => write_gateway(gateway, w),
            Self::UpstreamSet { name } => writeln!(w, "upstream {name} set"),
            Self::UpstreamRemoved { name } => writeln!(w, "upstream {name} removed"),
            // The human line stays terse (unchanged); the match/upstream ride the JSON shape.
            Self::RouteAdded { .. } => writeln!(w, "route added"),
            Self::RouteRemoved { .. } => writeln!(w, "route removed"),
            Self::Exported { path, rendered } => match path {
                Some(p) => writeln!(w, "gateway exported to {}", p.display()),
                // No file: the serialized doc is the pipeable result, written verbatim.
                None => write!(w, "{rendered}"),
            },
            Self::Applied { site } => writeln!(w, "gateway applied to site {site}"),
            Self::DryRun { doc } => {
                write_gateway(&doc.gateway, w)?;
                if !doc.caps.is_empty() {
                    writeln!(w, "project ceilings (GatewaySiteCaps): {:?}", doc.caps)?;
                }
                Ok(())
            }
        }
    }
}

pub async fn run(args: GatewayArgs, config: &ProjectConfig) -> Result<GatewayOutput> {
    let (server, site) = client::resolve_target(args.server, args.site, config)?;
    let cp = client::ControlPlane::new(
        server,
        client::http_client(client::token(config).as_deref()),
        client::resolve_project(config),
    );
    // Read-modify-write under optimistic concurrency: the change is written back with the tag it
    // was made from (`If-Match`), and redone on a concurrent change (`412`), so a concurrent `apply`
    // or other `gateway` edit is never overwritten.
    retry_on_concurrent_change(&site, || async {
        let (site_config, etag) = cp.fetch_site_config_tagged(&site).await?;
        run_once(
            args.command.clone(),
            &cp,
            &site,
            site_config,
            etag.as_deref(),
        )
        .await
    })
    .await
}

/// Run `attempt` until it completes (`Some`) — it returns `None` when its conditional write lost to
/// a concurrent change — at most [`client::SITE_CONFIG_RETRIES`] times.
async fn retry_on_concurrent_change<T, F, Fut>(site: &str, mut attempt: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Option<T>>>,
{
    for _ in 0..client::SITE_CONFIG_RETRIES {
        if let Some(out) = attempt().await? {
            return Ok(out);
        }
    }
    Err(Error::ConcurrentChange(site.to_string()))
}

/// One attempt of [`run`] against the config read with tag `etag`: `Ok(None)` when the conditional
/// write lost to a concurrent change (re-read and retry).
async fn run_once(
    command: GatewayCommand,
    cp: &client::ControlPlane,
    site: &str,
    mut site_config: boatramp_core::config::SiteConfig,
    etag: Option<&str>,
) -> Result<Option<GatewayOutput>> {
    // Declarative apply/export operate on the WHOLE gateway document (not the in-place `&mut gateway`
    // the imperative commands mutate), so they are dispatched before the `get_or_insert` borrow.
    if let GatewayCommand::Export { file, format } = &command {
        return export_gateway(&site_config, file.clone(), *format).map(Some);
    }
    if let GatewayCommand::Apply {
        file,
        format,
        dry_run,
    } = &command
    {
        return apply_gateway(cp, site, site_config, etag, file.clone(), *format, *dry_run).await;
    }

    let gateway = site_config
        .gateway
        .get_or_insert_with(GatewayConfig::default);

    let out = match command {
        GatewayCommand::Ls => {
            // Read-only; no write-back.
            return Ok(Some(GatewayOutput::Show {
                gateway: gateway.clone(),
            }));
        }
        // Handled above (before the `get_or_insert` borrow).
        GatewayCommand::Apply { .. } | GatewayCommand::Export { .. } => unreachable!(),
        GatewayCommand::Upstream(cmd @ UpstreamCommand::Add { .. }) => {
            let (name, upstream) = upstream_from_add(cmd)?;
            gateway.upstreams.insert(name.clone(), upstream);
            GatewayOutput::UpstreamSet { name }
        }
        GatewayCommand::Upstream(UpstreamCommand::Rm { name }) => {
            if gateway.upstreams.remove(&name).is_none() {
                return Err(Error::NoUpstream(name));
            }
            // Drop routes that referenced it (now dangling).
            gateway.routes.retain(|r| r.upstream != name);
            GatewayOutput::UpstreamRemoved { name }
        }
        GatewayCommand::Route(RouteCommand::Add { matches, upstream }) => {
            if !gateway.upstreams.contains_key(&upstream) {
                return Err(Error::UpstreamMissing(upstream));
            }
            gateway.routes.retain(|r| r.matches != matches);
            let out = GatewayOutput::RouteAdded {
                matches: matches.clone(),
                upstream: upstream.clone(),
            };
            gateway.routes.push(GatewayRoute { matches, upstream });
            out
        }
        GatewayCommand::Route(RouteCommand::Rm { matches }) => {
            let before = gateway.routes.len();
            gateway.routes.retain(|r| r.matches != matches);
            if gateway.routes.len() == before {
                return Err(Error::NoRoute(matches));
            }
            GatewayOutput::RouteRemoved { matches }
        }
    };

    // Validate the mutated site gateway before writing it back (0.37.0): the same
    // `validate_site_gateway` the declarative `apply` runs, so an imperative `upstream add` / `route
    // add` can't persist a config `apply` would reject (e.g. a bad reserved-path glob).
    if let Some(gw) = site_config.gateway.as_ref() {
        validate_site_gateway(gw)?;
    }
    // Drop an empty gateway entirely so the site config stays clean.
    if site_config
        .gateway
        .as_ref()
        .is_some_and(|g| g.upstreams.is_empty() && g.routes.is_empty())
    {
        site_config.gateway = None;
    }
    let written = cp
        .put_site_config_if_match(site, &site_config, etag)
        .await?;
    Ok(written.then_some(out))
}

/// `gateway export`: serialize the site's current gateway + project ceilings as a [`GatewayDoc`] to
/// `file` (RON/JSON by extension), or return it for the dispatch layer to render (the serialized doc
/// to stdout in human mode). Read-only. The `--format` here selects the DOC's representation (RON/
/// JSON config file), independent of the global `--output-format`.
fn export_gateway(
    site_config: &boatramp_core::config::SiteConfig,
    file: Option<PathBuf>,
    format: Option<crate::config::ConfigFormat>,
) -> Result<GatewayOutput> {
    let doc = GatewayDoc {
        gateway: site_config.gateway.clone().unwrap_or_default(),
        caps: site_config.gateway_caps.clone(),
    };
    let fmt = match &file {
        Some(p) => crate::config::resolve_format(p, format),
        None => format.unwrap_or(crate::config::ConfigFormat::Ron),
    };
    let text = match fmt {
        crate::config::ConfigFormat::Ron => crate::config::ron_options()
            .to_string_pretty(&doc, ron::ser::PrettyConfig::default())
            .map_err(|e| Error::Encode(e.to_string()))?,
        crate::config::ConfigFormat::Json => {
            serde_json::to_string_pretty(&doc).map_err(|e| Error::Encode(e.to_string()))?
        }
    };
    match file {
        Some(p) => {
            std::fs::write(&p, text)?;
            Ok(GatewayOutput::Exported {
                path: Some(p),
                rendered: String::new(),
            })
        }
        // No file: the serialized doc is the pipeable result (rendered verbatim in human mode).
        None => Ok(GatewayOutput::Exported {
            path: None,
            rendered: text,
        }),
    }
}

/// `gateway apply`: read a [`GatewayDoc`] from `file`, VALIDATE it (`validate_site_gateway`), and
/// REPLACE the site's gateway + project ceilings with it. `dry_run` validates + previews without
/// writing. Declarative analogue of the imperative mutations.
async fn apply_gateway(
    cp: &client::ControlPlane,
    site: &str,
    mut site_config: boatramp_core::config::SiteConfig,
    etag: Option<&str>,
    file: PathBuf,
    format: Option<crate::config::ConfigFormat>,
    dry_run: bool,
) -> Result<Option<GatewayOutput>> {
    let fmt = crate::config::resolve_format(&file, format);
    let text = std::fs::read_to_string(&file)?;
    let doc: GatewayDoc = match fmt {
        crate::config::ConfigFormat::Ron => {
            boatramp_core::tenancy::ron_from_str(&crate::config::ron_options(), &text)
                .map_err(|e| Error::Parse(e.to_string()))?
        }
        crate::config::ConfigFormat::Json => {
            serde_json::from_str(&text).map_err(|e| Error::Parse(e.to_string()))?
        }
    };
    // Validate the site gateway before applying (reserved-path globs, operator upstream refs, etc.).
    validate_site_gateway(&doc.gateway)?;
    if dry_run {
        return Ok(Some(GatewayOutput::DryRun { doc }));
    }
    // REPLACE the whole gateway + ceilings (declarative). An empty gateway drops the block.
    site_config.gateway = (!doc.gateway.is_empty()).then_some(doc.gateway);
    site_config.gateway_caps = doc.caps;
    if !cp
        .put_site_config_if_match(site, &site_config, etag)
        .await?
    {
        return Ok(None);
    }
    Ok(Some(GatewayOutput::Applied {
        site: site.to_string(),
    }))
}

/// Build the upstream an `upstream add` declares (its name + config).
fn upstream_from_add(cmd: UpstreamCommand) -> Result<(String, Upstream)> {
    let UpstreamCommand::Add {
        name,
        target,
        backends,
        lb,
        max_retries,
        health_max_fails,
        health_timeout_ms,
        probe_path,
        probe_interval_ms,
        probe_timeout_ms,
        probe_unhealthy_threshold,
        probe_healthy_threshold,
        probe_expected_status,
        discover_host,
        discover_port,
        compute,
        discover_scheme,
        discover_refresh_secs,
        host_header,
        preserve_host,
        strip_prefix,
        connect_timeout_ms,
        request_timeout_ms,
        tls_insecure,
        read_buffer_bytes,
        buffer_requests,
        max_buffer_bytes,
        buffer_read_timeout_ms,
        buffer_min_rate_bytes_per_sec,
        buffer_min_rate_window_ms,
        buffer_total_timeout_ms,
        client_region_header,
        regions,
    } = cmd
    else {
        unreachable!("upstream_from_add takes an `upstream add`");
    };
    let discover = discover_host.map(|host| Discovery {
        host,
        port: discover_port.unwrap_or(0),
        scheme: discover_scheme,
        refresh_secs: discover_refresh_secs,
    });
    // Exactly one backend source must be given.
    if target.is_none() && backends.is_empty() && discover.is_none() && compute.is_none() {
        return Err(Error::NoBackendSource);
    }
    let passive_health = match (health_max_fails, health_timeout_ms) {
        (Some(max_fails), Some(fail_timeout_ms)) => Some(PassiveHealth {
            max_fails,
            fail_timeout_ms,
        }),
        (None, None) => None,
        _ => return Err(Error::PassiveHealthIncomplete),
    };
    // `--probe-path` turns on active probing; the other --probe-* flags
    // override the defaults.
    let active_health = probe_path.map(|path| {
        let d = ActiveHealth::default();
        ActiveHealth {
            path,
            interval_ms: probe_interval_ms.unwrap_or(d.interval_ms),
            timeout_ms: probe_timeout_ms.unwrap_or(d.timeout_ms),
            healthy_threshold: probe_healthy_threshold.unwrap_or(d.healthy_threshold),
            unhealthy_threshold: probe_unhealthy_threshold.unwrap_or(d.unhealthy_threshold),
            expected_status: probe_expected_status.unwrap_or(d.expected_status),
        }
    });
    // Parse the `--region URL=REGION` tags into the per-backend map (FA-8).
    let region_tags = regions
        .iter()
        .map(|t| parse_region_tag(t))
        .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
    Ok((
        name,
        Upstream {
            target: target.unwrap_or_default(),
            targets: backends,
            lb: lb.into(),
            max_retries,
            passive_health,
            active_health,
            discover,
            compute,
            host_header,
            preserve_host,
            strip_prefix,
            connect_timeout_ms,
            request_timeout_ms,
            tls_insecure,
            read_buffer_bytes,
            buffer_requests,
            max_buffer_bytes,
            buffer_read_timeout_ms,
            buffer_min_rate_bytes_per_sec,
            buffer_min_rate_window_ms,
            buffer_total_timeout_ms,
            regions: region_tags,
            client_region_header,
            ..Default::default()
        },
    ))
}

fn write_gateway(gateway: &GatewayConfig, w: &mut dyn std::io::Write) -> std::io::Result<()> {
    if gateway.upstreams.is_empty() && gateway.routes.is_empty() {
        writeln!(w, "no gateway configured")?;
        return Ok(());
    }
    writeln!(w, "upstreams:")?;
    for (name, up) in &gateway.upstreams {
        let mut notes = Vec::new();
        if let Some(h) = &up.host_header {
            notes.push(format!("host={h}"));
        }
        if up.preserve_host {
            notes.push("host=preserve-client".to_string());
        }
        if let Some(p) = &up.strip_prefix {
            notes.push(format!("strip={p}"));
        }
        if !up.targets.is_empty() {
            notes.push(format!("lb={:?}", up.lb));
        }
        if up.max_retries > 0 {
            notes.push(format!("retries={}", up.max_retries));
        }
        if let Some(h) = &up.passive_health {
            notes.push(format!(
                "health={}fails/{}ms",
                h.max_fails, h.fail_timeout_ms
            ));
        }
        if let Some(a) = &up.active_health {
            notes.push(format!("probe={}@{}ms", a.path, a.interval_ms));
        }
        if up.tls_insecure {
            notes.push("tls_insecure".to_string());
        }
        if up.buffer_requests {
            let mut parts = Vec::new();
            if let Some(n) = up.max_buffer_bytes {
                parts.push(format!("max={n}"));
            }
            if let Some(ms) = up.buffer_read_timeout_ms {
                parts.push(format!("read_timeout={ms}ms"));
            }
            if let Some(bps) = up.buffer_min_rate_bytes_per_sec {
                parts.push(if bps == 0 {
                    "min_rate=off".to_string()
                } else {
                    format!("min_rate={bps}B/s")
                });
            }
            if let Some(ms) = up.buffer_min_rate_window_ms {
                parts.push(format!("rate_window={ms}ms"));
            }
            if let Some(ms) = up.buffer_total_timeout_ms {
                parts.push(if ms == 0 {
                    "max_total=off".to_string()
                } else {
                    format!("max_total={ms}ms")
                });
            }
            notes.push(if parts.is_empty() {
                "buffer_requests".to_string()
            } else {
                format!("buffer_requests({})", parts.join(", "))
            });
        }
        let suffix = if notes.is_empty() {
            String::new()
        } else {
            format!("  ({})", notes.join(", "))
        };
        // Describe the backend source: a DNS-discovered pool, a static pool, or
        // the single target.
        let dest = if let Some(workload) = &up.compute {
            format!("compute:{workload}")
        } else if let Some(d) = &up.discover {
            format!("dns:{}:{} ({} backends)", d.host, d.port, d.scheme)
        } else if !up.targets.is_empty() {
            up.targets.join(", ")
        } else {
            up.target.clone()
        };
        writeln!(w, "  {name} → {dest}{suffix}")?;
    }
    writeln!(w, "routes:")?;
    for route in &gateway.routes {
        writeln!(w, "  {} → {}", route.matches, route.upstream)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The retry loop re-runs a lost attempt and stops at the first completed one, or gives up
    /// after `SITE_CONFIG_RETRIES` losses with `ConcurrentChange`.
    #[tokio::test]
    async fn the_retry_loop_redoes_a_lost_attempt_and_is_bounded() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let out = retry_on_concurrent_change("web", || async {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok((n == 2).then_some("done"))
        })
        .await
        .unwrap();
        assert_eq!(
            (out, calls.load(std::sync::atomic::Ordering::SeqCst)),
            ("done", 3)
        );
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let err = retry_on_concurrent_change::<(), _, _>("web", || async {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        })
        .await;
        assert!(matches!(err, Err(Error::ConcurrentChange(_))));
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            client::SITE_CONFIG_RETRIES
        );
    }

    /// End to end against a control plane that changes the config between the CLI's read and its
    /// write: the stale conditional write gets `412`, the CLI re-reads and re-applies its change,
    /// and the concurrent change survives next to it.
    #[tokio::test]
    async fn a_gateway_change_retries_over_a_concurrent_edit() {
        use axum::http::{HeaderMap, StatusCode, header};
        use std::sync::{Arc, Mutex};
        #[derive(Default)]
        struct Cp {
            config: boatramp_core::config::SiteConfig,
            version: u32,
            gets: u32,
            puts: Vec<u16>,
        }
        let mut initial = boatramp_core::config::SiteConfig::default();
        let mut gw = GatewayConfig::default();
        gw.upstreams.insert(
            "api".into(),
            Upstream {
                target: "http://10.0.0.5:8080".into(),
                ..Default::default()
            },
        );
        initial.gateway = Some(gw);
        let state = Arc::new(Mutex::new(Cp {
            config: initial,
            ..Default::default()
        }));
        let get_state = Arc::clone(&state);
        let put_state = Arc::clone(&state);
        let app = axum::Router::new().route(
            "/api/sites/web/config",
            axum::routing::get(move || {
                let state = Arc::clone(&get_state);
                async move {
                    let mut st = state.lock().unwrap();
                    let body = axum::Json(st.config.clone());
                    let tag = format!("\"v{}\"", st.version);
                    st.gets += 1;
                    if st.gets == 1 {
                        // A concurrent edit lands right after the CLI's first read.
                        st.config.gateway.as_mut().unwrap().routes.push(GatewayRoute {
                            matches: "/other/**".into(),
                            upstream: "api".into(),
                        });
                        st.version += 1;
                    }
                    ([(header::ETAG, tag)], body)
                }
            })
            .put(
                move |headers: HeaderMap,
                      axum::Json(cfg): axum::Json<boatramp_core::config::SiteConfig>| {
                    let state = Arc::clone(&put_state);
                    async move {
                        let mut st = state.lock().unwrap();
                        let current = format!("\"v{}\"", st.version);
                        let tag = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok());
                        if tag.is_some_and(|t| t != current) {
                            st.puts.push(412);
                            return StatusCode::PRECONDITION_FAILED;
                        }
                        st.puts.push(204);
                        st.config = cfg;
                        st.version += 1;
                        StatusCode::NO_CONTENT
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let args = GatewayArgs {
            server: Some(format!("http://{addr}")),
            site: Some("web".into()),
            command: GatewayCommand::Route(RouteCommand::Add {
                matches: "/api/**".into(),
                upstream: "api".into(),
            }),
        };
        run(args, &ProjectConfig::default()).await.unwrap();
        let st = state.lock().unwrap();
        assert_eq!(
            st.puts,
            [412, 204],
            "the stale write is refused, then redone"
        );
        let routes: Vec<&str> = st
            .config
            .gateway
            .as_ref()
            .unwrap()
            .routes
            .iter()
            .map(|r| r.matches.as_str())
            .collect();
        assert_eq!(
            routes,
            ["/other/**", "/api/**"],
            "both the concurrent and the CLI's route stand"
        );
    }

    /// A representative gateway doc: an upstream + a route, a site-reserved path, and the
    /// project-tier ceilings — exercising every field `export` writes and `apply` reads back.
    fn sample_doc() -> GatewayDoc {
        let mut gateway = GatewayConfig::default();
        gateway.upstreams.insert(
            "api".to_string(),
            Upstream {
                target: "https://api.example.com".to_string(),
                ..Default::default()
            },
        );
        gateway.routes.push(GatewayRoute {
            matches: "/api/**".to_string(),
            upstream: "api".to_string(),
        });
        gateway.reserved_paths.push("/.well-known/**".to_string());
        GatewayDoc {
            gateway,
            caps: GatewaySiteCaps {
                max_project_upstreams: Some(3),
                max_backends: Some(4),
                project_egress_hosts: vec!["**.example.com".to_string()],
            },
        }
    }

    #[test]
    fn gateway_doc_round_trips_through_ron_and_json() {
        let doc = sample_doc();

        // RON — the `export` default and `.cfg`/`.ron` files.
        let ron_text = crate::config::ron_options()
            .to_string_pretty(&doc, ron::ser::PrettyConfig::default())
            .expect("serialize RON");
        let from_ron: GatewayDoc = crate::config::ron_options()
            .from_str(&ron_text)
            .expect("parse RON");
        assert_eq!(from_ron.gateway.upstreams.len(), 1);
        assert_eq!(from_ron.gateway.routes.len(), 1);
        assert_eq!(from_ron.gateway.reserved_paths, vec!["/.well-known/**"]);
        assert_eq!(from_ron.caps.max_project_upstreams, Some(3));
        assert_eq!(from_ron.caps.max_backends, Some(4));
        assert_eq!(from_ron.caps.project_egress_hosts, vec!["**.example.com"]);

        // JSON — `.json` files / `--format json`.
        let json_text = serde_json::to_string_pretty(&doc).expect("serialize JSON");
        let from_json: GatewayDoc = serde_json::from_str(&json_text).expect("parse JSON");
        assert_eq!(from_json.gateway.upstreams.len(), 1);
        assert_eq!(from_json.caps.max_backends, Some(4));

        // The round-tripped doc still passes the shared validator the `apply` path runs — so
        // export→apply is a faithful loop, not a config that drops or mutates under serialization.
        validate_site_gateway(&from_ron.gateway).expect("round-tripped gateway validates");
    }

    #[derive(clap::Parser)]
    struct Cli {
        #[command(subcommand)]
        cmd: UpstreamCommand,
    }

    #[test]
    fn upstream_add_compute_declares_a_compute_backed_upstream() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["x", "add", "app", "--compute", "web"]).expect("parse");
        let (name, up) =
            upstream_from_add(cli.cmd).expect("a compute upstream is a backend source");
        assert_eq!(name, "app");
        assert_eq!(up.compute.as_deref(), Some("web"));
        assert!(up.target.is_empty() && up.targets.is_empty() && up.discover.is_none());
        // One backend source only: a compute upstream takes no target, pool or discovery.
        for extra in [
            &["http://h:1"][..],
            &["--backend", "http://h:1"][..],
            &["--discover-host", "h", "--discover-port", "1"][..],
        ] {
            let mut argv = vec!["x", "add", "app", "--compute", "web"];
            argv.extend_from_slice(extra);
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "{extra:?} must conflict"
            );
        }
        // The human listing names the workload.
        let mut gw = GatewayConfig::default();
        gw.upstreams.insert(
            "app".into(),
            Upstream {
                compute: Some("web".into()),
                ..Default::default()
            },
        );
        let mut out = Vec::new();
        write_gateway(&gw, &mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("app → compute:web")
        );
        validate_site_gateway(&gw).expect("a compute upstream validates");
    }

    #[test]
    fn gateway_doc_rejects_unknown_fields() {
        // `deny_unknown_fields` keeps a typo'd key from silently dropping config on `apply`.
        let bad = r#"{"gateway":{"upstreams":{},"routes":[]},"caps":{},"bogus":1}"#;
        assert!(serde_json::from_str::<GatewayDoc>(bad).is_err());
    }
}
