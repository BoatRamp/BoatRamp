//! The `config` subcommand: read and change the **dynamic daemon config** over the
//! control-plane API (`/api/daemon/config`). Operational knobs set here converge
//! fleet-wide without a restart; trust anchors and posture stay in `boatramp.cfg`
//! (restart to change) — this command refuses those with a clear pointer, so the
//! old "edit the file + SIGHUP is a silent no-op" trap can't happen.

use std::path::PathBuf;

use boatramp_core::daemon_config::{ConfigLimits, DaemonConfig, KernelRef};
use clap::Subcommand;
use serde::{Deserialize, Serialize};

use crate::client;
use crate::config::ProjectConfig;

/// A failure running a `boatramp config` subcommand.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Resolving the server target failed.
    #[error(transparent)]
    Client(#[from] crate::client::ClientError),
    /// A control-plane HTTP request failed.
    #[error("control-plane request: {0}")]
    Http(#[from] reqwest::Error),
    /// (De)serializing the config failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Reading the `apply` file failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// An unknown / non-dynamic key.
    #[error("unknown dynamic config key {0:?}; run `boatramp config list`")]
    UnknownKey(String),
    /// A restart-class (file-only) key was addressed.
    #[error(
        "{0} is a restart-class setting: edit `[{1}]` in boatramp.cfg on each node and restart \
         (it is not runtime-changeable — that is deliberate)"
    )]
    RestartClass(String, &'static str),
    /// A bad value for a key.
    #[error("invalid value for {key}: {msg}")]
    BadValue { key: String, msg: String },
    /// The server rejected the config (validate-before-commit).
    #[error("server rejected the config: {0}")]
    Rejected(String),
    /// A proposed write this server's posture/ceilings forbid, refused at SET time —
    /// before any write reaches the server — with the reason, so the operator is told
    /// immediately instead of via a late apply-time `400`. (Loosening a tighten-only
    /// posture knob, or a cap above the server's static ceiling.)
    #[error("{0}")]
    PostureRefused(String),
    /// Migrating an `apply` manifest to the current schema failed.
    #[error(transparent)]
    Migrate(#[from] crate::apply::Error),
    /// Resolving the STATIC daemon config (`boatramp.cfg` + env) for `config dump` failed.
    #[error(transparent)]
    DaemonConfig(#[from] crate::config::ConfigError),
    /// A `config convert` / `config diff` (local config-FILE tooling) failure.
    #[error(transparent)]
    ConfigFile(#[from] crate::config_file::Error),
}

/// `config` module result; `Err` is [`Error`].
type Result<T> = std::result::Result<T, Error>;

/// Arguments for `boatramp config`.
#[derive(Debug, clap::Args)]
pub struct ConfigArgs {
    /// boatramp server base URL (overrides [deploy].server).
    #[arg(long, env = "BOATRAMP_SERVER", global = true)]
    server: Option<String>,
    #[command(subcommand)]
    command: ConfigCommand,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Print the active dynamic config and its generation, or one key's value.
    Get {
        /// Optional dotted key (e.g. `default_site`, `compute.vcpus`).
        key: Option<String>,
    },
    /// Set one dynamic key and converge it fleet-wide (read-modify-write).
    Set {
        /// Dotted key (see `config list`).
        key: String,
        /// New value (`null`/`unset` clears it).
        value: String,
    },
    /// Roll the dynamic config back to the previous generation.
    Rollback,
    /// Replace the whole dynamic config from a JSON file (validated server-side).
    Apply {
        /// JSON file holding a full `DaemonConfig`.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// List the dynamic (runtime-settable) keys.
    List,
    /// Describe a key: what it is and its change class (dynamic vs restart).
    Describe {
        /// Dotted key.
        key: String,
    },
    /// Upgrade an `apply` manifest to the current schema (v0.6.0). Runs the manifest
    /// migration pipeline on `<file>` (which must declare an older `version: N`) and
    /// prints the upgraded manifest, or rewrites it in place with `--write`. The
    /// upgraded output omits `version:` (current = absent). Purely client-side — no
    /// server is contacted.
    Migrate {
        /// The manifest file to upgrade.
        file: PathBuf,
        /// Rewrite the file in place instead of printing to stdout.
        #[arg(long)]
        write: bool,
    },
    /// Check a daemon config file (`boatramp.cfg`, or the file named by the global `--config`)
    /// OFFLINE against THIS binary's schema: every unknown key (with its section and a
    /// did-you-mean), plus any other parse or validation error. Run the NEW binary's check
    /// against your config before upgrading — v0.78.0+ refuses a config with an unknown key.
    /// Exits non-zero when the file would be refused. Purely client-side; env is not applied.
    Check {
        /// Force the file format instead of detecting it from the extension (`.json` ⇒ JSON).
        #[arg(long)]
        format: Option<crate::config::ConfigFormat>,
    },
    /// Resolve the STATIC daemon config (`boatramp.cfg` + `BOATRAMP_*` env, via the layered
    /// config pipeline) and print it as JSON with secret-bearing fields REDACTED. Purely
    /// client-side — no server is contacted; this is the resolved config `serve` would load.
    /// (Distinct from `get`/`set`, which read/write the live DYNAMIC config.)
    Dump {
        /// The daemon config file to resolve (default `boatramp.cfg`). Env overlays it.
        #[arg(long, default_value = "boatramp.cfg")]
        file: PathBuf,
        /// Also print the resolution-order legend to stderr.
        #[arg(long)]
        explain: bool,
    },
    /// Convert a local config FILE between RON and JSON. Reuses the one config parser
    /// (RON ⇒ ron, JSON ⇒ serde_json, into the SAME typed structs) and re-serializes the
    /// parsed value in the target format. Works for BOTH kinds (node `boatramp.cfg` /
    /// project `project.cfg`). Lossless at the TYPED level (round-trips RON↔JSON), but it
    /// converts the config VALUE — source comments and formatting are dropped. Purely
    /// client-side; the converted document is printed to stdout (redirect it to a file).
    Convert {
        /// The config file to convert (RON or JSON). The source format is auto-detected by
        /// extension (`.json` ⇒ JSON, else RON); override with `--from`.
        file: PathBuf,
        /// Target format to render.
        #[arg(long)]
        to: crate::config::ConfigFormat,
        /// Force the SOURCE format instead of detecting it from the file extension.
        #[arg(long)]
        from: Option<crate::config::ConfigFormat>,
        /// Force the config KIND when the filename/content can't disambiguate it.
        #[arg(long)]
        kind: Option<crate::config_file::ConfigKind>,
    },
    /// Diff two local config FILES and report the SEMANTIC differences (values, not text):
    /// both are parsed into the same typed config and the typed values compared, so a pure
    /// RON-vs-JSON format difference shows NO diff — only real value/topology changes do.
    /// Each file may be in either format. Purely client-side.
    Diff {
        /// First config file (node or project; RON or JSON).
        a: PathBuf,
        /// Second config file (must be the same kind as the first).
        b: PathBuf,
        /// CI drift-lint: exit non-zero when the two configs differ (after printing the diff).
        #[arg(long)]
        exit_code: bool,
        /// Restrict the comparison to deployment TOPOLOGY (routes / handler↔component
        /// bindings / functions / consumer topics / capability grants), dropping the
        /// expected-to-differ set (per-route tenancy/token_claims, domains, and the project
        /// publish target) — the dev/prod-overlay drift-lint subset.
        #[arg(long)]
        topology: bool,
        /// Force the config KIND for both files when it can't be inferred.
        #[arg(long)]
        kind: Option<crate::config_file::ConfigKind>,
    },
}

/// The `GET /api/daemon/config` response.
#[derive(Deserialize)]
struct ConfigResponse {
    generation: Option<String>,
    config: DaemonConfig,
    /// The server's advertised static ceilings (posture-derived upload cap + the
    /// concurrency ceiling), used to refuse an over-ceiling/loosening write at set
    /// time. `#[serde(default)]` so an older server that doesn't advertise them
    /// yields no ceilings — the client then never *wrongly* refuses, and the server's
    /// own validation stays the authority.
    #[serde(default)]
    limits: ConfigLimits,
}

/// One dynamic config key and its one-line note (the `config list` rows).
#[derive(Debug, serde::Serialize)]
pub struct DynKey {
    pub key: String,
    pub note: String,
}

/// The result of a `boatramp config` subcommand, rendered by [`crate::output`].
#[derive(Debug, serde::Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ConfigOutput {
    /// `config get` (no key) — the active dynamic config and its generation.
    Get {
        generation: Option<String>,
        // Boxed to keep this large payload from dwarfing the other variants.
        config: Box<DaemonConfig>,
    },
    /// `config get <key>` — one key's rendered value.
    GetKey { key: String, value: String },
    /// `config set` — the key was set and converged fleet-wide.
    Set {
        key: String,
        value: String,
        generation: String,
    },
    /// `config rollback` — rolled back to the prior generation (`None` = nothing to roll back to).
    RolledBack { generation: Option<String> },
    /// `config apply` — the whole dynamic config was replaced.
    Applied { file: String, generation: String },
    /// `config list` — the dynamic (runtime-settable) keys.
    List { keys: Vec<DynKey> },
    /// `config describe <key>` — the key's change class and note.
    Describe {
        key: String,
        /// `"restart"`, `"dynamic"`, or `"unknown"`.
        class: &'static str,
        /// For a restart-class key: the `boatramp.cfg` section to edit.
        section: Option<&'static str>,
        /// For a dynamic key: the one-line note.
        note: Option<&'static str>,
    },
    /// `config migrate` — an upgraded apply manifest.
    Migrated {
        /// `Some(path)` when rewritten in place (nothing to stdout); `None` when printed.
        written_to: Option<String>,
        manifest: String,
    },
    /// `config check` — whether a daemon config file passes this binary's schema.
    Check {
        /// The checked file.
        file: String,
        /// The format it was read as (`"ron"` / `"json"`).
        format: &'static str,
        /// Whether the file would be accepted.
        ok: bool,
        /// Every key the schema does not know.
        unknown_keys: Vec<CheckedUnknownKey>,
        /// Any other refusal (syntax, type, validation), after the unknown keys.
        error: Option<String>,
    },
    /// `config dump` — the resolved STATIC config, secret fields redacted.
    Dump {
        /// The exact `dump_redacted` text, for byte-for-byte human fidelity (not in JSON).
        #[serde(skip)]
        text: String,
        /// The parsed redacted config, so a JSON consumer reads it structurally.
        config: serde_json::Value,
    },
    /// `config convert` — a config document re-rendered in the target format.
    Converted {
        /// The config kind that was parsed (`"node"` / `"project"`).
        kind: &'static str,
        /// The format it was rendered to (`"ron"` / `"json"`).
        to: &'static str,
        /// The converted document (printed verbatim in human mode).
        text: String,
    },
    /// `config diff` — the semantic differences between two config files.
    Diff {
        /// The config kind both inputs were parsed as.
        kind: &'static str,
        /// Whether `--topology` narrowed the comparison.
        topology: bool,
        /// Whether `--exit-code` was set (drives the process exit, not rendered to JSON).
        #[serde(skip)]
        exit_code: bool,
        /// Whether the two configs differ.
        differ: bool,
        /// The differences, sorted by path (empty ⇒ equal).
        entries: Vec<crate::config_file::DiffEntry>,
    },
}

/// One unknown key in a `config check` report.
#[derive(Debug, Serialize)]
pub struct CheckedUnknownKey {
    /// Dotted section path (`serve`, `serve.listeners.web`); empty for the top level.
    pub section: String,
    /// The unknown key.
    pub key: String,
    /// The closest known key, when it is a likely typo.
    pub did_you_mean: Option<String>,
    /// The full human-readable line.
    pub message: String,
}

impl ConfigArgs {
    /// `Some(format)` when this is `config check` (dispatched before any project config loads,
    /// since the file it checks is the DAEMON config the global `--config` names).
    pub fn check_format(&self) -> Option<Option<crate::config::ConfigFormat>> {
        match &self.command {
            ConfigCommand::Check { format } => Some(*format),
            _ => None,
        }
    }
}

/// `boatramp config check`: strictly parse + validate the daemon config file at `path`.
pub fn check(
    path: &std::path::Path,
    format: Option<crate::config::ConfigFormat>,
) -> Result<ConfigOutput> {
    let fmt = crate::config::resolve_format(path, format);
    let text = std::fs::read_to_string(path).map_err(|e| crate::config::ConfigError::File {
        path: path.display().to_string(),
        source: Box::new(e.into()),
    })?;
    let (ok, unknown_keys, error) = match crate::config::ServerConfig::parse_with_format(&text, fmt)
    {
        Ok(_) => (true, Vec::new(), None),
        Err(err) => {
            let unknown: Vec<CheckedUnknownKey> = err
                .unknown_keys()
                .iter()
                .map(|k| CheckedUnknownKey {
                    section: k.section.clone(),
                    key: k.key.clone(),
                    did_you_mean: k.suggestion.clone(),
                    message: k.to_string(),
                })
                .collect();
            let other = match &err {
                crate::config::ConfigError::UnknownKeys { other, .. } => {
                    other.as_ref().map(ToString::to_string)
                }
                e => Some(e.to_string()),
            };
            (false, unknown, other)
        }
    };
    Ok(ConfigOutput::Check {
        file: path.display().to_string(),
        format: format_label(fmt),
        ok,
        unknown_keys,
        error,
    })
}

impl ConfigOutput {
    /// Whether a `config diff --exit-code` found drift — the process should exit non-zero
    /// AFTER [`crate::output::emit`] has rendered the diff.
    pub fn drift_exit(&self) -> bool {
        matches!(
            self,
            Self::Diff {
                exit_code: true,
                differ: true,
                ..
            }
        )
    }

    /// Whether a `config check` found the file would be refused — the process exits non-zero
    /// AFTER the report is rendered.
    pub fn check_failed(&self) -> bool {
        matches!(self, Self::Check { ok: false, .. })
    }
}

/// The lowercase label for a [`crate::config::ConfigFormat`] (output only).
fn format_label(f: crate::config::ConfigFormat) -> &'static str {
    match f {
        crate::config::ConfigFormat::Ron => "ron",
        crate::config::ConfigFormat::Json => "json",
    }
}

impl crate::output::Rendered for ConfigOutput {
    fn render_human(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        match self {
            Self::Get { generation, config } => {
                writeln!(
                    w,
                    "generation: {}",
                    generation.as_deref().unwrap_or("(file baseline)")
                )?;
                writeln!(
                    w,
                    "{}",
                    serde_json::to_string_pretty(config).map_err(std::io::Error::other)?
                )
            }
            Self::GetKey { value, .. } => writeln!(w, "{value}"),
            Self::Set {
                key,
                value,
                generation,
            } => writeln!(w, "set {key} = {value}  (generation {generation})"),
            Self::RolledBack { generation } => match generation {
                None => writeln!(w, "no prior generation to roll back to"),
                Some(g) => writeln!(w, "rolled back to generation {g}"),
            },
            Self::Applied { file, generation } => {
                writeln!(w, "applied {file} (generation {generation})")
            }
            Self::List { keys } => {
                writeln!(
                    w,
                    "Dynamic keys (change fleet-wide with `config set`, no restart):"
                )?;
                for k in keys {
                    writeln!(w, "  {:<32} {}", k.key, k.note)?;
                }
                writeln!(w)?;
                writeln!(
                    w,
                    "Trust anchors + posture + listener settings are restart-class"
                )?;
                writeln!(
                    w,
                    "(edit boatramp.cfg + restart). See `config describe <key>`."
                )
            }
            Self::Describe {
                key,
                class,
                section,
                note,
            } => match *class {
                "restart" => writeln!(
                    w,
                    "{key}: restart-class — edit `[{}]` in boatramp.cfg + restart.",
                    section.as_deref().unwrap_or("")
                ),
                "dynamic" => {
                    writeln!(
                        w,
                        "{key}: dynamic — `config set` converges it fleet-wide without a restart."
                    )?;
                    writeln!(w, "  {}", note.as_deref().unwrap_or(""))
                }
                _ => writeln!(w, "{key}: unknown; run `config list`."),
            },
            Self::Migrated {
                written_to,
                manifest,
            } => {
                // Printed to stdout when not `--write` (no trailing newline, matching the
                // former `print!`); the `--write` path logged its advisory to stderr and
                // left stdout empty, so render nothing here.
                if written_to.is_none() {
                    write!(w, "{manifest}")
                } else {
                    Ok(())
                }
            }
            Self::Check {
                file,
                ok,
                unknown_keys,
                error,
                ..
            } => {
                if *ok {
                    return writeln!(w, "{file}: OK");
                }
                writeln!(w, "{file}: REFUSED")?;
                for k in unknown_keys {
                    writeln!(w, "  - {}", k.message)?;
                }
                if let Some(e) = error {
                    writeln!(w, "  - {e}")?;
                }
                Ok(())
            }
            Self::Dump { text, .. } => writeln!(w, "{text}"),
            Self::Converted { text, .. } => {
                // The converted document itself (so `… > out.json` captures it); the
                // kind/target metadata lives in the JSON rendering, not the human stream.
                write!(w, "{text}")?;
                if !text.ends_with('\n') {
                    writeln!(w)?;
                }
                Ok(())
            }
            Self::Diff {
                topology,
                differ,
                entries,
                ..
            } => {
                let scope = if *topology { " (topology)" } else { "" };
                if !*differ {
                    return writeln!(w, "no differences{scope}");
                }
                // Render a value on one line (compact JSON), empty for an absent side.
                let compact = |v: &Option<serde_json::Value>| {
                    v.as_ref()
                        .map(|v| serde_json::to_string(v).unwrap_or_else(|_| v.to_string()))
                        .unwrap_or_default()
                };
                for e in entries {
                    use crate::config_file::DiffChange::{Added, Changed, Removed};
                    match e.change {
                        Changed => writeln!(
                            w,
                            "~ {}: {} => {}",
                            e.path,
                            compact(&e.left),
                            compact(&e.right)
                        )?,
                        Added => writeln!(w, "+ {}: {}", e.path, compact(&e.right))?,
                        Removed => writeln!(w, "- {}: {}", e.path, compact(&e.left))?,
                    }
                }
                writeln!(w, "{} difference(s){scope}", entries.len())
            }
        }
    }
}

/// Entry point for `boatramp config`.
pub async fn run(args: ConfigArgs, config: &ProjectConfig) -> Result<ConfigOutput> {
    // `list` / `describe` / `migrate` / `dump` are static — no server needed.
    match &args.command {
        ConfigCommand::List => {
            return Ok(ConfigOutput::List {
                keys: dynamic_keys(),
            });
        }
        ConfigCommand::Describe { key } => {
            return Ok(describe(key));
        }
        ConfigCommand::Migrate { file, write } => {
            return migrate_manifest(file, *write);
        }
        ConfigCommand::Check { .. } => {
            unreachable!("`config check` is dispatched before the project config loads")
        }
        ConfigCommand::Dump { file, explain } => {
            let resolved = crate::config::ServerConfig::load(file, None)?;
            let text = resolved.dump_redacted()?;
            if *explain {
                tracing::info!(
                    "resolved: built-in defaults < {} < BOATRAMP_* env  (secret fields redacted)",
                    file.display()
                );
            }
            let config = serde_json::from_str(&text)?;
            return Ok(ConfigOutput::Dump { text, config });
        }
        ConfigCommand::Convert {
            file,
            to,
            from,
            kind,
        } => {
            let c = crate::config_file::convert(file, *from, *to, *kind)?;
            return Ok(ConfigOutput::Converted {
                kind: c.kind.as_str(),
                to: format_label(c.to),
                text: c.text,
            });
        }
        ConfigCommand::Diff {
            a,
            b,
            exit_code,
            topology,
            kind,
        } => {
            let d = crate::config_file::diff(a, b, *kind, *topology)?;
            return Ok(ConfigOutput::Diff {
                kind: d.kind.as_str(),
                topology: d.topology,
                exit_code: *exit_code,
                differ: d.differs(),
                entries: d.entries,
            });
        }
        _ => {}
    }
    let server = client::resolve_server(args.server, config)?;
    let http = client::http_client(client::token(config).as_deref());
    match args.command {
        ConfigCommand::Get { key } => get(&http, &server, key).await,
        ConfigCommand::Set { key, value } => set(&http, &server, &key, &value).await,
        ConfigCommand::Rollback => rollback(&http, &server).await,
        ConfigCommand::Apply { file } => apply(&http, &server, &file).await,
        ConfigCommand::List
        | ConfigCommand::Describe { .. }
        | ConfigCommand::Migrate { .. }
        | ConfigCommand::Dump { .. }
        | ConfigCommand::Check { .. }
        | ConfigCommand::Convert { .. }
        | ConfigCommand::Diff { .. } => {
            unreachable!("handled above")
        }
    }
}

/// `boatramp config migrate <file> [--write]`: run the `apply` manifest migration
/// pipeline on `file` and print (or, with `--write`, rewrite in place) the upgraded
/// manifest. The upgraded output omits `version:` (current = absent). Client-side
/// only — no server is contacted; the migration's advisory warnings go to stderr.
fn migrate_manifest(file: &std::path::Path, write: bool) -> Result<ConfigOutput> {
    let text = std::fs::read_to_string(file)?;
    // Runs the full loose-parse → migrate → typed pipeline (a version-less or
    // already-current manifest is a no-op that simply re-renders as current).
    let manifest = crate::apply::ApplyManifest::parse(&text)?;
    let upgraded = crate::apply_migrate::render_manifest(&manifest)?;
    let written_to = if write {
        std::fs::write(file, &upgraded)?;
        tracing::info!("upgraded {} to the current (v0.6.0) schema", file.display());
        Some(file.display().to_string())
    } else {
        None
    };
    Ok(ConfigOutput::Migrated {
        written_to,
        manifest: upgraded,
    })
}

async fn fetch(http: &crate::client::ApiClient, server: &str) -> Result<ConfigResponse> {
    Ok(http
        .get(format!("{server}/api/daemon/config"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

async fn put(http: &crate::client::ApiClient, server: &str, cfg: &DaemonConfig) -> Result<String> {
    let resp = http
        .put(format!("{server}/api/daemon/config"))
        .json(cfg)
        .send()
        .await?;
    if resp.status() == reqwest::StatusCode::BAD_REQUEST {
        return Err(Error::Rejected(resp.text().await?.trim().to_string()));
    }
    let v: serde_json::Value = resp.error_for_status()?.json().await?;
    Ok(v["generation"].as_str().unwrap_or("").to_string())
}

async fn get(
    http: &crate::client::ApiClient,
    server: &str,
    key: Option<String>,
) -> Result<ConfigOutput> {
    let r = fetch(http, server).await?;
    Ok(match key {
        None => ConfigOutput::Get {
            generation: r.generation,
            config: Box::new(r.config),
        },
        Some(k) => {
            let value = read_key(&r.config, &k)?;
            ConfigOutput::GetKey { key: k, value }
        }
    })
}

/// Refuse — at SET time, before the write reaches the server — a proposed dynamic
/// config the server's advertised ceilings / tighten-only posture ratchet would
/// reject with a `400`. Runs the SAME [`DaemonConfig::validate_limits`] the server
/// runs, against the [`ConfigLimits`] the client fetched, so the operator gets a
/// clean, early, explained refusal (naming WHY + pointing at `boatramp.cfg` +
/// restart for a posture loosening) instead of a late, bare apply-time `400`.
/// `what` names the action for the message (e.g. `set compute.vcpus = 64`).
fn refuse_if_invalid(cfg: &DaemonConfig, limits: &ConfigLimits, what: &str) -> Result<()> {
    cfg.validate_limits(limits)
        .map_err(|msg| Error::PostureRefused(format!("refusing to {what}: {msg}")))
}

async fn set(
    http: &crate::client::ApiClient,
    server: &str,
    key: &str,
    value: &str,
) -> Result<ConfigOutput> {
    let mut r = fetch(http, server).await?;
    write_key(&mut r.config, key, value)?;
    // Set-time refusal: validate the proposed config against the server's advertised
    // ceilings/posture ratchet BEFORE the PUT, so a loosening or over-ceiling write is
    // refused cleanly and early rather than via a late apply-time 400.
    refuse_if_invalid(&r.config, &r.limits, &format!("set {key} = {value}"))?;
    let generation = put(http, server, &r.config).await?;
    Ok(ConfigOutput::Set {
        key: key.to_string(),
        value: value.to_string(),
        generation,
    })
}

async fn rollback(http: &crate::client::ApiClient, server: &str) -> Result<ConfigOutput> {
    let resp = http
        .post(format!("{server}/api/daemon/config/rollback"))
        .send()
        .await?;
    if resp.status() == reqwest::StatusCode::CONFLICT {
        return Ok(ConfigOutput::RolledBack { generation: None });
    }
    let v: serde_json::Value = resp.error_for_status()?.json().await?;
    Ok(ConfigOutput::RolledBack {
        generation: Some(v["generation"].as_str().unwrap_or("?").to_string()),
    })
}

async fn apply(
    http: &crate::client::ApiClient,
    server: &str,
    file: &std::path::Path,
) -> Result<ConfigOutput> {
    let bytes = std::fs::read(file)?;
    let cfg: DaemonConfig = serde_json::from_slice(&bytes)?;
    // Set-time refusal (same contract as `set`): fetch the server's advertised limits
    // and refuse an over-ceiling/loosening replacement cleanly and early, before the
    // PUT, instead of surfacing the identical late apply-time 400.
    let limits = fetch(http, server).await?.limits;
    refuse_if_invalid(&cfg, &limits, &format!("apply {}", file.display()))?;
    let generation = put(http, server, &cfg).await?;
    Ok(ConfigOutput::Applied {
        file: file.display().to_string(),
        generation,
    })
}

/// A cleared value (`null`/`unset`/empty) resets the key to the file baseline.
fn is_clear(value: &str) -> bool {
    matches!(value, "null" | "unset" | "")
}

fn parse_bool(key: &str, value: &str) -> Result<bool> {
    value.parse().map_err(|_| Error::BadValue {
        key: key.to_string(),
        msg: format!("expected true/false, got {value:?}"),
    })
}

fn parse_u64(key: &str, value: &str) -> Result<u64> {
    value.parse().map_err(|_| Error::BadValue {
        key: key.to_string(),
        msg: format!("expected an integer, got {value:?}"),
    })
}

/// Restart-class keys the operator might reach for — reject with a clear pointer
/// instead of a cryptic "unknown key" (or the old SIGHUP silent no-op).
fn restart_class_section(key: &str) -> Option<&'static str> {
    match key {
        "addr" | "data_dir" | "http_redirect_addr" => Some("serve"),
        k if k.starts_with("auth_root") || k == "signer" || k == "bootstrap_secret" => {
            Some("serve")
        }
        k if k.starts_with("tls") || k.starts_with("acme") => Some("serve"),
        k if k.starts_with("security.") || k == "security" => Some("security"),
        k if k.starts_with("cluster.") || k == "cluster" => Some("cluster"),
        _ => None,
    }
}

fn write_key(cfg: &mut DaemonConfig, key: &str, value: &str) -> Result<()> {
    if let Some(section) = restart_class_section(key) {
        return Err(Error::RestartClass(key.to_string(), section));
    }
    let clear = is_clear(value);
    match key {
        "default_site" => cfg.default_site = (!clear).then(|| value.to_string()),
        "protect_previews" => cfg.protect_previews = clear_or(clear, parse_bool(key, value)?),
        "cluster_rate_limit" => cfg.cluster_rate_limit = clear_or(clear, parse_bool(key, value)?),
        "max_upload_bytes" => cfg.max_upload_bytes = clear_or(clear, parse_u64(key, value)?),
        "upload_idle_timeout_secs" => {
            cfg.upload_idle_timeout_secs = clear_or(clear, parse_u64(key, value)?);
        }
        "max_concurrent_uploads" => {
            cfg.max_concurrent_uploads = clear_or(clear, parse_u64(key, value)?);
        }
        "compute.vcpus" => cfg.compute.vcpus = clear_or(clear, parse_u64(key, value)? as u32),
        "compute.mem_mib" => cfg.compute.mem_mib = clear_or(clear, parse_u64(key, value)? as u32),
        // Guard the parse behind `clear` so `unset` resets to the baseline without
        // being parsed as a bool first.
        "console.enabled" => {
            cfg.console.enabled = if clear {
                None
            } else {
                Some(parse_bool(key, value)?)
            }
        }
        "console.host" => cfg.console.host = (!clear).then(|| value.to_string()),
        "console.path" => cfg.console.path = (!clear).then(|| value.to_string()),
        "mcp.enabled" => {
            cfg.mcp.enabled = if clear {
                None
            } else {
                Some(parse_bool(key, value)?)
            }
        }
        "compute.default_kernel" => {
            cfg.compute.default_kernel = if clear {
                None
            } else {
                Some(
                    serde_json::from_str::<KernelRef>(value).map_err(|e| Error::BadValue {
                        key: key.to_string(),
                        msg: format!("expected a KernelRef JSON object: {e}"),
                    })?,
                )
            }
        }
        "posture.oidc_require_audience" => {
            cfg.posture.oidc_require_audience = clear_or(clear, parse_bool(key, value)?);
        }
        "posture.ratelimit_fail_open" => {
            cfg.posture.ratelimit_fail_open = clear_or(clear, parse_bool(key, value)?);
        }
        "posture.allow_shared_kernel_compute" => {
            cfg.posture.allow_shared_kernel_compute = clear_or(clear, parse_bool(key, value)?);
        }
        _ => return Err(Error::UnknownKey(key.to_string())),
    }
    Ok(())
}

fn clear_or<T>(clear: bool, v: T) -> Option<T> {
    (!clear).then_some(v)
}

fn read_key(cfg: &DaemonConfig, key: &str) -> Result<String> {
    let json = serde_json::to_value(cfg)?;
    let mut node = &json;
    for part in key.split('.') {
        node = node.get(part).unwrap_or(&serde_json::Value::Null);
    }
    Ok(if node.is_null() {
        "(unset — file baseline)".to_string()
    } else {
        node.to_string()
    })
}

/// The dynamic-key rows for `config list` (JSON + human).
fn dynamic_keys() -> Vec<DynKey> {
    DYNAMIC_KEYS
        .iter()
        .map(|(key, note)| DynKey {
            key: (*key).to_string(),
            note: (*note).to_string(),
        })
        .collect()
}

fn describe(key: &str) -> ConfigOutput {
    if let Some(section) = restart_class_section(key) {
        return ConfigOutput::Describe {
            key: key.to_string(),
            class: "restart",
            section: Some(section),
            note: None,
        };
    }
    match DYNAMIC_KEYS.iter().find(|(k, _)| *k == key) {
        Some((_, class)) => ConfigOutput::Describe {
            key: key.to_string(),
            class: "dynamic",
            section: None,
            note: Some(*class),
        },
        None => ConfigOutput::Describe {
            key: key.to_string(),
            class: "unknown",
            section: None,
            note: None,
        },
    }
}

/// The dynamic keys + a one-line note.
const DYNAMIC_KEYS: &[(&str, &str)] = &[
    ("default_site", "catch-all site for an unmatched Host"),
    ("protect_previews", "require a token to view previews"),
    ("max_upload_bytes", "upload cap (≤ the posture ceiling)"),
    ("upload_idle_timeout_secs", "abort a stalled upload"),
    ("max_concurrent_uploads", "cap simultaneous uploads"),
    ("cluster_rate_limit", "rate-limit via the shared KV"),
    ("compute.vcpus", "advertised schedulable vCPUs"),
    ("compute.mem_mib", "advertised schedulable memory (MiB)"),
    (
        "compute.default_kernel",
        "fleet default microVM kernel (KernelRef JSON)",
    ),
    ("console.enabled", "serve the embedded web console"),
    (
        "console.host",
        "console host pattern (* / exact / *.suffix)",
    ),
    (
        "console.path",
        "console URL path prefix (default /_console)",
    ),
    (
        "mcp.enabled",
        "serve the MCP (Model Context Protocol) endpoint",
    ),
    (
        "posture.oidc_require_audience",
        "tighten-only: require an OIDC audience",
    ),
    (
        "posture.ratelimit_fail_open",
        "tighten-only: fail closed (set false)",
    ),
    (
        "posture.allow_shared_kernel_compute",
        "tighten-only: forbid shared-kernel (set false)",
    ),
];

#[cfg(test)]
mod check_tests {
    use super::*;

    fn check_text(name: &str, text: &str) -> ConfigOutput {
        let path = std::env::temp_dir().join(format!("brcheck-{}-{name}", std::process::id()));
        std::fs::write(&path, text).unwrap();
        let out = check(&path, None).expect("check runs");
        let _ = std::fs::remove_file(&path);
        out
    }

    #[test]
    fn config_check_reports_every_unknown_key_and_fails() {
        let out = check_text(
            "bad.cfg",
            r#"( bogus: 1, serve: ( control_lisen: None, addr: "0.0.0.0:80" ), handlers: ( serve_concurrensy: 2 ) )"#,
        );
        assert!(out.check_failed());
        let ConfigOutput::Check {
            unknown_keys,
            error,
            ..
        } = &out
        else {
            panic!("check output")
        };
        let got: Vec<_> = unknown_keys
            .iter()
            .map(|k| {
                (
                    k.section.as_str(),
                    k.key.as_str(),
                    k.did_you_mean.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("", "bogus", None),
                ("serve", "control_lisen", Some("control_listen")),
                ("handlers", "serve_concurrensy", Some("serve_concurrency")),
            ]
        );
        assert!(error.is_none());
        let mut human = Vec::new();
        crate::output::Rendered::render_human(&out, &mut human).unwrap();
        let human = String::from_utf8(human).unwrap();
        assert!(
            human.contains("REFUSED")
                && human.contains(r#"in [serve] (did you mean "control_listen"?)"#),
            "{human}"
        );
    }

    #[test]
    fn config_check_passes_a_valid_file_and_reports_other_errors() {
        assert!(!check_text("good.cfg", r#"( serve: ( addr: "0.0.0.0:80" ) )"#).check_failed());
        let out = check_text("syntax.cfg", r#"( serve: ( addr: 5 ) )"#);
        assert!(out.check_failed());
        let ConfigOutput::Check {
            unknown_keys,
            error,
            ..
        } = &out
        else {
            panic!("check output")
        };
        assert!(unknown_keys.is_empty() && error.is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_scalars_and_clear() {
        let mut cfg = DaemonConfig::default();
        write_key(&mut cfg, "default_site", "blog").unwrap();
        assert_eq!(cfg.default_site.as_deref(), Some("blog"));
        write_key(&mut cfg, "max_upload_bytes", "1048576").unwrap();
        assert_eq!(cfg.max_upload_bytes, Some(1048576));
        write_key(&mut cfg, "compute.vcpus", "8").unwrap();
        assert_eq!(cfg.compute.vcpus, Some(8));
        // Clearing resets to the file baseline.
        write_key(&mut cfg, "default_site", "unset").unwrap();
        assert!(cfg.default_site.is_none());
    }

    #[test]
    fn set_console_keys() {
        let mut cfg = DaemonConfig::default();
        write_key(&mut cfg, "console.enabled", "true").unwrap();
        assert_eq!(cfg.console.enabled, Some(true));
        write_key(&mut cfg, "console.host", "console.example.com").unwrap();
        assert_eq!(cfg.console.host.as_deref(), Some("console.example.com"));
        write_key(&mut cfg, "console.path", "/admin").unwrap();
        assert_eq!(cfg.console.path.as_deref(), Some("/admin"));
        // Clearing resets to the file baseline.
        write_key(&mut cfg, "console.enabled", "unset").unwrap();
        assert!(cfg.console.enabled.is_none());
    }

    #[test]
    fn restart_class_and_unknown_are_rejected() {
        let mut cfg = DaemonConfig::default();
        // A trust anchor / posture / listener setting → clear restart-class error.
        assert!(matches!(
            write_key(&mut cfg, "auth_root_private_key", "x"),
            Err(Error::RestartClass(_, "serve"))
        ));
        assert!(matches!(
            write_key(
                &mut cfg,
                "security.allow_unauthenticated_public_bind",
                "true"
            ),
            Err(Error::RestartClass(_, "security"))
        ));
        // A genuinely unknown key.
        assert!(matches!(
            write_key(&mut cfg, "nope", "1"),
            Err(Error::UnknownKey(_))
        ));
        // A bad value.
        assert!(matches!(
            write_key(&mut cfg, "protect_previews", "maybe"),
            Err(Error::BadValue { .. })
        ));
    }

    #[test]
    fn read_key_reports_unset() {
        let cfg = DaemonConfig::default();
        assert!(read_key(&cfg, "default_site").unwrap().contains("unset"));
    }

    #[test]
    fn set_time_refusal_catches_loosening_posture() {
        // A loosening posture knob is refused at SET time (no server round-trip), with
        // a clear, actionable message — not a bare late 400.
        let mut cfg = DaemonConfig::default();
        write_key(&mut cfg, "posture.ratelimit_fail_open", "true").unwrap();
        let err = refuse_if_invalid(
            &cfg,
            &ConfigLimits::default(),
            "set posture.ratelimit_fail_open = true",
        )
        .unwrap_err();
        let Error::PostureRefused(msg) = &err else {
            panic!("expected a set-time PostureRefused, got {err:?}");
        };
        assert!(
            msg.contains("refusing to set posture.ratelimit_fail_open = true"),
            "{msg}"
        );
        assert!(msg.contains("tighten-only"), "{msg}");
        assert!(msg.contains("boatramp.cfg"), "{msg}");
    }

    #[test]
    fn set_time_refusal_catches_over_ceiling_cap() {
        // A cap above the server's advertised (posture-derived) ceiling is refused early.
        let mut cfg = DaemonConfig::default();
        write_key(&mut cfg, "max_upload_bytes", "1000").unwrap();
        let limits = ConfigLimits {
            max_upload_ceiling: 100,
            max_concurrent_uploads_ceiling: None,
        };
        let err = refuse_if_invalid(&cfg, &limits, "set max_upload_bytes = 1000").unwrap_err();
        assert!(
            matches!(err, Error::PostureRefused(ref m) if m.contains("exceeds the static ceiling"))
        );
    }

    #[test]
    fn set_time_refusal_allows_a_valid_write() {
        // A valid tighten / within-ceiling write is NOT refused — the accepted set is
        // unchanged; only a would-be-400 write is turned into an early refusal.
        let mut cfg = DaemonConfig::default();
        write_key(&mut cfg, "posture.ratelimit_fail_open", "false").unwrap(); // tighten
        write_key(&mut cfg, "max_upload_bytes", "50").unwrap();
        let limits = ConfigLimits {
            max_upload_ceiling: 100,
            max_concurrent_uploads_ceiling: None,
        };
        assert!(refuse_if_invalid(&cfg, &limits, "set …").is_ok());
        // With no advertised ceiling (older server), the cap check can't fire client-side.
        assert!(refuse_if_invalid(&cfg, &ConfigLimits::default(), "set …").is_ok());
    }
}
