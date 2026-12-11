//! The privsep root supervisor, feature-instance boot, and the `__root` /
//! `__instance` pre-runtime argv dispatch (privsep Phase 1 — WS-B; design
//! `PLAN-privsep-phase1.md` §2, §4, finding F10). **SECURITY-CRITICAL — this is the
//! minimal TCB floor (the root) + the materialization-by-construction gate.**
//!
//! The root (design §4) is the irreducible, heavily-audited process that resolves the
//! topology, lints the composition fail-closed, and spawns the least-authority
//! instances. It holds BOOTSTRAP AUTHORITY ONLY: it parses no untrusted bytes, opens
//! no pool, unseals no KEK, and materializes no §1.2 authority key input (the
//! secret-blindness guarantee lives in [`boatramp_node::privsep_resolve`], called
//! here before any spawn).
//!
//! WS-B scope (the floor):
//! - **[`classify_argv`] + the `run()` dispatch (F10)** — `__root` / `__instance`
//!   match `argv[1]` EXACTLY, stay OUT of the clap `Command` enum, and engage the
//!   privsep path ONLY when a resolved `[privsep]` section is present. On a
//!   non-privsep node they are a hard refusal; a default (absent-`[privsep]`) boot is
//!   byte-for-byte the unchanged monolith.
//! - **[`plan_root`]** — the pure, fail-closed authorization gate: secret-blind screen
//!   (F1/F11-A) → composition-closure lint (F7, run IN THE ROOT before any spawn) →
//!   the per-instance re-exec spawn spec (argv + the explicitly-minimal, secret-scrubbed
//!   environment, F11-B). A bad composition returns `Err` and NO spawn spec is produced.
//! - **[`MaterializationGate`]** — the per-instance construction gate (design §2.2,
//!   §5 inv1): an authority NOT in the instance's set must never be CONSTRUCTED (no
//!   key unsealed, no pool opened, no listener bound). The full boot path consults
//!   this before building each authority object.
//!
//! WS-C scope (the runtime wiring — this workstream): the root supervisor's
//! [`supervise`] loop (a `socketpair(2)` per `local` link, the privileged public-listener bind +
//! fd-pass, `fork`+`exec` of each `__instance` with its scrubbed env + wired fds, and fail-closed
//! `FailNodeClosed` supervision), and the feature-instance's [`instance_serve`] splice (install the
//! per-capability profile fail-closed `Enforced`, receive the root-wired fds, then accept + splice
//! client fds frontend→backend / receive + serve them). The two HARD WS-C contracts are honored:
//! every path is lexically normalized before derivation
//! ([`boatramp_server::sandbox::lexically_normalize`]), and the composition-layer grant
//! disjointness/coverage is enforced in the root
//! ([`boatramp_server::sandbox::check_grant_disjointness`]).
//!
//! The root's OWN §4.3 self-profile (the TCB floor — the tightest profile on the node) is installed
//! in [`supervise`] AFTER the fork+exec loop + BEFORE the supervise loop (so a child never inherits
//! the root's clamped seccomp/Landlock domain — see the comment at the install site), via the
//! bespoke [`boatramp_server::sandbox::derive_root_profile`] + the shared `install_derived` +
//! `enforce_privsep_status` gate: no network, no key-lock, FS view = the config file + the root's own
//! binary only (`execve` Landlock-pinned to it), everything else `EPERM` / the escape surface killed.
//!
//! Clean seams for later workstreams (fail-closed — never a silent monolith fallback):
//! - **WS-C follow-on** — `tcp`/`overlay` link transports (only `local` is wired here); the other
//!   `listen.*` fd binds beyond the public listener; and the authority-scoped app router (the minimal
//!   backend serve stands in for it).
//! - **WS-D** — the per-capability seccomp/Landlock profile derivation (owned by `sandbox.rs`;
//!   this module CONSUMES it via `derive_profile` + `install_derived` + `enforce_privsep_status`).
//! - **WS-E** — the per-capability authority-API grammar + the re-validated end-principal context
//!   (the link is a BYTE transport here; the grammar layers on [`PrivsepChildFds`]-wired links).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use boatramp_core::privsep::{
    CompositionReport, HostAuthority, InstanceSubstrate, LinkPurpose, PrivsepConfig,
    PrivsepInstanceConfig, check_composition_closure, check_sealed_signer_closure,
    check_vm_secret_blindness_closure,
};
use boatramp_node::privsep_resolve::{self, SecretBlindReport};
use serde::{Deserialize, Serialize};

use crate::config::{self, ServerConfig};
use crate::error::CliError;

// =============================================================================
// Errors
// =============================================================================

/// Any failure of the privsep root / instance path. Fail-closed throughout — the root
/// is the TCB floor, so every one of these refuses to proceed rather than degrading.
#[derive(Debug, thiserror::Error)]
pub enum PrivsepError {
    /// `__root` / `__instance` was invoked (or a serve was routed to the root) on a node
    /// with NO `[privsep]` section (design F10: a node that never composes has no
    /// business re-execing into the root/instance path).
    #[error(
        "privsep entry refused: no [privsep] composition in the config — a non-privsep node \
         boots the monolith and never re-execs `__root`/`__instance`"
    )]
    NotComposed,
    /// The named instance is absent from `[privsep].instances`.
    #[error("privsep instance {0:?} is not defined in [privsep].instances")]
    InstanceNotFound(String),
    /// Loading the server config failed.
    #[error(transparent)]
    Config(#[from] config::ConfigError),
    /// The root's secret-blindness screen refused the config (design F1/F11-A).
    #[error(transparent)]
    SecretBlind(#[from] privsep_resolve::SecretBlindError),
    /// The composition-closure lint refused the composition (design F7). The root fails
    /// the node closed and spawns NOTHING.
    #[error(transparent)]
    Composition(#[from] boatramp_core::privsep::CompositionError),
    /// The composition-layer grant check (WS-C CONTRACT #2) refused: two instances' backend-state
    /// grants overlap, or a hosted backend authority has no state-dir layout entry. Run IN THE
    /// ROOT, fail-closed, before any spawn (what [`boatramp_server::sandbox::derive_profile`]
    /// cannot see from a single instance).
    #[error(transparent)]
    CompositionGrant(#[from] boatramp_server::sandbox::CompositionGrantError),
    /// The `[privsep].per_tenant` scale-to-zero policy is misconfigured (design §Phase-4 WS-C) and
    /// the composition declares a per-tenant template. The root refuses BEFORE any spawn rather
    /// than standing up a template composition that could never instantiate a tenant.
    #[error(transparent)]
    PerTenantPolicy(#[from] boatramp_core::privsep::PerTenantPolicyError),
    /// privsep requires an ENFORCED per-instance sandbox (Linux + the `sandbox` feature). On any
    /// other platform/build the wall cannot be installed, so the root refuses the node closed
    /// rather than spawning instances that would serve without it (design §2 F6).
    #[error(
        "privsep requires a Linux node built with the `sandbox` feature (the per-instance \
         seccomp/Landlock wall is load-bearing + fail-closed) — refusing on this platform/build"
    )]
    UnsupportedPlatform,
    /// A root-supervisor runtime failure (socketpair/link wiring, listener bind, fork+exec, fd
    /// pass, or a supervised child exiting — `FailNodeClosed`). Fail-closed: the root tears the
    /// node down rather than serving degraded.
    #[error("privsep root supervisor: {0}")]
    Supervise(String),
    /// A `node_serve = node-self-host` composition (Phase-5 P5-2, the read-plane increment) places a
    /// `backend.*` DATA-HOLDER instance on the `vm` substrate. The VM data-holder stays **REFUSED** —
    /// a confined guest in its own kernel/network stack cannot reach its DB/KV/blob store without either
    /// widening the guest's egress or a host-mediated data relay that would route data-plane bytes
    /// through the secret-blind root (design `DESIGN-privsep-phase5-selfhost.md` §3a, the owner-gated
    /// P5-5 question). P5-2 runs the node's read plane only on the LIGHTWEIGHT, shared-net substrates
    /// (`os-process` / `container` Option C), where the data-holder reaches its store with no new
    /// crossing. This is a Phase-5-worded, defence-in-depth refusal BESIDE the structural
    /// `check_vm_secret_blindness_closure` Tier-3 scope lint (`VmInstanceOutsideApprovedScope`) +
    /// [`resolve_spawn_backend`]'s VM-shape gate, both of which already refuse a VM `backend.*` for
    /// EVERY `node_serve` mode. The marker [`NODE_SELF_HOST_VM_DATA_HOLDER_MARKER`] is greppable.
    #[error(
        "privsep node self-hosting refused: {0} — {marker}. The VM data-holder stays refused; place \
         `backend.*` instances on `substrate: os-process` or `substrate: container`",
        marker = NODE_SELF_HOST_VM_DATA_HOLDER_MARKER
    )]
    NodeSelfHostVmDataHolder(String),
    /// A feature-instance runtime failure (sandbox derive/install, fd receive, or serve). The
    /// instance refuses to serve rather than degrade.
    #[error("privsep instance {label:?}: {reason}")]
    InstanceServe {
        /// The instance label.
        label: String,
        /// What failed.
        reason: String,
    },
}

// =============================================================================
// Pre-runtime argv dispatch (F10)
// =============================================================================

/// The internal argv[1] token that engages the root supervisor.
pub const ROOT_SUBCOMMAND: &str = "__root";
/// The internal argv[1] token that engages a feature-instance.
pub const INSTANCE_SUBCOMMAND: &str = "__instance";

/// What a `boatramp` argv opens into, decided BEFORE clap (design F10). Mirrors the
/// `__sandbox` / `__vmm-run` / `__vz-run` precedent: an exact `argv[1]` match, kept out
/// of the clap `Command` enum entirely (internal, never user-facing / completion /
/// `--help`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgvEntry {
    /// `boatramp __root` — engage the root supervisor.
    Root,
    /// `boatramp __instance <label>` — engage that feature-instance.
    Instance(String),
    /// Anything else — the ordinary clap-parsed CLI (the monolith path included).
    Normal,
}

/// Classify a `boatramp` argv for the pre-runtime privsep dispatch (design F10). `argv`
/// is the full process argv (`argv[0]` is the program). An `__instance` with no label
/// still classifies as [`ArgvEntry::Instance`] with an empty label, which
/// [`run_instance`] then refuses loudly.
pub fn classify_argv(argv: &[String]) -> ArgvEntry {
    match argv.get(1).map(String::as_str) {
        Some(ROOT_SUBCOMMAND) => ArgvEntry::Root,
        Some(INSTANCE_SUBCOMMAND) => ArgvEntry::Instance(argv.get(2).cloned().unwrap_or_default()),
        _ => ArgvEntry::Normal,
    }
}

/// Resolve the config-file path from a pre-clap argv: the value after `--config`, else
/// the `boatramp.cfg` serve default (the same default the clap `serve` path uses). Kept
/// minimal because the clap parser is deliberately bypassed for the `__*` entries.
pub fn config_path_from_argv(argv: &[String]) -> PathBuf {
    for (i, a) in argv.iter().enumerate() {
        if let Some(p) = a.strip_prefix("--config=") {
            return PathBuf::from(p);
        }
        if a == "--config"
            && let Some(p) = argv.get(i + 1)
        {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("boatramp.cfg")
}

// =============================================================================
// The root: lint-before-spawn authorization + the re-exec spawn primitive
// =============================================================================

/// One instance's re-exec spawn spec — the SECURITY-CRITICAL primitive the root
/// produces per authorized instance (design §2, §4.1). The actual `.spawn()` + the
/// link/listener fd-pass + supervision are WS-C; this is the fully-formed, tested
/// command + environment the root hands the OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceSpawnSpec {
    /// The operator label (the `[privsep].instances` key).
    pub label: String,
    /// The fine-grained authority set this instance materializes.
    pub capabilities: Vec<HostAuthority>,
    /// The ISOLATION SUBSTRATE this instance's spawn backend uses (design §7 "substrate is a spawn
    /// backend"). The supervisor dispatches on it: `OsProcess` is the Phase-1 fork+exec backend,
    /// `Container` the Phase-3 one (the SAME fork+exec, the child additionally unsharing
    /// NS/IPC/UTS/CGROUP in its `pre_exec` — design-note Option C / §8). `Vm` (the scoped first cut —
    /// the root boots the microVM guest + supervises a separate `__vm-relay`) is NOW WIRED: its
    /// supervise-dispatch is live-proven (serve + kill→FailNodeClosed) and Security-reviewed (SHIP), so
    /// `resolve_spawn_backend` DISPATCHES the scoped key-free static-parser frontend shape and refuses
    /// any other VM shape fail-closed.
    pub substrate: InstanceSubstrate,
    /// The re-exec argv TAIL (after `argv[0]`): `["__instance", "<label>", "--config", "<path>"]`.
    pub argv: Vec<String>,
    /// The EXPLICITLY MINIMAL, secret-scrubbed environment for this instance (design
    /// F11-B). The root spawns with `Command::env_clear().envs(this)`, so nothing else is
    /// inherited and no live credential is ever couriered in.
    pub env: BTreeMap<String, String>,
}

impl InstanceSpawnSpec {
    /// Build the ready-to-spawn [`std::process::Command`] (the re-exec): `env_clear` +
    /// the minimal scrubbed env + the `__instance` argv tail. WS-C drives `.spawn()`
    /// and passes the link/listener fds; this is the primitive it calls.
    ///
    /// `#[allow(dead_code)]` carries it as that deliberate WS-C seam (exercised by the
    /// tests) until the supervise loop calls it.
    #[allow(dead_code)]
    pub fn to_command(&self, current_exe: &Path) -> std::process::Command {
        let mut cmd = std::process::Command::new(current_exe);
        cmd.args(&self.argv).env_clear().envs(&self.env);
        cmd
    }
}

/// The root's authorized plan: the composition passed BOTH the secret-blind screen and
/// the composition-closure lint, and every instance has a spawn spec. The presence of
/// this value is the proof that spawning is authorized (design §5 inv4).
#[derive(Debug, Clone)]
pub struct RootPlan {
    /// The spawn specs for the BOOT-FORKED static instances (lifecycle = `Static`) — forked ONCE at
    /// boot by the root supervisor and held for the node's life. Stable order (the
    /// `[privsep].instances` map is sorted). This is the set the supervise loop fork+execs; a
    /// per-tenant template is NOT here (design §Phase-4 WS-C — a template boot-forked once, with no
    /// wired `BOATRAMP_PRIVSEP_TENANT_SCOPE`, would die `Unwired` → `FailNodeClosed`).
    pub static_instances: Vec<InstanceSpawnSpec>,
    /// The spawn specs for the per-tenant TEMPLATE instances (lifecycle = `PerTenantTemplate`) — NOT
    /// forked at boot. The per-tenant router (the frontend) instantiates one copy per active tenant
    /// on demand, wiring each a fresh `BOATRAMP_PRIVSEP_TENANT_SCOPE` + socketpair link
    /// ([`InstanceSpawnSpec`] via the root's own fork+exec primitive). An authorized composition has
    /// at most a handful (the Phase-4 cut wires exactly one wasm template).
    pub templates: Vec<InstanceSpawnSpec>,
    /// The secret-blindness report (the opaque-reference tally).
    pub secret_blind: SecretBlindReport,
    /// The composition-closure report (any non-fatal flags to log).
    pub composition: CompositionReport,
}

impl RootPlan {
    /// Every spawn spec (static + template), for logging the whole authorized plan.
    pub fn all_specs(&self) -> impl Iterator<Item = &InstanceSpawnSpec> {
        self.static_instances.iter().chain(self.templates.iter())
    }
}

/// The greppable, invertible marker the root emits when it refuses a `node_serve = node-self-host`
/// composition that places a `backend.*` DATA-HOLDER on the `vm` substrate (design §Phase-5 P5-2 / §3a).
/// The P5-2 read-plane runs data-holders only on the lightweight, shared-net substrates
/// (`os-process` / `container`); the VM data-holder stays refused (see
/// [`PrivsepError::NodeSelfHostVmDataHolder`]).
pub const NODE_SELF_HOST_VM_DATA_HOLDER_MARKER: &str =
    "PRIVSEP_NODE_SELF_HOST_VM_DATA_HOLDER_REFUSED";

/// The root's NODE SELF-HOSTING gate (design §Phase-5). A `None` / [`NodeServeMode::GuestWorkloads`]
/// composition (every pre-Phase-5 node) is a NO-OP, so no running composition changes. Mirrors
/// [`resolve_spawn_backend`]'s substrate gate: keyed on the serve mode, decided BEFORE any allocation.
/// Pure (host-testable).
///
/// **Phase-5 P5-2 + P5-3 — the node DATA PLANE (read + control-plane mutation).** `node_serve =
/// node-self-host` is ADMITTED for the data-plane shape: the node's own data plane served by a
/// `backend.*` data-holder instance confined to a LIGHTWEIGHT, shared-net substrate (`os-process` /
/// `container` Option C), reached by a `listen.*` frontend over the splice (the authority-scoped node
/// app router, [`instance_serve::NodeServeHandler`], runs LIVE on the backend serve path — design §1).
/// P5-2 wired the READ surface (a real `resolve_site_by_host` read); P5-3 adds the control-plane
/// MUTATION surface under the `backend.kv` sandbox — a boot write-plane self-validation
/// ([`instance_serve::NodeDataPlane::validate_write_plane`]) proves the durable-write/checkpoint/GC path
/// survives the Landlock+seccomp profile, while a CLIENT mutation still fails closed per request
/// (serving it needs the end-principal re-validation + the control.admin-api→crown-jewel relay — the
/// remaining P5-3 work). The ONE composition constraint this gate enforces is the VM-data-holder
/// refusal ([`check_node_self_host_data_plane`]): a `backend.*` data-holder on `substrate: vm` is
/// refused fail-closed, because a confined guest cannot reach its store without the owner-gated P5-5
/// data-reach mechanism (§3a). Everything the data plane cannot yet serve — an unauthorized client
/// mutation, a crown-jewel or backend RELAY — is refused fail-closed PER REQUEST by the router (never a
/// stubbed 200), so admitting the mode never silently downgrades an unbuilt surface.
///
/// [`NodeServeMode::is_wired`] stays `false` for `NodeSelfHost`: it tracks the FULL self-host serve
/// path (the SERVED control-plane mutation, the gateway, the node-own handler engine — Phase-5
/// P5-3-serve..P5-5), which is NOT wired; this cut wires the read plane + the write SURFACE under the
/// sandbox. The gate therefore keys on the mode + the data-plane shape, not on `is_wired`.
fn check_node_self_host_gate(privsep: &PrivsepConfig) -> Result<(), PrivsepError> {
    if !privsep.node_serve.is_node_self_host() {
        // `guest-workloads` (the wired default): a no-op — every pre-Phase-5 composition is unchanged.
        return Ok(());
    }
    // `node-self-host`: admit the lightweight-substrate data-plane shape; refuse a VM data-holder.
    check_node_self_host_data_plane(privsep)
}

/// The Phase-5 P5-2/P5-3 data-plane shape lint: a `node_serve = node-self-host` composition may run its
/// `backend.*` DATA-HOLDER instances only on a LIGHTWEIGHT, shared-net substrate (`os-process` /
/// `container`), never a `vm` (design §3a — the VM data-holder's egress/secret-blindness problem is
/// the owner-gated P5-5 question). The constraint is identical for the read surface (P5-2) and the
/// control-plane mutation surface (P5-3) — both run the `backend.kv` store in the data-holder's address
/// space over the shared net namespace. Refuses fail-closed, naming every offending instance, with the
/// greppable [`NODE_SELF_HOST_VM_DATA_HOLDER_MARKER`].
///
/// This is a Phase-5-worded, DEFENCE-IN-DEPTH refusal: a `backend.*` on `vm` is ALSO refused — for
/// every `node_serve` mode — by [`check_vm_secret_blindness_closure`]'s Tier-3 scope lint
/// (`VmInstanceOutsideApprovedScope`, run at `plan_root` step 2b-vm, BEFORE this gate) and by
/// [`resolve_spawn_backend`]'s VM-shape gate at spawn. Keeping an explicit clause here documents
/// the data-plane's substrate contract at its own gate and guards against a future reordering that
/// might move this check ahead of the S2 lint. Pure (host-testable).
fn check_node_self_host_data_plane(privsep: &PrivsepConfig) -> Result<(), PrivsepError> {
    let vm_data_holders: Vec<String> = privsep
        .instances
        .iter()
        .filter(|(_, inst)| {
            matches!(inst.substrate, InstanceSubstrate::Vm)
                && inst.capabilities.iter().any(|a| a.is_backend())
        })
        .map(|(label, _)| label.clone())
        .collect();
    if vm_data_holders.is_empty() {
        return Ok(());
    }
    Err(PrivsepError::NodeSelfHostVmDataHolder(format!(
        "composition selects `node_serve = node-self-host` but places backend.* data-holder \
         instance(s) {vm_data_holders:?} on the `vm` substrate; the node data plane (P5-2 read + P5-3 \
         control-plane mutation) runs data-holders only on the lightweight shared-net substrates \
         (`os-process` / `container`)"
    )))
}

/// Derive the node-self-host **reachability map** for one instance (Phase-5 P5-2): for every feature-
/// link incident to `label` in the resolved composition, the PEER instance's held authorities become
/// reachable over that named link. A HELD authority is excluded (it is served locally, never relayed —
/// design §4 item 5 "construct-only-what-you-hold"); the first link (deterministic — `links` is a
/// `BTreeMap`) that reaches an authority wins. The [`instance_serve::NodeServeRouter`] consumes this to
/// route each request's serve surface: HELD ⇒ local, reachable ⇒ relay, neither ⇒ refuse fail-closed.
///
/// This REPLACES the P5-1 constructor-input reachability map with one derived from the live link
/// topology (the FLAGGED P5-1 → P5-2 sub-decision). Pure (host-testable): derived entirely from the
/// resolved [`ServerConfig`].
fn derive_node_reachability(config: &ServerConfig, label: &str) -> BTreeMap<HostAuthority, String> {
    let mut reachable: BTreeMap<HostAuthority, String> = BTreeMap::new();
    let Some(privsep) = config.privsep.as_ref() else {
        return reachable;
    };
    let Some(me) = privsep.instances.get(label) else {
        return reachable;
    };
    let held: BTreeSet<HostAuthority> = me.capabilities.iter().copied().collect();
    for (link_name, link) in &privsep.links {
        if link.from == link.to {
            continue; // a self-link reaches no peer
        }
        let peer = if link.from == label {
            &link.to
        } else if link.to == label {
            &link.from
        } else {
            continue; // not incident to this instance
        };
        let Some(peer_inst) = privsep.instances.get(peer) else {
            continue;
        };
        for &authority in &peer_inst.capabilities {
            if held.contains(&authority) {
                continue; // HELD ⇒ served locally, never relayed
            }
            reachable
                .entry(authority)
                .or_insert_with(|| link_name.clone());
        }
    }
    reachable
}

/// Derive the node-self-host **INFO-1 crown-jewel-endpoint map** for one instance (Phase-5 P5-3-serve):
/// for every feature-link incident to `label` that PROVABLY terminates at a WS-E `serve_authority`
/// grammar endpoint, the crown-jewel authorities that endpoint holds become relayable over that link.
///
/// This is the load-bearing INFO-1 guard for the SERVED control-plane mutation: a crown-jewel sub-op
/// (a mint/sign the authorizing control plane drives) may be relayed ONLY to the peer's WS-E grammar —
/// which re-validates the end-principal context + PoP on every call — NEVER to a raw backend socket
/// (a mint routed to a bare fd would be an authz BYPASS). The grammar-endpoint test REUSES
/// [`compute_authority_serve_links`] (the SAME designation the root wires onto each crown-jewel
/// instance): a link qualifies iff the PEER holds that link in its authority-serve set — i.e. the peer
/// is the crown endpoint AND the link is `authority-serve`-marked (or the conservative Unspecified
/// inference), and is NOT a [`LinkPurpose::Relay`] splice. Only crown-jewel authorities are mapped (a
/// non-crown authority has no WS-E grammar endpoint — `control.admin-api`'s own relay is the separate
/// P5-4 control-grammar). A HELD authority is excluded (served locally, never relayed). Pure
/// (host-testable). The [`instance_serve::NodeServeRouter`] consumes this so a crown-jewel surface is
/// RELAYED only over a verified grammar endpoint and REFUSED fail-closed otherwise.
fn derive_node_authority_serve_endpoints(
    config: &ServerConfig,
    label: &str,
) -> BTreeMap<HostAuthority, String> {
    let mut endpoints: BTreeMap<HostAuthority, String> = BTreeMap::new();
    let Some(privsep) = config.privsep.as_ref() else {
        return endpoints;
    };
    let Some(me) = privsep.instances.get(label) else {
        return endpoints;
    };
    let held: BTreeSet<HostAuthority> = me.capabilities.iter().copied().collect();
    // The root's own WS-E serve-link designation — REUSED so this guard cannot drift from which links
    // actually stand up a `serve_authority` grammar (keyed by the crown-jewel HOLDER label → its links).
    let serve_links = compute_authority_serve_links(config);
    for (link_name, link) in &privsep.links {
        if link.from == link.to {
            continue; // a self-link reaches no peer
        }
        let peer = if link.from == label {
            &link.to
        } else if link.to == label {
            &link.from
        } else {
            continue; // not incident to this instance
        };
        // INFO-1: the link must TERMINATE at the peer's WS-E grammar endpoint — i.e. the peer serves the
        // authority grammar ON THIS link (it is in the peer's `compute_authority_serve_links` set). A
        // splice/relay link, or a peer that is not a designated crown endpoint, does NOT qualify.
        let peer_serves_grammar_here = serve_links
            .get(peer)
            .is_some_and(|links| links.contains(link_name));
        if !peer_serves_grammar_here {
            continue;
        }
        let Some(peer_inst) = privsep.instances.get(peer) else {
            continue;
        };
        for &authority in &peer_inst.capabilities {
            // Only a crown jewel is a WS-E grammar endpoint (the only authorities `serve_authority`
            // serves). A held authority is served locally, never relayed.
            if !authority.is_crown_jewel() || held.contains(&authority) {
                continue;
            }
            endpoints
                .entry(authority)
                .or_insert_with(|| link_name.clone());
        }
    }
    endpoints
}

/// Build the root's authorized spawn plan — the PURE, fail-closed authorization gate
/// (design §4.1, §5 inv4/inv6). Runs, in order and all before any spawn:
/// 1. the secret-blind screen (F1/F11-A) over the resolved config;
/// 2. the composition-closure lint (F7) over the `[privsep]` topology;
/// 3. the per-instance re-exec spawn spec (argv + the minimal scrubbed env, F11-B).
///
/// Returns `Err` on an absent `[privsep]`, a secret-blindness violation, or any
/// composition violation — in every case NO spawn spec is produced (a bad composition
/// never spawns). `config_path` is threaded into each instance's `--config` argv;
/// `parent_env` is the root's environment (passed in so this stays pure + testable).
pub fn plan_root<I>(
    cfg: &ServerConfig,
    config_path: &Path,
    parent_env: I,
) -> Result<RootPlan, PrivsepError>
where
    I: IntoIterator<Item = (String, String)> + Clone,
{
    let privsep = cfg.privsep.as_ref().ok_or(PrivsepError::NotComposed)?;

    // 1. Secret-blindness (F1/F11-A) — the root materializes no §1.2 key input.
    let secret_blind = privsep_resolve::screen_secret_blind(cfg)?;

    // 2. Composition-closure (F7) — fail-closed, IN THE ROOT, BEFORE any spawn.
    let composition = check_composition_closure(privsep, privsep.node_serve)?;

    // 2b. Sealed-signer closure (the "signer-key unlock" owner decision): a `[serve.signer]` sealed
    //     key source REQUIRES a `secrets.sealer` reachable from the `token.signer` instance (it
    //     cannot hold the KEK itself), else the key could never be unsealed. Fail-closed, same error
    //     surface as the main lint.
    let sealed_signer = privsep_resolve::sealed_signer_key_ref(cfg).is_some();
    check_sealed_signer_closure(privsep, sealed_signer)?;

    // 2b-vm. VM secret-blindness + scope closure (S2 — `DESIGN-privsep-phase3-vm-derisk.md` §2.3): a
    //     key-material-bearing link (a `secrets.sealer`↔`token.signer` unseal unlock, OR a
    //     serve-designated-to-sealer link — now the FULL `compute_authority_serve_links` shape, not
    //     `AuthorityServe`-only) relayed across a `substrate: Vm` boundary would route KEK-unsealed
    //     plaintext through the SECRET-BLIND root's vsock relay (Tier 1); a VM key holder must be
    //     self-sufficient for its own unlock — co-reside its sealer or hold no key (Tier 2); and a VM
    //     instance must stay WITHIN the approved scope — a key-free listener-only parser frontend (P3)
    //     or a co-located sealer bundle (P1), never a key-free backend/exec/control instance (Tier 3,
    //     the companion scope lint). Structural, fail-closed, same error surface as the main lint. A
    //     no-op on any composition with NO `substrate: Vm` instance (a VM is itself an unwired follow-on
    //     substrate, refused at supervise), so this changes no running composition — it refuses an
    //     unsafe VM topology at the composition gate, before any transport exists.
    check_vm_secret_blindness_closure(privsep, sealed_signer)?;

    // 2c. Per-tenant scale-to-zero policy (design §Phase-4 WS-C): fail-closed BEFORE any spawn when
    //     the composition declares a per-tenant template, so a misconfigured policy (e.g. a 0
    //     concurrency cap that could never serve a tenant) refuses the node closed rather than
    //     standing up a template composition that cannot instantiate. A no-template composition
    //     never reads the policy (byte-compat), so this is gated on template presence.
    let has_per_tenant_template = privsep
        .instances
        .values()
        .any(|i| i.lifecycle.is_per_tenant_template());
    if has_per_tenant_template {
        privsep.per_tenant.validate()?;
    }

    // 2d. NODE SELF-HOSTING gate (design §Phase-5). `guest-workloads` (the default) is a no-op here.
    //     `node-self-host` is ADMITTED for the Phase-5 P5-2 READ-PLANE shape (the node's own read data
    //     plane served by a `backend.*` data-holder on a lightweight shared-net substrate; the
    //     authority-scoped node app router runs live on the backend serve path), with ONE fail-closed
    //     constraint enforced here before any spawn: a `backend.*` data-holder on `substrate: vm` is
    //     refused (the VM data-holder's egress problem is the owner-gated P5-5 question, §3a). Surfaces
    //     the read plane cannot yet serve (writes, control mutations, the gateway, the node-own handler
    //     engine — P5-3..P5-5) are refused fail-closed PER REQUEST by the router, never a stubbed serve,
    //     so admitting the mode is not a silent downgrade of an unbuilt surface.
    check_node_self_host_gate(privsep)?;

    // 3. The per-instance re-exec spawn spec (F11-B minimal env). Reached ONLY after
    //    both gates pass — so a refused composition yields no spawn spec at all.
    let path_str = config_path.to_string_lossy().into_owned();
    // The config-driven secret-env set (Finding 1): env-var names the config declares as
    // secret references (`url_env`/`password_env`/…), scrubbed from every instance's env.
    let declared_secret_env = privsep_resolve::declared_secret_env_var_names(cfg);
    // Partition on lifecycle (design §Phase-4 WS-C): STATIC instances are fork+exec'd once at boot;
    // per-tenant TEMPLATE instances are built as spawnable specs but NOT forked here — the per-tenant
    // router instantiates them on demand, one per tenant, wiring each its own scope + socketpair.
    // The spec (argv + the minimal secret-scrubbed env, F11-B) is built IDENTICALLY for both, so a
    // template's on-demand child inherits NO secret either (the env_clear contract is the same).
    let mut static_instances: Vec<InstanceSpawnSpec> = Vec::new();
    let mut templates: Vec<InstanceSpawnSpec> = Vec::new();
    for (label, inst) in &privsep.instances {
        let argv = vec![
            INSTANCE_SUBCOMMAND.to_string(),
            label.clone(),
            "--config".to_string(),
            path_str.clone(),
        ];
        let env = privsep_resolve::build_instance_env(
            parent_env.clone(),
            &inst.capabilities,
            &declared_secret_env,
        );
        let spec = InstanceSpawnSpec {
            label: label.clone(),
            capabilities: inst.capabilities.clone(),
            substrate: inst.substrate,
            argv,
            env,
        };
        if inst.lifecycle.is_per_tenant_template() {
            templates.push(spec);
        } else {
            static_instances.push(spec);
        }
    }

    Ok(RootPlan {
        static_instances,
        templates,
        secret_blind,
        composition,
    })
}

/// Run the root supervisor for the EXPLICIT `boatramp __root` entry: load the config,
/// then delegate to [`run_root_with_config`]. Refuses a non-privsep node (design F10).
pub fn run_root(config_path: &Path) -> Result<(), CliError> {
    crate::init_tracing();
    let config = ServerConfig::load(config_path, None).map_err(PrivsepError::from)?;
    run_root_with_config(config, config_path)
}

/// Scrub every secret-bearing var from THIS process's OWN environment (design §5
/// inv10: "the root process never holds a live token in its own environ"). The resolved
/// config is already secret-blind by [`plan_root`]'s screen; this additionally clears a
/// live credential the process merely INHERITED (e.g. an operator's `VAULT_TOKEN`) so
/// the root/instance holds none even transiently, and a child built from this environ is
/// clean by inheritance too (belt-and-suspenders beside [`InstanceSpawnSpec::env`]).
///
/// Called once at root/instance entry, in the pre-runtime window — the ONLY sound place
/// to mutate the global environment.
fn scrub_own_environ() {
    let to_remove: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| privsep_resolve::is_secret_bearing_env_var(k))
        .collect();
    for name in &to_remove {
        // SAFETY: edition-2024 `std::env::remove_var` is `unsafe` because a concurrent
        // getenv/setenv on another thread is UB. The privsep entries dispatch in the
        // pre-runtime window (beside the `__sandbox`/`__vmm-run`/`__vz-run` workers,
        // design F10), before the Tokio runtime is built and before any thread is
        // spawned, so no other thread can touch the environment here.
        unsafe { std::env::remove_var(name) };
    }
    if !to_remove.is_empty() {
        tracing::debug!(
            scrubbed = to_remove.len(),
            "[privsep] scrubbed secret-bearing vars from the process's own environ (inv10)"
        );
    }
}

/// Run the root supervisor with an already-resolved config (the IMPLICIT entry: a
/// `boatramp serve` whose config carries a `[privsep]` section). Screens + lints
/// fail-closed, logs the authorized plan, then stops at the WS-C transport seam.
pub fn run_root_with_config(config: ServerConfig, config_path: &Path) -> Result<(), CliError> {
    // Clear any inherited live credential from the root's OWN environ FIRST (inv10), so
    // the root holds none and the per-instance env is built from an already-clean base.
    scrub_own_environ();
    // Collect the root's environment up front: `std::env::Vars` is not `Clone`, and
    // `plan_root` clones the parent env once per instance to build each minimal child env.
    let parent_env: Vec<(String, String)> = std::env::vars().collect();
    let plan = plan_root(&config, config_path, parent_env)?;
    // Present by construction (`plan_root` refused an absent `[privsep]`); re-borrowed for the
    // composition-layer grant check + the supervise wiring below.
    let privsep = config.privsep.as_ref().ok_or(PrivsepError::NotComposed)?;

    // The composition is AUTHORIZED. Log the non-fatal composition flags so an operator
    // sees them (crown-jewel duplication; the F8 backend/exposed co-residency).
    for w in &plan.composition.warnings {
        tracing::warn!(flag = %w, "[privsep] composition flag");
    }
    tracing::info!(
        static_instances = plan.static_instances.len(),
        templates = plan.templates.len(),
        opaque_secret_refs = plan.secret_blind.opaque_reference_count,
        "[privsep] root: composition authorized (secret-blind + closure-lint clean); the root \
         holds bootstrap authority only"
    );
    for spec in plan.all_specs() {
        let per_tenant_template = plan.templates.iter().any(|t| t.label == spec.label);
        tracing::info!(
            instance = %spec.label,
            capabilities = spec.capabilities.len(),
            substrate = spec.substrate.tag(),
            env_vars = spec.env.len(),
            per_tenant_template,
            "[privsep] root: instance authorized ({})",
            if per_tenant_template {
                "per-tenant template — instantiated on demand, NOT boot-forked"
            } else {
                "static — boot-forked, re-exec __instance, minimal scrubbed env"
            }
        );
    }

    // Composition-layer grant check (WS-C CONTRACT #2), run IN THE ROOT, fail-closed, BEFORE any
    // spawn — the companion to the closure lint that `derive_profile` cannot make from a single
    // instance's view: every instance's backend-state grants must be mutually disjoint and the
    // state-dir map must cover every hosted backend authority. Keyed off the SAME normalized
    // data_dir the instances will derive against (both resolve `current_dir()` identically — the
    // children inherit the root's CWD across fork+exec).
    let cwd = std::env::current_dir().map_err(|e| PrivsepError::Supervise(format!("cwd: {e}")))?;
    let data_dir = normalized_data_dir(&config, &cwd);
    let caps_by_instance: BTreeMap<String, BTreeSet<HostAuthority>> = privsep
        .instances
        .iter()
        .map(|(label, inst)| (label.clone(), inst.capabilities.iter().copied().collect()))
        .collect();
    boatramp_server::sandbox::check_grant_disjointness(&caps_by_instance, &data_dir)
        .map_err(PrivsepError::from)?;

    // Phase-5 self-host (owner decision D5) — the node-own `exec.wasmtime` EXCLUSIVE compile-cache
    // check, run IN THE ROOT, fail-closed, BEFORE any spawn. The local on-disk compile cache is loaded
    // as executable host code WITHOUT a content MAC, so under `node_serve = node-self-host` the
    // `<data_dir>/wasmtime-cache` subtree must be Landlock-writable by EXACTLY ONE instance (the one
    // node-own engine) — a second writer could plant an entry the other node-own engine deserializes as
    // native code (cache-poisoning → RCE). The per-instance derivation cannot see this; the root, which
    // sees ALL instances, enforces it (guest per-tenant templates are exempt — they get no cache grant).
    // A no-op under `guest-workloads` and for any composition with ≤ 1 qualifying instance.
    let node_self_host = privsep.node_serve.is_node_self_host();
    let exec_cache_classes: BTreeMap<String, (BTreeSet<HostAuthority>, bool)> = privsep
        .instances
        .iter()
        .map(|(label, inst)| {
            (
                label.clone(),
                (
                    inst.capabilities.iter().copied().collect(),
                    inst.lifecycle.is_per_tenant_template(),
                ),
            )
        })
        .collect();
    boatramp_server::sandbox::check_node_own_exec_cache_exclusivity(
        node_self_host,
        &exec_cache_classes,
    )
    .map_err(PrivsepError::from)?;
    if node_self_host {
        let holders = boatramp_server::sandbox::node_own_exec_cache_holders(
            node_self_host,
            &exec_cache_classes,
        );
        if let Some(holder) = holders.iter().next() {
            tracing::info!(
                node_own_exec_cache_holder = %holder,
                "[privsep] root: node-own exec.wasmtime compile cache is EXCLUSIVE to one instance \
                 (the node-own engine's <data_dir>/wasmtime-cache RW grant; no other instance can \
                 write it — the Landlock substitute for the cache's missing content MAC)"
            );
        }
    }

    // The composition is fully AUTHORIZED. Create the socketpair(2) link fds, bind + pass the
    // privileged listener fds, fork+exec each `__instance`, and run the supervise loop
    // (crown-jewel FailNodeClosed). The whole live path requires the load-bearing sandbox wall, so
    // it refuses the node closed on any non-Linux / non-`sandbox` build (the children could not
    // install an `Enforced` profile there).
    if !cfg!(all(target_os = "linux", feature = "sandbox")) {
        return Err(PrivsepError::UnsupportedPlatform.into());
    }

    // HIGH-1 (final privsep Security re-review) defense-in-depth #3 — DEFERRED as a `// TODO`, by
    // design. The reviewer suggested asserting `kernel.yama.ptrace_scope >= 1` at root boot as a
    // belt-and-suspenders check against cross-instance `/proc/<pid>/mem` reads. It is intentionally NOT
    // implemented here because: (a) the hole is already closed COMPLETELY and more robustly by the
    // PRIMARY fix — every instance + the relay call `sandbox::set_process_undumpable()`
    // (`PR_SET_DUMPABLE(0)`) post-exec, which makes a target's `/proc/<pid>/mem` root-owned and
    // `ptrace_may_access`-gated INDEPENDENTLY of Yama; and (b) a naive fail-CLOSED assertion would be
    // WRONG — a hardened kernel may ship WITHOUT `CONFIG_SECURITY_YAMA` (the `ptrace_scope` sysctl then
    // does not exist) yet still be fully protected by (a), so refusing to boot on a missing/zero
    // `ptrace_scope` would reject a safe node. A correct version would read
    // `/proc/sys/kernel/yama/ptrace_scope` best-effort and only WARN (never refuse) when Yama is present
    // and 0, and would be gated on a decision about the privsep V5 kernel's Yama config — more than a
    // few lines of careful plumbing for a purely-redundant signal. Tracked as a follow-up, not folded
    // into this HIGH-1 fix.
    // TODO(privsep-high1): best-effort WARN if `/proc/sys/kernel/yama/ptrace_scope` exists and reads 0.

    supervise::run(&config, &plan, config_path).map_err(Into::into)
}

/// The node data dir, made absolute against `cwd` + lexically normalized — the SAME transform
/// [`privsep_resolve::build_instance_sandbox_inputs`] applies, so the root's grant check and each
/// instance's derivation key off an identical path.
fn normalized_data_dir(config: &ServerConfig, cwd: &Path) -> PathBuf {
    let raw = privsep_resolve::resolve_data_dir(config);
    let abs = if raw.is_absolute() {
        raw
    } else {
        cwd.join(raw)
    };
    boatramp_server::sandbox::lexically_normalize(&abs)
}

/// Make `raw` absolute (against `cwd`) + lexically normalized, then `fs::canonicalize` it if it
/// already exists (resolving symlinks) — the SAME transform
/// [`boatramp_server::sandbox::SandboxDerivationInputs::into_normalized`] applies to every instance's
/// grants (WS-C contract #1), so an fd-based Landlock install grants the REAL paths and a
/// `..`/symlink/relative spelling cannot slip a different path past the (lexical) policy.
/// `current_exe()` is already absolute + canonical; a config path (or the vsock UDS path) may be
/// relative. Shared by the root self-profile install ([`supervise`]) and the separate VM relay's
/// profile install ([`run_vm_relay`]) — one normalize helper, not two.
#[cfg(unix)]
fn normalize_for_landlock(raw: &Path, cwd: &Path) -> PathBuf {
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        cwd.join(raw)
    };
    let lexical = boatramp_server::sandbox::lexically_normalize(&abs);
    std::fs::canonicalize(&lexical).unwrap_or(lexical)
}

// =============================================================================
// The feature-instance: the materialization-by-construction gate (§2.2)
// =============================================================================

/// The per-instance materialization-by-construction gate (design §2.2, §5 inv1). An
/// instance holds a fine-grained authority SUBSET; an authority NOT in the set must
/// never be CONSTRUCTED (no key unsealed, no pool opened, no listener bound). The full
/// boot path (WS-C+) consults this gate before building each authority object — the
/// PRIMARY containment layer (caveat 5: inert code), complemented by the WS-D profile
/// wall and the WS-E link mediation.
#[derive(Debug, Clone)]
pub struct MaterializationGate {
    held: BTreeSet<HostAuthority>,
}

/// The gate refused construction of an authority this instance does not hold — a
/// fail-closed bug tripwire (the profile wall + link mediation are the other layers).
///
/// Returned only by [`MaterializationGate::ensure`], whose callers are the
/// per-authority construction sites wired in WS-C; `#[allow(dead_code)]` carries it as
/// that deliberate API seam until then (it is exercised by this module's tests).
#[derive(Debug, Clone, thiserror::Error)]
#[allow(dead_code)]
#[error(
    "privsep: instance must not construct `{0}` — the authority is not in its capability set \
     (materialization-by-construction, design §2.2)"
)]
pub struct DroppedAuthorityError(pub HostAuthority);

impl MaterializationGate {
    /// Build the gate from an instance's capability set (dropping duplicates).
    pub fn new(capabilities: &[HostAuthority]) -> Self {
        Self {
            held: capabilities.iter().copied().collect(),
        }
    }

    /// Whether this instance may MATERIALIZE `authority` (construct its object: unseal
    /// its key / open its pool / bind its listener).
    ///
    /// The WS-C per-authority construction sites are the callers; `#[allow(dead_code)]`
    /// carries this as that deliberate API seam until then (exercised by the tests).
    #[allow(dead_code)]
    pub fn may_materialize(&self, authority: HostAuthority) -> bool {
        self.held.contains(&authority)
    }

    /// Fail-closed guard the construction path calls before building an authority
    /// object: `Ok` if held, else a [`DroppedAuthorityError`] (the object must not exist
    /// in this address space).
    ///
    /// The WS-C per-authority construction sites are the callers; `#[allow(dead_code)]`
    /// carries this as that deliberate API seam until then (exercised by the tests).
    #[allow(dead_code)]
    pub fn ensure(&self, authority: HostAuthority) -> Result<(), DroppedAuthorityError> {
        if self.may_materialize(authority) {
            Ok(())
        } else {
            Err(DroppedAuthorityError(authority))
        }
    }

    /// The authorities this instance holds (sorted).
    pub fn held(&self) -> impl Iterator<Item = HostAuthority> + '_ {
        self.held.iter().copied()
    }

    /// The authorities this instance has DROPPED — everything in the full `all` set it
    /// does not hold (what the WS-D profile must deny materializing).
    pub fn dropped(&self) -> Vec<HostAuthority> {
        HostAuthority::ALL
            .iter()
            .copied()
            .filter(|a| !self.held.contains(a))
            .collect()
    }
}

/// Resolve one instance's on-disk slice (design §2.1 step 1) — the pure refusal gate:
/// a non-privsep node is [`PrivsepError::NotComposed`] (F10), an unknown label is
/// [`PrivsepError::InstanceNotFound`]. Pure (no IO / tracing) so both refusals are
/// unit-testable.
fn resolve_instance_slice<'a>(
    config: &'a ServerConfig,
    label: &str,
) -> Result<&'a PrivsepInstanceConfig, PrivsepError> {
    let privsep = config.privsep.as_ref().ok_or(PrivsepError::NotComposed)?;
    privsep
        .instances
        .get(label)
        .ok_or_else(|| PrivsepError::InstanceNotFound(label.to_string()))
}

/// The namespaces the container substrate unshares + self-checks, in the fixed order of the baseline
/// value (see [`PRIVSEP_CONTAINER_NS_ENV`] / [`read_own_ns_baseline`]).
#[cfg(target_os = "linux")]
const CONTAINER_NS_KINDS: [&str; 4] = ["mnt", "ipc", "uts", "cgroup"];

/// The root's OWN namespace identities, read from `/proc/self/ns/<kind>` for each of
/// [`CONTAINER_NS_KINDS`] and `;`-joined (the magic-symlink targets, e.g. `mnt:[4026531840]`, which
/// contain no `;`). The root never unshares — it stays in the host namespaces — so this is the OUTER
/// baseline a container-substrate instance must have moved OFF of. NON-SECRET (inode identities only),
/// passed to each container instance via [`PRIVSEP_CONTAINER_NS_ENV`]. `None` if a readlink fails
/// (then a container instance gets no baseline and fail-closes its self-check). Linux-only.
#[cfg(target_os = "linux")]
fn read_own_ns_baseline() -> Option<String> {
    let mut parts = Vec::with_capacity(CONTAINER_NS_KINDS.len());
    for ns in CONTAINER_NS_KINDS {
        let link = std::fs::read_link(format!("/proc/self/ns/{ns}")).ok()?;
        parts.push(link.to_string_lossy().into_owned());
    }
    Some(parts.join(";"))
}

/// Fail-closed CONFIRMATION that a `substrate: container` instance really entered the fresh
/// namespaces the root unshared for it in its `pre_exec` (design-note Option C, the SIMPLE model).
///
/// The root did `unshare(CLONE_NEWNS|NEWIPC|NEWUTS|NEWCGROUP)` in THIS child before the re-exec; all
/// four take effect for the CALLING process immediately, so this process's own namespaces must DIFFER
/// from the root supervisor's (which stays in the outer namespaces). We read our OWN
/// `/proc/self/ns/<kind>` magic-symlink targets (the kernel's per-namespace inode identity) and
/// compare them to the root's baseline, which the root PUSHED DOWN via [`PRIVSEP_CONTAINER_NS_ENV`].
/// If any of the four MATCHES the root's, the `unshare` did not take effect (a spawn-dispatch
/// regression that spawned the Container instance like a plain OS process), and we refuse to serve.
///
/// **Why the baseline is pushed down, not read up.** Reading the root's `/proc/<ppid>/ns/*` needs
/// ptrace-read access, and the same-uid rule ALSO requires the caller's capabilities to be a superset
/// of the target's — which this instance (whose caps were fully dropped in `pre_exec`, Finding 2) is
/// NOT, against the full-capability root. Reading our OWN `/proc/self/ns` needs no ptrace, so it works
/// after the cap drop. `pid` is deliberately NOT checked: `CLONE_NEWPID` is excluded on the simple
/// model (see `spawn_wired_instance` + the design note). Linux-only.
#[cfg(target_os = "linux")]
fn verify_container_namespaces_unshared(label: &str) -> Result<(), String> {
    let baseline = std::env::var(PRIVSEP_CONTAINER_NS_ENV).map_err(|_| {
        format!(
            "container-substrate instance {label:?} has no namespace baseline \
             ({PRIVSEP_CONTAINER_NS_ENV} unset) — cannot confirm the unshare; refusing to serve \
             (FailNodeClosed)"
        )
    })?;
    let root_ns: Vec<&str> = baseline.split(';').collect();
    if root_ns.len() != CONTAINER_NS_KINDS.len() {
        return Err(format!(
            "container-substrate instance {label:?}: malformed namespace baseline \
             ({PRIVSEP_CONTAINER_NS_ENV}={baseline:?}) — refusing to serve (FailNodeClosed)"
        ));
    }
    for (ns, root) in CONTAINER_NS_KINDS.iter().zip(root_ns.iter()) {
        let mine = std::fs::read_link(format!("/proc/self/ns/{ns}"))
            .map_err(|e| format!("container substrate: reading /proc/self/ns/{ns}: {e}"))?;
        if mine.to_string_lossy() == *root {
            return Err(format!(
                "container-substrate instance {label:?} shares the root supervisor's {ns} namespace \
                 ({root}) — the unshare did not take effect, so the namespace/cgroup wall is NOT up. \
                 Refusing to serve unconfined (no silent downgrade to an OS process) — FailNodeClosed"
            ));
        }
    }
    Ok(())
}

/// Run a feature-instance (`boatramp __instance <label>`, or the root's spawned child):
/// resolve its slice, build its materialization gate, log the held/dropped authorities,
/// then stop at the WS-C serving seam. Refuses a non-privsep node / an unknown label
/// (design F10, §2).
pub fn run_instance(label: &str, config_path: &Path) -> Result<(), CliError> {
    // Privsep's load-bearing wall is the per-instance Enforced sandbox; on any non-Linux /
    // non-`sandbox` build an instance cannot install it, so refuse to serve rather than run
    // unsandboxed — including the dev-only `Off` posture. The root already refuses off-Linux at
    // spawn; this backstops a manual `boatramp __instance` invocation for consistency (Security
    // re-review INFO), so no privsep instance ever serves unsandboxed on a non-Linux Unix host.
    // Checked FIRST (before `init_tracing` / `scrub_own_environ`) so the HIGH-1 dumpable flip below
    // can be the very first thing a Linux instance does.
    if !cfg!(all(target_os = "linux", feature = "sandbox")) {
        return Err(PrivsepError::UnsupportedPlatform.into());
    }

    // HIGH-1 (final privsep Security re-review) — mark THIS served instance NON-dumpable as the VERY
    // FIRST step (right after the platform gate, BEFORE `init_tracing` + `scrub_own_environ`), so a
    // compromised SAME-UID sibling in the shared host pid namespace cannot
    // `openat("/proc/<our-pid>/mem")` + `pread64` a crown-jewel key out of our mlocked memory, bypassing
    // the ptrace/process_vm_readv seccomp KILL (that VFS read issues no ptrace syscall). With dumpable=0
    // the kernel reparents our `/proc/<pid>/*` to root:root and gates it behind `ptrace_may_access`,
    // which the capless sibling fails (`EPERM`) REGARDLESS of `kernel.yama.ptrace_scope`.
    //
    // Ordered BEFORE `init_tracing` / `scrub_own_environ` on purpose (re-review INFO hardening): on the
    // MANUAL `boatramp __instance` backstop entry (NOT the production root-spawn, which hands over an
    // already-scrubbed minimal env, so it is immune) an inherited env credential sits in a
    // still-dumpable `/proc/<pid>/environ` until `scrub_own_environ` clears it — a sub-ms window a
    // sibling could read. Flipping dumpable=0 FIRST closes that window too (dumpable=0 also walls off
    // `/proc/<pid>/environ`). The flip is `prctl`-only with NO dependencies (needs no tracing, no
    // config), so it is safe to run before everything else; it is still well before any key
    // materialization (keys load later, in `instance_serve::run`), so nothing sensitive precedes it.
    //
    // This MUST live here in the re-exec'd instance — POST-execve — NOT in `spawn_wired_instance`'s
    // pre_exec: a non-setuid execve RESETS dumpable to 1, so a pre_exec value would be clobbered (see
    // `set_process_undumpable`). Load-bearing for HIGH-1 ⇒ fail-closed (refuse to serve if it fails). Own
    // `/proc/self/*` access is unaffected, so the container `/proc/self/ns` self-check + `/proc/self/fd`
    // magic symlinks below keep working. Covers OsProcess + Container instances (and every per-tenant
    // child, which also re-execs through here); the in-guest VM frontend is a separate kernel + out of
    // scope. Linux-only (the whole serving path above is already Linux+`sandbox`-gated).
    #[cfg(target_os = "linux")]
    boatramp_server::sandbox::set_process_undumpable().map_err(|e| PrivsepError::InstanceServe {
        label: label.to_string(),
        reason: format!(
            "marking the instance non-dumpable (HIGH-1 cross-instance /proc/<pid>/mem disclosure): {e}"
        ),
    })?;

    crate::init_tracing();
    // Scrub any inherited live credential from this instance's own environ (inv10). The
    // root already spawns children with an explicitly-minimal scrubbed env, so for a
    // root-spawned child this is a no-op; it backstops the explicit `boatramp __instance`
    // entry, which inherits the full parent environ. (The dumpable flip above already walled
    // `/proc/<pid>/environ` off from a sibling before this runs.)
    scrub_own_environ();

    let config = ServerConfig::load(config_path, None).map_err(PrivsepError::from)?;

    // Step 1 (design §2.1): resolve THIS instance's slice — refuse a non-privsep node
    // (F10) or an unknown label. The instance sees only its own slice; the whole topology
    // stays with the root.
    let inst = resolve_instance_slice(&config, label)?;

    // Step 4 (design §2.1): the materialization-by-construction gate. The full boot path
    // consults it before constructing each authority object.
    let gate = MaterializationGate::new(&inst.capabilities);
    let held: Vec<&str> = gate.held().map(HostAuthority::tag).collect();
    let dropped: Vec<&str> = gate.dropped().iter().map(|a| a.tag()).collect();
    tracing::info!(
        instance = %label,
        held = ?held,
        dropped = ?dropped,
        sandbox = ?inst.sandbox,
        substrate = inst.substrate.tag(),
        "[privsep] instance: slice resolved; materialization gate built (dropped authorities are \
         never constructed)"
    );

    let fail = |reason: String| PrivsepError::InstanceServe {
        label: label.to_string(),
        reason,
    };

    // Phase-3 Container substrate (design-note Option C): if the operator selected
    // `substrate: container` for this instance, CONFIRM — fail-closed, and BEFORE the Landlock wall
    // goes up so `/proc` is still readable — that the root really unshared our mount/ipc/uts/cgroup
    // namespaces in our `pre_exec`. A Container instance that finds itself still in its parent's
    // namespaces (a spawn-dispatch regression that skipped the `unshare`) refuses to serve rather
    // than run unconfined — the "no silent downgrade" invariant, now self-checked by the confined
    // process itself (not merely asserted by the spawner). The namespace/cgroup wall is ADDITIVE: the
    // per-capability seccomp/Landlock profile below is still THE filesystem/syscall wall.
    #[cfg(target_os = "linux")]
    if matches!(inst.substrate, InstanceSubstrate::Container) {
        verify_container_namespaces_unshared(label).map_err(|reason| {
            PrivsepError::InstanceServe {
                label: label.to_string(),
                reason,
            }
        })?;
        tracing::info!(
            instance = %label,
            "[privsep] instance: container substrate CONFIRMED — mount/ipc/uts/cgroup namespaces \
             unshared from the root supervisor (the namespace/cgroup wall is up UNDER the \
             per-capability Landlock FS wall; net namespace deliberately shared for backend egress)"
        );
    }

    // Step 3 (design §2.1): install the per-capability seccomp/Landlock profile BEFORE the
    // runtime, fail-closed `Enforced` fleetwide. Done on THIS single main thread so every Tokio
    // worker thread later inherits the domain via `clone`. The SAME install the VM guest frontend
    // runs ([`run_vm_guest`]), extracted so the two cannot drift (the load-bearing wall).
    install_privsep_instance_profile(
        &config,
        config_path,
        &inst.capabilities,
        inst.sandbox,
        inst.lifecycle.is_per_tenant_template(),
        label,
    )
    .map_err(fail)?;

    // Steps 5-6 (design §2.1): open the instance's links over the inherited socketpair fds, then
    // serve its slice. The materialization gate (above) is the construction wall; the link
    // mediation + the profile are the other two defence-in-depth layers.
    let fds = PrivsepChildFds::from_env().map_err(fail)?;
    instance_serve::run(label, &gate, &fds, &config, config_path).map_err(|e| fail(e).into())
}

/// Install THIS instance's per-capability seccomp/Landlock profile, fail-closed `Enforced` fleetwide
/// (design §2 F6 / inv7) — the load-bearing privsep wall. Extracted from [`run_instance`] so the
/// host-side instance ([`run_instance`]) and the VM-guest frontend ([`run_vm_guest`]) install the
/// EXACT same wall from the EXACT same inputs (the "unify, don't parallelize" discipline). Must run on
/// the single main thread BEFORE any Tokio runtime, so every later worker thread inherits the domain
/// via `clone`. Returns the human reason on any refusal (the caller fails the node closed).
fn install_privsep_instance_profile(
    config: &ServerConfig,
    config_path: &Path,
    capabilities: &[HostAuthority],
    sandbox: boatramp_core::privsep::SandboxPosture,
    is_per_tenant_template: bool,
    label: &str,
) -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let data_dir = normalized_data_dir(config, &cwd);
    // Pre-create this instance's OWN state subtrees so the derivation's `fs::canonicalize` resolves
    // them (Contract #1): a holder's grant canonicalizes through any symlink before the Landlock
    // wall (which this instance has not yet installed) goes up. Best-effort — a path that cannot be
    // created stays lexical and is still leak-checked lexically.
    let held_set: BTreeSet<HostAuthority> = capabilities.iter().copied().collect();
    for dir in boatramp_server::sandbox::instance_backend_state_grants(&held_set, &data_dir) {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            tracing::debug!(?dir, error = %e, "[privsep] could not pre-create own state dir (will stay lexical)");
        }
    }
    // Phase-5 self-host (owner decision D5): is THIS instance the node-own `exec.wasmtime` holder that
    // gets the EXCLUSIVE compile-cache grant? (node-self-host + holds exec.wasmtime + NOT a per-tenant
    // template — a guest template holds the same cap set but gets NO cache, see
    // `instance_gets_node_own_exec_cache`.) If so, pre-create `<data_dir>/wasmtime-cache` BEFORE the
    // ruleset, exactly as `kv-slate` above, so the RW grant canonicalizes through any symlink.
    let node_self_host = config
        .privsep
        .as_ref()
        .is_some_and(|p| p.node_serve.is_node_self_host());
    let node_own_exec_cache = boatramp_server::sandbox::instance_gets_node_own_exec_cache(
        node_self_host,
        &held_set,
        is_per_tenant_template,
    );
    if node_own_exec_cache {
        let cache_dir = boatramp_server::sandbox::node_own_exec_cache_dir(&data_dir);
        if let Err(e) = std::fs::create_dir_all(&cache_dir) {
            tracing::debug!(?cache_dir, error = %e, "[privsep] could not pre-create node-own exec cache dir (will stay lexical)");
        }
    }
    // P5-3-serve crown-mint-relay: a node-self-host CROWN JEWEL that serves the WS-E authority-API
    // grammar writes its audit sink + reads its revocation feed under `<data_dir>/privsep/` (granted RW
    // by `build_instance_sandbox_inputs`). Pre-create it BEFORE the ruleset, exactly as `wasmtime-cache`
    // above, so the RW grant canonicalizes through any symlink (the same gate the grant keys on:
    // node-self-host + holds a crown jewel). A parking crown jewel never writes there; the dir is harmless.
    if node_self_host && held_set.iter().any(|a| a.is_crown_jewel()) {
        let serve_dir = boatramp_server::sandbox::authority_serve_state_dir(&data_dir);
        if let Err(e) = std::fs::create_dir_all(&serve_dir) {
            tracing::debug!(?serve_dir, error = %e, "[privsep] could not pre-create crown-jewel authority-serve state dir (will stay lexical)");
        }
    }
    // The per-tenant router (`exec.compute`) re-execs THIS binary to fork per-tenant children, so
    // it needs its own executable Landlock read+EXECUTE-pinned — exactly like the root
    // (`sandbox::root_supervisor_policy`). Resolve it the SAME way the root does
    // (`std::env::current_exe()`) and fail CLOSED on a resolve error (the node refuses to serve);
    // a non-`exec.compute` instance needs no execute grant, so it is not resolved and stays `None`.
    let exec_self = if held_set.contains(&HostAuthority::ExecCompute) {
        Some(std::env::current_exe().map_err(|e| format!("resolving current exe: {e}"))?)
    } else {
        None
    };
    let inputs = privsep_resolve::build_instance_sandbox_inputs(
        config,
        capabilities,
        config_path,
        &cwd,
        exec_self.as_deref(),
        node_own_exec_cache,
    );

    let node_allows_unsandboxed = matches!(
        config
            .serve
            .as_ref()
            .and_then(|s| s.sandbox.as_ref())
            .map(|sb| sb.posture)
            .unwrap_or_default(),
        config::SandboxPosture::Off | config::SandboxPosture::Permissive
    );
    let install_plan =
        boatramp_server::sandbox::privsep_install_plan(sandbox, node_allows_unsandboxed)
            .map_err(|e| e.to_string())?;
    match install_plan {
        boatramp_server::sandbox::PrivsepInstallPlan::InstallEnforced(posture) => {
            let profile = boatramp_server::sandbox::derive_profile(&held_set, posture, &inputs)
                .map_err(|e| e.to_string())?;
            let status = boatramp_server::sandbox::install_derived(&profile);
            // Fail-closed FLEETWIDE: anything less than `Enforced` refuses (design §2 F6 / inv7).
            let status = boatramp_server::sandbox::enforce_privsep_status(status)
                .map_err(|e| e.to_string())?;
            tracing::info!(
                instance = %label,
                ?status,
                seccomp_allow = profile.seccomp_allow.len(),
                ro = profile.policy.read_only_paths.len(),
                rw = profile.policy.read_write_paths.len(),
                "[privsep] instance: per-capability profile installed + ENFORCED (the load-bearing wall)"
            );
        }
        boatramp_server::sandbox::PrivsepInstallPlan::SkipDevOff => {
            tracing::warn!(
                instance = %label,
                "[privsep] instance: sandbox posture Off on a dev node — serving WITHOUT a \
                 per-instance profile (dev-only; refused on a non-dev node)"
            );
        }
    }
    Ok(())
}

/// Finding 2 (acpi=off Security review) — PURE assertion of the two guest-kernel-config PRECONDITIONS
/// the `acpi=off` boot silently depends on. `X86_MPPARSE` MUST be OFF (with `acpi=off` ON the kernel
/// hunts for an MPTABLE the firecracker *binary* backend does not emit, so device IRQs never route —
/// the serial `EIO`s and the virtio-vsock probe fails `-22`), and `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES`
/// MUST be `=y` (with ACPI disabled the virtio-mmio devices are discovered off the `virtio_mmio.device=`
/// cmdline). A violation ⇒ `Err` so the caller refuses fail-closed. Split out (no `cfg`) so it is
/// unit-tested without a running kernel. Linux-only (the guest runs on Linux; the parser is dead on a
/// non-Linux build). See [`crate::privsep_vm`]'s `boot_firecracker` for the trace.
#[cfg(target_os = "linux")]
fn check_kernel_config_preconditions(config: &str) -> Result<(), String> {
    if config.lines().any(|l| l.trim() == "CONFIG_X86_MPPARSE=y") {
        return Err(
            "the guest kernel has CONFIG_X86_MPPARSE=y — with `acpi=off` the kernel hunts for an \
             MPTABLE the firecracker binary backend does not emit, so NO device IRQ is routed (the \
             8250 serial TX `EIO`s and the virtio-vsock `request_irq` fails -22, killing the \
             transport). It MUST be OFF. Refusing to serve fail-closed (config drift)"
                .to_string(),
        );
    }
    if !config
        .lines()
        .any(|l| l.trim() == "CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y")
    {
        return Err(
            "the guest kernel is missing CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y — with ACPI disabled \
             (`acpi=off`) the virtio-mmio devices (the vsock transport included) are discovered off \
             the `virtio_mmio.device=` cmdline firecracker appends; without it the vsock device is \
             never found. It MUST be =y. Refusing to serve fail-closed (config drift)"
                .to_string(),
        );
    }
    Ok(())
}

/// Read the RUNNING guest kernel's own config from `/proc/config.gz` (present iff
/// `CONFIG_IKCONFIG_PROC=y`), gunzipped. `None` when absent/unreadable — the guard then cannot assert
/// and WARNs rather than refusing (the positive readiness gate still fails loud on any real
/// degradation). Uses `flate2` (a plain `boatramp` dependency, present in the `fs,sandbox` guest build).
#[cfg(target_os = "linux")]
fn read_proc_config_gz() -> Option<String> {
    use std::io::Read;
    let bytes = std::fs::read("/proc/config.gz").ok()?;
    let mut gz = flate2::read::GzDecoder::new(&bytes[..]);
    let mut out = String::new();
    gz.read_to_string(&mut out).ok()?;
    Some(out)
}

/// Finding 2 (acpi=off Security review) — the guest's BOOT-TIME kernel-config guard. If the running
/// kernel's config is READABLE (`/proc/config.gz`, i.e. `CONFIG_IKCONFIG_PROC=y`) and VIOLATES a
/// precondition, refuse fail-closed (`Err` ⇒ the guest powers off ⇒ the host trips `FailNodeClosed`,
/// LOUD — never a silent boot degradation). If it is ABSENT/unreadable, WARN prominently and proceed:
/// the guard cannot assert, but the relay's POSITIVE readiness gate (Finding 1) still converts any
/// resulting boot degradation (dead IRQs ⇒ no vsock ⇒ no 200) into a loud `FailNodeClosed`.
#[cfg(target_os = "linux")]
fn guest_kernel_config_guard(label: &str) -> Result<(), String> {
    match read_proc_config_gz() {
        Some(config) => {
            check_kernel_config_preconditions(&config)?;
            tracing::info!(
                instance = %label,
                "[privsep] VM guest: kernel-config preconditions OK (X86_MPPARSE off + \
                 VIRTIO_MMIO_CMDLINE_DEVICES=y — the acpi=off boot's device-IRQ routing holds)"
            );
            Ok(())
        }
        None => {
            tracing::warn!(
                instance = %label,
                "[privsep] VM guest: /proc/config.gz is absent (CONFIG_IKCONFIG_PROC off) — CANNOT \
                 assert the X86_MPPARSE-off + VIRTIO_MMIO_CMDLINE_DEVICES=y preconditions at boot. \
                 Relying on the relay's positive readiness gate to fail LOUD if the acpi=off IRQ \
                 routing is broken. Enable CONFIG_IKCONFIG_PROC in the guest kernel to assert here."
            );
            Ok(())
        }
    }
}

/// The scoped privsep VM substrate's IN-GUEST frontend entry (`boatramp __vm-guest`): the static-PIE
/// `boatramp` the non-PIE init shim `execve`d as the microVM guest's PID 1 (own-binary-as-init, O3b).
/// It serves a **static-parser frontend** slice behind the hypervisor wall, carrying ZERO key material
/// (the scoped first cut — `crates/boatramp/DESIGN-privsep-phase3-vm.md`). Flow (the host-model split,
/// self-contained in the guest):
/// 1. read its non-secret descriptor (label + vsock port) from the packed `/privsep-vm-guest.json`;
/// 2. resolve its slice from the packed real config — the SAME [`resolve_instance_slice`] a host-side
///    instance uses — and build the materialization gate;
/// 3. **bind + listen AF_VSOCK BEFORE the wall** (the per-capability profile denies `bind`; the host
///    model has the root bind — inside the guest there is no root, so the guest binds pre-wall and only
///    `accept`s after, self-contained);
/// 4. install its fail-closed `Enforced` profile (S4 — the SAME [`install_privsep_instance_profile`]
///    wall; the guest kernel MUST clear the `MIN_LANDLOCK_ABI` floor or this refuses);
/// 5. serve relayed client connections over vsock with the real HTTP stack (never returns — as PID 1 a
///    fatal error powers the guest off so the host trips `FailNodeClosed`).
#[cfg(target_os = "linux")]
pub fn run_vm_guest() -> Result<(), CliError> {
    crate::init_tracing();
    scrub_own_environ();
    if !cfg!(all(target_os = "linux", feature = "sandbox")) {
        return Err(PrivsepError::UnsupportedPlatform.into());
    }
    let descriptor = crate::privsep_vm::read_guest_descriptor().map_err(|reason| {
        PrivsepError::InstanceServe {
            label: "<vm-guest>".to_string(),
            reason,
        }
    })?;
    let label = descriptor.label;
    let fail = |reason: String| PrivsepError::InstanceServe {
        label: label.clone(),
        reason,
    };

    let config = ServerConfig::load(Path::new(crate::privsep_vm::GUEST_CONFIG_PATH), None)
        .map_err(PrivsepError::from)?;
    let inst = resolve_instance_slice(&config, &label)?;
    // Scope guard (defense in depth behind the root's pre-spawn lint): the guest frontend must be a
    // key-free static-parser frontend (the lint's P3). A guest shipped outside scope refuses rather
    // than serve.
    if !crate::privsep_vm::is_scoped_static_parser_frontend(&inst.capabilities) {
        return Err(fail(
            "the scoped VM substrate serves ONLY a key-free static-parser frontend (a group-C \
             listener-only slice); this slice is out of scope — refusing fail-closed"
                .to_string(),
        )
        .into());
    }
    let _gate = MaterializationGate::new(&inst.capabilities);

    // Finding 2 (acpi=off Security review): assert the guest-kernel-config preconditions the `acpi=off`
    // boot silently depends on (X86_MPPARSE off + VIRTIO_MMIO_CMDLINE_DEVICES=y). Readable-and-wrong ⇒
    // refuse fail-closed (guest powers off ⇒ FailNodeClosed); absent ⇒ WARN (the relay's positive
    // readiness gate still fails loud). Done before binding/serving.
    guest_kernel_config_guard(&label).map_err(fail)?;

    // (3) Bind the vsock listener BEFORE the profile (the profile denies `bind`).
    let listener = crate::privsep_vm::vsock_bind_listen(descriptor.vsock_port)
        .map_err(|e| fail(format!("binding the guest vsock listener: {e}")))?;
    tracing::info!(
        instance = %label,
        port = descriptor.vsock_port,
        "[privsep] VM guest: AF_VSOCK bound + listening (pre-wall); installing the Enforced profile next"
    );

    // (4) Install the fail-closed Enforced profile — the SAME wall a host-side instance installs (S4).
    install_privsep_instance_profile(
        &config,
        Path::new(crate::privsep_vm::GUEST_CONFIG_PATH),
        &inst.capabilities,
        inst.sandbox,
        inst.lifecycle.is_per_tenant_template(),
        &label,
    )
    .map_err(fail)?;

    // (5) Serve relayed client connections over vsock, behind the hypervisor + per-capability walls.
    //     Diverges (`!`) — as PID 1 it never returns; it coerces to this fn's `Result` return type.
    crate::privsep_vm::guest_accept_serve_loop(listener, &label)
}

/// The separate least-authority VM client-byte **relay process** entry
/// (`boatramp __vm-relay <label>`) — the owner's S1 placement (2026-11-14): a dedicated process,
/// NOT a widening of the secret-blind root, that accepts each client on the root-bound public TCP
/// listener and splices its bytes to the frontend-in-guest over the firecracker vsock UDS bridge
/// ([`crate::privsep_vm`]). It carries ONLY untrusted client bytes — never key material — so it is
/// itself secret-blind (it scrubs its own environ first). The root→relay contract is
/// [`VmRelayDescriptor`] (over [`PRIVSEP_VM_RELAY_ENV`]) + the inherited pre-bound listener fd (over
/// [`PRIVSEP_FDS_ENV`] / [`PrivsepChildFds`]).
///
/// Flow: read + validate the NON-SECRET contract (the descriptor + the inherited listener fd), then
/// INSTALL the relay's OWN least-authority profile fail-closed [`Enforced`] (no bind/listen/socketpair,
/// no key-lock, `execve`/`fork` hard-killed; FS view = own binary + the ONE vsock UDS —
/// [`boatramp_server::sandbox::derive_relay_profile`]) and, ONLY behind that wall, run the Model-A
/// copy-relay ([`crate::privsep_vm::run_relay`]): accept each client on the root-bound listener and
/// splice OPAQUE bytes both ways to the frontend-in-guest over the vsock UDS. If the profile cannot be
/// installed [`Enforced`] (a build/platform without the Linux seccomp+Landlock wall), it REFUSES to
/// serve — a byte-relay of untrusted client data never runs unprofiled.
///
/// It carries NO authority and NO key material (the secret-blindness invariant + the S2 lint forbid a
/// key-material link crossing here), and scrubs its own environ first (inv10). It is REACHED when an
/// operator selects `substrate: vm` for a scoped key-free static-parser frontend:
/// [`resolve_spawn_backend`] now DISPATCHES that shape (live-proven + Security-reviewed), and the root's
/// supervise loop forks this relay per VM frontend; any other VM shape stays refused fail-closed.
/// The bounded deadline the `__vm-relay` readiness handshake (acpi=off Security review, Finding 1)
/// waits for the frontend-in-guest to serve its first `200` over vsock before the relay accepts any
/// client. Generous — a cold guest boots firecracker, unpacks a ~185 MB initramfs, self-relocates the
/// static-PIE, installs its Enforced profile, and binds vsock before it serves — but FINITE: when it
/// elapses the relay exits and the root trips `FailNodeClosed`, rather than relaying clients to (or
/// waiting forever on) a guest that never positively served.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
const VM_RELAY_READINESS_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

pub fn run_vm_relay(label: &str) -> Result<(), CliError> {
    crate::init_tracing();
    // The relay handles untrusted client bytes; scrub any inherited live credential first (inv10).
    scrub_own_environ();
    let fail = |reason: String| PrivsepError::InstanceServe {
        label: label.to_string(),
        reason,
    };
    // Validate the non-secret launch contract the root wired (fail loudly on a broken spawn).
    let descriptor = VmRelayDescriptor::from_env().map_err(fail)?;
    let fds = PrivsepChildFds::from_env().map_err(fail)?;
    let listener_fd = fds.listener.ok_or_else(|| {
        fail(format!(
            "the __vm-relay process needs an inherited pre-bound public listener fd via \
             {PRIVSEP_FDS_ENV}; none was wired"
        ))
    })?;
    tracing::info!(
        instance = %label,
        guest_port = descriptor.guest_port,
        listener_fd,
        "[privsep] __vm-relay: launch contract validated (secret-blind client-byte relay); \
         installing the least-authority profile next, then relaying"
    );

    // The relay splices UNTRUSTED client bytes, so it serves ONLY behind its own Enforced
    // least-authority seccomp/Landlock profile. On a build/platform without the Linux
    // seccomp+Landlock wall the profile cannot install → refuse to serve (fail-closed; never
    // relay a byte unprofiled).
    #[cfg(all(target_os = "linux", feature = "sandbox"))]
    let result: Result<(), CliError> =
        run_vm_relay_confined(label, &descriptor, &fds, listener_fd).map_err(|e| fail(e).into());
    #[cfg(not(all(target_os = "linux", feature = "sandbox")))]
    let result: Result<(), CliError> = {
        let _ = (listener_fd, &descriptor);
        Err(fail(
            "the separate-process VM client-byte relay refuses to serve: its Enforced \
             least-authority seccomp/Landlock profile needs Linux + the `sandbox` feature, which \
             this build/platform lacks — a relay of untrusted client bytes never runs unprofiled"
                .to_string(),
        )
        .into())
    };
    result
}

/// Contain the separate relay process, then run the Model-A copy-relay behind the wall (Linux +
/// `sandbox` only). The containment is LAYERED, set up in a fixed order in the pre-serve window:
/// (1) enter a FRESH, EMPTY (loopback-only) network namespace — the PRIMARY IP-egress wall (MED-1),
/// using the CAP_SYS_ADMIN the relay inherits from the root; (2) `pivot_root` into a minimal mount-ns
/// root holding ONLY the own binary + the one vsock-UDS dir, so no host PATHNAME `AF_UNIX` socket path
/// resolves — closing the local-pivot surface the netns cannot (pathname UDS are not netns-scoped, and
/// Landlock does not mediate UDS `connect(2)`) (INFO-1); (3) drop ALL capabilities (empty the bounding
/// set incl. CAP_NET_RAW — INFO); (4) install the relay's OWN least-authority seccomp/Landlock profile
/// fail-closed [`Enforced`] (F1 deny-all-TCP + no bind/listen/socketpair + exec/fork killed). Order is
/// load-bearing: the netns + mount-ns + cap ops need pre-profile state (the profile hard-kills
/// `unshare`/`setns`/`mount`/`pivot_root`), and they need the capability the cap-drop then removes. Any
/// step failing returns `Err` ⇒ the caller fails the node closed (NEVER a relay with a full network /
/// reachable host UDSes / retained caps / no profile).
/// Returns `Err` if the relay loop ever ends — the relay runs for the node's life.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn run_vm_relay_confined(
    label: &str,
    descriptor: &VmRelayDescriptor,
    fds: &PrivsepChildFds,
    listener_fd: i32,
) -> Result<(), String> {
    use std::os::fd::FromRawFd;

    // Nit (a) — foreclose a leaked host DIRECTORY-fd `fchdir`/`openat` escape, STRUCTURALLY. Right after
    // the `__vm-relay` re-exec and BEFORE any namespace/profile step, close EVERY inherited fd except
    // stdio (0/1/2 — tracing) and EXACTLY the fds the root deliberately handed this relay via
    // [`PrivsepChildFds`] (the pre-bound public listener + any link fds — adopted LATER in `run_relay`).
    // CLOEXEC discipline + the re-exec already drop host fds, but this makes "no host dir-fd survives
    // into the relay" a hard `close_range` guarantee rather than a code-analysis assertion: no stray fd
    // can be `fchdir`'d past the minimal mount-ns root below. The kept set is precisely known from the
    // descriptor map, so this preserves it exactly. Fail-closed (never relay a byte with a stray fd open).
    let mut keep_fds: Vec<i32> = fds.links.values().copied().collect();
    if let Some(l) = fds.listener {
        keep_fds.push(l);
    }
    boatramp_server::sandbox::close_inherited_fds_except(&keep_fds).map_err(|e| {
        format!("foreclosing stray inherited fds before the relay confinement (nit a): {e}")
    })?;

    // Contract #1 (WS-C): normalize the own-binary + vsock-UDS paths the Landlock view grants, so the
    // fd-based install grants the REAL paths (a `..`/symlink/relative spelling cannot slip a different
    // path past the lexical policy). The relay holds NO backend authority, so there is no
    // authority-state grant (contract #2 is vacuous) — the view is categorically narrower than any
    // instance's.
    let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let current_exe = std::env::current_exe().map_err(|e| format!("resolving current exe: {e}"))?;
    let exe_norm = normalize_for_landlock(&current_exe, &cwd);
    let uds_norm = normalize_for_landlock(&descriptor.uds_path, &cwd);

    // MED-1 — PRIMARY egress containment: move the netless relay into a FRESH, EMPTY (loopback-only)
    // network namespace BEFORE the profile install. F1's Landlock `AccessNet` deny-all-TCP wall governs
    // only TCP, so it leaves UDP egress open (the relay's seccomp keeps `socket`/`sendto` for the vsock
    // dial, filtering by name not domain); an empty netns has NO route anywhere, closing UDP + TCP +
    // raw/packet + abstract-UDS egress (and any path to 169.254.169.254) in one move, while the
    // pathname AF_UNIX vsock UDS and the inherited root-netns listener still work (a socket keeps its
    // creation netns). Done HERE, in the pre-profile window, using the CAP_SYS_ADMIN the relay inherits
    // from the privileged root — because the profile hard-KILLS `unshare`/`setns` (KILL_SURFACE) once
    // enforced. Fail-closed: if the netns can't be created/verified-empty, REFUSE (never serve with a
    // full network). The order is: adopt the listener fd (number, already in hand) → unshare netns →
    // drop caps → install the profile → accept()/dial from inside the empty netns.
    boatramp_server::sandbox::enter_empty_netns()
        .map_err(|e| format!("entering the relay's empty network namespace (MED-1): {e}"))?;

    // INFO-1 — PATHNAME-AF_UNIX egress containment, layered OVER the empty netns. The empty netns
    // closes all IP egress + abstract-namespace UDS, but a PATHNAME AF_UNIX socket is NOT netns-scoped,
    // and Landlock's `AccessFs` does not mediate `connect(2)` to a UDS (its dir-grant governs the
    // install's O_PATH opens, not the kernel's `unix_find_other` path walk) — so a compromised relay
    // could still `connect()` a host UDS (`/run/docker.sock`, a dbus/systemd/postgres socket, …) for a
    // local pivot. Enter a private mount namespace + `pivot_root` into a minimal root holding ONLY the
    // own binary (execute-pin) + the one vsock-UDS dir, so no host UDS path resolves. Done HERE, in the
    // pre-profile window (the profile hard-kills `unshare`/`mount`/`pivot_root`), using the CAP_SYS_ADMIN
    // the relay still holds. Fail-closed: if the minimal root can't be built, REFUSE (never serve on the
    // full host mount tree). The vsock dir is the uds's parent — the SAME dir the Landlock view grants.
    let uds_dir = uds_norm
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| uds_norm.clone());
    boatramp_server::sandbox::enter_minimal_mount_ns(&exe_norm, &uds_dir)
        .map_err(|e| format!("building the relay's minimal mount-ns root (INFO-1): {e}"))?;

    // INFO — explicit capability floor, in two steps (AFTER the unshare, which needs CAP_SYS_ADMIN;
    // BEFORE the profile install, so `capset` is not yet seccomp-filtered). Fail-closed on each.
    // (1) prctl securebits (SECBIT_NOROOT) + EMPTY the bounding set (incl. CAP_NET_RAW) + clear ambient
    //     — the SAME sequence every privsep instance's pre_exec performs (one path). This gates cap
    //     RE-acquisition; it needs CAP_SETPCAP, still held here.
    boatramp_server::sandbox::drop_all_capabilities().map_err(|e| {
        format!("dropping the __vm-relay bounding/securebits capabilities (INFO): {e}")
    })?;
    // (2) capset: clear the EFFECTIVE/PERMITTED/INHERITABLE sets IN-PROCESS. An INSTANCE drops its
    //     effective caps via the execve that follows its pre_exec; the relay NEVER execs, so without
    //     this it would serve with its full inherited root caps (CAP_SYS_ADMIN/CAP_NET_RAW). After this
    //     the relay holds ZERO capabilities — the transient CAP_SYS_ADMIN used for the netns unshare is
    //     gone before any client byte is relayed, and no raw/packet socket can be opened.
    boatramp_server::sandbox::clear_current_capabilities()
        .map_err(|e| format!("clearing the __vm-relay effective capabilities (INFO): {e}"))?;

    // HIGH-1 (final privsep Security re-review) — mark the relay NON-dumpable, right AFTER the capability
    // drop and BEFORE the profile install (prctl is not yet seccomp-filtered). The `__vm-relay` runs on
    // the HOST, a same-node-uid process in the SHARED host pid namespace (only the in-guest frontend is on
    // a separate kernel), so a compromised sibling could otherwise `openat`+`pread64` its `/proc/<pid>/mem`
    // the same way it would an instance's; dumpable=0 makes its `/proc/<pid>/*` root-owned ⇒ the capless
    // sibling gets `EPERM` regardless of `yama.ptrace_scope`. Unlike an instance the relay does NOT execve
    // after this point, so there is no reset concern (this call is already post-exec either way). The
    // relay is secret-blind, but it is still a host process and this is the SAME wall every instance gets
    // (one path — `set_process_undumpable`). Load-bearing for HIGH-1 ⇒ fail-closed.
    boatramp_server::sandbox::set_process_undumpable()
        .map_err(|e| format!("marking the __vm-relay non-dumpable (HIGH-1): {e}"))?;

    // Derive + install the relay's bespoke least-authority profile, fail-closed Enforced (the SAME
    // install_derived + enforce_privsep_status machinery the root + every instance uses — one install
    // path, not a second). It is strictly narrower than any instance: no bind/listen/socketpair, no
    // key-lock, execve/execveat + fork/vfork hard-killed; the FS view is the own binary (read+execute)
    // + the ONE vsock UDS. Anything less than Enforced REFUSES (never relay a byte unprofiled).
    let profile = boatramp_server::sandbox::derive_relay_profile(&exe_norm, &uds_norm);
    let status = boatramp_server::sandbox::enforce_privsep_status(
        boatramp_server::sandbox::install_derived(&profile),
    )
    .map_err(|e| format!("installing the __vm-relay least-authority profile: {e}"))?;
    tracing::info!(
        instance = %label,
        ?status,
        seccomp_allow = profile.seccomp_allow.len(),
        seccomp_kill = profile.seccomp_kill.len(),
        ro = profile.policy.read_only_paths.len(),
        "[privsep] __vm-relay: least-authority profile installed + ENFORCED (no \
         bind/listen/socketpair, no key-lock, exec+fork hard-killed; FS view = own binary + the one \
         vsock UDS) — layered OVER the empty-netns IP-egress wall (MED-1) + the minimal mount-ns root \
         (INFO-1) + the dropped capability floor (INFO): UDP/TCP/raw/abstract-UDS egress all closed, \
         no host pathname-UDS path resolves, only the vsock UDS + the inherited listener remain"
    );

    // Adopt the inherited pre-bound public TCP listener (the root bound it + dup2'd it onto this fd —
    // the relay's profile denies `bind`, so the listener MUST arrive pre-bound).
    // SAFETY: `listener_fd` is the fd the root dup'd into this child + named in the fd map; the relay
    // owns it exclusively.
    let listener = unsafe { std::net::TcpListener::from_raw_fd(listener_fd) };
    // Defensive: the relay serves clients with the BLOCKING std `run_relay` (accept + `io::copy`), NOT a
    // tokio reactor, so the inherited public listener MUST be blocking — force it (verified live:
    // `fcntl(F_GETFL)` had no `O_NONBLOCK`, so this is a guard against a future non-blocking source, not
    // a fix for a present one).
    listener
        .set_nonblocking(false)
        .map_err(|e| format!("forcing the inherited public listener blocking: {e}"))?;

    // Finding 1 (acpi=off Security review) — POSITIVE readiness gate, BEHIND the profile + BEFORE the
    // first client. Assert the frontend-in-guest actually SERVES over vsock within a bounded deadline —
    // a LIVENESS check: any valid HTTP response proves the guest is serving (INFO-3; NOT specifically a
    // 200, so a frontend answering `/` non-200 is not false-closed). The UDS merely existing —
    // `boot_firecracker`'s device-up wait — is NOT proof the guest is healthy. Done from the relay (NOT
    // the root), which already holds the `connect`/`read`/`write` socket verbs this needs; the root never
    // crosses the vsock. On timeout this returns `Err` ⇒ the relay exits ⇒ the root's supervise loop
    // trips `FailNodeClosed` — a degraded/non-serving guest is never silently served. The probe
    // connection is just another `Connection: close` client.
    let readiness_deadline = std::time::Instant::now() + VM_RELAY_READINESS_DEADLINE;
    crate::privsep_vm::relay_readiness_probe(&uds_norm, descriptor.guest_port, readiness_deadline)?;
    tracing::info!(
        instance = %label,
        "[privsep] __vm-relay: readiness gate PASSED — the frontend-in-guest returned a valid HTTP \
         response over vsock (liveness proven, any status); now accepting + relaying clients (PRIVSEP \
         VM RELAY READY)"
    );

    // Run the Model-A copy-relay behind the wall: accept each client, dial the frontend-in-guest over
    // the vsock UDS, and splice OPAQUE bytes both ways — NO parse, and NEVER key material (the scoped
    // frontend holds no key; the secret-blindness invariant + the S2 lint forbid a key-material link
    // here, so every byte is treated as opaque). The ONE existing PrivsepChildFds fd-pass carried the
    // listener — no new mechanism. It runs for the node's life; when `accept` ends (the listener
    // closed), it returns and we signal FailNodeClosed.
    crate::privsep_vm::run_relay(label.to_string(), listener, uds_norm, descriptor.guest_port);
    Err(
        "the __vm-relay client-byte relay loop ended — the pre-bound public listener closed; \
         FailNodeClosed (tearing the relay down rather than serving with a dead listener)"
            .to_string(),
    )
}

// =============================================================================
// The root→instance fd-pass contract (WS-C): which inherited fd is which link / listener
// =============================================================================

/// The env var the root sets on each spawned `__instance` to say which inherited fd NUMBER carries
/// which feature-link and (for a `listen.*` instance) its pre-bound listener. The values are fd
/// numbers, NOT secrets — the local-link authority is the root-wired fd TOPOLOGY itself (design
/// §3.3), not any token in the environment — so this var is non-secret and passes the spawn-env
/// allowlist (`BOATRAMP_*`).
pub const PRIVSEP_FDS_ENV: &str = "BOATRAMP_PRIVSEP_FDS";

/// The env var the root sets on each `substrate: container` instance carrying the root's OWN
/// namespace identities (the `;`-joined `/proc/self/ns/{mnt,ipc,uts,cgroup}` magic-symlink targets —
/// see [`read_own_ns_baseline`]). The instance reads its OWN `/proc/self/ns` (no ptrace needed, so it
/// works after the Finding-2 capability drop) and fail-closes unless each DIFFERS from this baseline,
/// confirming it entered fresh namespaces. NON-SECRET (inode identities only), so it passes the
/// `BOATRAMP_*` spawn-env allowlist. Absent for every non-container instance.
pub const PRIVSEP_CONTAINER_NS_ENV: &str = "BOATRAMP_PRIVSEP_CONTAINER_NS";

/// The env var the root sets on a crown-jewel (`secrets.sealer` / `token.signer`) instance naming the
/// feature-links on which it should serve the WS-E **authority-API grammar** (seal/unseal/mint_token)
/// to a relayed end principal. The value is a JSON array of link names — NON-SECRET (names only, like
/// the fd map + the unseal allowlist), so it passes the `BOATRAMP_*` spawn-env allowlist. An absent var
/// ⇒ no authority-serve links ⇒ the crown jewel holds its grammar inert (parks), exactly as before this
/// wave. The root derives the set with [`compute_authority_serve_links`] (secret-blind — names only).
pub const PRIVSEP_AUTHORITY_LINKS_ENV: &str = "BOATRAMP_PRIVSEP_AUTHORITY_LINKS";

/// Parse the WS-E authority-serve link set from the process environment (an absent var ⇒ empty, so a
/// crown jewel serves no grammar unless the root designated links — the pre-this-wave behavior).
fn authority_serve_links_from_env() -> Result<BTreeSet<String>, String> {
    match std::env::var(PRIVSEP_AUTHORITY_LINKS_ENV) {
        Ok(v) => serde_json::from_str(&v)
            .map_err(|e| format!("parsing {PRIVSEP_AUTHORITY_LINKS_ENV}: {e}")),
        Err(std::env::VarError::NotPresent) => Ok(BTreeSet::new()),
        Err(e) => Err(format!("reading {PRIVSEP_AUTHORITY_LINKS_ENV}: {e}")),
    }
}

/// The fd map the root hands ONE instance (serialized into [`PRIVSEP_FDS_ENV`]): each feature-link
/// name → the inherited fd number of this instance's socketpair end, plus the optional pre-bound
/// listener fd. The root `dup2`s each end / listener onto these fixed numbers in the child's
/// `pre_exec` (clearing `CLOEXEC` so they survive the exec); the instance reconstructs its
/// endpoints from them. An absent var ⇒ an empty map (an instance the root wired no fds to).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivsepChildFds {
    /// link name → inherited fd number (this instance's socketpair end).
    pub links: BTreeMap<String, i32>,
    /// The pre-bound listener fd number (a `listen.*` instance only).
    pub listener: Option<i32>,
}

impl PrivsepChildFds {
    /// Serialize for the [`PRIVSEP_FDS_ENV`] value.
    pub fn to_env_value(&self) -> String {
        serde_json::to_string(self).expect("the fd map is always serializable")
    }

    /// Parse the fd map from the process environment (an absent var ⇒ an empty map).
    pub fn from_env() -> Result<Self, String> {
        match std::env::var(PRIVSEP_FDS_ENV) {
            Ok(v) => {
                serde_json::from_str(&v).map_err(|e| format!("parsing {PRIVSEP_FDS_ENV}: {e}"))
            }
            Err(std::env::VarError::NotPresent) => Ok(Self::default()),
            Err(e) => Err(format!("reading {PRIVSEP_FDS_ENV}: {e}")),
        }
    }
}

/// The public listener address an instance binds, from its capability set + the resolved config
/// (design §4.1: the root binds the privileged listener + passes the fd, so the frontend's profile
/// can deny `bind`). Phase 1 wires the PUBLIC listener (`serve.addr`) for a
/// `listen.public-tls`/`listen.http-parse` holder; the other `listen.*` fd binds (mail / overlay /
/// s3ingress / inbound-tcp / gateway) are a documented follow-on. Pure (host-testable).
fn instance_listener_addr(
    caps: &[HostAuthority],
    config: &ServerConfig,
) -> Option<std::net::SocketAddr> {
    let binds_public = caps.iter().any(|a| {
        matches!(
            a,
            HostAuthority::ListenPublicTls | HostAuthority::ListenHttpParse
        )
    });
    if !binds_public {
        return None;
    }
    config.serve.as_ref().and_then(|s| s.addr)
}

// =============================================================================
// S1: the separate least-authority VM client-byte relay process (`__vm-relay`)
// =============================================================================
//
// The scoped VM substrate (`crate::privsep_vm`) needs a HOST-side client-byte relay: the root binds
// the privileged public TCP listener, and some host process accepts each client and splices its
// bytes to the frontend-in-guest over firecracker's vsock UDS bridge (design §1c, Model A). That
// relay needs `accept4`/`connect`/`read`/`write` — which the secret-blind root's networkless
// TCB-floor self-profile (`sandbox::derive_root_profile` → `ROOT_NET_STRIP`) forbids. The owner
// RESOLVED the placement (S1, 2026-11-14): a SEPARATE least-authority relay process — do NOT widen
// the secret-blind root (a relay bug, parsing untrusted client bytes, stays OUT of the root's TCB
// floor). The relay carries ONLY untrusted client bytes — NEVER key material (a scoped
// static-parser frontend holds no key; `check_vm_secret_blindness_closure` refuses any other VM
// shape before spawn), so the relay is itself secret-blind.
//
// This is the ROOT→relay BOUNDARY CONTRACT (the S1 analog of `InstanceSpawnSpec` for WS-B): the
// fully-formed, host-tested command + environment the root hands the OS for the relay. It is now
// WIRED into the operator supervise dispatch (`supervise::run` → `per_tenant::spawn_vm_relay`): the
// root binds the listener, boots the microVM guest, builds this spec, `fork`+`exec`s the relay, and
// supervises both the firecracker child and the relay child (either's death ⇒ `FailNodeClosed`). The
// relay installs its OWN least-authority seccomp/Landlock profile + enters its egress-contained
// netns/mount-ns BEFORE touching a client byte (`run_vm_relay_confined`), and does a POSITIVE
// readiness handshake to the guest before accepting clients (Finding 1). `substrate: Vm` dispatches
// for the scoped shape ONLY (`resolve_spawn_backend`); any other VM shape is still refused fail-closed
// by the `plan_root` scope lint + the spawn gate.

/// The internal `argv[1]` token that engages the separate VM client-byte relay process. Mirrors the
/// `__root`/`__instance`/`__vm-guest` precedent: an EXACT `argv[1]` match, kept OUT of the clap
/// `Command` enum entirely (internal, never user-facing / completion / `--help`).
pub const VM_RELAY_SUBCOMMAND: &str = "__vm-relay";

/// The env var the root sets on a spawned `__vm-relay` process carrying its NON-SECRET launch
/// descriptor ([`VmRelayDescriptor`] — the frontend label, the firecracker host-side vsock UDS path
/// to dial, and the guest vsock port). Names/paths/a port only — NEVER a secret (the relay is
/// secret-blind: it only splices untrusted client bytes), so it passes the `BOATRAMP_*` spawn-env
/// allowlist exactly like [`PRIVSEP_FDS_ENV`] / [`PRIVSEP_AUTHORITY_LINKS_ENV`]. The pre-bound
/// public TCP listener fd rides the SAME [`PRIVSEP_FDS_ENV`] / [`PrivsepChildFds`] mechanism every
/// instance's listener uses (the root `dup2`s it onto the fixed `listener` fd number) — ONE
/// fd-passing path, not a parallel one.
pub const PRIVSEP_VM_RELAY_ENV: &str = "BOATRAMP_PRIVSEP_VM_RELAY";

/// The non-secret launch descriptor the root hands a `__vm-relay` process (serialized into
/// [`PRIVSEP_VM_RELAY_ENV`]). It carries ONLY names/paths/a port: the relay holds NO
/// [`HostAuthority`] and NO key — its entire authority is the inherited pre-bound listener fd plus
/// the ability to dial the one firecracker vsock UDS named here. The relay accepts each client on
/// the listener and splices its bytes to the guest over a fresh vsock connection to
/// `uds_path` : `guest_port` ([`crate::privsep_vm`]'s `run_relay` is the byte-pipe it runs, once
/// wired behind its own profile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRelayDescriptor {
    /// The frontend instance label this relay serves (for logging + the `FailNodeClosed` signal).
    pub label: String,
    /// The firecracker host-side vsock UDS the relay dials — the ONLY path into the guest (S1).
    pub uds_path: PathBuf,
    /// The guest vsock port the relay dials over that UDS.
    pub guest_port: u32,
}

impl VmRelayDescriptor {
    /// Serialize for the [`PRIVSEP_VM_RELAY_ENV`] value.
    pub fn to_env_value(&self) -> String {
        serde_json::to_string(self).expect("the VM relay descriptor is always serializable")
    }

    /// Parse from a raw [`PRIVSEP_VM_RELAY_ENV`] value (split out so the contract is unit-testable
    /// without mutating the process environment).
    pub fn from_env_value(value: &str) -> Result<Self, String> {
        serde_json::from_str(value).map_err(|e| format!("parsing {PRIVSEP_VM_RELAY_ENV}: {e}"))
    }

    /// Read + parse the descriptor from the process environment (the relay process's entry reads
    /// this). An ABSENT var is an error — a `__vm-relay` process with no descriptor is a broken
    /// spawn, refused loudly rather than defaulting.
    pub fn from_env() -> Result<Self, String> {
        let value = std::env::var(PRIVSEP_VM_RELAY_ENV)
            .map_err(|e| format!("reading {PRIVSEP_VM_RELAY_ENV}: {e}"))?;
        Self::from_env_value(&value)
    }
}

/// The root→`__vm-relay` re-exec spawn spec — the S1 boundary primitive (the analog of
/// [`InstanceSpawnSpec`] for the separate relay process). It is the fully-formed, tested command +
/// environment the root hands the OS; the supervise dispatch (`supervise::run` →
/// [`per_tenant::spawn_vm_relay`](self)) now builds + spawns it.
///
/// `#[allow(dead_code)]` is kept for the NON-unix build, where the `supervise`/`per_tenant` modules
/// are `#[cfg(unix)]`-gated out and the only remaining reference is the (test-only) unit test — the
/// spec is fully wired on the live unix/Linux path.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmRelaySpawnSpec {
    /// The frontend instance label this relay serves.
    pub label: String,
    /// The re-exec argv TAIL (after `argv[0]`): `["__vm-relay", "<label>"]` (mirrors `__instance`).
    pub argv: Vec<String>,
    /// The EXPLICITLY MINIMAL, secret-scrubbed environment (the relay is secret-blind — it splices
    /// untrusted client bytes and MUST carry no credential), PLUS the non-secret
    /// [`PRIVSEP_VM_RELAY_ENV`] descriptor and the [`PRIVSEP_FDS_ENV`] listener-fd map. The root
    /// spawns with `env_clear().envs(this)`, so nothing else is inherited.
    pub env: BTreeMap<String, String>,
}

impl VmRelaySpawnSpec {
    /// Build the ready-to-spawn re-exec [`std::process::Command`]: `env_clear` + the minimal
    /// scrubbed env + the `__vm-relay` argv tail. Called by [`per_tenant::spawn_vm_relay`](self) on the
    /// unix supervise path; `#[allow(dead_code)]` is kept for the non-unix build (supervise cfg'd out).
    #[allow(dead_code)]
    pub fn to_command(&self, current_exe: &Path) -> std::process::Command {
        let mut cmd = std::process::Command::new(current_exe);
        cmd.args(&self.argv).env_clear().envs(&self.env);
        cmd
    }
}

/// Build the root→`__vm-relay` spawn spec for ONE scoped static-parser-frontend VM (S1). PURE +
/// host-testable, so the whole boundary — what crosses to the relay, what is scrubbed, which fd
/// carries the listener — is unit-tested before any live wiring.
///
/// The relay holds NO [`HostAuthority`] (it is a dumb byte pipe), so its environment is
/// `build_instance_env(parent, &[], declared_secret_env)` — the SAME minimal, secret-scrubbed env
/// every capability-less instance gets (so a `_TOKEN`/`_SECRET`/… or config-declared BYO
/// credential var is scrubbed, Finding-1 parity) — plus ONLY the two non-secret wiring vars: the
/// [`PRIVSEP_VM_RELAY_ENV`] descriptor and the [`PRIVSEP_FDS_ENV`] map carrying the pre-bound
/// public TCP listener on `listener_fd` (`links` empty — the relay has no feature-links). Pure
/// (host-testable). `parent_env` is the root's environment; `declared_secret_env` the config-driven
/// secret-env set from [`privsep_resolve::declared_secret_env_var_names`]. Called by the unix
/// supervise dispatch; `#[allow(dead_code)]` is kept for the non-unix build (supervise cfg'd out).
#[allow(dead_code)]
pub fn plan_vm_relay_spec<I>(
    label: &str,
    descriptor: &VmRelayDescriptor,
    listener_fd: i32,
    parent_env: I,
    declared_secret_env: &BTreeSet<String>,
) -> VmRelaySpawnSpec
where
    I: IntoIterator<Item = (String, String)>,
{
    // The relay bears no capability — the minimal capability-less scrub, no secret couriered.
    let mut env = privsep_resolve::build_instance_env(parent_env, &[], declared_secret_env);
    env.insert(PRIVSEP_VM_RELAY_ENV.to_string(), descriptor.to_env_value());
    // The pre-bound public TCP listener rides the one fd-pass mechanism (links empty).
    let fds = PrivsepChildFds {
        links: BTreeMap::new(),
        listener: Some(listener_fd),
    };
    env.insert(PRIVSEP_FDS_ENV.to_string(), fds.to_env_value());
    VmRelaySpawnSpec {
        label: label.to_string(),
        argv: vec![VM_RELAY_SUBCOMMAND.to_string(), label.to_string()],
        env,
    }
}

/// The per-instance SPAWN-BACKEND dispatch for the operator-selectable isolation SUBSTRATE (design §7
/// generalizing seam — "substrate is a spawn backend"). The root calls this for EACH instance BEFORE
/// wiring any links / binding any listener, so a composition that selects an unwired substrate is
/// refused fail-closed before anything is allocated — never spawned part-way, never silently
/// downgraded to an OS process (which would discard the operator's chosen isolation wall).
///
/// **Phase-3 scope.** [`InstanceSubstrate::OsProcess`] is the Phase-1 WIRED backend (the root's
/// `fork`+`exec` over the `local` socketpair, below). [`InstanceSubstrate::Container`] is WIRED too, on
/// the SIMPLE model (design-note Option C, owner-approved): the SAME `fork`+`exec`, with the child
/// additionally unsharing the mount/ipc/uts/cgroup namespaces in its `pre_exec` (no `pivot_root`, no
/// new net/pid/user namespace — the per-capability Landlock profile stays the FS wall, and a
/// `backend.*` instance keeps host-net egress; pid-ns isolation is a deferred increment).
/// [`InstanceSubstrate::Vm`] is NOW WIRED for the owner-greenlit SCOPED first cut — a key-free
/// **static-parser frontend** (a group-C `listen.*`-only slice — the lint's P3;
/// [`crate::privsep_vm::is_scoped_static_parser_frontend`]). A VM has its OWN kernel, so the `local`
/// socketpair cannot cross (unlike Container on one shared kernel — design-note §2a); instead the root
/// binds the privileged listener, boots the microVM guest ([`crate::privsep_vm::boot_frontend_vm`],
/// WITHOUT any in-root relay thread), then `fork`+`exec`s a SEPARATE least-authority relay process
/// (`__vm-relay`) that splices the client's bytes to the frontend-in-guest over the vsock bridge
/// (design §1c Model A), and supervises BOTH the firecracker child and the relay child (either's death
/// ⇒ `FailNodeClosed`). The relay runs the byte-relay — NOT the secret-blind root — because the host
/// client-byte relay needs `accept4`/`connect`/`read`/`write`, which the root's networkless TCB-floor
/// self-profile (`derive_root_profile` — `ROOT_NET_STRIP`) forbids; a relay bug parsing untrusted
/// client bytes stays OUT of the root's TCB floor (S1, owner-resolved 2026-11-14). The relay, not the
/// root, is the host-side vsock endpoint; the root carries no key bytes (a scoped frontend holds no
/// key, enforced by the lint before spawn).
///
/// **SCOPED-WIRED GATE (this cut).** That entire dispatch — [`supervise::run`]'s VM branch +
/// [`per_tenant::spawn_vm_relay`] + the relay-side positive readiness gate ([`run_vm_relay_confined`] →
/// [`crate::privsep_vm::relay_readiness_probe`]) — is BUILT + wired and **LIVE-PROVEN end-to-end on
/// lighthouse**: on a `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y` guest kernel the operator path serves over
/// the SEPARATE confined `__vm-relay` (the readiness gate passes), and killing EITHER the relay child OR
/// the firecracker child trips `FailNodeClosed` (serve + kill-after-serve, the committed
/// `tests/privsep_vm_operator_live.rs`), and the independent Security review returned SHIP. So
/// `is_wired(Vm)` is `true` and this arm DISPATCHES `substrate: vm` for the scoped shape (a key-free
/// static-parser frontend). It still refuses fail-closed for:
/// - Any OTHER VM shape — a co-located sealer bundle (P1, which needs the owner-GATED vsock key-relay,
///   design §3 / S2), a backend, an exec/control instance — outside the approved scope entirely. (The
///   `plan_root` scope lint already refuses these; this is the defence-in-depth spawn-gate companion.)
///
/// Pure (host-testable).
fn resolve_spawn_backend(
    label: &str,
    substrate: InstanceSubstrate,
    capabilities: &[HostAuthority],
) -> Result<(), PrivsepError> {
    // The VM substrate is handled FIRST — its acceptable SCOPE is capability-dependent, so it cannot
    // ride the capability-free `is_wired` shortcut. The operator supervise-dispatch (boot the microVM +
    // fork+supervise a separate least-authority `__vm-relay`, with the relay-side positive readiness
    // gate) is BUILT + wired + LIVE-PROVEN end-to-end on lighthouse (serve + kill→FailNodeClosed), and
    // the independent Security review returned SHIP — so `substrate: vm` now DISPATCHES here for the
    // owner-greenlit scoped shape (a key-free static-parser frontend). Any OTHER VM shape — a co-located
    // sealer bundle / backend / exec/control instance — is outside the approved scope and STILL refused
    // fail-closed (defence-in-depth behind `plan_root`'s `check_vm_secret_blindness_closure` scope lint).
    if matches!(substrate, InstanceSubstrate::Vm) {
        if crate::privsep_vm::is_scoped_static_parser_frontend(capabilities) {
            // The owner-greenlit scoped shape — DISPATCH (the supervise loop boots the guest + forks the
            // separate `__vm-relay`; the relay's positive readiness gate + both-children supervision are
            // live-proven and Security-reviewed).
            return Ok(());
        }
        return Err(PrivsepError::Supervise(format!(
            "instance {label:?} selects the vm substrate but is NOT a key-free static-parser frontend (a \
             group-C `listen.*`-only slice) — it is outside the approved scope entirely: a co-located \
             sealer bundle / backend / exec/control instance in a VM needs the owner-GATED vsock \
             key-relay (design §3 / S2). Refusing fail-closed rather than silently downgrading to an OS \
             process (which would discard the chosen isolation wall); use `substrate: OsProcess` or \
             `substrate: Container`"
        )));
    }
    if substrate.is_wired() {
        return Ok(());
    }
    let backend = substrate.compute_plane_backend().unwrap_or("(none)");
    Err(PrivsepError::Supervise(format!(
        "instance {label:?} selects the {:?} isolation substrate, whose spawn backend is not wired in \
         this cut (it reuses {backend} — a reported follow-on). Refusing fail-closed rather than \
         silently downgrading to an OS process (which would discard the chosen isolation wall); use \
         `substrate: OsProcess` or `substrate: Container`",
        substrate.tag(),
    )))
}

/// Compute the per-instance unseal ALLOWLIST the root wires onto each `secrets.sealer` instance (the
/// "signer-key unlock" containment): for every feature-link that connects a `secrets.sealer` instance
/// to a DIFFERENT `token.signer` instance, the sealer end of that link may unseal ONLY the configured
/// signer `key_ref` over it. The root alone knows the topology; the result is NON-SECRET (names only)
/// and handed to the sealer via [`boatramp_server::privsep_unseal::PRIVSEP_UNSEAL_ALLOW_ENV`], which
/// enforces it fail-closed. Returns a map `instance label → its allowlist` for every sealer instance
/// that has a separately-linked signer (co-resident signer+sealer resolves in-process, needs none).
///
/// Pure (host-testable): derived entirely from the resolved [`ServerConfig`].
fn compute_unseal_allowlists(
    config: &ServerConfig,
) -> BTreeMap<String, boatramp_server::privsep_unseal::UnsealAllowlist> {
    use boatramp_server::privsep_unseal::UnsealAllowlist;
    let mut out: BTreeMap<String, UnsealAllowlist> = BTreeMap::new();
    let Some(privsep) = config.privsep.as_ref() else {
        return out;
    };
    // Only a SEALED signer source needs the sealer-over-link unlock; AwsKms/ambient/absent need none.
    let Some(key_ref) = privsep_resolve::sealed_signer_key_ref(config) else {
        return out;
    };
    // Derive the sealer↔signer unseal edges from the SINGLE shared predicate in `boatramp-types` that
    // the S2 VM secret-blindness lint (`check_vm_secret_blindness_closure` clause 1) ALSO derives from
    // — so the root's allowlist wiring and the lint's key-link edge set can never drift (a widening of
    // the unseal model mirrors into both at once). The SEALER end of each edge may unseal the signer
    // key ref over that link; the signer end is the asker and gets no allowlist. The
    // `unseal_allowlist_and_s2_lint_share_one_edge_set` test locks this lockstep.
    for edge in privsep.sealer_signer_unseal_edges() {
        out.entry(edge.sealer_instance.to_string())
            .or_default()
            .allow(edge.link.to_string(), key_ref.to_string());
    }
    out
}

/// Deterministically select the SEALER (bootstrap-unseal) feature-link a split `token.signer` instance
/// asks its `secrets.sealer` over (signer-key unlock, [`run_signer_unlock`]). **WS-E residual #5.**
///
/// Phase 1 picked `fds.links.next()` — fine while a split signer had exactly ONE link (to its sealer).
/// But a `token.signer` now also gains WS-E **minting-consumer** links (an `AuthorityServe`-marked
/// frontend→signer authority link), so "the first link" is no longer unambiguously the sealer link —
/// a blind `.next()` could grab a minting-consumer link and send the sealed signer-key request down
/// the wrong peer. This selects the bootstrap-unseal link by its PURPOSE in the resolved on-disk
/// topology (restart-class, never control-plane-derived): the UNIQUE link wired to `label` whose PEER
/// holds [`HostAuthority::SecretsSealer`] and which is NOT purpose-marked
/// [`LinkPurpose::AuthorityServe`]/[`LinkPurpose::Relay`] (those are the minting-consumer / serving-splice
/// shapes, never the sealer-unlock link — and the closure lint already forbids marking a two-crown
/// signer↔sealer link `authority-serve`). It is intersected with the links the root actually wired to
/// this instance ([`PrivsepChildFds::links`]), so a topology link with no handed fd is never selected.
///
/// **Fail-closed, mirroring the WS-D per-tenant supervisor's >1-link refusal** (`run_per_tenant_supervisor`):
/// ZERO candidates ⇒ refuse (a sealed-key signer with no sealer link is a broken composition — the
/// closure lint requires one); MORE THAN ONE ⇒ refuse the ambiguous composition rather than silently
/// pick one via `.next()`. Pure (host-testable).
fn select_sealer_link(
    config: &ServerConfig,
    label: &str,
    wired: &BTreeMap<String, i32>,
) -> Result<(String, i32), String> {
    let Some(privsep) = config.privsep.as_ref() else {
        return Err(
            "a sealed-key signer requires a [privsep] composition to locate its secrets.sealer link"
                .to_string(),
        );
    };
    let holds = |lbl: &str, authority: HostAuthority| -> bool {
        privsep
            .instances
            .get(lbl)
            .is_some_and(|i| i.capabilities.contains(&authority))
    };
    let mut candidates: Vec<(String, i32)> = Vec::new();
    for (link_name, link) in &privsep.links {
        if link.from == link.to {
            continue;
        }
        // A minting-consumer (authority-serve) or serving-splice (relay) link is NEVER the
        // sealer-unlock link — exclude them explicitly so the unlock request can only ride the
        // bootstrap-unseal link.
        if link.is_authority_serve() || link.is_relay() {
            continue;
        }
        let peer = if link.from == label {
            &link.to
        } else if link.to == label {
            &link.from
        } else {
            continue;
        };
        if !holds(peer, HostAuthority::SecretsSealer) {
            continue;
        }
        // Only a link the root actually wired an fd for is usable.
        if let Some(&fd) = wired.get(link_name) {
            candidates.push((link_name.clone(), fd));
        }
    }
    match candidates.len() {
        1 => Ok(candidates.remove(0)),
        0 => Err(format!(
            "a sealed-key signer instance {label:?} has no root-wired feature-link to a \
             secrets.sealer (the composition-closure lint requires one); refusing fail-closed"
        )),
        _ => {
            let mut names: Vec<&str> = candidates.iter().map(|(n, _)| n.as_str()).collect();
            names.sort_unstable();
            Err(format!(
                "a sealed-key signer instance {label:?} is wired to {} candidate secrets.sealer \
                 links {names:?}, but it expects EXACTLY one (the bootstrap-unseal link); refusing \
                 the ambiguous composition fail-closed rather than picking one via `.next()`",
                candidates.len(),
            ))
        }
    }
}

/// Compute the per-instance WS-E **authority-serve link** designation the root wires onto each
/// crown-jewel (`secrets.sealer` / `token.signer`) instance: the feature-links on which that instance
/// should serve the seal/unseal/mint_token grammar to a relayed end principal. Secret-blind (link
/// names only), handed in via [`PRIVSEP_AUTHORITY_LINKS_ENV`].
///
/// **The designation rule (Phase-3 foundation — the per-link PURPOSE marker now disambiguates).** A
/// link designates WS-E serve on its crown-jewel endpoint `E` when:
/// - it is EXPLICITLY purpose-marked [`LinkPurpose::AuthorityServe`] AND has exactly one crown-jewel
///   endpoint (the closure lint enforces the exactly-one rule — `AuthorityServeLinkNotSingleCrownJewel`);
///   this fires EVEN when the peer is a listener frontend — the design's primary WS-E case (a listener
///   FRONTEND relaying authority calls to an isolated signer), which is link-shape-identical to a
///   client-fd splice and so could not be auto-inferred; or
/// - it is [`LinkPurpose::Unspecified`] (the default — back-compat) AND falls in the conservative,
///   unambiguous inference: EXACTLY ONE crown-jewel endpoint (a crown↔crown link is bootstrap-unseal,
///   handled by [`compute_unseal_allowlists`], excluded) AND the PEER holds NO `listen.*` authority
///   (a listener-frontend link is a client-fd SPLICE / the marker-requiring authority shape — excluded,
///   fail-safe).
///
/// A [`LinkPurpose::Relay`] link is NEVER designated (an explicit serving splice). The Unspecified
/// listener exclusion is why this never fires for the Phase-1 live-gate compositions (both relay
/// through a listener frontend and mark nothing). Pure (host-testable).
///
/// **WIRING-GATE PRECONDITIONS (tracked).** Designating a link here does NOT make the serve LIVE: the
/// stand-up gate [`check_authority_serve_preconditions`] AND-gates the per-link marker (THIS wave)
/// with a configured PoP/`cnf` verifier (the sibling authority layer's half). Until BOTH hold, a
/// designated composition FAILS THE NODE CLOSED at [`run_authority_serve`] rather than serving a
/// PoP-less grammar. The other hard preconditions in
/// [`boatramp_server::privsep_authority::AuthorityServe`]'s doc (the HIGH-1 per-principal `sub` claim +
/// the seal-granularity owner decision, a real limiter + durable audit sink) also remain.
fn compute_authority_serve_links(config: &ServerConfig) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let Some(privsep) = config.privsep.as_ref() else {
        return out;
    };
    let caps = |label: &str| -> &[HostAuthority] {
        privsep
            .instances
            .get(label)
            .map_or(&[][..], |i| i.capabilities.as_slice())
    };
    let any_crown = |label: &str| caps(label).iter().any(|a| a.is_crown_jewel());
    let any_listener = |label: &str| caps(label).iter().any(|a| a.is_listener());
    for (link_name, link) in &privsep.links {
        if link.from == link.to {
            continue;
        }
        // An explicit `relay` marker is a serving splice — never an authority-serve link.
        if link.is_relay() {
            continue;
        }
        let from_cj = any_crown(&link.from);
        let to_cj = any_crown(&link.to);
        // Exactly one crown-jewel endpoint (XOR) — a crown↔crown link is bootstrap, excluded. (The
        // lint refuses a crown↔crown / no-crown link that IS marked `authority-serve`, so a marked
        // link that reaches here always has its single crown endpoint.)
        let (holder, peer) = match (from_cj, to_cj) {
            (true, false) => (&link.from, &link.to),
            (false, true) => (&link.to, &link.from),
            _ => continue,
        };
        // EXPLICIT authority-serve marker: designate the crown endpoint EVEN when the peer is a
        // listener frontend (the shape the inference could not safely disambiguate — design §3.4
        // precondition 4). This is the half that, together with the sibling PoP verifier, lets the
        // stand-up gate open.
        if link.is_authority_serve() {
            out.entry(holder.clone())
                .or_default()
                .insert(link_name.clone());
            continue;
        }
        // UNSPECIFIED (the default) — conservative inference: a listener peer is a frontend whose link
        // is a client-fd SPLICE (or the frontend→signer authority shape that NEEDS the explicit marker
        // above), so it is excluded here (fail-safe, never a collision).
        if any_listener(peer) {
            continue;
        }
        out.entry(holder.clone())
            .or_default()
            .insert(link_name.clone());
    }
    out
}

/// Compute the per-instance **control-authorize-serve link** designation the root wires onto each
/// `control.admin-api` instance (Phase-5 P5-4): the feature-links on which that instance should serve
/// the cross-instance authorize grammar (the `rights_for` decision) to a relaying `backend.*`/app peer.
/// The group-E analog of [`compute_authority_serve_links`], keyed by the `control.admin-api` HOLDER
/// label → its control-authorize links. Secret-blind (link names only).
///
/// **The designation rule.** Unlike the crown-jewel grammar (which infers a conservative Unspecified
/// shape), a control-authorize link is ALWAYS splice-shaped (a `backend.*`/app endpoint relaying to the
/// `control.admin-api` endpoint), so there is no safe inference — it is designated ONLY by the EXPLICIT
/// [`LinkPurpose::ControlAuthorizeServe`] marker. The composition-closure lint
/// ([`CompositionViolation::ControlAuthorizeServeLinkNotSingleControlApi`]) enforces exactly one
/// `control.admin-api` endpoint, so a marked link reaching here always has its single control endpoint.
/// A [`LinkPurpose::Relay`] / [`LinkPurpose::AuthorityServe`] / [`LinkPurpose::Unspecified`] link is
/// NEVER designated here. Pure (host-testable).
fn compute_control_authorize_links(config: &ServerConfig) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let Some(privsep) = config.privsep.as_ref() else {
        return out;
    };
    let holds_control = |label: &str| -> bool {
        privsep
            .instances
            .get(label)
            .is_some_and(|i| i.capabilities.contains(&HostAuthority::ControlAdminApi))
    };
    for (link_name, link) in &privsep.links {
        if link.from == link.to || !link.is_control_authorize_serve() {
            continue;
        }
        let from_ctrl = holds_control(&link.from);
        let to_ctrl = holds_control(&link.to);
        // EXACTLY ONE control.admin-api endpoint (XOR) — the lint refuses any other shape for a marked
        // control-authorize link, so a marked link that reaches here always has its single endpoint.
        let holder = match (from_ctrl, to_ctrl) {
            (true, false) => &link.from,
            (false, true) => &link.to,
            _ => continue,
        };
        out.entry(holder.clone())
            .or_default()
            .insert(link_name.clone());
    }
    out
}

/// Derive the node-self-host **control-authorize endpoint map** for one instance (Phase-5 P5-4): the
/// group-E analog of [`derive_node_authority_serve_endpoints`]. For every feature-link incident to
/// `label` that PROVABLY terminates at the peer's `control.admin-api` control-authorize grammar
/// endpoint (an explicit [`LinkPurpose::ControlAuthorizeServe`] link, per
/// [`compute_control_authorize_links`]), `control.admin-api` becomes relayable over that link.
///
/// This is the load-bearing guard for the cross-instance authorize relay: a `control.admin-api`
/// authorize sub-op the serving instance does NOT hold is relayed ONLY over such a verified grammar
/// endpoint — NEVER a raw `Relay` client-fd splice (relaying an authorize decision to a bare backend
/// socket would be an authz bypass). The [`instance_serve::NodeServeRouter`] consumes this so a
/// non-held `control.admin-api` surface routes to [`instance_serve::NodeRoute::RelayControlAuthority`]
/// only over the endpoint, and REFUSES one reachable solely over a splice. Pure (host-testable).
fn derive_node_control_authorize_endpoints(
    config: &ServerConfig,
    label: &str,
) -> BTreeMap<HostAuthority, String> {
    let mut endpoints: BTreeMap<HostAuthority, String> = BTreeMap::new();
    let Some(privsep) = config.privsep.as_ref() else {
        return endpoints;
    };
    let Some(me) = privsep.instances.get(label) else {
        return endpoints;
    };
    // A control.admin-api HOLDER serves the authorize decision locally — never relays it.
    if me.capabilities.contains(&HostAuthority::ControlAdminApi) {
        return endpoints;
    }
    // REUSED so this map cannot drift from which links actually stand up a control-authorize grammar.
    let serve_links = compute_control_authorize_links(config);
    for (link_name, link) in &privsep.links {
        if link.from == link.to {
            continue;
        }
        let peer = if link.from == label {
            &link.to
        } else if link.to == label {
            &link.from
        } else {
            continue;
        };
        // The link must TERMINATE at the peer's control-authorize grammar endpoint (it is in the peer's
        // `compute_control_authorize_links` set). A splice / relay / non-control peer does NOT qualify.
        let peer_serves_grammar_here = serve_links
            .get(peer)
            .is_some_and(|links| links.contains(link_name));
        if !peer_serves_grammar_here {
            continue;
        }
        endpoints
            .entry(HostAuthority::ControlAdminApi)
            .or_insert_with(|| link_name.clone());
    }
    endpoints
}

/// The SERVED guest data-plane backends (Phase-5 — the served `backend.*` data-plane relay): the
/// group-B data authorities whose GUEST data plane is served over a mediated
/// [`LinkPurpose::BackendDataPlaneServe`] link — `backend.sql` (this increment, wired concretely),
/// `backend.blob` and `backend.messaging` (the clean seams the next increment reuses). It
/// DELIBERATELY EXCLUDES `backend.kv`: `backend.kv` is the control-plane source of truth the serving
/// app/relayer holds in-process to resolve the request's tenant (the P5-2 read plane / host→owner
/// resolution), NOT a guest data plane relayed to a split holder — so the data-plane-serve link's
/// data-holder endpoint is distinguished from the relayer (which may hold `backend.kv`). Pure.
///
/// This is a thin `fn`-shaped wrapper over [`HostAuthority::is_served_data_plane_backend`] (the SINGLE
/// source of truth for the served-backend set, in the wasm-clean types layer, which the composition-
/// closure lint `check_composition_closure` keys the `BackendDataPlaneServeLinkNotSingleDataHolder`
/// clause off) — kept here so the `.any(is_served_data_plane_backend)` call sites read cleanly, never a
/// second definition of the set.
fn is_served_data_plane_backend(authority: HostAuthority) -> bool {
    authority.is_served_data_plane_backend()
}

/// Compute the per-instance **backend-data-plane-serve link** designation the root wires onto each
/// `backend.*` data-holder (Phase-5 — the served guest data-plane relay): the feature-links on which
/// that holder should serve the TYPED guest data-plane grammar (a SQL op now; a blob / messaging op in
/// the next increment) to a relaying `listen.*`/app peer. The group-B analog of
/// [`compute_control_authorize_links`], keyed by the DATA-HOLDER label → its data-plane-serve links.
/// Secret-blind (link names only).
///
/// **The designation rule.** A data-plane-serve link is ALWAYS splice-shaped (a relaying endpoint to
/// the data-holder endpoint), so there is no safe inference — it is designated ONLY by the EXPLICIT
/// [`LinkPurpose::BackendDataPlaneServe`] marker, with its two endpoints discriminated by WHO HOLDS
/// `backend.kv`: the RELAYER is the endpoint holding `backend.kv` (the control-plane source of truth it
/// reads to resolve the request's VERIFIED tenant host→owner, and the `NodeServeHandler` it runs), and
/// the HOLDER (designated here) is the OTHER endpoint, which serves the data-plane grammar for the
/// served backends it holds. EXACTLY ONE endpoint must hold `backend.kv` (XOR) — a link with zero or
/// two `backend.kv` endpoints is ambiguous (which side relays?) and is NOT designated (fail-closed: the
/// served backend is then unreachable and the relayer's route Refuses). The holder must itself hold a
/// served data-plane backend ([`is_served_data_plane_backend`] — sql/blob/messaging, never
/// `backend.kv`), else there is nothing to serve. Keying on `backend.kv` (not a coarse "holds any
/// served backend" XOR) is LOAD-BEARING: the relayer legitimately CO-RESIDES
/// `backend.blob`/`backend.messaging` (the default `LogMessaging` has no own store — it layers on
/// `backend.kv`'s kv-slate and `backend.blob`'s object store, so the three MUST co-reside), so both
/// endpoints often hold a served backend; `backend.kv` is the unambiguous discriminator of the relayer
/// (it resolves the tenant; the split holder does not). A [`LinkPurpose::Relay`] / [`AuthorityServe`] /
/// [`ControlAuthorizeServe`] / [`Unspecified`] link is NEVER designated here. A later
/// composition-closure lint enforces this shape (the group-B analog of
/// `ControlAuthorizeServeLinkNotSingleControlApi`); for now a mis-shaped marked link is simply NOT
/// designated (so a data-plane op over it fails closed — never a partial/ambiguous serve). Pure.
fn compute_backend_dataplane_links(config: &ServerConfig) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let Some(privsep) = config.privsep.as_ref() else {
        return out;
    };
    let holds = |label: &str, authority: HostAuthority| -> bool {
        privsep
            .instances
            .get(label)
            .is_some_and(|i| i.capabilities.contains(&authority))
    };
    let holds_served_backend = |label: &str| -> bool {
        privsep.instances.get(label).is_some_and(|i| {
            i.capabilities
                .iter()
                .copied()
                .any(is_served_data_plane_backend)
        })
    };
    for (link_name, link) in &privsep.links {
        if link.from == link.to || !link.is_backend_data_plane_serve() {
            continue;
        }
        // The RELAYER is the `backend.kv` holder (it resolves the tenant); the HOLDER is the other
        // endpoint. EXACTLY ONE `backend.kv` endpoint (XOR), else ambiguous ⇒ skip fail-closed.
        let from_kv = holds(&link.from, HostAuthority::BackendKv);
        let to_kv = holds(&link.to, HostAuthority::BackendKv);
        let holder = match (from_kv, to_kv) {
            (true, false) => &link.to,
            (false, true) => &link.from,
            _ => continue,
        };
        // The holder must actually hold a served data-plane backend (else nothing to serve over it).
        if !holds_served_backend(holder) {
            continue;
        }
        out.entry(holder.clone())
            .or_default()
            .insert(link_name.clone());
    }
    out
}

/// Derive the node-self-host **backend-data-plane endpoint map** for one instance (Phase-5 — the
/// served guest data-plane relay): the group-B analog of [`derive_node_control_authorize_endpoints`].
/// For every feature-link incident to `label` that PROVABLY terminates at the peer data-holder's
/// data-plane-serve grammar endpoint (an explicit [`LinkPurpose::BackendDataPlaneServe`] link, per
/// [`compute_backend_dataplane_links`]), each SERVED data-plane backend the peer holds
/// ([`is_served_data_plane_backend`] — `backend.sql` now, `backend.blob`/`backend.messaging` seams)
/// that THIS instance does NOT hold becomes relayable over that link.
///
/// This is the load-bearing guard for the served guest data-plane relay: a `backend.*` data op the
/// serving instance does NOT hold is relayed ONLY over such a verified grammar endpoint — NEVER a raw
/// [`LinkPurpose::Relay`] client-fd splice (a typed data op relayed to a bare splice would interleave
/// with spliced fds AND bypass the dedicated serve loop's tenant enforcement). The
/// [`instance_serve::NodeServeRouter`] consumes this so a non-held served backend routes to
/// [`instance_serve::NodeRoute::RelayBackend`] ONLY over the endpoint, and the handler drives the
/// relay ONLY over the matching dedicated link (else fail-closed). Pure (host-testable).
fn derive_node_backend_dataplane_endpoints(
    config: &ServerConfig,
    label: &str,
) -> BTreeMap<HostAuthority, String> {
    let mut endpoints: BTreeMap<HostAuthority, String> = BTreeMap::new();
    let Some(privsep) = config.privsep.as_ref() else {
        return endpoints;
    };
    let Some(me) = privsep.instances.get(label) else {
        return endpoints;
    };
    let held: BTreeSet<HostAuthority> = me.capabilities.iter().copied().collect();
    // REUSED so this map cannot drift from which links actually stand up a data-plane serve loop.
    let serve_links = compute_backend_dataplane_links(config);
    for (link_name, link) in &privsep.links {
        if link.from == link.to {
            continue;
        }
        let peer = if link.from == label {
            &link.to
        } else if link.to == label {
            &link.from
        } else {
            continue;
        };
        // The link must TERMINATE at the peer's data-plane-serve grammar endpoint (it is in the peer's
        // `compute_backend_dataplane_links` set). A splice / relay / non-data peer does NOT qualify.
        let peer_serves_grammar_here = serve_links
            .get(peer)
            .is_some_and(|links| links.contains(link_name));
        if !peer_serves_grammar_here {
            continue;
        }
        let Some(peer_inst) = privsep.instances.get(peer) else {
            continue;
        };
        for &authority in &peer_inst.capabilities {
            // Only a SERVED data-plane backend is relayable over a data-plane-serve link; a held
            // authority is served/resolved locally, never relayed.
            if !is_served_data_plane_backend(authority) || held.contains(&authority) {
                continue;
            }
            endpoints
                .entry(authority)
                .or_insert_with(|| link_name.clone());
        }
    }
    endpoints
}

/// The CODE-FAIL-CLOSED stand-up gate for a LIVE authority serve (Security re-review). Standing up a
/// live seal/unseal/**mint_token** grammar on a relay→crown-jewel link is refused unless BOTH Phase-3
/// wiring-gate preconditions hold:
/// 1. a **PoP / `cnf` verifier is configured** — so a relayed context is possession-bound, closing the
///    ACTIVE-principal new-call forgery that the freshness bound + nonce cache (anti-replay (a)+(b)) do
///    NOT close (`mint_token` has no `sub` dependency, so without this it would serve LIVE and the
///    re-mint chain would be reachable);
/// 2. each authority-serve link is **explicitly purpose-marked** as an authority link in the
///    composition (not inferred).
///
/// NEITHER mechanism is representable in the config / composition model until Phase 3, so this ALWAYS
/// refuses today — making the whole authority API code-inert by code (symmetric with the sealer's
/// per-identity fail-closed), not merely convention-inert. When Phase 3 lands the PoP-verifier config
/// and the per-link PURPOSE marker, the two predicates below start returning `true` for a correctly
/// provisioned composition and the gate opens. Pure (host-testable).
fn check_authority_serve_preconditions(config: &ServerConfig) -> Result<(), String> {
    let mut unmet: Vec<&str> = Vec::new();
    if !pop_cnf_verifier_configured(config) {
        unmet.push("a PoP/cnf verifier must be configured (none exists until Phase 3)");
    }
    if !authority_link_purpose_marked(config) {
        unmet.push(
            "the serve-link must be explicitly purpose-marked as an authority link (no per-link \
             PURPOSE marker exists until Phase 3)",
        );
    }
    if unmet.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "unmet wiring-gate preconditions (fail-closed): {}",
            unmet.join("; ")
        ))
    }
}

/// Whether a PoP / `cnf` verifier is configured for the authority API (wiring-gate precondition 1).
///
/// **The host-side PoP/`cnf` verifier is now BUILT** ([`ContextVerifier::verify_call`] REQUIRES and
/// re-verifies a per-call authority-call proof-of-possession against the context token's own `cnf`,
/// bound to `(op, context token, nonce, request)` — the mechanism that defeats the ACTIVE-principal
/// new-call forgery the freshness bound + nonce cache alone do not). What this precondition asks is
/// whether that verifier is CONFIGURED for the composition about to stand up a live crown-jewel serve.
///
/// **Phase-5 node-self-host (THIS increment — P5-3-serve crown-mint-relay).** Under
/// `node_serve = node-self-host` a public trust root (`serve.auth_root_public_key`) builds the
/// [`ContextVerifier`] wired onto EVERY authenticated surface — the `/api/*` control plane, the whole
/// `/_node/*` namespace, AND the crown jewel's own WS-E serve ([`run_authority_serve`] builds it from
/// the SAME [`resolve_trust_root`]). So a node-self-host composition WITH a configured trust root HAS a
/// PoP/`cnf` verifier, and the crown-jewel mint/sign serve may stand up (AND-gated with the per-link
/// [`LinkPurpose::AuthorityServe`] marker below — the marker ALONE still never opens it: a node-self-host
/// composition with no `auth_root_public_key` has no verifier and stays fail-closed). A trust root is
/// mandatory for a node-self-host mint anyway — the signer's own re-validation needs it — so this flips
/// on the real signal, not a new config surface.
///
/// **The general frontend→signer path stays CLOSED here** (a non-node-self-host composition returns
/// `false`): that path's dedicated PoP-verifier config surface is the sibling AUTHORITY-LAYER's lane
/// and this flip is deliberately scoped to the node-self-host composition this increment serves.
fn pop_cnf_verifier_configured(config: &ServerConfig) -> bool {
    // Node-self-host ONLY, and ONLY with a PUBLIC trust root configured (`serve.auth_root_public_key` —
    // the key the crown-jewel WS-E serve + every authenticated surface build their `ContextVerifier`
    // from to re-validate every call's context + PoP). A missing trust root ⇒ no verifier ⇒ stays
    // CLOSED (fail-closed). A pure config-surface check (no key parsing — a malformed key fails loud
    // LATER at `resolve_trust_root`, fail-closed, when the crown jewel actually builds its verifier).
    let self_host = config
        .privsep
        .as_ref()
        .is_some_and(|p| p.node_serve.is_node_self_host());
    let trust_root_configured = config
        .serve
        .as_ref()
        .and_then(|s| s.auth_root_public_key.as_ref())
        .is_some();
    self_host && trust_root_configured
}

/// Whether the composition explicitly PURPOSE-marks at least one authority-serve link (wiring-gate
/// precondition 2 — design §3.4 precondition 4). **Phase-3 foundation (this lane):** the per-link
/// [`LinkPurpose::AuthorityServe`] marker now EXISTS in the composition model, so this returns `true`
/// for a composition that declares one. It is one half of the AND-gate in
/// [`check_authority_serve_preconditions`]; the PoP/`cnf` half ([`pop_cnf_verifier_configured`], the
/// sibling authority layer's) keeps the live serve closed until it too lands, so a marked-but-PoP-less
/// composition still fails the node closed rather than serving. Pure (host-testable).
fn authority_link_purpose_marked(config: &ServerConfig) -> bool {
    config.privsep.as_ref().is_some_and(|p| {
        p.links
            .values()
            .any(|l| matches!(l.purpose, LinkPurpose::AuthorityServe))
    })
}

// =============================================================================
// WS-C runtime: the root's own fork+exec spawn primitive + the live per-tenant registry
// =============================================================================

/// The root's own fork+exec spawn primitive + the LIVE per-tenant instance registry (design
/// §Phase-4 WS-C). Both are the root supervisor's OWN mechanism — per-tenant spawning stays INSIDE
/// the (secret-blind) router via the root's `fork`+`exec`, NOT a `ComputeBackend` trait (owner
/// decision; the compute-plane generalization is Phase 5). Unix-only (needs `socketpair`/`fork`);
/// the whole live path additionally refuses off-Linux / no-`sandbox` at [`super::run_instance`].
#[cfg(unix)]
mod per_tenant {
    use std::collections::BTreeMap;
    use std::os::fd::RawFd;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use boatramp_core::privsep::{PRIVSEP_TENANT_SCOPE_ENV, PerTenantPolicy, TenantScope};
    use boatramp_server::privsep_link::LinkEndpoint;
    use boatramp_server::privsep_tenant::{
        LinkEndpointRelay, PerTenantInstanceRegistry, TenantInstanceLink,
    };

    use super::{
        HostAuthority, InstanceSpawnSpec, InstanceSubstrate, PRIVSEP_FDS_ENV, PrivsepChildFds,
    };

    /// Set `FD_CLOEXEC` on `fd` so a per-tenant child the router fork+exec's never INHERITS it. The
    /// root-passed listener fd is NOT CLOEXEC (it survived the frontend's OWN exec), so without this
    /// it would leak into every per-tenant instance — a violation of F5 (the only fd that ever
    /// crosses to a per-tenant instance is its own socketpair link, then accepted CLIENT fds over
    /// it). The frontend keeps accepting on the listener: `FD_CLOEXEC` only affects `exec`, never the
    /// owning process. (The socketpair ends are already CLOEXEC from [`LinkEndpoint::socketpair`].)
    pub(super) fn set_cloexec(fd: RawFd) -> std::io::Result<()> {
        // SAFETY: F_GETFD/F_SETFD take no pointers; they read/tighten only this fd's own flags.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// The root supervisor's OWN fork+exec spawn primitive (design §2 / §4.1) — EXTRACTED (WS-C
    /// step 1) from the boot supervisor's spawn loop so the boot supervisor AND the per-tenant router
    /// instantiate an `__instance` the EXACT same way: re-exec the current binary with the spec's
    /// minimal secret-scrubbed env (F11-B `env_clear`), add `extra_env` (the fd map, the tenant
    /// scope), and in the child's `pre_exec` `dup2` each `(src → tgt)` onto its fixed target + clear
    /// `CLOEXEC` so it survives the exec, then `PR_SET_PDEATHSIG(SIGKILL)` (Linux) so a dead parent
    /// takes the child with it (no orphaned authority-holding instance). A `(src, tgt)` with
    /// `src == tgt` clears `CLOEXEC` in place WITHOUT a dup2 — how the router passes a single link fd
    /// at its own number, avoiding a target collision in its crowded fd table. The `dup2`/`fcntl`
    /// machinery is POSIX; only `PR_SET_PDEATHSIG` is Linux-gated.
    ///
    /// **Container substrate (Phase-3 SIMPLE model — design-note Option C).** When
    /// `spec.substrate == Container`, the child additionally `unshare(2)`s the mount, ipc, uts, and
    /// cgroup namespaces at the TOP of its `pre_exec`, BEFORE the (byte-identical) dup / CLOEXEC /
    /// `PR_SET_PDEATHSIG` sequence an OS-process child runs — so a Container child is nothing but an
    /// OS-process child with a namespace/cgroup wall ADDED underneath. Deliberately NOT unshared:
    /// `CLONE_NEWPID` (on the simple model it only retargets `pid_ns_for_children` without moving the
    /// caller, so with no fork-to-pid-1 the first thread the instance spawns fails `EAGAIN` — it
    /// breaks a multithreaded tokio instance and gives the instance process itself no isolation; true
    /// pid-ns isolation needs the pid-ns-init fork model, a deferred increment — design §8),
    /// `CLONE_NEWNET` (a `backend.*` instance must keep host-net egress to its DB/KV/blob — design §5b),
    /// and `CLONE_NEWUSER` (the per-capability Landlock + seccomp wall + the existing privilege drop
    /// already contain it — design §5b). `CLONE_NEWNS` gives a COPY of the mount table (no
    /// `pivot_root`): the per-capability Landlock profile the child installs post-`exec` stays the FS
    /// wall, unchanged (the paths it grants resolve to the same inodes), and the fd-pass is unaffected
    /// — an `AF_UNIX` socketpair end is a plain open fd that crosses any of these namespaces on the one
    /// shared kernel (design §2a). The `unshare` needs `CAP_SYS_ADMIN` (we do NOT add a user namespace),
    /// which the root supervisor holds (it binds privileged listeners); if it FAILS the `pre_exec`
    /// returns `Err` ⇒ `spawn()` fails ⇒ the caller tears the node down (`FailNodeClosed`) — NEVER a
    /// silent downgrade to an unconfined OS process. Linux-only (the CLONE_* flags are Linux); a
    /// Container spec on a non-Linux build is refused below rather than spawned unconfined (the live
    /// path is already Linux+`sandbox`-gated at [`super::run_privsep`] / [`super::run_instance`]).
    ///
    /// **Capability drop (Phase-3 Security re-review, Finding 2 — ALL instances).** When
    /// `drop_privileges` is set AND the child is uid 0 (so it has caps to drop), the `pre_exec` drops
    /// the FULL capability set so a served instance runs as uid 0 with ZERO capabilities — closing
    /// the retained-root primitives seccomp/Landlock don't block (metadata ops on the un-pivoted host
    /// mount table; `kill`/`tgkill` across the shared pid namespace). The BOOT caller passes
    /// `drop_privileges = true` (its children fork from the unconfined root, so they hold the caps to
    /// drop); the per-tenant router passes `false` (its children fork from the ALREADY-capless router
    /// and inherit zero caps — re-dropping would `EPERM`). A non-root node self-skips via `geteuid`.
    /// Done prctl-only (`SECBIT_NOROOT` + bounding-set drop + ambient clear) because `capset` is not
    /// on the seccomp allow-list; a key-material instance's `RLIMIT_MEMLOCK` is raised first so its
    /// best-effort key `mlock` still succeeds without `CAP_IPC_LOCK`.
    pub(super) fn spawn_wired_instance(
        current_exe: &Path,
        spec: &InstanceSpawnSpec,
        dups: Vec<(RawFd, RawFd)>,
        extra_env: &BTreeMap<String, String>,
        drop_privileges: bool,
    ) -> std::io::Result<std::process::Child> {
        let mut cmd = spec.to_command(current_exe);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let container = matches!(spec.substrate, InstanceSubstrate::Container);
        // Whether this instance mlocks key material (a crown jewel's sealing/signing key, or
        // `listen.public-tls`'s live private cert key) — mirrors `boatramp_server::sandbox`'s own
        // `holds_key_material`. Such an instance gets its RLIMIT_MEMLOCK raised before the cap drop so
        // its best-effort mlock still succeeds without CAP_IPC_LOCK (Finding 2 caveat).
        let holds_key_material = spec
            .capabilities
            .iter()
            .any(|a| a.is_crown_jewel() || *a == HostAuthority::ListenPublicTls);
        // The capability-drop + namespace blocks below are Linux-only; keep these inputs "used" on
        // other targets so the OS-process path stays warning-clean everywhere.
        #[cfg(not(target_os = "linux"))]
        let _ = (drop_privileges, holds_key_material);
        // Fail CLOSED rather than spawn a Container instance unconfined on a build where we cannot
        // install the namespace wall (the CLONE_* flags are Linux-only). The live privsep path is
        // already Linux+`sandbox`-gated upstream, so this is a defensive backstop, never a real path.
        #[cfg(not(target_os = "linux"))]
        if container {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "the container substrate needs Linux namespaces (CLONE_NEWNS/NEWIPC/NEWUTS/\
                 NEWCGROUP); refusing to spawn it unconfined on a non-Linux build",
            ));
        }
        // SAFETY: `pre_exec` runs post-`fork`/pre-`exec`; `unshare`/`dup2`/`fcntl`/`prctl` are
        // async-signal-safe and touch only this child's namespaces + fd table + death-signal. The
        // caller assigns target fds above every source (boot path) or uses `src == tgt` (per-tenant
        // single link), so no `dup2` clobbers a not-yet-processed source. The `unshare` precedes the
        // fd dups, but none of the unshared namespaces (NS/IPC/UTS/CGROUP — net + pid + user
        // deliberately EXCLUDED) touch the fd table, so the fd-pass is byte-identical to the
        // OS-process path.
        unsafe {
            cmd.pre_exec(move || {
                // Container substrate: add the namespace/cgroup wall FIRST, then run the identical
                // OS-process fd-pass + death-signal sequence below. (No-op for OS-process children.)
                // `CLONE_NEWPID` is DELIBERATELY EXCLUDED on the simple model: `unshare(CLONE_NEWPID)`
                // does not move the caller into the new pid namespace — it only retargets
                // `pid_ns_for_children` — so with no fork-to-pid-1 (Option C never forks a pid-ns
                // init, to keep FailNodeClosed/PDEATHSIG/reaping byte-identical to OS-process), the
                // FIRST thread/process the re-exec'd instance creates fails `EAGAIN` ("can't spawn
                // worker thread"), killing a multithreaded (tokio) instance at startup. Confirmed on
                // the live gate. True pid-namespace isolation needs the pid-ns-init fork model (the
                // container worker's shape) and is a deferred increment — see §8 flag in the design
                // note. The four we unshare take effect for the caller IMMEDIATELY.
                #[cfg(target_os = "linux")]
                if container {
                    let flags = libc::CLONE_NEWNS
                        | libc::CLONE_NEWIPC
                        | libc::CLONE_NEWUTS
                        | libc::CLONE_NEWCGROUP;
                    if libc::unshare(flags) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                for (src, tgt) in &dups {
                    if *src != *tgt && libc::dup2(*src, *tgt) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // Clear CLOEXEC on the target so it survives the exec (dup2 already clears it for
                    // a distinct target; this also covers the src == tgt no-op case).
                    let flags = libc::fcntl(*tgt, libc::F_GETFD);
                    if flags < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::fcntl(*tgt, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                // FailNodeClosed robustness: if the parent dies, the kernel kills this instance (so a
                // crashed parent never leaves authority-holding instances orphaned). Linux only; a
                // best-effort hardening, not the containment itself.
                #[cfg(target_os = "linux")]
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Phase-3 Security re-review, Finding 2: DROP ALL CAPABILITIES so a served instance
                // runs as uid 0 but with ZERO capabilities — closing the retained-root primitives
                // that neither seccomp nor Landlock blocks (metadata ops — chmod/chown/utimensat — on
                // the un-pivoted host mount table; kill/tgkill against host processes in the shared
                // pid namespace). Applies to EVERY instance (OS-process + Container). Done only where
                // we actually hold caps to drop: a root node's BOOT children fork from the UNCONFINED
                // root (full caps) and drop here; a non-root node's children already have none
                // (skipped via `geteuid`); a per-tenant child forked by the already-capless router
                // inherits zero caps and is called with `drop_privileges == false` (attempting the
                // drop would EPERM). Mechanism is prctl-ONLY — `capset` is NOT on the seccomp
                // allow-list, so a per-tenant child's cap drop under the router's filter would EPERM
                // and break cold-starts. `SECBIT_NOROOT` makes uid 0 gain NO caps at this execve, so
                // for our non-file-caps binary P'(permitted)=P'(effective)=0; the bounding-set drop +
                // ambient clear are belt-and-suspenders and give a clean `CapBnd`. Runs AFTER the
                // container `unshare` (its sole CAP_SYS_ADMIN consumer) and AFTER raising
                // RLIMIT_MEMLOCK for a key-material instance (so its best-effort mlock still locks the
                // key without CAP_IPC_LOCK). The post-exec `/proc/<ppid>/ns` self-check still works
                // (same-uid ptrace-read needs no cap). Setting `SECBIT_NOROOT` is load-bearing ⇒
                // fail-closed on error; the bounding/ambient/rlimit ops are best-effort.
                #[cfg(target_os = "linux")]
                if drop_privileges && libc::geteuid() == 0 {
                    if holds_key_material {
                        // 16 MiB is ample for any realistic key set (keys are KBs) and bounds abuse.
                        let lim = libc::rlimit {
                            rlim_cur: 16 * 1024 * 1024,
                            rlim_max: 16 * 1024 * 1024,
                        };
                        let _ = libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim);
                    }
                    // Drop ALL capabilities (SECBIT_NOROOT load-bearing + bounding-set drop +
                    // ambient clear) through the ONE shared, async-signal-safe `prctl` path the VM
                    // relay also uses — consolidated so the capability floor can never drift between
                    // the two. `SECBIT` failure ⇒ `Err` (fail-closed, as before); the rest is
                    // best-effort. (The RLIMIT_MEMLOCK raise + the `drop_privileges`/`geteuid` gate
                    // stay here — they are spawn-specific; the relay never holds key material.)
                    boatramp_server::sandbox::drop_all_capabilities()?;
                }
                Ok(())
            });
        }
        cmd.spawn()
    }

    /// The root's fork+exec primitive for the SEPARATE least-authority VM client-byte relay process
    /// (`__vm-relay`) — the S1 companion to [`spawn_wired_instance`], used ONLY by the boot
    /// supervisor's scoped-VM dispatch. It re-execs the current binary with the relay spec's minimal
    /// secret-scrubbed env (already shaped by [`super::plan_vm_relay_spec`] — `env_clear` + the
    /// descriptor + the fd map), and in the child's `pre_exec` `dup2`s the pre-bound public listener
    /// onto its fixed target fd + clears `CLOEXEC`, then `PR_SET_PDEATHSIG(SIGKILL)` so a dead root
    /// takes the relay with it (no orphaned relay).
    ///
    /// Deliberately DIFFERENT from [`spawn_wired_instance`] in two load-bearing ways:
    /// 1. **NO capability drop here.** The relay INHERITS the root's capabilities (incl.
    ///    `CAP_SYS_ADMIN`) and drops them ITSELF, in [`super::run_vm_relay_confined`] — AFTER using
    ///    `CAP_SYS_ADMIN` once to enter its empty netns + minimal mount-ns, and BEFORE installing its
    ///    profile / touching a client byte (`sandbox::drop_all_capabilities` +
    ///    `clear_current_capabilities`). Dropping caps in this `pre_exec` would break those unshares.
    /// 2. **NO namespace unshare here.** Unlike the Container substrate, the relay sets up its OWN
    ///    (net + mount) namespaces post-exec inside `run_vm_relay_confined`.
    ///
    /// The relay re-execs its own binary (the root's execve is Landlock-pinned to it), so this is the
    /// SAME re-exec primitive, minus the instance-specific cap/namespace steps.
    pub(super) fn spawn_vm_relay(
        current_exe: &Path,
        spec: &super::VmRelaySpawnSpec,
        dups: Vec<(RawFd, RawFd)>,
    ) -> std::io::Result<std::process::Child> {
        let mut cmd = spec.to_command(current_exe);
        // SAFETY: `pre_exec` runs post-`fork`/pre-`exec`; `dup2`/`fcntl`/`prctl` are async-signal-safe
        // and touch only this child's fd table + death-signal. The caller assigns the listener target
        // fd ABOVE every source fd, so the `dup2` cannot clobber a not-yet-processed source.
        unsafe {
            cmd.pre_exec(move || {
                for (src, tgt) in &dups {
                    if *src != *tgt && libc::dup2(*src, *tgt) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // Clear CLOEXEC on the target so the listener survives the exec into the relay.
                    let flags = libc::fcntl(*tgt, libc::F_GETFD);
                    if flags < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::fcntl(*tgt, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                // FailNodeClosed robustness: a dead root takes the relay with it (Linux only).
                #[cfg(target_os = "linux")]
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // NB: NO capability drop + NO namespace unshare here (see the fn doc) — the relay does
                // both ITSELF, post-exec, in `run_vm_relay_confined`.
                Ok(())
            });
        }
        cmd.spawn()
    }

    /// Why the per-tenant router could not INSTANTIATE a tenant's instance — fail-closed in every
    /// arm (the router refuses the connection rather than serving it from a wrong/absent instance).
    #[derive(Debug, thiserror::Error)]
    pub(super) enum InstantiateError {
        /// Creating the per-tenant `socketpair(2)` link failed.
        #[error("per-tenant instantiate: socketpair for tenant {project:?}: {source}")]
        Socketpair {
            /// The tenant project.
            project: String,
            /// The underlying OS error.
            source: std::io::Error,
        },
        /// The fork+exec of the per-tenant `__instance` failed.
        #[error("per-tenant instantiate: fork+exec for tenant {project:?}: {source}")]
        Spawn {
            /// The tenant project.
            project: String,
            /// The underlying OS error.
            source: std::io::Error,
        },
        /// The tenant's cold start is BACKED OFF: its child failed to instantiate, or died within
        /// the configured min-healthy window, too recently — so the router declines to re-fork it
        /// until the (exponential, capped) backoff elapses, rather than re-forking on every request.
        /// Fail-closed: the connection is refused; it is NEVER served from another tenant's instance,
        /// and the tenant recovers automatically once the window passes.
        #[error(
            "per-tenant instantiate: tenant {project:?} is backed off after a failed/crash-looping \
             cold start (retry in ~{retry_after_ms} ms)"
        )]
        BackedOff {
            /// The tenant project.
            project: String,
            /// Approximately how long until the next cold-start attempt is admitted.
            retry_after_ms: u64,
        },
        /// The NODE-WIDE cold-start rate budget is exhausted: admitting this cold start now would
        /// fork past the operator-tuned cold-start rate, so it is declined to protect already-warm
        /// instances from evict+fork churn under a cross-tenant request spray. Fail-closed: the
        /// connection is refused, never served from another tenant's instance.
        #[error(
            "per-tenant instantiate: node cold-start rate limit reached — declining to fork tenant \
             {project:?} right now (fail-closed)"
        )]
        ColdStartRateLimited {
            /// The tenant project.
            project: String,
        },
    }

    impl InstantiateError {
        /// Whether this is an ADMISSION decline (backoff / rate-limit) — EXPECTED under crash-loop
        /// churn or a cross-tenant spray, so the router logs it at `warn` — vs. a genuine
        /// socketpair/fork failure, logged at `error`. Both refuse the connection fail-closed.
        pub(super) fn is_admission_decline(&self) -> bool {
            matches!(
                self,
                Self::BackedOff { .. } | Self::ColdStartRateLimited { .. }
            )
        }
    }

    /// One live per-tenant instance the router is pooling.
    struct LiveInstance {
        link: TenantInstanceLink,
        child: std::process::Child,
        last_used: Instant,
    }

    /// Per-project cold-start admission + backoff state (WS-C MEDIUM — the cold-start churn / DoS
    /// guard). It dampens two failure shapes WITHOUT ever relaxing isolation: (1) a tenant whose
    /// child fails to fork or dies within the min-healthy window is BACKED OFF (exponential, capped)
    /// so it is not re-forked on every request; (2) a node-wide cold-start TOKEN BUCKET bounds the
    /// global fork rate so a request spray across more tenants than `max_instances` cannot force
    /// continuous SIGKILL+fork churn that evicts warm instances for free. Every decline is
    /// fail-closed: the router refuses the connection (`NotReady`/refusal), NEVER serving it from
    /// another tenant. All state is bounded (pruned) and operator-tunable via [`PerTenantPolicy`].
    #[derive(Debug)]
    struct Admission {
        /// Per-project backoff / crash-loop tracking. Pruned to the set currently backing off or with
        /// an armed crash-loop marker, so the map stays bounded by the recently-active tenant set.
        projects: BTreeMap<String, ProjectAdmission>,
        /// Node-wide cold-start token bucket: `tokens` refills at `cold_start_rate_per_sec` up to
        /// `cold_start_burst`, and each admitted cold start spends one.
        tokens: f64,
        /// When the bucket was last refilled.
        last_refill: Instant,
    }

    /// One project's cold-start admission state.
    #[derive(Debug, Default)]
    struct ProjectAdmission {
        /// When this project's most recent child was forked — arms crash-loop detection: if the
        /// NEXT cold-start attempt finds the instance already gone within the min-healthy window,
        /// the child crash-looped. `None` once consumed / after a healthy reset.
        last_spawn: Option<Instant>,
        /// Consecutive failed / crash-looping cold starts, driving the exponential (capped) backoff.
        consecutive_failures: u32,
        /// The earliest instant the next cold start for this project is admitted (the open backoff
        /// window), or `None` when not backing off.
        retry_after: Option<Instant>,
    }

    impl Admission {
        /// A fresh bucket seeded full (a cold node may wake up to `cold_start_burst` tenants at once).
        fn new(policy: &PerTenantPolicy) -> Self {
            Self {
                projects: BTreeMap::new(),
                tokens: policy.cold_start_burst_capacity(),
                last_refill: Instant::now(),
            }
        }

        /// Decide whether a cold start for `project` is admitted NOW. Called on the COLD path only
        /// (a reuse never forks), under the registry's `live` lock — so exactly one admit decision
        /// runs at a time. Fail-closed: `Err` ⇒ refuse the connection. On `Ok` a rate-limit token has
        /// been spent and the caller proceeds to fork.
        fn admit(
            &mut self,
            project: &str,
            now: Instant,
            policy: &PerTenantPolicy,
        ) -> Result<(), InstantiateError> {
            self.prune(now, policy);
            let min_healthy = policy.cold_start_min_healthy();
            let entry = self.projects.entry(project.to_string()).or_default();
            // Crash-loop: a child forked within the min-healthy window is ALREADY gone (we are on the
            // cold path ⇒ no live instance), so it died too fast — treat as a failed cold start and
            // back off. A zero window disables this (an instance is never "too short-lived").
            if let Some(ls) = entry.last_spawn {
                if !min_healthy.is_zero() && now.duration_since(ls) < min_healthy {
                    entry.last_spawn = None;
                    entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                    let delay = policy.cold_start_backoff(entry.consecutive_failures);
                    entry.retry_after = Some(now + delay);
                    return Err(InstantiateError::BackedOff {
                        project: project.to_string(),
                        retry_after_ms: delay.as_millis() as u64,
                    });
                }
                // Lived at least the min-healthy window ⇒ it was healthy (now idle/cap-evicted): the
                // tenant is in good standing again, so clear the failure history.
                entry.last_spawn = None;
                entry.consecutive_failures = 0;
                entry.retry_after = None;
            }
            // An open backoff window (e.g. from a prior FORK failure) still blocks.
            if let Some(ra) = entry.retry_after {
                if now < ra {
                    return Err(InstantiateError::BackedOff {
                        project: project.to_string(),
                        retry_after_ms: ra.saturating_duration_since(now).as_millis() as u64,
                    });
                }
                entry.retry_after = None; // the window elapsed ⇒ half-open: allow one attempt
            }
            // Node-wide cold-start rate limit (protects warm instances from evict+fork churn). A rate
            // of 0 disables it entirely.
            if policy.cold_start_rate_per_sec > 0 {
                self.refill(now, policy);
                if self.tokens < 1.0 {
                    return Err(InstantiateError::ColdStartRateLimited {
                        project: project.to_string(),
                    });
                }
                self.tokens -= 1.0;
            }
            Ok(())
        }

        /// Record that `project`'s child was successfully forked — arms crash-loop detection for the
        /// next cold-start attempt.
        fn record_spawn(&mut self, project: &str, now: Instant) {
            self.projects
                .entry(project.to_string())
                .or_default()
                .last_spawn = Some(now);
        }

        /// Record a FORK failure for `project` (socketpair / fork+exec) — back off before the next
        /// attempt so a persistently-failing tenant is not re-forked on every request.
        fn record_failure(&mut self, project: &str, now: Instant, policy: &PerTenantPolicy) {
            let entry = self.projects.entry(project.to_string()).or_default();
            entry.last_spawn = None;
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            entry.retry_after = Some(now + policy.cold_start_backoff(entry.consecutive_failures));
        }

        /// Refill the token bucket for the time elapsed since the last refill, capped at the burst.
        fn refill(&mut self, now: Instant, policy: &PerTenantPolicy) {
            let elapsed = now
                .saturating_duration_since(self.last_refill)
                .as_secs_f64();
            if elapsed > 0.0 {
                let cap = policy.cold_start_burst_capacity();
                self.tokens =
                    (self.tokens + elapsed * f64::from(policy.cold_start_rate_per_sec)).min(cap);
                self.last_refill = now;
            }
        }

        /// Drop entries that carry no live obligation (no open backoff window, no armed crash-loop
        /// marker) so the map stays bounded by the recently-active tenant set.
        fn prune(&mut self, now: Instant, policy: &PerTenantPolicy) {
            let min_healthy = policy.cold_start_min_healthy();
            self.projects.retain(|_, e| {
                let backing_off = e.retry_after.is_some_and(|ra| now < ra);
                let armed = e.last_spawn.is_some_and(|ls| {
                    !min_healthy.is_zero() && now.duration_since(ls) < min_healthy
                });
                backing_off || armed
            });
        }
    }

    /// The LIVE per-tenant instance registry (WS-C step 3) — the real
    /// [`PerTenantInstanceRegistry`] the WS-B frontend router routes against. A `project → live
    /// instance` map the router grows ON DEMAND (one isolated `{exec.wasmtime}` OS process per
    /// tenant), with operator-tunable scale-to-zero ([`PerTenantPolicy`]). Per-tenant spawning stays
    /// INSIDE the (secret-blind) router via the root's own [`spawn_wired_instance`] — NOT a
    /// `ComputeBackend`. Each tenant's socketpair link is created LAZILY at
    /// [`instantiate`](Self::instantiate), never at boot, never shared.
    pub(super) struct ComputePlaneRegistry {
        /// The current binary to re-exec for each per-tenant instance.
        current_exe: PathBuf,
        /// The per-tenant TEMPLATE's spawn spec (argv + the minimal secret-scrubbed env, F11-B) — the
        /// root's authorized template, cloned per tenant with a scope + fd map added.
        template_spec: InstanceSpawnSpec,
        /// The declared frontend→template relay link NAME — the fd-map key under which each
        /// per-tenant child receives its socketpair end.
        link_name: String,
        /// The scale-to-zero policy (idle-eviction window + concurrency cap + cold-start admission).
        policy: PerTenantPolicy,
        /// The live instances, keyed by project. Interior-mutable so `resolve`/`instantiate` take
        /// `&self` (the trait object + the router accept loop share one `&registry`).
        live: Mutex<BTreeMap<String, LiveInstance>>,
        /// Cold-start admission + backoff state (WS-C MEDIUM). A SEPARATE lock from `live`, only ever
        /// taken from `instantiate` while `live` is held (so the lock order is fixed `live → admission`
        /// and there is no cross-path contention). It decides whether a cold start may fork; it never
        /// influences which tenant a connection routes to.
        admission: Mutex<Admission>,
    }

    impl ComputePlaneRegistry {
        /// Build a registry over the authorized template spec + the declared relay link + the policy.
        pub(super) fn new(
            current_exe: PathBuf,
            template_spec: InstanceSpawnSpec,
            link_name: String,
            policy: PerTenantPolicy,
        ) -> Self {
            let admission = Admission::new(&policy);
            Self {
                current_exe,
                template_spec,
                link_name,
                policy,
                live: Mutex::new(BTreeMap::new()),
                admission: Mutex::new(admission),
            }
        }

        /// Instantiate — or return the already-live — per-tenant instance for `scope` (the WS-C
        /// wake / cold-start seam the router drives on a [`RouteOutcome::NotReady`](boatramp_server::privsep_tenant::RouteOutcome::NotReady)).
        /// Lazily creates ONE socketpair for this tenant, forks the template via the root's own
        /// primitive with the scope wired into `BOATRAMP_PRIVSEP_TENANT_SCOPE` + the link fd map, and
        /// registers the live link. Enforces scale-to-zero first: an idle/exited sweep, then — if
        /// still at the concurrency cap — a least-recently-used eviction (never exceeds the cap,
        /// never silently refuses a valid tenant). Fail-closed on a socketpair / fork error.
        pub(super) fn instantiate(
            &self,
            scope: &TenantScope,
        ) -> Result<TenantInstanceLink, InstantiateError> {
            let mut live = self.live.lock().unwrap();
            // A concurrent route may already have instantiated it (cold-start race): reuse it.
            if let Some(inst) = live.get_mut(scope.project()) {
                inst.last_used = Instant::now();
                return Ok(inst.link.clone());
            }
            // Cold-start ADMISSION (WS-C MEDIUM): before forking anything, consult the backoff +
            // node-wide cold-start rate budget. A declined cold start refuses THIS connection
            // fail-closed (it is NEVER served from another tenant) and leaves every warm instance
            // untouched (no fork ⇒ no eviction). Consulted only here on the cold path (a reuse above
            // never forks). The `admission` lock is taken while `live` is held (fixed order), and
            // this critical section contains no `.await` and no fork.
            let now = Instant::now();
            self.admission
                .lock()
                .unwrap()
                .admit(scope.project(), now, &self.policy)?;
            // Scale-to-zero: reap exited + evict idle, then enforce the cap (LRU) BEFORE inserting.
            Self::sweep(&mut live, &self.policy);
            Self::enforce_cap(&mut live, self.policy.max_instances);
            // LAZY per-tenant socketpair (never shared, never at boot). `front` stays with the router
            // (the relay half); `back` is handed to the child at its own fd number. A failure backs the
            // tenant off (so a persistently-failing cold start is not re-forked on every request).
            let (front, back) = match LinkEndpoint::socketpair() {
                Ok(pair) => pair,
                Err(e) => {
                    self.admission.lock().unwrap().record_failure(
                        scope.project(),
                        Instant::now(),
                        &self.policy,
                    );
                    return Err(InstantiateError::Socketpair {
                        project: scope.project().to_string(),
                        source: e,
                    });
                }
            };
            let back_fd = back.as_raw_fd();
            // The per-tenant child's fd map: the one relay link, under its declared name, at `back_fd`.
            let mut fds = PrivsepChildFds::default();
            fds.links.insert(self.link_name.clone(), back_fd);
            let mut extra_env = BTreeMap::new();
            extra_env.insert(PRIVSEP_FDS_ENV.to_string(), fds.to_env_value());
            // The UNFORGEABLE tenant scope — a non-secret BOATRAMP_* name the child RE-VALIDATES.
            extra_env.insert(
                PRIVSEP_TENANT_SCOPE_ENV.to_string(),
                scope.env_value().to_string(),
            );
            // Fork via the root's OWN primitive. `src == tgt == back_fd` clears CLOEXEC in place so
            // the child inherits `back` at its own number WITHOUT a dup2 (no target collision in the
            // router's crowded fd table); `front` + the listener stay CLOEXEC so neither leaks.
            let child = match spawn_wired_instance(
                &self.current_exe,
                &self.template_spec,
                vec![(back_fd, back_fd)],
                &extra_env,
                // The per-tenant router (the parent) has ALREADY dropped all capabilities at ITS own
                // boot spawn, so this cold-start child inherits zero caps + a locked SECBIT_NOROOT.
                // It must NOT re-attempt the drop: the capless child lacks CAP_SETPCAP, so the prctl
                // would EPERM — and `capset` isn't on the router's seccomp allow-list anyway. Zero
                // caps is already guaranteed by inheritance.
                false,
            ) {
                Ok(child) => child,
                Err(e) => {
                    self.admission.lock().unwrap().record_failure(
                        scope.project(),
                        Instant::now(),
                        &self.policy,
                    );
                    return Err(InstantiateError::Spawn {
                        project: scope.project().to_string(),
                        source: e,
                    });
                }
            };
            // A fresh child forked: arm crash-loop detection (a death within the min-healthy window,
            // observed on the NEXT cold start, backs the tenant off).
            self.admission
                .lock()
                .unwrap()
                .record_spawn(scope.project(), Instant::now());
            // The child inherited `back` (fork duplicated the fd table); drop the router's copy so
            // ONLY the child holds its end.
            drop(back);
            let relay = Arc::new(LinkEndpointRelay::new(
                format!("tenant:{}", scope.project()),
                Arc::new(front),
            ));
            let link = TenantInstanceLink::new(scope.clone(), relay);
            tracing::info!(
                project = %scope.project(),
                pid = child.id(),
                live = live.len() + 1,
                "[privsep] per-tenant router: instantiated a tenant instance (lazy socketpair, \
                 scope-wired via env_clear, NO secret inherited)"
            );
            live.insert(
                scope.project().to_string(),
                LiveInstance {
                    link: link.clone(),
                    child,
                    last_used: Instant::now(),
                },
            );
            Ok(link)
        }

        /// Reap exited children + evict instances idle past the policy window (scale-to-zero).
        fn sweep(live: &mut BTreeMap<String, LiveInstance>, policy: &PerTenantPolicy) {
            let idle = policy.idle_eviction();
            let now = Instant::now();
            let evict: Vec<String> = live
                .iter_mut()
                .filter_map(|(p, inst)| {
                    // Reap a child that already exited (crashed/killed) — its link is dead.
                    let exited = matches!(inst.child.try_wait(), Ok(Some(_)));
                    let idle_out = idle.is_some_and(|w| now.duration_since(inst.last_used) >= w);
                    (exited || idle_out).then(|| p.clone())
                })
                .collect();
            for p in evict {
                if let Some(inst) = live.remove(&p) {
                    Self::kill(inst);
                    tracing::info!(project = %p, "[privsep] per-tenant router: evicted an idle/exited tenant instance (scale-to-zero)");
                }
            }
        }

        /// Enforce the concurrency cap: while at/over `max`, evict the LEAST-recently-used instance
        /// (so the subsequent insert never exceeds the cap). `max` is validated ≥ 1 at the root.
        fn enforce_cap(live: &mut BTreeMap<String, LiveInstance>, max: u32) {
            let max = (max as usize).max(1);
            while live.len() >= max {
                let Some(lru) = live
                    .iter()
                    .min_by_key(|(_, i)| i.last_used)
                    .map(|(p, _)| p.clone())
                else {
                    break;
                };
                if let Some(inst) = live.remove(&lru) {
                    Self::kill(inst);
                    tracing::info!(project = %lru, "[privsep] per-tenant router: evicted the LRU tenant instance to honor the concurrency cap");
                }
            }
        }

        /// SIGKILL + reap one per-tenant child (its relay link drops → the socketpair end closes).
        fn kill(mut inst: LiveInstance) {
            let _ = inst.child.kill();
            let _ = inst.child.wait();
        }
    }

    impl PerTenantInstanceRegistry for ComputePlaneRegistry {
        fn resolve(&self, scope: &TenantScope) -> Option<TenantInstanceLink> {
            let mut live = self.live.lock().unwrap();
            let inst = live.get_mut(scope.project())?;
            // A child that has exited has a dead link — reap it and report NOT live, so the router
            // fails over to a fresh NotReady → instantiate rather than relaying onto a dead socket.
            if matches!(inst.child.try_wait(), Ok(Some(_))) {
                if let Some(dead) = live.remove(scope.project()) {
                    Self::kill(dead);
                }
                return None;
            }
            inst.last_used = Instant::now();
            Some(inst.link.clone())
        }
    }

    #[cfg(test)]
    mod admission_tests {
        use std::time::Duration;

        use super::*;

        fn policy() -> PerTenantPolicy {
            PerTenantPolicy {
                cold_start_min_healthy_ms: 1000,
                cold_start_backoff_base_ms: 500,
                cold_start_backoff_max_ms: 30_000,
                cold_start_rate_per_sec: 0, // isolate backoff from the rate limit in these tests
                cold_start_burst: 100,
                ..PerTenantPolicy::default()
            }
        }

        #[test]
        fn first_cold_start_is_admitted_and_a_healthy_reuse_cycle_does_not_back_off() {
            let p = policy();
            let mut adm = Admission::new(&p);
            let t0 = Instant::now();
            // First cold start: admitted; arm the crash-loop marker.
            adm.admit("acme", t0, &p)
                .expect("first cold start admitted");
            adm.record_spawn("acme", t0);
            // The instance lived well past the min-healthy window, then was idle/cap-evicted. The
            // next cold start sees a HEALTHY prior life → admitted, failure history cleared.
            let t1 = t0 + Duration::from_secs(5);
            adm.admit("acme", t1, &p)
                .expect("a cold start after a healthy prior life is admitted");
            assert_eq!(adm.projects["acme"].consecutive_failures, 0);
        }

        #[test]
        fn a_child_dying_within_the_window_backs_the_tenant_off_exponentially() {
            let p = policy();
            let mut adm = Admission::new(&p);
            let t0 = Instant::now();
            adm.admit("acme", t0, &p).unwrap();
            adm.record_spawn("acme", t0);
            // The child died ~200ms later (within the 1s window); the next cold start detects the
            // crash loop and backs off (base 500ms).
            let t1 = t0 + Duration::from_millis(200);
            let err = adm.admit("acme", t1, &p).unwrap_err();
            assert!(err.is_admission_decline());
            assert!(matches!(err, InstantiateError::BackedOff { .. }));
            assert_eq!(adm.projects["acme"].consecutive_failures, 1);
            // Still inside the backoff window ⇒ still declined.
            let err2 = adm
                .admit("acme", t1 + Duration::from_millis(100), &p)
                .unwrap_err();
            assert!(matches!(err2, InstantiateError::BackedOff { .. }));
            // A DIFFERENT tenant is unaffected (per-project — never a foreign tenant's instance).
            adm.admit("globex", t1, &p)
                .expect("an unrelated tenant is not backed off");
        }

        #[test]
        fn a_fork_failure_backs_off_then_recovers_after_the_window() {
            let p = policy();
            let mut adm = Admission::new(&p);
            let t0 = Instant::now();
            adm.admit("acme", t0, &p).unwrap();
            adm.record_failure("acme", t0, &p); // socketpair/fork failed
            // Within the 500ms window: declined.
            assert!(matches!(
                adm.admit("acme", t0 + Duration::from_millis(100), &p),
                Err(InstantiateError::BackedOff { .. })
            ));
            // After the window: half-open, admitted again.
            adm.admit("acme", t0 + Duration::from_millis(600), &p)
                .expect("the backoff window elapsed ⇒ a retry is admitted");
        }

        #[test]
        fn the_node_wide_token_bucket_rate_limits_cold_start_sprays() {
            let p = PerTenantPolicy {
                cold_start_min_healthy_ms: 0, // disable crash-loop backoff; isolate the rate limit
                cold_start_rate_per_sec: 10,
                cold_start_burst: 3,
                ..PerTenantPolicy::default()
            };
            let mut adm = Admission::new(&p);
            let t0 = Instant::now();
            // A spray across distinct tenants: the burst (3) is admitted, the 4th is rate-limited —
            // so warm instances are never evicted to fork a 4th in the same instant.
            for i in 0..3 {
                adm.admit(&format!("t{i}"), t0, &p)
                    .unwrap_or_else(|_| panic!("burst slot {i} admitted"));
            }
            let err = adm.admit("t3", t0, &p).unwrap_err();
            assert!(err.is_admission_decline());
            assert!(matches!(err, InstantiateError::ColdStartRateLimited { .. }));
            // 100ms later the bucket refilled one token (10/s) ⇒ one more admitted.
            adm.admit("t3", t0 + Duration::from_millis(100), &p)
                .expect("a refilled token admits one more cold start");
        }
    }
}

// =============================================================================
// The root supervisor: socketpair wiring + privileged listener bind + fork/exec + supervise
// =============================================================================

#[cfg(unix)]
mod supervise {
    use std::os::fd::{AsRawFd, RawFd};
    use std::path::Path;

    use boatramp_core::privsep::LinkTransport;
    use boatramp_server::privsep_link::LinkEndpoint;

    use super::{PrivsepChildFds, PrivsepError, RootPlan, ServerConfig};

    /// Run the root supervisor over the AUTHORIZED `plan` (design §4): create a `socketpair(2)` per
    /// `local` link, bind the privileged public listeners, `fork`+`exec` one `__instance` per
    /// authorized instance passing it only its own link ends + listener fd, then supervise
    /// fail-closed (`FailNodeClosed` — any child exit tears the node down). The root holds bootstrap
    /// authority only: it parses no bytes, opens no pool, unseals no key.
    pub(super) fn run(
        config: &ServerConfig,
        plan: &RootPlan,
        config_path: &Path,
    ) -> Result<(), PrivsepError> {
        let err = |m: String| PrivsepError::Supervise(m);
        let privsep = config
            .privsep
            .as_ref()
            .ok_or_else(|| err("no [privsep] section at supervise time".to_string()))?;
        let current_exe =
            std::env::current_exe().map_err(|e| err(format!("resolving current exe: {e}")))?;

        // Phase-3 Container substrate: the root's OWN namespace identities, read ONCE here (the root
        // never unshares — it stays in the host namespaces). Pushed down to each container instance so
        // it can self-confirm its fresh namespaces by reading only its OWN /proc/self/ns (a capless
        // instance cannot ptrace-read the full-cap root's /proc/<ppid>/ns — Finding 2). `None` only if
        // a readlink fails, in which case a container instance gets no baseline and fail-closes.
        #[cfg(target_os = "linux")]
        let container_ns_baseline = super::read_own_ns_baseline();

        // Phase-3 spawn-backend dispatch (design §7 "substrate is a spawn backend"): resolve EACH
        // instance's isolation substrate BEFORE wiring/binding/spawning anything. OS-process + the
        // Phase-3 namespace/cgroup Container backend are WIRED; `Vm` is NOW WIRED too for the scoped
        // key-free static-parser frontend shape (live-proven + Security-reviewed SHIP) — the VM branch
        // below boots the microVM guest + forks a separate `__vm-relay` (the host client-byte relay runs
        // in that least-authority relay, NOT the secret-blind root's networkless self-profile; S1). Any
        // OTHER VM shape is refused fail-closed here (see `resolve_spawn_backend`). Container reuses the
        // SAME fork+exec below — it only adds the child-side `unshare` in `spawn_wired_instance`'s
        // `pre_exec` (design-note Option C / §8).
        for (label, inst) in &privsep.instances {
            super::resolve_spawn_backend(label, inst.substrate, &inst.capabilities)?;
        }

        // Phase-4 WS-C: per-tenant TEMPLATE instances are NOT forked at boot and their links are NOT
        // socketpaired at boot — the per-tenant router instantiates a copy (with its own scope +
        // socketpair) per tenant on demand. Collect the template labels so the boot wiring below
        // skips them (a template boot-forked once, with no wired tenant scope, would die `Unwired` →
        // `FailNodeClosed`). A composition with NO template leaves this empty ⇒ byte-unchanged.
        let template_labels: std::collections::BTreeSet<&String> = privsep
            .instances
            .iter()
            .filter(|(_, inst)| inst.lifecycle.is_per_tenant_template())
            .map(|(label, _)| label)
            .collect();
        let touches_template = |link: &boatramp_core::privsep::PrivsepLink| -> bool {
            template_labels.contains(&link.from) || template_labels.contains(&link.to)
        };

        // The per-sealer unseal allowlist (the signer-key-unlock containment): the root wires each
        // `secrets.sealer` instance the exact names each of its links' peers may unseal. NON-SECRET
        // (names only), handed in via an env var alongside the fd map.
        let unseal_allowlists = super::compute_unseal_allowlists(config);
        // The per-crown-jewel WS-E authority-serve link designation (seal/unseal/mint_token grammar).
        // NON-SECRET (link names only); empty for every Phase-1 composition (see the rule).
        let authority_serve_links = super::compute_authority_serve_links(config);

        // 1. A root-created socketpair(2) per `local` link; one end to each endpoint instance.
        //    `tcp`/`overlay` carry their own endpoint arrangement — not wired in the Phase-1 cut
        //    (design §6: local + tcp first; this WS lands the `local` default). Refuse, fail-closed.
        let mut links_by_instance: std::collections::BTreeMap<String, Vec<(String, LinkEndpoint)>> =
            std::collections::BTreeMap::new();
        for (lname, link) in &privsep.links {
            // Defer a link that touches a per-tenant template: its socketpair is created LAZILY, per
            // tenant, by the router at instantiation time — never at boot, never shared (WS-C step 2).
            if touches_template(link) {
                continue;
            }
            match &link.transport {
                LinkTransport::Local => {
                    let (a, b) = LinkEndpoint::socketpair()
                        .map_err(|e| err(format!("socketpair for link {lname:?}: {e}")))?;
                    links_by_instance
                        .entry(link.from.clone())
                        .or_default()
                        .push((lname.clone(), a));
                    links_by_instance
                        .entry(link.to.clone())
                        .or_default()
                        .push((lname.clone(), b));
                }
                other => {
                    return Err(err(format!(
                        "link {lname:?} transport {other:?} is not wired in the Phase-1 cut \
                         (the `local` socketpair transport is; `tcp`/`overlay` are a follow-on)"
                    )));
                }
            }
        }

        // 2. Bind the privileged public listener for each `listen.*` holder (the root binds; the
        //    frontend's profile denies `bind`). Kept owned so the fd stays open across all forks.
        let mut listener_by_instance: std::collections::BTreeMap<String, std::net::TcpListener> =
            std::collections::BTreeMap::new();
        for (label, inst) in &privsep.instances {
            if let Some(addr) = super::instance_listener_addr(&inst.capabilities, config) {
                let listener = std::net::TcpListener::bind(addr)
                    .map_err(|e| err(format!("binding {addr} for instance {label:?}: {e}")))?;
                listener_by_instance.insert(label.clone(), listener);
            }
        }

        // 3. Assign each inherited end/listener a GLOBALLY-UNIQUE target fd number ABOVE every
        //    source fd, so a `pre_exec` `dup2(src → tgt)` can never clobber a not-yet-processed
        //    source (in this child or another's inherited copy). Build each instance's fd map + its
        //    (source, target) dup list.
        let mut sources: Vec<RawFd> = Vec::new();
        for eps in links_by_instance.values() {
            sources.extend(eps.iter().map(|(_, ep)| ep.as_raw_fd()));
        }
        sources.extend(listener_by_instance.values().map(AsRawFd::as_raw_fd));
        let mut next_target = sources.iter().copied().max().unwrap_or(2).max(2) + 1;

        struct ChildWiring {
            label: String,
            fds: PrivsepChildFds,
            dups: Vec<(RawFd, RawFd)>, // (source fd in the parent, target fd in the child)
        }
        let mut wirings: Vec<ChildWiring> = Vec::new();
        for label in privsep.instances.keys() {
            // A per-tenant template is not boot-forked, so it gets no boot fd wiring (WS-C step 2).
            if template_labels.contains(label) {
                continue;
            }
            let mut fds = PrivsepChildFds::default();
            let mut dups = Vec::new();
            if let Some(eps) = links_by_instance.get(label) {
                for (lname, ep) in eps {
                    let target = next_target;
                    next_target += 1;
                    fds.links.insert(lname.clone(), target);
                    dups.push((ep.as_raw_fd(), target));
                }
            }
            if let Some(listener) = listener_by_instance.get(label) {
                let target = next_target;
                next_target += 1;
                fds.listener = Some(target);
                dups.push((listener.as_raw_fd(), target));
            }
            wirings.push(ChildWiring {
                label: label.clone(),
                fds,
                dups,
            });
        }

        // 4. `fork`+`exec` each STATIC `__instance` (NOT the per-tenant templates — WS-C step 2) with
        //    its scrubbed env (already built, F11-B) + the fd map, via the root's own extracted spawn
        //    primitive (`spawn_wired_instance`, WS-C step 1 — the SAME primitive the per-tenant router
        //    reuses). The extra env carries the fd map, plus a sealer's unseal allowlist / a crown
        //    jewel's authority-serve links (names only), exactly as before.
        // Scoped-VM dispatch state (S1). Computed up front; referenced only by the VM branch in the
        // spawn loop (a composition with no `substrate: vm` instance never reads them at runtime —
        // which is fine, the source reference keeps them "used" at compile time):
        // - `declared_secret_env`: the config-declared secret-env set, so the relay's env scrub matches
        //   every instance's (Finding-1 parity — a BYO credential never crosses to the relay);
        // - `vm_work_root`: the per-VM work dir root (initramfs/firecracker.json/console) under the node
        //   data dir — NOT in the relay's Landlock view (the relay dials only the vsock UDS);
        // - `next_guest_cid`: a monotonic guest CID (0/1/2 are reserved; multi-VM topology is a follow-on).
        #[cfg(target_os = "linux")]
        let declared_secret_env =
            boatramp_node::privsep_resolve::declared_secret_env_var_names(config);
        #[cfg(target_os = "linux")]
        let vm_work_root = {
            let cwd = std::env::current_dir().map_err(|e| err(format!("cwd: {e}")))?;
            super::normalized_data_dir(config, &cwd).join("privsep-vm")
        };
        #[cfg(target_os = "linux")]
        let mut next_guest_cid: u32 = 3;

        let mut children: Vec<(String, std::process::Child)> = Vec::new();
        for spec in &plan.static_instances {
            let Some(wiring) = wirings.iter().find(|w| w.label == spec.label) else {
                continue;
            };

            // Scoped-VM substrate dispatch (S1): the VM frontend does NOT take the single-`__instance`
            // fork+exec path below (its own kernel ⇒ the `local` socketpair cannot cross). Instead the
            // root boots the microVM guest ([`boot_frontend_vm`], NO in-root relay thread) and
            // `fork`+`exec`s a SEPARATE least-authority `__vm-relay` process that splices the client's
            // bytes to the frontend-in-guest over the vsock bridge — the relay, NOT the secret-blind
            // root, is the host-side vsock endpoint, and the root carries no key bytes. BOTH children
            // (firecracker + relay) are supervised; either's death ⇒ `FailNodeClosed`.
            if matches!(spec.substrate, super::InstanceSubstrate::Vm) {
                #[cfg(target_os = "linux")]
                {
                    let guest_cid = next_guest_cid;
                    next_guest_cid += 1;
                    // The scoped frontend is a key-free LISTENER-ONLY slice, so it MUST have a
                    // root-bound public listener (assigned a target fd in step 3).
                    let listener_target = match wiring.fds.listener {
                        Some(t) => t,
                        None => {
                            kill_all(&mut children);
                            return Err(err(format!(
                                "scoped VM frontend {:?} has no bound public listener fd — a key-free \
                                 static-parser frontend must bind serve.addr",
                                spec.label
                            )));
                        }
                    };
                    // LOW-1 (Security review, dup-site containment — STRUCTURAL at the source). A scoped
                    // static-parser frontend has NO cross-kernel `local` socketpair links by construction
                    // (its own guest kernel cannot cross a host socketpair — design §2a; the S2 scope lint
                    // admits only a key-free listener-only slice, which holds no feature-links). So any
                    // link fd in this wiring is a MIS-WIRE — refuse fail-closed rather than hand it to the
                    // secret-blind relay. This makes "the relay inherits ONLY the listener" a property of
                    // the SOURCE wiring, not something the downstream `close_inherited_fds_except` has to
                    // scrub after the fact.
                    if !wiring.fds.links.is_empty() {
                        kill_all(&mut children);
                        return Err(err(format!(
                            "scoped VM frontend {:?} was wired {} cross-kernel link fd(s) ({:?}) — a \
                             key-free static-parser frontend has NO socketpair links by construction, so \
                             this is a mis-wire; refusing fail-closed rather than passing a link fd to \
                             the secret-blind __vm-relay",
                            spec.label,
                            wiring.fds.links.len(),
                            wiring.fds.links.keys().collect::<Vec<_>>(),
                        )));
                    }
                    let assets = match crate::privsep_vm::VmAssets::from_env() {
                        Ok(a) => a,
                        Err(e) => {
                            kill_all(&mut children);
                            return Err(err(format!(
                                "the vm substrate for instance {:?} needs its operator-provisioned \
                                 assets: {e}",
                                spec.label
                            )));
                        }
                    };
                    let work_dir = vm_work_root.join(&spec.label);
                    // Boot the microVM guest (NO in-root relay thread — S1). The firecracker child is
                    // spawned here, in the pre-self-profile window (the root's self-profile Landlock-pins
                    // execve to its OWN binary, so firecracker — a different binary — must exec now).
                    let booted = match crate::privsep_vm::boot_frontend_vm(
                        &current_exe,
                        &spec.label,
                        config_path,
                        &assets,
                        &work_dir,
                        guest_cid,
                        crate::privsep_vm::DEFAULT_GUEST_VSOCK_PORT,
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            kill_all(&mut children);
                            return Err(err(format!(
                                "booting the scoped VM frontend {:?}: {e}",
                                spec.label
                            )));
                        }
                    };
                    // The relay's NON-SECRET descriptor + its secret-blind spawn spec: the pre-bound
                    // public TCP listener rides the ONE existing fd-pass (`PrivsepChildFds`) at
                    // `listener_target`; the env is the minimal capability-less scrub (no credential
                    // crosses) + only the two non-secret wiring vars.
                    let descriptor = super::VmRelayDescriptor {
                        label: spec.label.clone(),
                        uds_path: booted.uds_path.clone(),
                        guest_port: crate::privsep_vm::DEFAULT_GUEST_VSOCK_PORT,
                    };
                    let relay_spec = super::plan_vm_relay_spec(
                        &spec.label,
                        &descriptor,
                        listener_target,
                        std::env::vars(),
                        &declared_secret_env,
                    );
                    // LOW-1 (Security review): hand the relay ONLY the listener dup — the single fd it
                    // legitimately inherits (the pre-bound public TCP listener on `listener_target`). The
                    // links-empty refusal above already proved `wiring.dups` holds no link entries for a
                    // VM frontend, so this filter is belt-and-suspenders that makes the relay's inherited
                    // set EXACTLY {listener} at the source, independent of any future wiring change — no
                    // stray dup can reach the `__vm-relay`'s pre_exec `dup2` loop.
                    let relay_dups: Vec<(RawFd, RawFd)> = wiring
                        .dups
                        .iter()
                        .copied()
                        .filter(|(_, tgt)| *tgt == listener_target)
                        .collect();
                    // fork+exec the SEPARATE least-authority relay process. It INHERITS the root's
                    // capabilities (it drops them ITSELF after entering its netns/mount-ns), so
                    // `spawn_vm_relay` does NO pre_exec cap drop — unlike `spawn_wired_instance`.
                    let relay_child = match super::per_tenant::spawn_vm_relay(
                        &current_exe,
                        &relay_spec,
                        relay_dups,
                    ) {
                        Ok(c) => c,
                        Err(e) => {
                            // Tear down the firecracker child we just booted, then everything else.
                            let mut fc = booted.child;
                            let _ = fc.kill();
                            let _ = fc.wait();
                            kill_all(&mut children);
                            return Err(err(format!(
                                "spawning the __vm-relay for instance {:?}: {e}",
                                spec.label
                            )));
                        }
                    };
                    tracing::info!(
                        instance = %spec.label,
                        fc_pid = booted.child.id(),
                        relay_pid = relay_child.id(),
                        guest_cid,
                        console = %booted.console.display(),
                        "[privsep] root: scoped VM frontend dispatched — firecracker guest + separate \
                         __vm-relay process, BOTH supervised (either exit ⇒ FailNodeClosed); the relay \
                         (NOT the secret-blind root) is the host-side vsock endpoint (S1)"
                    );
                    // Supervise BOTH: a guest death (firecracker exit) OR a relay death (incl. a failed
                    // readiness handshake) tears the node down fail-closed.
                    children.push((format!("{} (firecracker guest)", spec.label), booted.child));
                    children.push((format!("{} (vm-relay)", spec.label), relay_child));
                    continue;
                }
                #[cfg(not(target_os = "linux"))]
                {
                    kill_all(&mut children);
                    return Err(err(format!(
                        "instance {:?} selects the vm substrate, which needs Linux + KVM; refusing \
                         fail-closed on this build (never a silent OS-process downgrade)",
                        spec.label
                    )));
                }
            }

            let mut extra_env: std::collections::BTreeMap<String, String> =
                std::collections::BTreeMap::new();
            extra_env.insert(
                super::PRIVSEP_FDS_ENV.to_string(),
                wiring.fds.to_env_value(),
            );
            // A `secrets.sealer` instance also gets its root-wired unseal allowlist (names only).
            if let Some(allow) = unseal_allowlists.get(&spec.label) {
                extra_env.insert(
                    boatramp_server::privsep_unseal::PRIVSEP_UNSEAL_ALLOW_ENV.to_string(),
                    allow.to_env_value(),
                );
            }
            // A crown-jewel instance with designated WS-E authority-serve links gets them (names only).
            if let Some(links) = authority_serve_links.get(&spec.label)
                && !links.is_empty()
            {
                extra_env.insert(
                    super::PRIVSEP_AUTHORITY_LINKS_ENV.to_string(),
                    serde_json::to_string(links).expect("authority-serve link set serializes"),
                );
            }
            // A `substrate: container` instance gets the root's own namespace baseline (names/inodes
            // only) so it can self-confirm — reading only its OWN /proc/self/ns, which works after the
            // capability drop — that it entered fresh namespaces. If the root could not read its own
            // baseline the var is absent and the instance fail-closes its self-check.
            #[cfg(target_os = "linux")]
            if matches!(spec.substrate, super::InstanceSubstrate::Container)
                && let Some(baseline) = &container_ns_baseline
            {
                extra_env.insert(
                    super::PRIVSEP_CONTAINER_NS_ENV.to_string(),
                    baseline.clone(),
                );
            }
            match super::per_tenant::spawn_wired_instance(
                &current_exe,
                spec,
                wiring.dups.clone(),
                &extra_env,
                // Boot spawn: this child forks from the UNCONFINED root (full caps on a root node),
                // so it drops ALL capabilities in its pre_exec (Finding 2). On a non-root node the
                // child already has none and the drop self-skips via `geteuid`.
                true,
            ) {
                Ok(child) => {
                    tracing::info!(
                        instance = %spec.label,
                        pid = child.id(),
                        substrate = spec.substrate.tag(),
                        "[privsep] root: spawned __instance (fds wired, scrubbed env{})",
                        if matches!(spec.substrate, super::InstanceSubstrate::Container) {
                            "; unshared NS/IPC/UTS/CGROUP — net+pid+user shared (simple model)"
                        } else {
                            ""
                        }
                    );
                    children.push((spec.label.clone(), child));
                }
                Err(e) => {
                    kill_all(&mut children);
                    return Err(err(format!("spawning instance {:?}: {e}", spec.label)));
                }
            }
        }

        // Close the parent's copies of the ends it handed out — only the children (via the
        // inherited, dup'd fds) hold them now. (The children have already forked, so their fd
        // tables captured the open sources.)
        drop(links_by_instance);
        drop(listener_by_instance);

        // 5. Install the root's OWN tightest self-profile (design §4.3) — the TCB floor, confining
        //    the supervisor for the rest of its life. Installed HERE, AFTER every instance has been
        //    fork+exec'd (each child forked from an UNCONFINED root and installs its own, broader,
        //    per-capability profile post-exec), because seccomp AND Landlock are both inherited
        //    across fork+exec and STACK as an INTERSECTION — a child can only ever LOSE access a
        //    parent layer dropped, never regain it. Installing this (keyless, networkless,
        //    data_dir-less) profile BEFORE the spawn loop would therefore clamp every child to the
        //    root's own domain (no `connect` for a backend, no `accept4` for a frontend, no `mlock`
        //    for a signer, no `kek_file`/`data_dir` in the Landlock view). The spawn loop parses no
        //    untrusted input, so the one-shot pre-install window carries no attack surface; the
        //    long-lived supervise loop below runs fully confined. The root RETAINS `execve`
        //    (Landlock-pinned to its own binary — see `sandbox::root_supervisor_policy`) so the
        //    re-exec of `boatramp __instance` stays possible; everything else is `EPERM`, and the
        //    escape surface (ptrace/mount/bpf/keyctl/…) is hard-`SIGSYS`-killed. Fail-closed: the
        //    root REFUSES to serve unless the profile reports `Enforced` (same gate as the
        //    instances — `enforce_privsep_status`). The caller already refused a non-Linux/no-
        //    `sandbox` build before reaching here, so on this path the install is a real Linux one.
        let cwd = std::env::current_dir().map_err(|e| err(format!("cwd: {e}")))?;
        let exe_norm = super::normalize_for_landlock(&current_exe, &cwd);
        let config_norm = super::normalize_for_landlock(config_path, &cwd);
        let profile = boatramp_server::sandbox::derive_root_profile(&exe_norm, &config_norm);
        let status = match boatramp_server::sandbox::enforce_privsep_status(
            boatramp_server::sandbox::install_derived(&profile),
        ) {
            Ok(status) => status,
            Err(e) => {
                // Fail closed EXPLICITLY. The instances are already spawned and hold
                // crown-jewel authority; if the root cannot install its OWN confinement
                // (e.g. a kernel below `MIN_LANDLOCK_ABI` ⇒ `NotEnforced`) we tear them
                // down here rather than lean on each child's `PR_SET_PDEATHSIG` — a
                // best-effort hardening, not the containment — as the sole teardown for
                // this path. Mirrors the step-4 spawn-failure + step-6 supervise paths.
                kill_all(&mut children);
                return Err(err(format!("installing the root self-profile: {e}")));
            }
        };
        tracing::info!(
            ?status,
            seccomp_allow = profile.seccomp_allow.len(),
            seccomp_kill = profile.seccomp_kill.len(),
            ro = profile.policy.read_only_paths.len(),
            "[privsep] root: self-profile installed + ENFORCED (TCB floor — no network, no \
             key-lock; execve Landlock-pinned to the root's own binary)"
        );

        // 6. Supervise, fail-closed: any child exit tears the whole node down (crown-jewel
        //    `FailNodeClosed`, the Phase-1 policy — serving with a hole is worse than not serving).
        tracing::info!(
            instances = children.len(),
            "[privsep] root: all instances spawned + wired; supervising (any exit ⇒ FailNodeClosed)"
        );
        loop {
            // Detect the first child that exited (or a wait error) WITHOUT holding a borrow of
            // `children` across the teardown (which also borrows it mutably).
            let mut outcome: Result<Option<String>, (String, String)> = Ok(None);
            for (label, child) in &mut children {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        outcome = Ok(Some(format!("instance {label:?} exited ({status})")));
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        outcome = Err((label.clone(), e.to_string()));
                        break;
                    }
                }
            }
            match outcome {
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(200)),
                Ok(Some(reason)) => {
                    kill_all(&mut children);
                    return Err(err(format!(
                        "{reason} — FailNodeClosed: tearing the node down rather than serving with \
                         a hole"
                    )));
                }
                Err((label, e)) => {
                    kill_all(&mut children);
                    return Err(err(format!("waiting on instance {label:?}: {e}")));
                }
            }
        }
    }

    /// SIGKILL + reap every supervised child (fail-closed teardown).
    fn kill_all(children: &mut [(String, std::process::Child)]) {
        for (_, child) in children.iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(not(unix))]
mod supervise {
    use std::path::Path;

    use super::{PrivsepError, RootPlan, ServerConfig};

    pub(super) fn run(
        _config: &ServerConfig,
        _plan: &RootPlan,
        _config_path: &Path,
    ) -> Result<(), PrivsepError> {
        // The root wiring needs `socketpair`/`fork`/`SCM_RIGHTS` (Unix); privsep is Linux-only in
        // Phase 1, and the caller already refused a non-Linux/`sandbox`-less build before reaching
        // here. This stub keeps the crate building on non-Unix.
        Err(PrivsepError::UnsupportedPlatform)
    }
}

// =============================================================================
// The feature-instance serving splice (WS-C): accept + fd-pass (frontend) / recv + serve (backend)
// =============================================================================

#[cfg(unix)]
mod instance_serve {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::SocketAddr;
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::sync::Arc;

    use boatramp_core::authz::{Action, AuthzPolicy, POLICY_KEY, Resource, Right};
    use boatramp_core::cose::{AuthorityPopBinding, Signer, TokenPublicKey};
    use boatramp_core::privsep::HostAuthority;
    use boatramp_core::project::ProjectRef;
    use boatramp_server::privsep_authority::{
        AuthorityAudit, AuthorityCall, AuthorityContext, AuthorityRateLimiter, AuthorityRegistry,
        AuthorityResponse, AuthorityServe, CONTROL_MUTATION_POP_OP, ContextVerifier,
        DEFAULT_CONTEXT_MAX_AGE_SECS, DEFAULT_LINK_READ_DEADLINE, DEFAULT_MAX_IN_FLIGHT,
        DurableAudit, FileRevocationList, PreVerifyThrottle, ReplayCache, ReplayDecision,
        RevocationCheck, SealerHandler, SignerHandler, SourceBucketThrottle, TokenBucketLimiter,
        control_mutation_pop_bytes,
    };
    use boatramp_server::privsep_link::LinkEndpoint;
    use boatramp_server::privsep_tenant::{
        RouteOutcome, WiredTenantIdentity, route_by_host, routing_head, scope_backend_call,
    };
    use boatramp_server::privsep_unseal::{
        EnvelopeSealedFileResolver, SealedKeyResolver, UnsealAllowlist,
    };

    use super::per_tenant::{ComputePlaneRegistry, set_cloexec};
    use super::{
        MaterializationGate, PrivsepChildFds, ServerConfig, authority_serve_links_from_env,
        privsep_resolve,
    };

    /// Serve one instance's slice over its root-wired fds (design §2.1 steps 5-6). The Phase-1
    /// minimal-but-real path. Roles, dispatched from the instance's capability set + its wired fds:
    /// - a SIGNER (`token.signer` with a `[serve.signer] = Sealed` source) UNLOCKS its signing key
    ///   first — it asks the `secrets.sealer` to unseal it over the feature-link (or resolves it
    ///   in-process if it co-resides the sealer), builds the signer, verifies it works, then holds
    ///   it inert (its mint grammar is WS-E). A failed unlock EXITS → `FailNodeClosed`;
    /// - a SEALER (`secrets.sealer` with a root-wired unseal allowlist) SERVES unseal requests on
    ///   each allowlisted link, enforcing the allowlist fail-closed;
    /// - a `listen.*` FRONTEND (has a listener fd) ACCEPTS on the inherited listener and splices each
    ///   accepted CLIENT connection fd to the backend over the local link (`SCM_RIGHTS`);
    /// - a BACKEND (has a client-fd link, no listener) RECEIVES those client fds and serves each with
    ///   the hand-rolled HTTP stack (the full authority-scoped app router is the authority-serve
    ///   follow-on);
    /// - any other instance holds its authorities inert and parks.
    pub(super) fn run(
        label: &str,
        gate: &MaterializationGate,
        fds: &PrivsepChildFds,
        config: &ServerConfig,
        config_path: &Path,
    ) -> Result<(), String> {
        let allowlist = UnsealAllowlist::from_env()?;
        let authority_links = authority_serve_links_from_env()?;
        let signer_key_ref = privsep_resolve::sealed_signer_key_ref(config);
        // Phase-4 WS-C opt-in triggers (derived from the resolved on-disk composition — restart-class):
        //   is_template  ⇒ THIS instance is a per-tenant template the router spawned on demand;
        //   has_template ⇒ the composition defines ANY per-tenant template, so the listener holder is
        //                   the per-tenant ROUTER rather than a plain splice frontend.
        // Both are false for a no-template composition, so every pre-Phase-4 path below is UNCHANGED.
        let privsep = config.privsep.as_ref();
        let is_template = privsep
            .and_then(|p| p.instances.get(label))
            .is_some_and(|i| i.lifecycle.is_per_tenant_template());
        let has_template = privsep.is_some_and(|p| {
            p.instances
                .values()
                .any(|i| i.lifecycle.is_per_tenant_template())
        });
        tracing::info!(
            instance = %label,
            held = gate.held().count(),
            links = fds.links.len(),
            listener = fds.listener.is_some(),
            sealer = gate.may_materialize(HostAuthority::SecretsSealer),
            signer = gate.may_materialize(HostAuthority::TokenSigner),
            unseal_allowlist_links = allowlist.by_link.len(),
            authority_serve_links = authority_links.len(),
            "[privsep] instance: opening its root-wired links + serving its slice"
        );

        // SIGNER-key unlock FIRST (fail-closed): a `token.signer` instance with a sealed source must
        // obtain + verify its key before anything serves. A failure here exits the instance → the
        // root's FailNodeClosed tears the node down rather than serving with a dead signer. The
        // unlocked signer is KEPT if this instance will serve the WS-E mint grammar (below); otherwise
        // it is dropped and the signer holds its authority inert.
        let unlocked_signer: Option<Arc<dyn Signer>> = if gate
            .may_materialize(HostAuthority::TokenSigner)
            && let Some(key_ref) = signer_key_ref
        {
            Some(run_signer_unlock(label, gate, fds, config, key_ref)?)
        } else {
            None
        };

        // WS-E AUTHORITY-API GRAMMAR SERVE (this wave): a crown-jewel instance the root designated
        // authority-serve links for serves seal/unseal (sealer) + mint_token (signer) over those links,
        // re-validating each call's end-principal context. Empty designation (every Phase-1
        // composition) ⇒ this is skipped and the crown jewel holds its grammar inert (parks), exactly
        // as before this wave — so the Phase-1 live tests are unchanged.
        let is_crown = gate.may_materialize(HostAuthority::SecretsSealer)
            || gate.may_materialize(HostAuthority::TokenSigner);
        if is_crown && !authority_links.is_empty() {
            return run_authority_serve(
                label,
                gate,
                fds,
                config,
                &allowlist,
                &authority_links,
                unlocked_signer,
            );
        }

        // A signer that unlocked but serves no WS-E grammar holds its (unlocked) authority inert.
        if unlocked_signer.is_some() {
            tracing::info!(instance = %label, "[privsep] signer: key unlocked + verified; holding it inert (no authority-serve link designated)");
            park();
        }

        // SEALER: serve unseal requests on each allowlisted link, fail-closed.
        if gate.may_materialize(HostAuthority::SecretsSealer) && !allowlist.is_empty() {
            return run_sealer(label, fds, config, &allowlist);
        }

        // PER-TENANT TEMPLATE BACKEND (WS-C step 4): THIS instance was instantiated on demand by the
        // router for one tenant. It establishes its UNFORGEABLE wired tenant identity from the
        // root/router-set `BOATRAMP_PRIVSEP_TENANT_SCOPE` (fail-closed if absent/invalid — an instance
        // that cannot prove its own tenant must not serve) and serves received client fds, scoping
        // every backend call by that identity (never a guest-named tenant). Only fires for a
        // per-tenant template, so a no-template composition never reaches it.
        if is_template {
            return run_per_tenant_backend(label, fds);
        }

        let node_self_host = config
            .privsep
            .as_ref()
            .is_some_and(|p| p.node_serve.is_node_self_host());

        // NODE-SELF-HOST wasm EXECUTION ENGINE SELF-VALIDATION (Phase-5 P5-4-proper): a node-self-host
        // instance that HOLDS `exec.wasmtime` — i.e. the node OWNS its wasm execution engine — proves,
        // at stand-up and UNDER its per-capability seccomp/Landlock profile, that the engine stands up
        // and COMPILES a component (the cranelift codegen → executable-`mmap(PROT_EXEC)` path a read /
        // write / stub serve never exercises), BEFORE it holds the engine. Fail-closed: a derived
        // profile that kills a syscall the JIT needs (or a Landlock wall the codegen trips) returns
        // `Err` → the instance exits → the root's `FailNodeClosed` tears the node down LOUDLY at boot,
        // rather than standing up an engine that mysteriously refuses the first function request. It is
        // the engine counterpart of the `backend.kv` boot WRITE-plane self-validation (which proves the
        // store MUTATION path under the sandbox). Authenticated by construction (never on a client's
        // behalf — a fixed in-binary component), no network, no client input. A per-tenant TEMPLATE
        // returned above (it owns its own engine, scoped to one tenant); `guest-workloads` never reaches
        // here (the whole branch is gated on `node_self_host`), so every pre-Phase-5 path is UNCHANGED.
        // The instance then CONTINUES to its normal dispatch below, which now SERVES node-own functions
        // (D4): a `/_node/fn/` request routes to the node-scoped engine built in
        // `build_self_host_backend_handler`. This boot probe is the compile-only self-validation that
        // still runs BEFORE serving a byte.
        if node_self_host && gate.may_materialize(HostAuthority::ExecWasmtime) {
            run_node_exec_engine_self_validation(label, config)?;
        }

        // NODE-SELF-HOST SQL DATA PLANE SELF-VALIDATION (Phase-5 — `backend.sql` self-host): a
        // node-self-host instance that HOLDS `backend.sql` opens the node's already-CONFIGURED SQL data
        // plane (DSN-serve) and self-validates it — connect + an RLS-preserving trivial query through the
        // SAME `boatramp_core::sql::SqlBackends`/`SqlBackend` the monolith serves through — at stand-up and
        // UNDER its per-capability seccomp/Landlock profile, BEFORE serving. It is the SQL counterpart of
        // the `backend.kv` boot write-plane self-validation (which proves the store MUTATION path under the
        // sandbox) and the `exec.wasmtime` engine self-validation (which proves the JIT compile path):
        // fail-closed, a connect/query failure (an EACCES on the `<data_dir>/handlers-sql` SQL state
        // subtree, a killed `connect` syscall, a dead DSN) returns `Err` → the instance exits → the root's
        // `FailNodeClosed` tears the node down LOUDLY at boot rather than standing up a SQL data holder that
        // silently refuses every query. Gated on the node actually having a handlers SQL data plane
        // (`config.handlers.is_some()`) — a composition that holds `backend.sql` but serves no handler SQL
        // (e.g. the backend.kv read/write-plane gates) has no SQL plane to prove, so it is a no-op there.
        // `guest-workloads` never reaches here (the whole branch is gated on `node_self_host`). The instance
        // then CONTINUES to its normal dispatch below (the SERVED guest→backend.sql SQL relay is the
        // surfaced remaining work — managed-DB phase 3 — so DSN-serve is proven, serve deferred).
        if node_self_host
            && gate.may_materialize(HostAuthority::BackendSql)
            && config.handlers.is_some()
        {
            run_node_sql_plane_self_validation(label, gate, config)?;
        }

        // NODE-SELF-HOST OBJECT-STORAGE DATA PLANE SELF-VALIDATION (Phase-5 — `backend.blob` self-host):
        // a node-self-host instance that HOLDS `backend.blob` opens the node's already-CONFIGURED object
        // store (DSN-serve) and self-validates it — a reserved-probe `put` + `head` + `delete` round-trip
        // through the SAME `boatramp_node::blobs::build_blobs` construction + the per-project
        // `BlobBackends` resolver the monolith serves through — at stand-up and UNDER its per-capability
        // seccomp/Landlock profile, BEFORE serving. It is the object-store counterpart of the `backend.sql`
        // boot SQL-plane self-validation: fail-closed, a store open / round-trip failure (an EACCES on the
        // `<data_dir>/blobs` object-store subtree — the former `"blob"` grant leaf would have mismatched —
        // a killed syscall, or an unreachable cloud endpoint) returns `Err` → the instance exits → the
        // root's `FailNodeClosed` tears the node down LOUDLY at boot rather than standing up a blob
        // data-holder that silently refuses every object op. Gated on the node having a handler data plane
        // (`config.handlers.is_some()`, the guest blob surface's home — keeping the P5-2/P5-3 read/write-
        // plane gates, which omit the handlers section, UNAFFECTED). The served guest→backend.blob relay is
        // the surfaced remaining work (the owner-gated authority-serve follow-on, like backend.sql).
        if node_self_host
            && gate.may_materialize(HostAuthority::BackendBlob)
            && config.handlers.is_some()
        {
            run_node_blob_plane_self_validation(label, gate, config)?;
        }

        // NODE-SELF-HOST MESSAGING DATA PLANE SELF-VALIDATION (Phase-5 — `backend.messaging` self-host): a
        // node-self-host instance that HOLDS `backend.messaging` constructs the node's already-CONFIGURED
        // message bus and self-validates it — a reserved-topic `publish` + `backlog` + `purge` liveness
        // round-trip through the SAME `boatramp_core::messaging::LogMessaging` the monolith serves through
        // — at stand-up and UNDER its per-capability seccomp/Landlock profile, BEFORE serving. The default
        // `LogMessaging` has NO own store: it is layered on the node's KV (`<data_dir>/kv-slate`, index
        // keys `mq*/…`) + blob (`<data_dir>/blobs`, payload keys `mqp/…`/`mqgp/…`) stores, so this probe
        // builds both the SAME way the monolith does (`build_kv` + `build_blobs`) and reaches them ONLY via
        // the grants this instance holds by CO-RESIDENCY with `backend.kv` + `backend.blob` (the live-gate
        // shape). Fail-closed: a store open / round-trip failure (an EACCES on kv-slate/blobs it was not
        // granted — the mis-split case — a killed syscall, or an unreachable broker) returns `Err` → the
        // instance exits → `FailNodeClosed`. Gated on `config.handlers.is_some()` (the guest messaging
        // surface's home), keeping the read/write-plane gates UNAFFECTED. The served guest→backend.messaging
        // relay + the per-message `signed_context` tenant propagation on the SERVED path are the owner-gated
        // follow-on (this probe pins a reserved, tenant-disjoint topic — never a client's bus).
        if node_self_host
            && gate.may_materialize(HostAuthority::BackendMessaging)
            && config.handlers.is_some()
        {
            run_node_messaging_plane_self_validation(label, gate, config)?;
        }

        // NODE-SELF-HOST GATEWAY DIAL-PATH SELF-VALIDATION (Phase-5 — `listen.gateway` self-host; OWNER
        // DECISION D3 "control-plane routes only"): a node-self-host instance that HOLDS `listen.gateway`
        // — i.e. the node OWNS its reverse-proxy front door — proves, at stand-up and UNDER its
        // per-capability seccomp/Landlock profile, that the gateway's DIAL PATH works + has teeth BEFORE it
        // holds the listener. It binds its listener (the `listen.gateway` bind/listen grant) and proves
        // BOTH teeth of the hard trust rule the node-own gateway runs under: (a) a dial to an upstream
        // RESOLVED from the control-plane route set is ALLOWED (through the EXISTING pinned anti-SSRF gate +
        // the outbound `connect`), and (b) a dial to a NON-resolved / non-allowed host is REFUSED (an
        // unrouted/arbitrary path resolves to NOTHING — control-plane-routes-only — and the SSRF gate still
        // refuses the cloud-metadata + project-RAW-private cases). It is the public-frontend counterpart of
        // the `backend.*` boot data-plane self-validations: fail-closed, a profile that kills `connect`/`bind`
        // (or a dial trust rule with no teeth) returns `Err` → the instance exits → the root's
        // `FailNodeClosed` tears the node down LOUDLY at boot rather than standing up a public gateway whose
        // dial path (or SSRF teeth) silently does not work. Authenticated by construction (a fixed in-process
        // RESERVED route set pinned to a loopback probe target — never a client's config, never an
        // attacker-named host); shared-net substrate (the dial goes out the node's own network, no
        // egress/netns change). The gateway holds ONLY `listen.gateway` (+ the restricted outbound dial it
        // needs) — NO kv-slate / key / crown-jewel grant (`sandbox::backend_state_subdir` returns `None` for
        // every listener; it is not `listen.public-tls`, so it holds no key material). `guest-workloads` never
        // reaches here (the whole branch is gated on `node_self_host`). The FULL served reverse-proxy of
        // guest/node traffic through the confined instance entangles the deferred authority-relay /
        // end-principal work (the live per-request route set), so it is the owner-gated follow-on — a
        // stand-up + dial-trust self-validation here, like the backend DSN-serve cuts. The instance then
        // CONTINUES to its normal dispatch below (it parks holding `listen.gateway` inert).
        if node_self_host && gate.may_materialize(HostAuthority::ListenGateway) {
            run_node_gateway_self_validation(label)?;
        }

        // NODE-SELF-HOST CONTROL-PLANE AUTHORIZER (Phase-5 P5-4): a SPLIT `control.admin-api` instance
        // (holds `control.admin-api`, NOT `backend.kv`) the composition designated a
        // control-authorize-serve link for SERVES the cross-instance authorize grammar (the `rights_for`
        // decision P5-3-serve does locally, now answerable remotely) over that link — re-validating
        // every relayed end-principal context + PoP AT THE DESTINATION, answering a DECISION (never a
        // key). Gated on node-self-host; a `control.admin-api` holder that ALSO holds `backend.kv` is the
        // LOCAL control plane (served via `run_backend`'s self-host handler), so it does NOT take this
        // branch (it holds backend.kv). An empty designation ⇒ skipped (no running composition changes).
        let control_authorize_links = super::compute_control_authorize_links(config)
            .remove(label)
            .unwrap_or_default();
        if node_self_host
            && gate.may_materialize(HostAuthority::ControlAdminApi)
            && !gate.may_materialize(HostAuthority::BackendKv)
            && !control_authorize_links.is_empty()
        {
            return run_control_authority_serve(label, fds, config, &control_authorize_links);
        }

        // NODE-SELF-HOST SERVED GUEST DATA PLANE (Phase-5 — the served `backend.*` data-plane relay): a
        // split DATA-HOLDER the composition designated a `BackendDataPlaneServe` link SERVES the typed
        // guest data-plane grammar over that link for EVERY served data-plane backend it HOLDS
        // (`backend.sql`/`backend.blob`/`backend.messaging`) — receiving a relayed `BackendDataPlaneCall`
        // (the VERIFIED tenant + the op) and serving it UNDER that tenant with ZERO cross-tenant reach
        // (tenant-qualified SQL + RLS/AST; scoped key-prefix for blob; scoped topic-prefix +
        // signed_context for messaging). Gated on node-self-host + holding ≥1 served data-plane backend +
        // a designated data-plane-serve link (the designation, keyed by the data-holder label, is the
        // authoritative selector — the relaying endpoint is NOT designated). The boot data-plane
        // self-validations above already proved each held store opens under the sandbox; this branch
        // stands up the serve loop. An empty designation ⇒ skipped (the holder falls through to its
        // normal dispatch — e.g. a co-resident data-holder still spliced for the read/write plane).
        let backend_dataplane_links = super::compute_backend_dataplane_links(config)
            .remove(label)
            .unwrap_or_default();
        let holds_served_backend = HostAuthority::ALL
            .iter()
            .copied()
            .any(|a| super::is_served_data_plane_backend(a) && gate.may_materialize(a));
        if node_self_host && holds_served_backend && !backend_dataplane_links.is_empty() {
            return run_backend_data_plane_serve(
                label,
                fds,
                gate,
                config,
                &backend_dataplane_links,
            );
        }

        if let Some(listener_fd) = fds.listener {
            let link_fd = *fds.links.values().next().ok_or_else(|| {
                "a listener instance has no feature-link to forward client connections over \
                 (the composition must link it to a backend)"
                    .to_string()
            })?;
            // PER-TENANT PARSER (WS-D Finding-2): when the composition defines a per-tenant template,
            // the public-listener holder is the pure-forward PARSER. It holds NEITHER `backend.kv`
            // NOR `exec.compute` (the composition-closure lint refuses co-locating them on a
            // `listen.http-parse` instance), so it cannot resolve Host→project or fork a tenant
            // itself — it peeks the Host (its job as the http-parse holder) and forwards each accepted
            // client fd + the peeked Host inward to the non-public SUPERVISOR over the link. The
            // resolve + spawn live OFF the public parser (design `DESIGN-wsd.md`). Opt-in: fires ONLY
            // with a template.
            if has_template {
                return run_per_tenant_parser(label, listener_fd, link_fd);
            }
            run_frontend(label, listener_fd, link_fd)
        } else if has_template && gate.may_materialize(HostAuthority::ExecCompute) {
            // PER-TENANT SUPERVISOR (WS-D Finding-2): the non-public backend holding `backend.kv` +
            // `exec.compute`. It binds no listener and parses no raw client bytes; it RECEIVES client
            // fds + the peeked Host over the parser link, re-resolves Host→project against the
            // control-plane KV (authoritative), instantiates / wakes the per-tenant `exec.wasmtime`
            // child (fork), and relays the client fd onward. This is the half the parser's spawn + KV
            // authority was split onto.
            run_per_tenant_supervisor(label, gate, fds, config, config_path)
        } else if !fds.links.is_empty() {
            run_backend(label, fds, gate, config)
        } else {
            tracing::info!(
                instance = %label,
                "[privsep] instance: no listener/link to serve in the Phase-1 cut — holding its \
                 authorities inert (its authority-API grammar over the link is WS-E)"
            );
            park()
        }
    }

    /// Park forever (an instance whose authorities are held inert in the Phase-1 cut). Never returns.
    fn park() -> ! {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }

    /// Build the `secrets.sealer` instance's `[secrets]` KEK envelope (`LocalKek` from `kek_file`, the
    /// only envelope legal under `[privsep]` — the Vault envelope reads a live token the root may not
    /// courier, refused by the secret-blind screen). The kek_file is `[secrets].kek_file` or the
    /// `<data_dir>/secrets/kek` default — in the sealer's Landlock grant (`secrets.sealer` holds it).
    fn build_secrets_envelope(
        config: &ServerConfig,
    ) -> Result<Arc<dyn boatramp_core::envelope::KeyEnvelope>, String> {
        use boatramp_server::envelope::{EnvelopeSpec, build_envelope};
        let data_dir = {
            let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
            super::normalized_data_dir(config, &cwd)
        };
        let kek_file = config
            .secrets
            .as_ref()
            .and_then(|s| s.kek_file.clone())
            .unwrap_or_else(|| data_dir.join("secrets/kek"));
        build_envelope(EnvelopeSpec::Local { kek_file })
            .map_err(|e| format!("building the [secrets] KEK envelope: {e}"))?
            .ok_or_else(|| {
                "the [secrets] KEK envelope resolved to none (expected a local KEK)".to_string()
            })
    }

    /// Build the sealer's [`SealedKeyResolver`] for `key_ref`. Phase-1 cut: a `path:<file>` KEK-sealed
    /// key blob is resolved via the `[secrets]` KEK envelope (the live form). A `boatramp:<name>`
    /// sealed-STORE ref needs the control-plane KV, whose lifecycle belongs to the authority-scoped
    /// backend serve (the follow-on) — building it here would double-open the single-writer store —
    /// so it is refused fail-closed at runtime (the `SecretStoreResolver` is implemented + unit-tested
    /// and wires in with that follow-on).
    fn build_sealer_resolver(
        config: &ServerConfig,
        key_ref: &str,
    ) -> Result<Arc<dyn SealedKeyResolver>, String> {
        if key_ref.starts_with("path:") {
            let envelope = build_secrets_envelope(config)?;
            Ok(Arc::new(EnvelopeSealedFileResolver::new(envelope)))
        } else if key_ref.starts_with("boatramp:") {
            Err(format!(
                "sealed-store signer key {key_ref:?} resolution in the sealer needs the \
                 control-plane KV (owned by the authority-scoped backend serve — a follow-on); use \
                 a `path:<file>` KEK-sealed key under [privsep] Phase 1"
            ))
        } else {
            Err(format!(
                "unsupported sealed signer reference {key_ref:?} (want `boatramp:<name>` or `path:<file>`)"
            ))
        }
    }

    /// A `token.signer` instance: UNLOCK its sealed signing key, then prove it works. If this instance
    /// also holds `secrets.sealer` (co-resident), resolve the key IN-PROCESS (it holds the KEK); else
    /// ask the sealer to unseal it over the single feature-link (`request_unseal`). Then build a
    /// [`boatramp_core::cose::LocalSigner`] and run a sign+verify self-test (the key is live + usable).
    /// Returns the unlocked [`Signer`] so a WS-E `mint_token` grammar can be served off it (the signing
    /// key stays in this instance — it is NEVER representable in any authority response). Fail-closed:
    /// any error returns `Err` → the instance exits → FailNodeClosed.
    fn run_signer_unlock(
        label: &str,
        gate: &MaterializationGate,
        fds: &PrivsepChildFds,
        config: &ServerConfig,
        key_ref: &str,
    ) -> Result<Arc<dyn Signer>, String> {
        use boatramp_core::cose::LocalSigner;

        // Obtain the plaintext key spec (`"<alg>:<hex>"`), held zeroizing (both arms return the
        // `Zeroizing<Vec<u8>>` from the resolver / the unseal client).
        let spec_bytes = if gate.may_materialize(HostAuthority::SecretsSealer) {
            // Co-resident signer+sealer: resolve in-process (it holds the KEK) — no link.
            tracing::info!(instance = %label, "[privsep] signer: co-resident with the sealer — resolving its key in-process");
            let resolver = build_sealer_resolver(config, key_ref)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("building a runtime for in-process unseal: {e}"))?;
            rt.block_on(resolver.resolve(key_ref))?
        } else {
            // Split signer: ask the sealer over its SEALER link, selected EXPLICITLY by purpose (WS-E
            // residual #5) — NEVER a blind `.next()`, now that the signer also gains WS-E
            // minting-consumer links. Fail-closed if absent/ambiguous.
            let (lname, link_fd) = super::select_sealer_link(config, label, &fds.links)?;
            tracing::info!(instance = %label, link = %lname, "[privsep] signer: asking the sealer to unseal its signing key over the explicitly-selected sealer link");
            // SAFETY: `link_fd` is the fd the root dup'd into this child + named in the fd map.
            let link = unsafe { LinkEndpoint::from_inherited_fd(link_fd) };
            boatramp_server::privsep_unseal::request_unseal(&link, key_ref)
                .map_err(|e| format!("unsealing the signing key over the link: {e}"))?
        };

        // The unsealed bytes are a `"<alg>:<hex>"` signer spec.
        let spec = std::str::from_utf8(&spec_bytes).map_err(|_| {
            "the unsealed signer key is not valid UTF-8 (expected `<alg>:<hex>`)".to_string()
        })?;
        // Generic parse error — never interpolate the parser's message: on a malformed-but-
        // KEK-unsealed key (operator error) `from_private_hex`/`split_tagged` can echo a tag or
        // hex fragment of the plaintext key, which must not reach the node log (Security INFO).
        let signer = LocalSigner::from_private_hex(spec).map_err(|_| {
            "the unsealed signing key failed to parse (expected `<alg>:<hex>`)".to_string()
        })?;

        // Self-test: sign + verify a fixed message so a bad/wrong key fails NOW (fail-closed), not at
        // first mint. Proves the unlocked key is live and usable end-to-end.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("building a runtime for the signer self-test: {e}"))?;
        const SELF_TEST: &[u8] = b"privsep signer-key unlock self-test";
        let sig = rt
            .block_on(signer.sign(SELF_TEST))
            .map_err(|e| format!("signing the self-test with the unlocked key: {e}"))?;
        signer.public_key().verify(SELF_TEST, &sig).map_err(|e| {
            format!("verifying the self-test signature (the unlocked key is bad): {e}")
        })?;

        // The marker the live gate greps: only reached after a real unseal + a live sign/verify.
        tracing::info!(instance = %label, "[privsep] PRIVSEP SIGNER UNSEAL OK");
        Ok(Arc::new(signer))
    }

    /// Resolve the PUBLIC control-plane trust root used to re-validate relayed end-principal contexts
    /// (design §3.4 F3 / clarification 4 — a public verifying key, never a secret). Prefers the
    /// explicit `serve.auth_root_public_key`; falls back to the unlocked signer's own public key (a
    /// `token.signer` IS the control-plane auth root, so its public half is the trust anchor). A split
    /// `secrets.sealer` that holds no signer MUST have `auth_root_public_key` configured — else it
    /// cannot verify contexts and refuses to serve the grammar (fail-closed).
    fn resolve_trust_root(
        config: &ServerConfig,
        unlocked_signer: Option<&Arc<dyn Signer>>,
    ) -> Result<TokenPublicKey, String> {
        if let Some(hex) = config
            .serve
            .as_ref()
            .and_then(|s| s.auth_root_public_key.as_ref())
        {
            return TokenPublicKey::from_hex(hex).map_err(|e| {
                format!("parsing serve.auth_root_public_key for the WS-E verifier: {e}")
            });
        }
        if let Some(signer) = unlocked_signer {
            return Ok(signer.public_key());
        }
        Err("no public trust root to re-validate authority-call contexts: set \
             serve.auth_root_public_key (a split secrets.sealer that holds no token.signer needs it)"
            .to_string())
    }

    /// The receiver's wall-clock (Unix seconds) for context freshness + minted-token stamping.
    fn now_unix() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Serve the WS-E **authority-API grammar** for a crown-jewel instance on each root-designated
    /// authority-serve link (design §2.1 steps 5-6 / §3.4). Builds the per-capability registry
    /// (`secrets.sealer` ⇒ [`SealerHandler`] over its `[secrets]` KEK envelope; `token.signer` ⇒
    /// [`SignerHandler`] over the unlocked signer), the context verifier (re-validating every relayed
    /// end-principal credential against the public trust root, with the tightened freshness bound), a
    /// shared anti-replay cache + a global in-flight concurrency cap, and serves [`AuthorityServe`] on
    /// one blocking thread per link (the link I/O is blocking). A co-resident `secrets.sealer` that
    /// ALSO has a bootstrap-unseal allowlist serves that too (the two grammars are distinct links/code
    /// paths — the bootstrap unseal is instance-authorized by the root-wired allowlist, the WS-E
    /// grammar is end-principal-authorized by the verified context; both fail-closed). After the serve
    /// threads end (peers gone) the instance parks (its remaining authorities inert). Fail-closed: a
    /// missing trust root / handler / link fd returns `Err` → the instance exits → FailNodeClosed.
    ///
    /// **CODE-FAIL-CLOSED STAND-UP GATE (Security re-review).** Before building ANYTHING, this hard-
    /// refuses to stand up a live authority serve unless the wiring-gate preconditions
    /// ([`check_authority_serve_preconditions`]) are met — a PoP/`cnf` verifier configured AND the
    /// link explicitly purpose-marked. Neither mechanism exists until Phase 3, so today this ALWAYS
    /// refuses: the whole authority API (signer `mint_token` included — it has no `sub` dependency so
    /// it would otherwise serve LIVE without PoP, leaving the re-mint chain reachable) is CODE-inert,
    /// symmetric with the sealer's per-identity fail-closed, not merely convention-inert. A composition
    /// that designates an authority-serve link therefore FAILS THE NODE CLOSED (loud misconfig signal)
    /// rather than serving a PoP-less live grammar. The two Phase-1 compositions designate no link
    /// (empty [`compute_authority_serve_links`]) so they never reach this path.
    fn run_authority_serve(
        label: &str,
        gate: &MaterializationGate,
        fds: &PrivsepChildFds,
        config: &ServerConfig,
        allowlist: &UnsealAllowlist,
        authority_links: &std::collections::BTreeSet<String>,
        unlocked_signer: Option<Arc<dyn Signer>>,
    ) -> Result<(), String> {
        // Hard code gate FIRST — fail closed before building the verifier / registry / any serve.
        super::check_authority_serve_preconditions(config).map_err(|e| {
            format!(
                "[privsep] instance {label:?}: refusing to stand up a live authority serve — {e}"
            )
        })?;
        let trust_root = resolve_trust_root(config, unlocked_signer.as_ref())?;

        // Build the per-capability registry from the held crown jewels.
        let mut registry = AuthorityRegistry::new();
        if gate.may_materialize(HostAuthority::SecretsSealer) {
            let envelope = build_secrets_envelope(config)?;
            registry.register(
                HostAuthority::SecretsSealer,
                Arc::new(SealerHandler::new(envelope)),
            )?;
        }
        if gate.may_materialize(HostAuthority::TokenSigner) {
            let signer = unlocked_signer.ok_or_else(|| {
                "a token.signer WS-E serve needs its unlocked signing key, but none was unlocked \
                 (expected a `[serve.signer] = Sealed` source)"
                    .to_string()
            })?;
            // The handler's context-freshness max-age matches the verifier's default below, so a
            // minted token's TTL binds to the context's REMAINING freshness (MEDIUM-1).
            registry.register(
                HostAuthority::TokenSigner,
                Arc::new(SignerHandler::new(signer, DEFAULT_CONTEXT_MAX_AGE_SECS)),
            )?;
        }
        if registry.is_empty() {
            return Err(
                "a crown-jewel instance was designated WS-E authority-serve links but registered no \
                 handler (no secrets.sealer / token.signer held)"
                    .to_string(),
            );
        }
        let registry = Arc::new(registry);
        let verifier = ContextVerifier::new(trust_root);
        let replay = Arc::new(ReplayCache::with_defaults());
        let max_in_flight = Arc::new(tokio::sync::Semaphore::new(DEFAULT_MAX_IN_FLIGHT));
        // Phase-2 HARDENING (tasks #2/#3): the PRODUCTION limiter + durable audit sink replace the
        // Wave-1 defaults (`Unlimited` / `TracingAudit`). One shared instance per crown jewel, cloned
        // into each link thread. The append-only audit log lives in this instance's OWN data subtree;
        // the composition's sandbox profile must grant the crown jewel WRITE here and deny the relay
        // any access (the sink is write-only from the caller's view). Opening it fails the stand-up
        // closed if the path is not writable (an audit the caller could evade is not an audit).
        let audit: Arc<dyn AuthorityAudit> = {
            let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
            // The SAME subtree `build_instance_sandbox_inputs` grants this crown jewel RW (the shared
            // `authority_serve_state_dir` helper — so the grant + the runtime path cannot drift).
            let path = boatramp_server::sandbox::authority_serve_state_dir(
                &super::normalized_data_dir(config, &cwd),
            )
            .join("authority-audit.jsonl");
            Arc::new(DurableAudit::open(&path).map_err(|e| {
                format!("opening the durable authority audit sink at {path:?}: {e}")
            })?)
        };
        let limiter: Arc<dyn AuthorityRateLimiter> = Arc::new(TokenBucketLimiter::with_defaults());
        // WS-E residual #2: a shared PRE-VERIFY flood throttle keyed on the cheap link/source, checked
        // BEFORE the expensive `cose::verify` so a forged-context flood on one link cannot exhaust CPU
        // (per-source + global token buckets; cloned into each link thread, so the global cap bounds
        // total verify load across all of this crown jewel's authority-serve links).
        let pre_verify: Arc<dyn PreVerifyThrottle> =
            Arc::new(SourceBucketThrottle::with_defaults());
        // WS-E residual #3: the revocation feed. The KV-blind crown jewel reads a PROJECTION of the
        // control-plane `authz/revoked/<cti>` markers from a file in its OWN data subtree (delivered
        // out-of-band — who projects it + the cadence is the owner/ops design, FLAGGED for Security;
        // delivery MUST be atomic). Absent file ⇒ no revocations (matches absent-marker ⇒ not-revoked);
        // present-but-unreadable ⇒ the serve refuses fail-closed. A composition wanting the explicit
        // Phase-1 residual (no feed) can drop a `NoRevocation`; the default wiring is the file feed.
        let revocation: Arc<dyn RevocationCheck> = {
            let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
            let path = boatramp_server::sandbox::authority_serve_state_dir(
                &super::normalized_data_dir(config, &cwd),
            )
            .join("revoked.json");
            Arc::new(FileRevocationList::at(path))
        };
        tracing::info!(
            instance = %label,
            served = ?registry.served().iter().map(|a| a.tag()).collect::<Vec<_>>(),
            links = authority_links.len(),
            "[privsep] crown jewel: serving the WS-E authority-API grammar (context-re-validated, fail-closed)"
        );

        let mut threads = Vec::new();

        // (a) A co-resident sealer with a bootstrap-unseal allowlist also serves that (distinct links).
        if gate.may_materialize(HostAuthority::SecretsSealer) && !allowlist.is_empty() {
            let any_name = allowlist
                .by_link
                .values()
                .flat_map(|s| s.iter())
                .next()
                .cloned();
            if let Some(any_name) = any_name {
                let resolver = build_sealer_resolver(config, &any_name)?;
                for (link_name, allowed) in &allowlist.by_link {
                    if allowed.is_empty() {
                        continue;
                    }
                    let Some(link_fd) = fds.links.get(link_name).copied() else {
                        return Err(format!(
                            "the unseal allowlist names link {link_name:?}, but the root wired no \
                             such link fd to this instance"
                        ));
                    };
                    let (link_name, allowed, resolver, label) = (
                        link_name.clone(),
                        allowed.clone(),
                        resolver.clone(),
                        label.to_string(),
                    );
                    threads.push(std::thread::spawn(move || {
                        // SAFETY: `link_fd` is the fd the root dup'd into this child + named in the map.
                        let link = unsafe { LinkEndpoint::from_inherited_fd(link_fd) };
                        serve_blocking_unseal(
                            &label,
                            &link_name,
                            &link,
                            &allowed,
                            resolver.as_ref(),
                        );
                    }));
                }
            }
        }

        // (b) The WS-E grammar on each designated authority-serve link (one blocking thread per link).
        for link_name in authority_links {
            let Some(link_fd) = fds.links.get(link_name).copied() else {
                return Err(format!(
                    "the WS-E authority-serve designation names link {link_name:?}, but the root \
                     wired no such link fd to this instance"
                ));
            };
            let (link_name, label) = (link_name.clone(), label.to_string());
            let registry = registry.clone();
            let verifier = verifier.clone();
            let replay = replay.clone();
            let max_in_flight = max_in_flight.clone();
            let limiter = limiter.clone();
            let pre_verify = pre_verify.clone();
            let revocation = revocation.clone();
            let audit = audit.clone();
            threads.push(std::thread::spawn(move || {
                // SAFETY: `link_fd` is the fd the root dup'd into this child + named in the fd map.
                let link = unsafe { LinkEndpoint::from_inherited_fd(link_fd) };
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::error!(instance = %label, link = %link_name, error = %e, "[privsep] authority serve: runtime build failed");
                        return;
                    }
                };
                // Phase-2 HARDENING: the PRODUCTION token-bucket limiter + durable append-only audit
                // sink + the pre-verify flood throttle (all shared across links, cloned in above) —
                // the Wave-1 defaults are gone.
                let serve = AuthorityServe {
                    verifier: &verifier,
                    pre_verify: pre_verify.as_ref(),
                    replay: &replay,
                    revocation: revocation.as_ref(),
                    limiter: limiter.as_ref(),
                    audit: audit.as_ref(),
                    handler: registry.as_ref(),
                    max_in_flight: &max_in_flight,
                    read_deadline: DEFAULT_LINK_READ_DEADLINE,
                };
                if let Err(e) = rt.block_on(serve.serve(&link_name, &link, now_unix)) {
                    tracing::error!(instance = %label, link = %link_name, error = %e, "[privsep] authority serve ended with an error");
                }
            }));
        }

        for t in threads {
            let _ = t.join();
        }
        park()
    }

    /// Drive one bootstrap-unseal serve loop to completion on a current-thread runtime (the helper the
    /// WS-E crown-jewel serve reuses for a co-resident sealer's allowlisted links).
    fn serve_blocking_unseal(
        label: &str,
        link_name: &str,
        link: &LinkEndpoint,
        allowed: &std::collections::BTreeSet<String>,
        resolver: &dyn SealedKeyResolver,
    ) {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!(instance = %label, link = %link_name, error = %e, "[privsep] sealer: runtime build failed");
                return;
            }
        };
        tracing::info!(instance = %label, link = %link_name, "[privsep] sealer: serving bootstrap unseal (fail-closed allowlist) alongside the WS-E grammar");
        if let Err(e) = rt.block_on(boatramp_server::privsep_unseal::serve_unseal(
            link_name, link, allowed, resolver,
        )) {
            tracing::error!(instance = %label, link = %link_name, error = %e, "[privsep] sealer: unseal serve ended with an error");
        }
    }

    /// A `secrets.sealer` instance: serve unseal requests on each root-wired allowlisted link,
    /// enforcing the allowlist fail-closed (a request for a name not on a link's allowlist is refused,
    /// logged, no bytes). One blocking serve thread per allowlisted link; after they end (peers gone)
    /// the instance holds its remaining authorities inert and parks.
    fn run_sealer(
        label: &str,
        fds: &PrivsepChildFds,
        config: &ServerConfig,
        allowlist: &UnsealAllowlist,
    ) -> Result<(), String> {
        // One envelope-backed resolver, shared across the per-link serve threads. The resolver is
        // scheme-dispatched per request by `key_ref`; the allowlist has already been built from the
        // signer key ref, so build the resolver for whichever scheme those names use.
        let any_name = allowlist
            .by_link
            .values()
            .flat_map(|s| s.iter())
            .next()
            .cloned()
            .ok_or_else(|| "sealer has an empty unseal allowlist (nothing to serve)".to_string())?;
        let resolver = build_sealer_resolver(config, &any_name)?;

        let mut threads = Vec::new();
        for (link_name, allowed) in &allowlist.by_link {
            if allowed.is_empty() {
                continue;
            }
            let Some(link_fd) = fds.links.get(link_name).copied() else {
                return Err(format!(
                    "the unseal allowlist names link {link_name:?}, but the root wired no such link \
                     fd to this sealer instance"
                ));
            };
            let link_name = link_name.clone();
            let allowed = allowed.clone();
            let resolver = resolver.clone();
            let label = label.to_string();
            threads.push(std::thread::spawn(move || {
                // SAFETY: `link_fd` is the fd the root dup'd into this child + named in the fd map.
                let link = unsafe { LinkEndpoint::from_inherited_fd(link_fd) };
                let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::error!(instance = %label, link = %link_name, error = %e, "[privsep] sealer: runtime build failed");
                        return;
                    }
                };
                tracing::info!(instance = %label, link = %link_name, allowed = ?allowed, "[privsep] sealer: serving unseal requests (fail-closed allowlist)");
                if let Err(e) = rt.block_on(boatramp_server::privsep_unseal::serve_unseal(
                    &link_name, &link, &allowed, resolver.as_ref(),
                )) {
                    tracing::error!(instance = %label, link = %link_name, error = %e, "[privsep] sealer: unseal serve ended with an error");
                }
            }));
        }
        tracing::info!(instance = %label, serve_links = threads.len(), "[privsep] sealer: unseal servers up; holding its other authorities inert");
        for t in threads {
            let _ = t.join();
        }
        // The signer(s) got their key(s) and hold the link(s); the sealer parks (its other authorities
        // are inert in the Phase-1 cut).
        park()
    }

    /// A `listen.*` frontend: accept on the inherited listener fd and splice each accepted client
    /// connection fd to the backend over the local link. Phase-1 raw-splice ⇒ an EMPTY parsed head
    /// (the frontend forwards the raw accepted socket; request-head parsing + the typed grammar are
    /// WS-E). Blocking — the frontend needs no Tokio runtime (it forwards fds, never serves bytes).
    fn run_frontend(label: &str, listener_fd: i32, link_fd: i32) -> Result<(), String> {
        // SAFETY: `listener_fd`/`link_fd` are the fds the root dup'd into this child + named in the
        // fd map; this instance owns them exclusively.
        let listener = unsafe { std::net::TcpListener::from_raw_fd(listener_fd) };
        let link = unsafe { LinkEndpoint::from_inherited_fd(link_fd) };
        tracing::info!(
            instance = %label,
            "[privsep] frontend: accepting on the inherited listener fd; splicing client fds to the \
             backend over the local link (SCM_RIGHTS, unidirectional)"
        );
        loop {
            let (conn, _peer) = listener
                .accept()
                .map_err(|e| format!("accepting on the listener: {e}"))?;
            // Pass the ACCEPTED CLIENT fd to the backend — the ONLY fd that ever crosses a link
            // (never a link/listener/key fd; design F5).
            link.send_client_conn(conn.as_fd(), &[])
                .map_err(|e| format!("splicing a client connection over the link: {e}"))?;
            // Drop our copy (SCM_RIGHTS duplicated the fd) so ONLY the backend serves it.
            drop(conn);
        }
    }

    /// A backend: receive the frontend's spliced client fds over the local link and serve each with
    /// the hand-rolled HTTP stack. The received fd is treated as opaque CLIENT bytes conferring no
    /// authority (design F5). A dedicated blocking thread drains the link (the link I/O is
    /// blocking) and feeds a Tokio consumer that serves each connection.
    ///
    /// **The serve HANDLER depends on the node's serve mode (design §Phase-5):**
    /// - `guest-workloads` (the wired default) ⇒ [`MinimalHandler`], the Phase-1 byte-path stub (a
    ///   fixed 200) — every pre-Phase-5 composition is UNCHANGED, and the existing guest-workloads live
    ///   gates keep asserting the stub body;
    /// - `node-self-host` (Phase-5 **P5-2**, the read-plane increment) ⇒ the authority-scoped
    ///   [`NodeServeHandler`] running LIVE: it is built ONCE from this instance's
    ///   [`MaterializationGate`] + the reachability map derived from the live link topology + the node
    ///   read plane (the held `backend.kv` control-plane KV), then serves every received client fd. It
    ///   classifies each request into its serve surface, makes the authority-scoped [`NodeRoute`]
    ///   decision, and EXECUTES it — serving a real read for a HELD data-plane read surface, and
    ///   fail-closing every surface the P5-2 read plane does not yet serve (a write/mutation, a
    ///   crown-jewel or backend RELAY — P5-3..P5-5). Stand-up is fail-closed: if the read plane cannot
    ///   be built (e.g. the control-plane KV will not open under the instance's Landlock grant), the
    ///   instance EXITS → the root's `FailNodeClosed` tears the node down rather than serving degraded.
    fn run_backend(
        label: &str,
        fds: &PrivsepChildFds,
        gate: &MaterializationGate,
        config: &ServerConfig,
    ) -> Result<(), String> {
        let self_host = config
            .privsep
            .as_ref()
            .is_some_and(|p| p.node_serve.is_node_self_host());
        // P5-4: the OUTBOUND control-authorize relay link — the link that provably terminates at a
        // `control.admin-api` control-authorize grammar endpoint (if this self-host backend relays the
        // authorize sub-op to a SPLIT control instance). Pure, from the resolved composition.
        let control_link_name: Option<String> = if self_host {
            super::derive_node_control_authorize_endpoints(config, label)
                .remove(&HostAuthority::ControlAdminApi)
        } else {
            None
        };
        // Phase-5: the OUTBOUND data-plane-serve relay endpoint MAP — per SERVED data-plane backend
        // (`backend.sql`/`backend.blob`/`backend.messaging`) the dedicated link that provably terminates
        // at THAT backend's data-plane-serve grammar endpoint on a SPLIT holder. Pure, from the
        // composition. EVERY such link is excluded from the client-splice below and gets its OWN relay
        // client, so this relayer can relay each served authority over its OWN dedicated link.
        let backend_dataplane_links: BTreeMap<HostAuthority, String> = if self_host {
            super::derive_node_backend_dataplane_endpoints(config, label)
        } else {
            BTreeMap::new()
        };
        // P5-3-serve crown-mint-relay: the OUTBOUND crown-jewel-endpoint MAP — per crown-jewel authority
        // (`token.signer` + any future group-A signer) the link that PROVABLY terminates at THAT crown
        // jewel's WS-E `serve_authority` grammar endpoint on a SPLIT holder (the SAME
        // `derive_node_authority_serve_endpoints` the router routes `RelayCrownJewel` on, so route↔client
        // cannot diverge). EVERY such link is a DEDICATED relay link — excluded from the client-splice
        // below and given its OWN relay client — so a served control-plane MINT drives the crown jewel
        // over its OWN verified link, NEVER the client-splice. A crown-jewel authority-serve link is
        // purpose-marked `AuthorityServe` (never `BackendDataPlaneServe`/`ControlAuthorizeServe`), so it
        // is DISJOINT from the control-authorize + data-plane links above (no fd double-adopt).
        let crown_mint_links: BTreeMap<HostAuthority, String> = if self_host {
            super::derive_node_authority_serve_endpoints(config, label)
        } else {
            BTreeMap::new()
        };
        // The INBOUND client-splice link = the first root-wired link that is NEITHER the
        // control-authorize relay link NOR any data-plane-serve relay link NOR any crown-mint relay link
        // (a self-host backend RECEIVES client fds over the splice and RELAYS authorize / data-plane /
        // mint ops over the dedicated links). Deterministic (`links` is a `BTreeMap`).
        let is_dedicated_relay_link = |name: &str| -> bool {
            Some(name) == control_link_name.as_deref()
                || backend_dataplane_links.values().any(|l| l == name)
                || crown_mint_links.values().any(|l| l == name)
        };
        let (link_name, link_fd) = {
            let (name, fd) = fds
                .links
                .iter()
                .find(|(name, _)| !is_dedicated_relay_link(name))
                .ok_or_else(|| {
                    "a backend instance has no client-splice feature-link to receive client \
                     connections over (the composition must link it to a frontend)"
                        .to_string()
                })?;
            (name.clone(), *fd)
        };
        // Build the control-authorize relay CLIENT from the OUTBOUND link fd (owns that distinct fd via
        // `from_inherited_fd` — never the splice fd). Only when a grammar endpoint is designated.
        let control_relay: Option<ControlAuthorizeClient> =
            control_link_name.as_ref().and_then(|name| {
                fds.links.get(name).map(|&fd| {
                    // SAFETY: `fd` is a distinct root-dup'd link fd named in the fd map; adopted once.
                    let ep = unsafe { LinkEndpoint::from_inherited_fd(fd) };
                    ControlAuthorizeClient::new(name.clone(), ep)
                })
            });
        // Build the data-plane relay CLIENT MAP from the OUTBOUND endpoint map: ONE client per DISTINCT
        // dedicated link (a holder may serve several authorities over one link — adopt each link fd
        // EXACTLY ONCE), then map EACH served authority to the client for ITS link. This is the L4
        // forward obligation: the relayer's per-authority routing (`NodeServeRouter::route`, keyed on the
        // SAME `derive_node_backend_dataplane_endpoints`) and the per-authority client it drives are
        // built from ONE derivation, so a route can never name a link this relayer built no client for
        // (the increment-1 route↔client-derivation mismatch). An fd-map drift (a designated link with no
        // root-wired fd) is skipped → that authority gets no client → the handler refuses it fail-closed.
        let backend_relays: BTreeMap<HostAuthority, BackendDataPlaneClient> = {
            let mut by_authority: BTreeMap<HostAuthority, BackendDataPlaneClient> = BTreeMap::new();
            let mut client_by_link: BTreeMap<String, BackendDataPlaneClient> = BTreeMap::new();
            for (&authority, link_name) in &backend_dataplane_links {
                let Some(&fd) = fds.links.get(link_name) else {
                    continue;
                };
                let client = client_by_link.entry(link_name.clone()).or_insert_with(|| {
                    // SAFETY: `fd` is a distinct root-dup'd link fd named in the fd map; adopted ONCE per
                    // DISTINCT link (the entry guard dedupes, so a link shared by two authorities is not
                    // double-adopted), and never the splice / control-authorize fd.
                    let ep = unsafe { LinkEndpoint::from_inherited_fd(fd) };
                    BackendDataPlaneClient::new(link_name.clone(), ep)
                });
                by_authority.insert(authority, client.clone());
            }
            by_authority
        };
        // Build the CROWN-MINT relay CLIENT MAP from the OUTBOUND crown-jewel-endpoint map, the SAME
        // shape as `backend_relays`: ONE client per DISTINCT crown link (a crown instance may hold
        // several crown jewels reached over ONE authority-serve link — adopt each link fd EXACTLY ONCE),
        // then map EACH crown authority to the client for ITS link. L4 forward obligation: the router's
        // per-authority `RelayCrownJewel` routing and the per-authority client are built from ONE
        // derivation (`derive_node_authority_serve_endpoints`), so a route can never name a crown link
        // this relayer built no client for. An fd-map drift (a designated link with no root-wired fd) is
        // skipped → that crown authority gets no client → the handler refuses the mint fail-closed.
        let crown_mint_relays: BTreeMap<HostAuthority, CrownMintClient> = {
            let mut by_authority: BTreeMap<HostAuthority, CrownMintClient> = BTreeMap::new();
            let mut client_by_link: BTreeMap<String, CrownMintClient> = BTreeMap::new();
            for (&authority, link_name) in &crown_mint_links {
                let Some(&fd) = fds.links.get(link_name) else {
                    continue;
                };
                let client = client_by_link.entry(link_name.clone()).or_insert_with(|| {
                    // SAFETY: `fd` is a distinct root-dup'd link fd named in the fd map; adopted ONCE per
                    // DISTINCT crown link (the entry guard dedupes), and never the splice /
                    // control-authorize / data-plane fd (a crown link is `AuthorityServe`-purpose-marked,
                    // disjoint from those).
                    let ep = unsafe { LinkEndpoint::from_inherited_fd(fd) };
                    CrownMintClient::new(link_name.clone(), ep)
                });
                by_authority.insert(authority, client.clone());
            }
            by_authority
        };
        // SAFETY: `link_fd` is the fd the root dup'd into this child + named in the fd map (the splice,
        // distinct from the control-authorize / data-plane / crown-mint fds adopted above).
        let link = unsafe { LinkEndpoint::from_inherited_fd(link_fd) };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("building the Tokio runtime: {e}"))?;
        rt.block_on(async move {
            // Build the per-connection serve handler ONCE (an owned, cheaply-cloneable value — no
            // borrow escapes into a spawned task). Under node-self-host this opens the node read plane;
            // a stand-up failure returns `Err` → the instance exits → FailNodeClosed (no degraded serve).
            let handler = if self_host {
                let h = build_self_host_backend_handler(
                    label,
                    gate,
                    config,
                    control_relay,
                    backend_relays,
                    crown_mint_relays,
                )
                .await?;
                tracing::info!(
                    instance = %label,
                    link = %link_name,
                    "[privsep] backend (node-self-host, P5-2): serving the authority-scoped node app \
                     router LIVE — read surfaces served from the held data plane, all else fail-closed"
                );
                h
            } else {
                tracing::info!(
                    instance = %label,
                    link = %link_name,
                    "[privsep] backend (guest-workloads): receiving client fds over the local link; \
                     serving each with the hand-rolled HTTP stack (Phase-1 minimal handler)"
                );
                BackendHandler::Minimal
            };

            let (tx, mut rx) = tokio::sync::mpsc::channel::<OwnedFd>(64);
            // Blocking link-drain on a dedicated thread (recv is blocking); it hands each received
            // client fd to the async consumer. EOF/err ends the loop (the frontend went away).
            let drain = std::thread::spawn(move || {
                loop {
                    match link.recv_client_conn() {
                        Ok((fd, _head)) => {
                            if tx.blocking_send(fd).is_err() {
                                break; // the consumer is gone
                            }
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "[privsep] backend: link recv ended");
                            break;
                        }
                    }
                }
            });
            while let Some(fd) = rx.recv().await {
                tokio::spawn(serve_client_fd(fd, handler.clone()));
            }
            let _ = drain.join();
            Ok::<(), String>(())
        })
    }

    /// **Node-own wasm EXECUTION ENGINE boot self-validation (Phase-5 P5-4-proper).** Prove, at a
    /// node-self-host `exec.wasmtime` holder's stand-up and UNDER its installed per-capability
    /// seccomp/Landlock profile, that the node's wasm engine stands up and COMPILES a component — the
    /// cranelift codegen → executable-`mmap(PROT_EXEC)` path a read/write/stub serve never exercises —
    /// before the instance holds the engine. The engine is built with the SAME [`build_engine`]
    /// (`boatramp_handlers`) config the node's real handler engine uses, with the persisted compile
    /// cache pinned to the node data dir (best-effort — an ungranted dir degrades to no cache, never a
    /// failure; granting `<data_dir>/wasmtime-cache` RW is the flagged follow-on), so the COMPILE under
    /// the sandbox is proven regardless.
    ///
    /// Fail-closed: a compile failure (a killed syscall the JIT needs, a Landlock wall its codegen
    /// trips) returns `Err` → the caller exits the instance → the root's `FailNodeClosed` tears the node
    /// down LOUDLY at boot. The build+compile is SYNCHRONOUS + CPU-bound (a trivial compile is
    /// sub-millisecond, no retrying I/O) but is run on a dedicated thread with a fail-loud 30s bounded
    /// join — mirroring the `backend.kv` write-plane self-validation's timeout — so a sandbox that makes
    /// a syscall BLOCK (not merely EACCES-fail) surfaces fail-closed rather than spinning the instance
    /// alive-but-stuck. Authenticated by construction (a fixed in-binary component; never a client's
    /// bytes); no network, no client input.
    #[cfg(feature = "handlers")]
    fn run_node_exec_engine_self_validation(
        label: &str,
        config: &ServerConfig,
    ) -> Result<(), String> {
        use std::sync::mpsc;
        use std::time::Duration;

        let data_dir = {
            let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
            super::normalized_data_dir(config, &cwd)
        };
        tracing::info!(
            instance = %label,
            data_dir = %data_dir.display(),
            "[privsep] node-self-host exec engine (P5-4): self-validating the wasm engine stands up + \
             compiles under the exec.wasmtime Landlock/seccomp profile (fail-closed at boot on any \
             EACCES / killed syscall)"
        );

        let (tx, rx) = mpsc::channel();
        let probe_dir = data_dir.clone();
        let handle = std::thread::Builder::new()
            .name(format!("privsep-engine-selfval-{label}"))
            .spawn(move || {
                // The engine build spawns a background epoch ticker (`tokio::spawn`), so it must run
                // inside a Tokio runtime context; a dedicated current-thread runtime — dropped when
                // this thread returns — cancels that ticker (the probe engine is throwaway, built only
                // to compile the self-validation component, then discarded).
                let r = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(async {
                        boatramp_handlers::HandlerEngine::self_validate_stand_up(Some(&probe_dir))
                            .map_err(|e| e.to_string())
                    }),
                    Err(e) => Err(format!(
                        "building a runtime for the engine self-validation: {e}"
                    )),
                };
                let _ = tx.send(r);
            })
            .map_err(|e| format!("spawning the engine self-validation thread: {e}"))?;

        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(())) => {
                let _ = handle.join();
                tracing::info!(
                    instance = %label,
                    "[privsep] node-self-host exec engine (P5-4): wasm engine self-validated under the \
                     exec.wasmtime Landlock/seccomp profile (compiled a component, no fail-closed \
                     EACCES / killed syscall)"
                );
                Ok(())
            }
            Ok(Err(why)) => Err(format!(
                "node-self-host exec engine ({label}): the wasm engine failed to compile a component \
                 under the exec.wasmtime Landlock/seccomp profile ({why}). The most likely cause is a \
                 killed syscall the cranelift JIT needs, or a Landlock wall its codegen trips. Failing \
                 closed so the instance exits → FailNodeClosed fires."
            )),
            Err(_) => Err(format!(
                "node-self-host exec engine ({label}): the wasm engine self-validation did not complete \
                 within 30s under the exec.wasmtime Landlock/seccomp profile — a syscall is BLOCKING \
                 (not merely EACCES-failing). Failing closed so the instance exits → FailNodeClosed fires."
            )),
        }
    }

    /// Fail-closed stub for a build with NO wasm execution engine (the `handlers` feature off): a
    /// node-self-host composition that declares an `exec.wasmtime` holder but cannot build an engine is
    /// a misconfiguration — refuse rather than stand up a node that claims to own an engine it has no
    /// code for. (The batteries-included default + the privsep live gate both enable `handlers`.)
    #[cfg(not(feature = "handlers"))]
    fn run_node_exec_engine_self_validation(
        label: &str,
        _config: &ServerConfig,
    ) -> Result<(), String> {
        Err(format!(
            "node-self-host composition holds `exec.wasmtime` on instance {label:?}, but this build has \
             NO wasm execution engine (the `handlers` feature is off). Refusing fail-closed rather than \
             standing up a node that claims to own an engine it cannot build; rebuild with `handlers` \
             (the batteries-included default) or drop `exec.wasmtime` from the composition."
        ))
    }

    /// The probe project/site/tenant the node-self-host **`backend.sql`** boot self-validation opens its
    /// probe database under (Phase-5 `backend.sql` self-host). It is authenticated BY CONSTRUCTION — the
    /// node runs the probe at stand-up, NEVER on a client's behalf — and pinned to the `default` project,
    /// so against any NAMED-project tenant the keyspace is prefix-disjoint and cross-tenant reach is
    /// structurally impossible. This site name is a valid resource slug, so (unlike the `backend.kv`
    /// write-plane probe, whose `_`-leading key is STRUCTURALLY un-collidable) it would otherwise be
    /// creatable by a customer: in a single-tenant / `default`-project deployment a customer could create
    /// a site of this exact name and the probe would open THEIR db (benign — the probe only runs a
    /// read-only `SELECT 1` in a rolled-back txn: it reads no table, RLS filters nothing → zero rows
    /// disclosed, and it mutates nothing). The P5-6 hardening CLOSES that: the name is now RESERVED at the
    /// site-create boundary — [`SQL_SELF_HOST_PROBE_SITE`](boatramp_core::project::SQL_SELF_HOST_PROBE_SITE)
    /// is listed in `boatramp_core::project::RESERVED_INTERNAL_RESOURCE_NAMES`, so
    /// `validate_resource_name` REFUSES a customer create of this exact name, while the storage-layer slug
    /// subset still accepts it on the probe's OWN open path (so the probe is unaffected). This const
    /// references that canonical reserved name (single source of truth — the reserved name and the probe
    /// name can never drift). The tenant value is what WOULD be stamped into the RLS `app.tenant_id` GUC on
    /// a Postgres backend (see the self-validation fn's RLS note — not issued for the default libsql store;
    /// a tenant is a signed-claim data-plane value, not an operator-created resource name, so it is not
    /// reserved).
    const SQL_SELF_HOST_PROBE_SITE: &str = boatramp_core::project::SQL_SELF_HOST_PROBE_SITE;
    const SQL_SELF_HOST_PROBE_TENANT: &str = boatramp_core::project::SQL_SELF_HOST_PROBE_SITE;

    /// Node-self-host **SQL DATA PLANE** boot self-validation (Phase-5 `backend.sql` self-host — the SQL
    /// analog of the `backend.kv` boot write-plane self-validation and the `exec.wasmtime` engine
    /// self-validation). Opens the node's already-CONFIGURED SQL data plane (DSN-serve) UNDER this
    /// instance's installed per-capability seccomp/Landlock profile and self-validates it — connect + an
    /// RLS-preserving trivial query — BEFORE the instance serves a byte. Fail-closed: any failure returns
    /// `Err` → the caller exits the instance → the root's `FailNodeClosed` tears the node down LOUDLY at
    /// boot. The build+connect+query is async, so (exactly like the engine self-validation) it runs on a
    /// dedicated thread with its own throwaway current-thread runtime, bounded by a fail-loud 30s join so
    /// a sandbox that makes a syscall BLOCK (not merely EACCES-fail) surfaces fail-closed rather than
    /// hanging the instance alive-but-stuck.
    ///
    /// **DSN-serve ONLY (holds the Phase-5 line).** It serves the node's already-CONFIGURED DEFAULT SQL
    /// connection (the single-node libsql store under `<data_dir>/handlers-sql`, or a remote sqld),
    /// reusing [`boatramp_node::handlers::build_default_sql_backends`] so it opens the EXACT same
    /// `SqlBackends` the monolith serve path does (no parallel re-implementation). It does NOT provision,
    /// mint a role, or hold a superuser — the per-project managed-DB / BYO composite overlay AND the
    /// SERVED guest→backend.sql SQL relay are the surfaced remaining work (managed-DB phase 3; each needs
    /// its own owner/Security trust decision — see `DESIGN-privsep-phase5-selfhost.md` §2 and the
    /// [`ControlOp`] note).
    // TODO(managed-db-ph3): extend the self-host SQL plane to the per-project managed-DB + BYO
    // `ExternalDatabaseConfig` composite (`boatramp_node::handlers::build_sql_backends`'s
    // `CompositeSqlBackends` overlay) and the SERVED guest→backend.sql SQL relay. Both entangle a new
    // sealed credential / egress / the end-principal re-validation, so they are the owner-gated follow-on,
    // not this DSN-serve cut.
    ///
    /// **RLS / tenant-fencing PRESERVED.** The probe reaches SQL ONLY through
    /// [`SqlBackends::database`](boatramp_core::sql::SqlBackends::database) (the per-tenant+per-site
    /// isolation seam — `ProjectRef::qualified`) and [`SqlBackend::begin_with_gucs`](boatramp_core::sql::SqlBackend::begin_with_gucs).
    /// The self-host path adds NO alternate, unfenced SQL executor — it opens and validates the SAME
    /// backend the ORM/raw-SQL tenant-predicate injector (`boatramp_core::orm` / `boatramp_core::target_sql`)
    /// runs over — so a self-host serve can never bypass RLS.
    ///
    /// SCOPE of what this boot probe actually exercises (precise, so the marker isn't read as more than it
    /// is): in the shippable DEFAULT config the data plane is libsql, whose `rls_guc()` is `None` — so
    /// `begin_with_gucs` issues no `set_config` and the probe validates CONNECT + `SELECT 1` + rollback +
    /// routing-through-the-tenant-seam UNDER the sandbox, NOT `app.tenant_id` GUC injection. The Postgres
    /// `set_config` RLS path is exercised only when a Postgres backend is configured (it is not dead code,
    /// just not hit by this default-libsql boot probe).
    #[cfg(feature = "handlers")]
    fn run_node_sql_plane_self_validation(
        label: &str,
        gate: &MaterializationGate,
        config: &ServerConfig,
    ) -> Result<(), String> {
        use std::sync::mpsc;
        use std::time::Duration;

        // Defensive: the caller already gates on `may_materialize(BackendSql)`; a non-holder has no SQL
        // data plane to prove (the gate would also refuse constructing one).
        if !gate.may_materialize(HostAuthority::BackendSql) {
            return Ok(());
        }

        let data_dir = {
            let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
            super::normalized_data_dir(config, &cwd)
        };
        // The node's `[handlers.bindings.sql]` binding (cloned so nothing borrows `config` into the
        // probe thread). `None` ⇒ the libsql single-node default under `<data_dir>/handlers-sql`.
        let sql_cfg: Option<crate::config::SqlBindingConfig> = config
            .handlers
            .as_ref()
            .and_then(|h| h.bindings.sql.clone());
        tracing::info!(
            instance = %label,
            data_dir = %data_dir.display(),
            remote = sql_cfg.as_ref().and_then(|c| c.url.as_ref()).is_some(),
            "[privsep] node-self-host SQL data plane (backend.sql): self-validating the configured SQL \
             data plane stands up + answers an RLS-preserving query under the backend.sql Landlock/seccomp \
             profile (fail-closed at boot on any EACCES / killed connect / dead DSN)"
        );

        let (tx, rx) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name(format!("privsep-sql-selfval-{label}"))
            .spawn(move || {
                // A dedicated current-thread runtime, dropped when this thread returns (the probe
                // backend + its connection are throwaway — opened only to self-validate, then dropped).
                let r = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(validate_node_sql_plane(sql_cfg.as_ref(), &data_dir)),
                    Err(e) => Err(format!(
                        "building a runtime for the SQL self-validation: {e}"
                    )),
                };
                let _ = tx.send(r);
            })
            .map_err(|e| format!("spawning the SQL self-validation thread: {e}"))?;

        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(())) => {
                let _ = handle.join();
                tracing::info!(
                    instance = %label,
                    "[privsep] node-self-host SQL data plane (backend.sql): self-validated under the \
                     backend.sql Landlock/seccomp profile (connect + RLS-preserving SELECT 1 through the \
                     tenant-scoping SqlBackends, no fail-closed EACCES / killed syscall)"
                );
                Ok(())
            }
            Ok(Err(why)) => Err(format!(
                "node-self-host SQL data plane ({label}): the configured SQL data plane failed to stand \
                 up / answer a trivial query under the backend.sql Landlock/seccomp profile ({why}). The \
                 most likely cause is that the `backend.sql` rw grant does not cover the libsql store path \
                 under `<data_dir>/handlers-sql` (see `sandbox::backend_state_subdir(BackendSql)`), a \
                 killed `connect` syscall to a remote DSN, or a dead/unreachable DSN. Failing closed so \
                 the instance exits → FailNodeClosed fires."
            )),
            Err(_) => Err(format!(
                "node-self-host SQL data plane ({label}): the SQL self-validation did not complete within \
                 30s under the backend.sql Landlock/seccomp profile — a syscall is BLOCKING (not merely \
                 EACCES-failing), e.g. a `backend.sql` grant/path-mismatch EACCES the retrying driver \
                 spins on, or a stalled remote DSN. Failing closed so the instance exits → FailNodeClosed \
                 fires."
            )),
        }
    }

    /// The async body of [`run_node_sql_plane_self_validation`]: open the node's configured DEFAULT SQL
    /// backends (DSN-serve), reach the RESERVED probe database through the per-tenant+per-site isolation
    /// seam, open a READ-ONLY transaction with the RLS GUCs applied (when the backend carries them), run
    /// a trivial `SELECT 1`, and roll back. Every step routes through the SAME
    /// [`boatramp_core::sql::SqlBackends`]/[`boatramp_core::sql::SqlBackend`] the monolith serves through,
    /// so RLS/tenant-fencing is preserved by construction (no alternate executor). Any error ⇒ `Err`
    /// (fail-closed).
    #[cfg(feature = "handlers")]
    pub(super) async fn validate_node_sql_plane(
        sql_cfg: Option<&crate::config::SqlBindingConfig>,
        data_dir: &Path,
    ) -> Result<(), String> {
        use boatramp_core::sql::SqlValue;

        // DSN-serve: open the node's already-CONFIGURED DEFAULT SQL backends — the EXACT `SqlBackends`
        // the monolith serve path builds (single source of truth), under the `backend.sql` Landlock grant
        // (`<data_dir>/handlers-sql`, pre-created before the ruleset install).
        let backends = boatramp_node::handlers::build_default_sql_backends(
            sql_cfg,
            data_dir,
            &boatramp_core::env::SystemEnv,
        )
        .await
        .map_err(|e| {
            format!("opening the configured SQL data plane under the backend.sql grant: {e}")
        })?;

        // RLS/TENANT-FENCING PRESERVED (1/2): reach SQL ONLY through the per-tenant+per-site isolation
        // seam `SqlBackends::database(project, site, name)` (`ProjectRef::qualified`) — the self-host path
        // never opens a database outside the tenant-scoping resolver.
        let backend = backends
            .database(ProjectRef::DEFAULT.as_str(), SQL_SELF_HOST_PROBE_SITE, "")
            .await
            .map_err(|e| {
                format!(
                    "opening the reserved probe database through the tenant-scoping resolver: {e}"
                )
            })?;

        // RLS/TENANT-FENCING PRESERVED (2/2): when the configured backend carries an operator RLS GUC
        // (Postgres), stamp the probe tenant into `app.tenant_id` via the SAME `begin_with_gucs` /
        // `render_set_local_gucs` path a served request uses — proving the RLS session-GUC injection
        // survives the sandbox. A libsql backend has no session GUC (`rls_guc() == None`) and fences by
        // the ORM/raw-SQL predicate injector instead, so the list is empty there.
        let gucs: Vec<(String, SqlValue)> = match backend.rls_guc() {
            Some(rls) => vec![(
                rls.tenant.clone(),
                SqlValue::Text(SQL_SELF_HOST_PROBE_TENANT.to_string()),
            )],
            None => Vec::new(),
        };

        // Open a READ-ONLY transaction with the RLS GUCs applied (the connect + optional `set_config`
        // round-trip under the sandbox), run a trivial query, and roll back (no residue, never a client's
        // data).
        let mut txn = backend.begin_with_gucs(true, &gucs).await.map_err(|e| {
            format!("opening a read-only SQL transaction (connect) under the sandbox: {e}")
        })?;
        txn.query("SELECT 1", &[]).await.map_err(|e| {
            format!("running the SELECT 1 self-validation query under the sandbox: {e}")
        })?;
        txn.rollback()
            .await
            .map_err(|e| format!("rolling back the SQL self-validation transaction: {e}"))?;
        Ok(())
    }

    /// Fail-closed stub for a build with NO handler SQL engine (the `handlers` feature off): a
    /// node-self-host composition that holds `backend.sql` on a build that cannot open a SQL data plane
    /// is a misconfiguration — refuse rather than stand up a node that claims to serve SQL it has no code
    /// for. (The batteries-included default + the privsep live gate both enable `handlers`.) Mirrors the
    /// `exec.wasmtime` no-engine stub.
    #[cfg(not(feature = "handlers"))]
    fn run_node_sql_plane_self_validation(
        label: &str,
        _gate: &MaterializationGate,
        _config: &ServerConfig,
    ) -> Result<(), String> {
        Err(format!(
            "node-self-host composition holds `backend.sql` on instance {label:?}, but this build has NO \
             handler SQL engine (the `handlers` feature is off). Refusing fail-closed rather than standing \
             up a node that claims to serve a SQL data plane it cannot open; rebuild with `handlers` (the \
             batteries-included default) or drop `backend.sql` from the composition."
        ))
    }

    // =====================================================================================
    // Phase-5 `backend.blob` self-host — OBJECT-STORAGE DATA PLANE boot self-validation
    // =====================================================================================

    /// The reserved probe-object key prefix the node-self-host **`backend.blob`** boot self-validation
    /// writes under (Phase-5 `backend.blob` self-host). The leading `_` makes it STRUCTURALLY disjoint
    /// from every guest/host blob key family — guest objects are `hblob/…`, deploy blobs are
    /// `{2hex}/{64hex}`, messaging payloads are `mqp/…`/`mqgp/…` — so the probe can never read or write
    /// any tenant's or the node's real objects (the `backend.kv` write-plane probe's `_privsep/…` prefix
    /// is un-collidable for the same reason). Authenticated by construction (run at stand-up, never on a
    /// client's behalf), pinned to the reserved `default` project through the per-project resolver.
    #[cfg(feature = "handlers")]
    const BLOB_SELF_HOST_PROBE_KEY_PREFIX: &str = "_privsep/selfhost/blobplane-probe";

    /// Node-self-host **OBJECT-STORAGE DATA PLANE** boot self-validation (Phase-5 `backend.blob`
    /// self-host — the object-store analog of the `backend.sql` SQL-plane self-validation). Opens the
    /// node's already-CONFIGURED object store (DSN-serve) UNDER this instance's installed per-capability
    /// seccomp/Landlock profile and self-validates it — a reserved-probe `put` + `head` + `delete`
    /// round-trip — BEFORE the instance serves a byte. Fail-closed: any failure returns `Err` → the
    /// caller exits the instance → the root's `FailNodeClosed` tears the node down LOUDLY at boot. The
    /// build+round-trip is async, so (exactly like the SQL/engine self-validations) it runs on a
    /// dedicated thread with its own throwaway current-thread runtime, bounded by a fail-loud 30s join.
    ///
    /// **DSN-serve ONLY (holds the Phase-5 line).** It opens the node's already-CONFIGURED DEFAULT object
    /// store (the single-node `fs` store under `<data_dir>/blobs`, or a cloud S3/GCS/Azure backend),
    /// reusing [`boatramp_node::blobs::blob_args_from_serve_config`] + [`boatramp_node::blobs::build_blobs`]
    /// so it opens the EXACT same store the monolith serve path does (no parallel re-implementation). It
    /// does NOT resolve a sealed base credential, a BYO/per-project backend overlay, or serve a guest
    /// relay — those entangle sealed creds / egress / end-principal re-validation and are the owner-gated
    /// authority-serve follow-on (the blob analog of `backend.sql`'s managed-DB phase 3).
    // TODO(authority-serve): extend the self-host blob plane to the sealed base S3 credential (#505),
    // the per-project `[serve.blob_backends]` composite, the read-fallback secondary, and the SERVED
    // guest→backend.blob relay. Each needs its own owner/Security trust decision — not this DSN-serve cut.
    ///
    /// **Tenant-fencing PRESERVED.** The probe reaches the store ONLY through the per-project resolver
    /// [`BlobBackends::backend`](boatramp_core::blob_backends::BlobBackends::backend) (the SAME seam the
    /// serve path resolves a project's bucket through), pinned to the reserved `default` project, on a
    /// reserved key STRUCTURALLY disjoint from every `hblob/{scope}/…` guest namespace — the self-host
    /// path adds NO alternate, unconfined object executor (key-prefix confinement + per-project
    /// resolution are the blob isolation primitives; this validates the SAME ones).
    #[cfg(feature = "handlers")]
    fn run_node_blob_plane_self_validation(
        label: &str,
        gate: &MaterializationGate,
        config: &ServerConfig,
    ) -> Result<(), String> {
        use std::sync::mpsc;
        use std::time::Duration;

        // Defensive: the caller already gates on `may_materialize(BackendBlob)`.
        if !gate.may_materialize(HostAuthority::BackendBlob) {
            return Ok(());
        }

        let data_dir = {
            let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
            super::normalized_data_dir(config, &cwd)
        };
        // Build the DEFAULT `BlobArgs` the SAME way the monolith serve path does (single source of truth;
        // cloned so nothing borrows `config` into the probe thread). `s3_credential: None` — the DSN-serve
        // probe uses the configured default backend without the sealed-cred overlay (the follow-on).
        let serve_cfg = config.serve.clone().unwrap_or_default();
        let blob_args = boatramp_node::blobs::blob_args_from_serve_config(&serve_cfg);
        tracing::info!(
            instance = %label,
            data_dir = %data_dir.display(),
            backend = ?blob_args.blobs,
            "[privsep] node-self-host object-storage data plane (backend.blob): self-validating the \
             configured object store stands up + answers a put/head/delete round-trip under the \
             backend.blob Landlock/seccomp profile (fail-closed at boot on any EACCES / killed syscall / \
             unreachable endpoint)"
        );

        let (tx, rx) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name(format!("privsep-blob-selfval-{label}"))
            .spawn(move || {
                let r = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(validate_node_blob_plane(&blob_args, &data_dir)),
                    Err(e) => Err(format!(
                        "building a runtime for the blob self-validation: {e}"
                    )),
                };
                let _ = tx.send(r);
            })
            .map_err(|e| format!("spawning the blob self-validation thread: {e}"))?;

        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(())) => {
                let _ = handle.join();
                tracing::info!(
                    instance = %label,
                    "[privsep] node-self-host object-storage data plane (backend.blob): self-validated \
                     under the backend.blob Landlock/seccomp profile (put + head + delete through the \
                     per-project BlobBackends resolver, no fail-closed EACCES / killed syscall)"
                );
                Ok(())
            }
            Ok(Err(why)) => Err(format!(
                "node-self-host object-storage data plane ({label}): the configured object store failed \
                 to stand up / answer a put+head+delete round-trip under the backend.blob Landlock/seccomp \
                 profile ({why}). The most likely cause is that the `backend.blob` rw grant does not cover \
                 the fs store path under `<data_dir>/blobs` (see `sandbox::backend_state_subdir(BackendBlob)` \
                 — the leaf MUST be `blobs`), a killed object-store syscall, or an unreachable cloud \
                 endpoint. Failing closed so the instance exits → FailNodeClosed fires."
            )),
            Err(_) => Err(format!(
                "node-self-host object-storage data plane ({label}): the blob self-validation did not \
                 complete within 30s under the backend.blob Landlock/seccomp profile — a syscall is \
                 BLOCKING (not merely EACCES-failing), e.g. a grant/path-mismatch EACCES a retrying \
                 object store spins on, or a stalled cloud endpoint. Failing closed so the instance \
                 exits → FailNodeClosed fires."
            )),
        }
    }

    /// The async body of [`run_node_blob_plane_self_validation`]: open the node's configured DEFAULT
    /// object store (DSN-serve), reach it through the per-project [`BlobBackends`] resolver pinned to the
    /// reserved `default` project, and run a reserved-probe `put` + `head` (read-back) + `delete`. Every
    /// step routes through the SAME [`boatramp_node::blobs::build_blobs`] + per-project resolver the
    /// monolith serves through, so tenant-fencing is preserved by construction (no alternate executor).
    #[cfg(feature = "handlers")]
    pub(super) async fn validate_node_blob_plane(
        blob_args: &boatramp_node::blobs::BlobArgs,
        data_dir: &Path,
    ) -> Result<(), String> {
        use boatramp_core::PutMeta;
        use boatramp_core::blob_backends::{BlobBackends, GlobalBlobBackend};
        use boatramp_core::project::ProjectRef;
        use futures::StreamExt;

        // DSN-serve: open the node's already-CONFIGURED DEFAULT object store — the EXACT store the
        // monolith serve path builds (single source of truth), under the `backend.blob` Landlock grant
        // (`<data_dir>/blobs` for the fs default, pre-created before the ruleset install). No notify
        // provisioning (`None, None`) — a boot probe never establishes the serving watcher.
        let built = boatramp_node::blobs::build_blobs(blob_args, data_dir, None, None)
            .await
            .map_err(|e| {
                format!("opening the configured object store under the backend.blob grant: {e}")
            })?;

        // TENANT-FENCING PRESERVED: reach the store ONLY through the per-project resolver
        // `BlobBackends::backend(project)` (the SAME per-project seam the serve path resolves through),
        // pinned to the reserved `default` project — the self-host path never opens a backend outside
        // the per-project resolver.
        let backends = GlobalBlobBackend::new(built.storage);
        let store = backends.backend(ProjectRef::DEFAULT);

        // Reserved-probe round-trip (structurally disjoint from every guest/host key family): write a
        // tiny object, head it back (read-back round-trip, not a blind put), and delete it (no residue,
        // never a client's data).
        let key = format!("{BLOB_SELF_HOST_PROBE_KEY_PREFIX}/{}", std::process::id());
        let body: boatramp_core::ByteStream = futures::stream::once(async {
            Ok(bytes::Bytes::from_static(
                b"privsep backend.blob self-validation probe",
            ))
        })
        .boxed();
        store
            .put(&key, body, PutMeta::default())
            .await
            .map_err(|e| format!("putting the reserved probe object under the sandbox: {e}"))?;
        store.head(&key).await.map_err(|e| {
            format!("heading the reserved probe object (read-back) under the sandbox: {e}")
        })?;
        store
            .delete(&key)
            .await
            .map_err(|e| format!("deleting the reserved probe object under the sandbox: {e}"))?;
        Ok(())
    }

    // =====================================================================================
    // Phase-5 `backend.messaging` self-host — MESSAGING DATA PLANE boot self-validation
    // =====================================================================================

    /// The reserved probe-topic prefix the node-self-host **`backend.messaging`** boot self-validation
    /// publishes under (Phase-5 `backend.messaging` self-host). The leading `_` makes it STRUCTURALLY
    /// disjoint from every `{project}/bus/…` tenant/project bus namespace the messaging shim scopes
    /// client topics under (`messaging_shim`), so the probe can never read, write, or purge any tenant's
    /// or project's real messages. Authenticated by construction (run at stand-up, never on a client's
    /// behalf; no guest-named topic, no client `signed_context`).
    #[cfg(feature = "handlers")]
    const MESSAGING_SELF_HOST_PROBE_TOPIC_PREFIX: &str = "_privsep/selfhost/msgplane-probe";

    /// Node-self-host **MESSAGING DATA PLANE** boot self-validation (Phase-5 `backend.messaging`
    /// self-host). Constructs the node's already-CONFIGURED message bus UNDER this instance's installed
    /// per-capability seccomp/Landlock profile and self-validates it — a reserved-topic `publish` +
    /// `backlog` (read-back) + `purge` liveness round-trip — BEFORE the instance serves a byte.
    /// Fail-closed: any failure returns `Err` → the instance exits → `FailNodeClosed`. The build+round-trip
    /// is async, bounded by a fail-loud 30s join on a dedicated thread + throwaway current-thread runtime.
    ///
    /// **The default `LogMessaging` has NO own store** — it is layered on the node's KV
    /// (`<data_dir>/kv-slate`, index keys `mq*/…`) + blob (`<data_dir>/blobs`, payload keys
    /// `mqp/…`/`mqgp/…`) stores. So this probe builds BOTH the SAME way the monolith serve path does
    /// (`build_kv` + `build_blobs` — single source of truth) and constructs
    /// [`LogMessaging`](boatramp_core::messaging::LogMessaging) over them, reaching those subtrees ONLY via
    /// the `kv-slate` + `blobs` grants this instance holds by CO-RESIDENCY with `backend.kv` +
    /// `backend.blob` (the live-gate composition's shape). A `backend.messaging` holder MIS-SPLIT off that
    /// co-residency fails closed HERE (an EACCES opening kv-slate/blobs it was not granted) — a loud boot
    /// `FailNodeClosed`, not a silent degrade. **DSN-serve ONLY:** no served guest→backend.messaging relay,
    /// and no per-message `signed_context` tenant propagation on a SERVED path (that is the owner-gated
    /// follow-on); this probe pins a reserved, tenant-disjoint topic.
    // TODO(authority-serve): extend the self-host messaging plane to the SERVED guest→backend.messaging
    // relay (which carries the host-stamped per-producer `signed_context` tenant envelope + the
    // `{tenant}`-template drain verification) and any remote-broker binding. Owner-gated, not this cut.
    ///
    /// **Tenant-fencing PRESERVED.** The probe routes through the SAME `LogMessaging` the monolith serves
    /// through (no alternate executor), on a reserved topic STRUCTURALLY disjoint from every
    /// `{project}/bus/…` namespace — so it cannot reach any tenant/project bus. Per-message tenant
    /// propagation (`signed_context`/`{tenant}`-template) is a SERVED-path/consumer concern not exercised
    /// by this boot publish/purge of a reserved topic (there is no client principal at boot).
    #[cfg(feature = "handlers")]
    fn run_node_messaging_plane_self_validation(
        label: &str,
        gate: &MaterializationGate,
        config: &ServerConfig,
    ) -> Result<(), String> {
        use std::sync::mpsc;
        use std::time::Duration;

        // Defensive: the caller already gates on `may_materialize(BackendMessaging)`.
        if !gate.may_materialize(HostAuthority::BackendMessaging) {
            return Ok(());
        }

        let data_dir = {
            let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
            super::normalized_data_dir(config, &cwd)
        };
        // The default message bus is layered on the SAME default blob + KV stores the monolith builds
        // (cloned so nothing borrows `config` into the probe thread). The KV backend is derived from
        // `[serve.kv]` exactly as `build_routing_deploy_store` does (sql ⇒ Sql, else the Slatedb default).
        let serve_cfg = config.serve.clone().unwrap_or_default();
        let blob_args = boatramp_node::blobs::blob_args_from_serve_config(&serve_cfg);
        let sql_kv: Option<crate::config::SqlKvConfig> = config
            .serve
            .as_ref()
            .and_then(|s| s.kv.as_ref())
            .and_then(|k| k.sql.clone());
        tracing::info!(
            instance = %label,
            data_dir = %data_dir.display(),
            "[privsep] node-self-host messaging data plane (backend.messaging): self-validating the \
             configured message bus (LogMessaging over kv-slate + blobs) stands up + answers a \
             publish/backlog/purge round-trip under the backend.messaging Landlock/seccomp profile \
             (fail-closed at boot on any EACCES / killed syscall / unreachable broker)"
        );

        let (tx, rx) = mpsc::channel();
        // Detached on purpose (see the success arm below): bind to `_handle` so dropping it at scope end
        // detaches the worker rather than blocking — the result arrives over the bounded `recv_timeout`.
        let _handle = std::thread::Builder::new()
            .name(format!("privsep-msg-selfval-{label}"))
            .spawn(move || {
                let r = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(validate_node_messaging_plane(
                        &blob_args,
                        sql_kv.as_ref(),
                        &data_dir,
                    )),
                    Err(e) => Err(format!(
                        "building a runtime for the messaging self-validation: {e}"
                    )),
                };
                let _ = tx.send(r);
            })
            .map_err(|e| format!("spawning the messaging self-validation thread: {e}"))?;

        match rx.recv_timeout(Duration::from_secs(30)) {
            // NB: unlike the SQL/blob probes, the messaging probe does NOT block-`join` its worker on
            // success — the configured KV may be a single-writer SlateDB whose `Db` drop can drain
            // compactor/GC in the background (memory `slatedb-test-flake-rootcause`). The result already
            // arrived over the bounded `recv_timeout`, so the handle is detached; the node's OWN data
            // plane then re-opens the KV with `KvOpenPolicy::SelfHeal` + SlateDB writer-epoch fencing,
            // exactly as a node restart re-opens a store the previous process did not cleanly close.
            Ok(Ok(())) => {
                tracing::info!(
                    instance = %label,
                    "[privsep] node-self-host messaging data plane (backend.messaging): self-validated \
                     under the backend.messaging Landlock/seccomp profile (publish + backlog + purge \
                     through LogMessaging over the co-resident kv-slate + blobs grants, no fail-closed \
                     EACCES / killed syscall)"
                );
                Ok(())
            }
            Ok(Err(why)) => Err(format!(
                "node-self-host messaging data plane ({label}): the configured message bus failed to \
                 stand up / answer a publish+backlog+purge round-trip under the backend.messaging \
                 Landlock/seccomp profile ({why}). The default LogMessaging is layered on the node's KV \
                 (`<data_dir>/kv-slate`) + blob (`<data_dir>/blobs`) stores, so the most likely cause is \
                 that this instance was mis-split OFF its `backend.kv`+`backend.blob` co-residency and \
                 EACCES-opened a store subtree it was not granted, a killed SQLite/object-store syscall, \
                 or an unreachable broker. Failing closed so the instance exits → FailNodeClosed fires."
            )),
            Err(_) => Err(format!(
                "node-self-host messaging data plane ({label}): the messaging self-validation did not \
                 complete within 30s under the backend.messaging Landlock/seccomp profile — a syscall is \
                 BLOCKING (not merely EACCES-failing), e.g. a grant/path-mismatch EACCES a retrying store \
                 spins on, or a stalled broker. Failing closed so the instance exits → FailNodeClosed fires."
            )),
        }
    }

    /// The async body of [`run_node_messaging_plane_self_validation`]: build the node's configured
    /// DEFAULT blob + KV stores (DSN-serve — the SAME `build_blobs` + `build_kv` the monolith serves
    /// through), construct [`LogMessaging`](boatramp_core::messaging::LogMessaging) over them EXACTLY as
    /// `build_handler_runtime` does, and run a reserved-topic `publish` + `backlog` (read-back) +
    /// `purge` round-trip. No alternate executor; tenant-fencing preserved by the reserved,
    /// prefix-disjoint topic + the same construction.
    #[cfg(feature = "handlers")]
    pub(super) async fn validate_node_messaging_plane(
        blob_args: &boatramp_node::blobs::BlobArgs,
        sql_kv: Option<&crate::config::SqlKvConfig>,
        data_dir: &Path,
    ) -> Result<(), String> {
        use boatramp_core::kv::KvOpenPolicy;
        use boatramp_core::messaging::{LogMessaging, Messaging};
        use boatramp_node::backends::{KvBackend, build_kv};

        // The messaging payload store: the node's configured DEFAULT object store (payloads under
        // `<data_dir>/blobs`, keys `mqp/…`/`mqgp/…`), via the SAME `build_blobs` the monolith uses.
        let built = boatramp_node::blobs::build_blobs(blob_args, data_dir, None, None)
            .await
            .map_err(|e| {
                format!("opening the object store (messaging payloads) under the backend.blob grant: {e}")
            })?;

        // The messaging index store: the node's configured DEFAULT control-plane KV (indices under
        // `<data_dir>/kv-slate`, keys `mq*/…`), via the SAME `build_kv` the monolith/`build_routing_deploy_store`
        // uses, with `KvOpenPolicy::SelfHeal` (the serve-path default). A throwaway handle: dropped when
        // the probe runtime returns; the node's own data plane re-opens it (SlateDB writer-epoch fencing).
        let backend = if sql_kv.is_some() {
            KvBackend::Sql
        } else {
            KvBackend::Slatedb
        };
        let kv = build_kv(backend, data_dir, None, KvOpenPolicy::SelfHeal, sql_kv)
            .await
            .map_err(|e| {
                format!("opening the control-plane KV (messaging indices) under the backend.kv grant: {e}")
            })?;

        // Construct the message bus EXACTLY as `boatramp_node::handlers::build_handler_runtime` does
        // (LogMessaging over blob + KV; `new` defaults to strong flush-per-publish durability). No
        // alternate, unscoped messaging executor — the SAME bus the monolith serves through.
        let bus = LogMessaging::new(built.storage, kv);

        // Reserved-topic liveness round-trip (prefix-disjoint from every `{project}/bus/…` namespace):
        // publish (payload→blob, index→kv, flushed), read the backlog (index read-back), then purge
        // (payload+index delete) — never a client's bus, no residue.
        let topic = format!(
            "{MESSAGING_SELF_HOST_PROBE_TOPIC_PREFIX}/{}",
            std::process::id()
        );
        // A payload LARGER than `INLINE_MAX` (4096) so LogMessaging SPILLS it to the blob store
        // (`mqp/{topic}/{id}` under `<data_dir>/blobs`) instead of inlining it in the kv index —
        // exercising BOTH the blobs payload-write path AND the kv-slate index-write path under the
        // sandbox (the two co-resident subtrees messaging reuses, each its own authority's grant).
        let payload = vec![0xA5u8; boatramp_core::messaging::INLINE_MAX + 1024];
        bus.publish(&topic, &payload)
            .await
            .map_err(|e| {
                format!("publishing the reserved probe message (payload→blob, index→kv) under the sandbox: {e}")
            })?;
        bus.backlog(&topic).await.map_err(|e| {
            format!("reading the reserved probe backlog (index read-back) under the sandbox: {e}")
        })?;
        bus.purge_topic(&topic)
            .await
            .map_err(|e| format!("purging the reserved probe topic under the sandbox: {e}"))?;
        Ok(())
    }

    /// Fail-closed stub for a build with NO handler data plane (the `handlers` feature off, which also
    /// drops the `bytes`/`http` serve deps the probe's object `put` needs): a node-self-host composition
    /// that holds `backend.blob` on a build that cannot serve a handler data plane is a misconfiguration —
    /// refuse rather than stand up a node that claims to self-host an object-storage data plane it has no
    /// serve code for. Mirrors the `backend.sql` no-handlers stub. (The batteries-included default + the
    /// privsep live gate both enable `handlers`.)
    #[cfg(not(feature = "handlers"))]
    fn run_node_blob_plane_self_validation(
        label: &str,
        _gate: &MaterializationGate,
        _config: &ServerConfig,
    ) -> Result<(), String> {
        Err(format!(
            "node-self-host composition holds `backend.blob` on instance {label:?}, but this build has \
             NO handler data plane (the `handlers` feature is off). Refusing fail-closed rather than \
             standing up a node that claims to self-host an object-storage data plane it cannot serve; \
             rebuild with `handlers` (the batteries-included default) or drop `backend.blob` from the \
             composition."
        ))
    }

    /// Fail-closed stub for a build with NO handler data plane (the `handlers` feature off): mirrors the
    /// `backend.blob`/`backend.sql` no-handlers stubs — refuse a `backend.messaging` holder rather than
    /// stand up a node that claims to self-host a messaging data plane it has no serve code for.
    #[cfg(not(feature = "handlers"))]
    fn run_node_messaging_plane_self_validation(
        label: &str,
        _gate: &MaterializationGate,
        _config: &ServerConfig,
    ) -> Result<(), String> {
        Err(format!(
            "node-self-host composition holds `backend.messaging` on instance {label:?}, but this build \
             has NO handler data plane (the `handlers` feature is off). Refusing fail-closed rather than \
             standing up a node that claims to self-host a messaging data plane it cannot serve; rebuild \
             with `handlers` (the batteries-included default) or drop `backend.messaging` from the \
             composition."
        ))
    }

    // =====================================================================================
    // Phase-5 `listen.gateway` self-host — GATEWAY DIAL-PATH boot self-validation (OWNER DECISION D3)
    // =====================================================================================

    /// **Node-own GATEWAY dial-path boot self-validation (Phase-5 `listen.gateway` self-host; OWNER
    /// DECISION D3 "control-plane routes only").** Prove, at a node-self-host `listen.gateway` holder's
    /// stand-up and UNDER its installed per-capability seccomp/Landlock profile, that the node-own
    /// reverse-proxy gateway binds its listener and that its DIAL PATH enforces the hard trust rule in
    /// BOTH directions — a dial to a CONTROL-PLANE-RESOLVED route is ALLOWED, a dial to a
    /// NON-resolved / non-allowed host is REFUSED — BEFORE the instance holds the gateway. The dial trust
    /// reuses the EXISTING pinned anti-SSRF/anti-rebind gate
    /// ([`boatramp_server::privsep_gateway::validate_node_gateway_plane`] →
    /// `proxy::resolve_target` + `proxy::gateway_addr_allowed_for`) — it is NEVER weakened. It is the
    /// public-frontend counterpart of the `backend.*` boot data-plane self-validations (which prove a
    /// store round-trip under the sandbox).
    ///
    /// Fail-closed: a profile that kills the `bind`/`listen`/`connect` the gateway needs (or a dial trust
    /// rule with no teeth) returns `Err` → the caller exits the instance → the root's `FailNodeClosed`
    /// tears the node down LOUDLY at boot. Authenticated by construction (a fixed in-process RESERVED
    /// route set pinned to a loopback probe target; never a client's config, never an attacker host). The
    /// async body (bind + dial over loopback) runs on a dedicated thread with its own throwaway
    /// current-thread runtime, bounded by a fail-loud 30s join — mirroring the SQL/blob/engine probes so
    /// a sandbox that makes a syscall BLOCK (not merely EPERM-fail) surfaces fail-closed rather than
    /// spinning the instance alive-but-stuck.
    fn run_node_gateway_self_validation(label: &str) -> Result<(), String> {
        use std::sync::mpsc;
        use std::time::Duration;

        tracing::info!(
            instance = %label,
            "[privsep] node-self-host gateway (listen.gateway): self-validating the reverse-proxy dial \
             path under the listen.gateway Landlock/seccomp profile — binds its listener + proves a \
             control-plane-RESOLVED route dials ALLOWED and a non-resolved/non-allowed host is REFUSED \
             (control-plane-routes-only; fail-closed at boot on any EPERM / killed bind-connect / \
             toothless SSRF gate)"
        );

        let (tx, rx) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name(format!("privsep-gateway-selfval-{label}"))
            .spawn(move || {
                // A dedicated current-thread runtime, dropped when this thread returns (the probe
                // listener + dial are throwaway — stood up only to self-validate, then dropped).
                let r = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => {
                        rt.block_on(boatramp_server::privsep_gateway::validate_node_gateway_plane())
                    }
                    Err(e) => Err(format!(
                        "building a runtime for the gateway dial-path self-validation: {e}"
                    )),
                };
                let _ = tx.send(r);
            })
            .map_err(|e| format!("spawning the gateway self-validation thread: {e}"))?;

        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(())) => {
                let _ = handle.join();
                tracing::info!(
                    instance = %label,
                    "[privsep] node-self-host gateway (listen.gateway): dial path self-validated under \
                     the listen.gateway Landlock/seccomp profile (bind + a control-plane-resolved route \
                     dialed ALLOWED through the pinned anti-SSRF gate + outbound connect; an unrouted \
                     path + the cloud-metadata/project-RAW-private hosts REFUSED — control-plane-routes-\
                     only has teeth, no fail-closed EPERM / killed syscall)"
                );
                Ok(())
            }
            Ok(Err(why)) => Err(format!(
                "node-self-host gateway dial path ({label}): the reverse-proxy dial-path \
                 self-validation failed under the listen.gateway Landlock/seccomp profile ({why}). The \
                 most likely cause is a seccomp profile that killed the `bind`/`listen`/`connect` the \
                 gateway needs (see `sandbox::needs_inbound`/`needs_outbound`, which must grant them to \
                 `HostAuthority::ListenGateway`), or a dial trust rule with no teeth. Failing closed so \
                 the instance exits → FailNodeClosed fires."
            )),
            Err(_) => Err(format!(
                "node-self-host gateway dial path ({label}): the dial-path self-validation did not \
                 complete within 30s under the listen.gateway Landlock/seccomp profile — a syscall is \
                 BLOCKING (not merely EPERM-failing), e.g. a bind/connect the profile stalls. Failing \
                 closed so the instance exits → FailNodeClosed fires."
            )),
        }
    }

    /// Build the node-self-host serve handler (Phase-5 P5-2 read + P5-3-serve mutation): the
    /// authority-scoped [`NodeServeRouter`] (held set + the splice reachability map + the INFO-1
    /// crown-jewel-endpoint map, both derived from the live composition link topology) + the node data
    /// plane (the held `backend.kv` control-plane KV) + the optional [`SelfHostControlPlane`] authorizer.
    /// Fail-closed: a data-plane stand-up failure, or a `control.admin-api` holder with no resolvable
    /// public trust root (the compile-enforced missing-verifier refuse), returns `Err` so the caller
    /// exits the instance (FailNodeClosed) — never a data-holder that serves without a verifier.
    pub(super) async fn build_self_host_backend_handler(
        label: &str,
        gate: &MaterializationGate,
        config: &ServerConfig,
        control_relay: Option<ControlAuthorizeClient>,
        backend_relays: BTreeMap<HostAuthority, BackendDataPlaneClient>,
        crown_mint_relays: BTreeMap<HostAuthority, CrownMintClient>,
    ) -> Result<BackendHandler, String> {
        let reachable = super::derive_node_reachability(config, label);
        let authority_serve = super::derive_node_authority_serve_endpoints(config, label);
        // P5-4: the control-authorize-endpoint map — a non-held `control.admin-api` reachable over a
        // verified control-authorize grammar endpoint (never a splice). The router routes the authorize
        // sub-op to `RelayControlAuthority` over exactly this link, which `control_relay` relays over.
        let control_authorize = super::derive_node_control_authorize_endpoints(config, label);
        // Phase-5: the backend-data-plane-endpoint map — a non-held SERVED data-plane backend
        // (`backend.sql`) reachable over a verified data-plane-serve grammar endpoint (never a splice).
        // The router routes the served surface to `RelayBackend` over exactly this link, which
        // `backend_relay` relays the typed op over.
        let backend_dataplane = super::derive_node_backend_dataplane_endpoints(config, label);
        let router = NodeServeRouter::new(gate, reachable, authority_serve, control_authorize)
            .with_backend_dataplane(backend_dataplane);
        let data_plane = build_node_data_plane(label, gate, config).await?;
        // The self-host END-PRINCIPAL verifier (design §4 item 6) — the SINGLE re-validation primitive
        // for EVERY authenticated surface this node serves: `/api/*` control mutations (`control.admin-api`
        // holder), the served `/_node/*` DATA PLANE — whether RELAYED to a split holder
        // (`!backend_relays.is_empty()`) OR served LOCALLY for a HELD served backend
        // (`serves_local_data_plane` — the held → local path, the default for the co-resident
        // kv+blob+messaging trio), AND the `/_node/*` NODE-OWN FUNCTIONS (an `exec.wasmtime` holder). It
        // is built iff the instance serves ONE of those AUTHENTICATED surfaces, and ONLY if a PUBLIC trust
        // root resolves (compile-enforced missing-verifier refuse: `SelfHostControlPlane` cannot exist
        // without a `ContextVerifier`, so a serving instance that cannot build one FAILS the node CLOSED
        // here rather than serving an authenticated surface unverified). An instance that serves ONLY the
        // unauthenticated P5-2 read plane (a plain `backend.kv` read holder, no served data plane) gets
        // `None` — a safe `GET` read needs no end principal. The trust root is the PUBLIC
        // `auth_root_public_key`; `resolve_trust_root(_, None)` requires the public key. Re-validated EVERY
        // call, default-deny: an absent/invalid/expired/replayed credential refuses, so every `/_node/*`
        // surface is INTERNAL-ONLY (only a holder of a valid end-principal credential reaches it).
        let serves_node_own_functions =
            cfg!(feature = "handlers") && gate.may_materialize(HostAuthority::ExecWasmtime);
        // The MANDATORY authenticated surfaces — a holder of ONE of these MUST have a verifier, so a
        // missing trust root FAILS THE NODE CLOSED: `control.admin-api` mutations, a SPLIT-backend
        // data-plane RELAYER (`backend_relays`), and `exec.wasmtime` node-own functions.
        let mandatory_auth = gate.may_materialize(HostAuthority::ControlAdminApi)
            || !backend_relays.is_empty()
            || serves_node_own_functions;
        // A data-holder that HOLDS a served data-plane backend CAN local-serve `/_node/{sql,blob,messaging}/*`
        // in-process (held → local), an authenticated surface — but the verifier is WANTED, not MANDATORY:
        // it is built ONLY if a public trust root is configured. If none is (e.g. a read/write/stand-up
        // composition that holds the backends but never exercises the data plane, like the self-validation
        // gates), the node does NOT fail closed — it simply does NOT build the LOCAL data plane
        // (`control == None` ⇒ `local_data_plane == None` below ⇒ a `/_node/*` data-plane request
        // fail-closes 503 for lack of a verifier). So merely HOLDING a backend never REQUIRES auth config.
        // The no-unverified-serve discipline is upheld: the local data plane is built ONLY when the
        // verifier exists (see the `control.is_some()` guard on `build_local_served_backends`).
        let serves_local_data_plane = HostAuthority::ALL
            .iter()
            .copied()
            .any(|a| super::is_served_data_plane_backend(a) && gate.may_materialize(a));
        let control = if mandatory_auth {
            // MUST have a verifier — a missing trust root fails the node closed (unchanged discipline).
            let trust_root = resolve_trust_root(config, None).map_err(|e| {
                format!(
                    "node-self-host authenticated surface ({label}): no public trust root to \
                     re-validate end-principal credentials — set serve.auth_root_public_key \
                     (fail-closed: a `control.admin-api` holder, a `/_node/*` data-plane relayer, or an \
                     `exec.wasmtime` node-own-function holder MUST have a verifier). {e}"
                )
            })?;
            tracing::info!(
                instance = %label,
                control = gate.may_materialize(HostAuthority::ControlAdminApi),
                data_plane_relay = !backend_relays.is_empty(),
                node_functions = serves_node_own_functions,
                "[privsep] node-self-host: end-principal verifier built from the public trust root — \
                 /api/* mutations AND the whole /_node/* namespace are default-deny, re-validated every \
                 call (internal-only: an unauthenticated request is refused)"
            );
            Some(SelfHostControlPlane::new(ContextVerifier::new(trust_root)))
        } else if serves_local_data_plane {
            // WANTS a verifier to local-serve the held data plane, but it is OPTIONAL: resolve it if a
            // trust root is configured, else serve the (unauthenticated) read plane only and fail-close
            // the data plane — NEVER fail the node closed just for HOLDING a backend.
            match resolve_trust_root(config, None) {
                Ok(trust_root) => {
                    tracing::info!(
                        instance = %label,
                        "[privsep] node-self-host: end-principal verifier built for the LOCAL served data \
                         plane (held → local; the /_node/* data plane is default-deny, re-validated every \
                         call)"
                    );
                    Some(SelfHostControlPlane::new(ContextVerifier::new(trust_root)))
                }
                Err(e) => {
                    tracing::info!(
                        instance = %label,
                        reason = %e,
                        "[privsep] node-self-host: a served data-plane backend is HELD but no public trust \
                         root is configured — the LOCAL /_node/* data plane will NOT be served (it \
                         fail-closes 503); the unauthenticated read plane still serves"
                    );
                    None
                }
            }
        } else {
            None
        };
        // P5-3: BEFORE serving a byte, a `backend.kv` data-holder self-validates the control-plane
        // store MUTATION path under its installed Landlock+seccomp profile (a durable put + checkpoint +
        // GC + read-back + durable delete on a reserved key). This proves the write/flush/compaction/GC
        // object-store surface a READ never touches survives the sandbox; a fail-closed EACCES here
        // EXITS the instance → the root's `FailNodeClosed` tears the node down LOUDLY at boot, rather
        // than standing up a data-holder that silently refuses every future control-plane write. A
        // non-`backend.kv` instance's data plane is `Refusing` → the probe is a no-op. Bounded by the
        // SAME fail-loud 30s timeout as the store open (a grant/path-mismatch EACCES makes the retrying
        // object store spin forever instead of returning `Err`), matching the per-tenant supervisor.
        match tokio::time::timeout(
            std::time::Duration::from_secs(30),
            data_plane.validate_write_plane(probe_gc_min_age(config)),
        )
        .await
        {
            Ok(WriteOutcome::Applied) => {
                tracing::info!(
                    instance = %label,
                    "[privsep] node-self-host backend (P5-3): control-plane write plane self-validated \
                     under the backend.kv Landlock/seccomp profile (durable put + checkpoint + GC + \
                     read-back + delete, no fail-closed EACCES)"
                );
            }
            Ok(WriteOutcome::Unavailable(why)) => {
                return Err(format!(
                    "node-self-host write plane: the control-plane store MUTATION path failed under \
                     the backend.kv Landlock/seccomp profile ({why}). The most likely cause is that \
                     the `backend.kv` rw grant does not cover a write/compaction/GC object-store path \
                     under `<data_dir>/kv-slate` (see `sandbox::backend_state_subdir(BackendKv)`), or a \
                     killed write syscall. Failing closed so the instance exits → FailNodeClosed fires."
                ));
            }
            Err(_) => {
                return Err(
                    "node-self-host write plane: the control-plane store MUTATION self-validation timed \
                     out after 30s under the backend.kv Landlock/seccomp profile — a write is stuck. \
                     The most likely cause is a `backend.kv` rw-grant/store-path mismatch EACCES that \
                     the retrying object store spins on forever. Failing closed so the instance exits → \
                     FailNodeClosed fires."
                        .to_string(),
                );
            }
        }
        // Phase-5 self-host (owner decision D4): build the NODE-SCOPED wasm engine for the node's OWN
        // functions ONCE, iff this instance HOLDS `exec.wasmtime` (the node-own engine — this is the
        // node-self-host path, NEVER a per-tenant guest template, which returns earlier via
        // `run_per_tenant_backend`). It is pinned to the node's EXCLUSIVE compile cache
        // (`<data_dir>/wasmtime-cache`, granted RW Landlock-exclusively to this instance — owner
        // decision D5), so a node-own function compile survives a restart. Fail-closed: a build failure
        // returns `Err` → the instance exits → FailNodeClosed (the engine's compile path was already
        // proven at stand-up by `run_node_exec_engine_self_validation`, so a failure here is a real
        // fault, not an expected cold case). A non-`exec.wasmtime` instance gets `None` → a node-own
        // function request fail-closes.
        #[cfg(feature = "handlers")]
        let node_fn_engine: Option<NodeOwnFnEngine> = if gate
            .may_materialize(HostAuthority::ExecWasmtime)
        {
            let data_dir = {
                let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
                super::normalized_data_dir(config, &cwd)
            };
            let engine = boatramp_handlers::HandlerEngine::new_with_cache_dir(
                    boatramp_handlers::Limits::default(),
                    1,
                    Some(&data_dir),
                )
                .map_err(|e| {
                    format!(
                        "node-self-host ({label}): building the node-scoped exec.wasmtime engine for the \
                         node's OWN functions failed ({e}). Failing closed so the instance exits → \
                         FailNodeClosed fires."
                    )
                })?;
            tracing::info!(
                instance = %label,
                "[privsep] node-self-host (P5-4 D4): node-scoped exec.wasmtime engine built for the \
                 node's OWN functions (EXCLUSIVE compile cache under <data_dir>/wasmtime-cache; \
                 distinct from per-tenant guest templates) — node-own functions serve through it"
            );
            Some(NodeOwnFnEngine {
                engine: std::sync::Arc::new(engine),
            })
        } else {
            None
        };

        // Phase-5 (fork resolved): the LOCAL served guest DATA-PLANE — serve THIS instance's HELD served
        // backends (`backend.sql`/`backend.blob`/`backend.messaging`) IN-PROCESS (held → local, the
        // data-holder serving its OWN backend, exactly like the P5-2 read plane / P5-3 mutation on the
        // `backend.kv` holder). The storage grouping forces kv+blob+messaging co-resident on the single
        // kv holder, so they are always held → always local-served; only a SPLIT `backend.sql` relays.
        // Built from `&data_plane` (whose KV the messaging bus reuses — never a 2nd kv-slate writer).
        // Built ONLY when a verifier exists (`control.is_some()`): the local data plane is an
        // AUTHENTICATED surface, so a holder with NO configured trust root serves NONE of it (a `/_node/*`
        // data-plane request then fail-closes 503 for lack of a verifier). This is what lets a trio-holder
        // with no `serve.auth_root_public_key` (a read/stand-up composition — e.g. the self-validation
        // gates) STAND UP cleanly, serving only the unauthenticated read plane, instead of either failing
        // closed for holding a backend OR standing up a persistent data plane it has no verifier for.
        #[cfg(feature = "handlers")]
        let local_data_plane = if control.is_some() {
            build_local_served_backends(label, gate, config, &data_plane).await?
        } else {
            None
        };
        #[cfg(not(feature = "handlers"))]
        let local_data_plane: Option<BackendDataPlaneServer> = None;

        let handler = NodeServeHandler::new(router, data_plane, control, control_relay)
            .with_backend_relays(backend_relays)
            .with_crown_mint_relays(crown_mint_relays)
            .with_local_data_plane(local_data_plane);
        #[cfg(feature = "handlers")]
        let handler = handler.with_node_fn_engine(node_fn_engine);
        Ok(BackendHandler::SelfHost(Box::new(handler)))
    }

    /// Build the LOCAL served guest DATA-PLANE composite server for the backends THIS node-self-host
    /// instance HOLDS (Phase-5 — held → local-serve). For each served data-plane backend the gate may
    /// materialize, open its plane through the SAME resolver the monolith + the boot self-validations use
    /// (SQL via `build_default_sql_backends`; the object store via `build_blobs`; the message bus as
    /// [`LogMessaging`](boatramp_core::messaging::LogMessaging) over that object store + the node's
    /// EXISTING control-plane KV). **Reusing the node's KV handle for the messaging index is
    /// LOAD-BEARING:** a `backend.messaging` holder co-resides `backend.kv`, whose single-writer kv-slate
    /// is ALREADY open in-process as the control plane — opening a SECOND handle would writer-epoch-fence
    /// it (the shared-kv pattern the monolith's `build_handler_runtime` uses). `None` if the instance
    /// holds no served data-plane backend (not a data-holder). Fail-closed: a store-open failure returns
    /// `Err` → the instance exits → FailNodeClosed (the boot self-validations already proved each opens,
    /// so a failure here is a real fault); bounded by the same fail-loud 30s timeout.
    #[cfg(feature = "handlers")]
    async fn build_local_served_backends(
        label: &str,
        gate: &MaterializationGate,
        config: &ServerConfig,
        data_plane: &NodeDataPlane,
    ) -> Result<Option<BackendDataPlaneServer>, String> {
        use boatramp_core::blob_backends::GlobalBlobBackend;
        use boatramp_core::messaging::LogMessaging;

        let data_dir = {
            let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
            super::normalized_data_dir(config, &cwd)
        };
        let mut server = BackendDataPlaneServer::default();

        if gate.may_materialize(HostAuthority::BackendSql) {
            let sql_cfg = config
                .handlers
                .as_ref()
                .and_then(|h| h.bindings.sql.clone());
            let backends = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                boatramp_node::handlers::build_default_sql_backends(
                    sql_cfg.as_ref(),
                    &data_dir,
                    &boatramp_core::env::SystemEnv,
                ),
            )
            .await
            .map_err(|_| {
                "node-self-host local data plane: opening the SQL backends under the backend.sql grant \
                 timed out after 30s — fail-closed"
                    .to_string()
            })?
            .map_err(|e| {
                format!("opening the SQL backends under the backend.sql grant (local serve): {e}")
            })?;
            server = server.with_sql(ServedSqlDataPlane::new(backends));
        }

        // The object store backs BOTH backend.blob (guest objects) AND backend.messaging (LogMessaging
        // payloads) — build it once if either is held, via the SAME `build_blobs` the monolith uses.
        let needs_blob_store = gate.may_materialize(HostAuthority::BackendBlob)
            || gate.may_materialize(HostAuthority::BackendMessaging);
        let storage = if needs_blob_store {
            let serve_cfg = config.serve.clone().unwrap_or_default();
            let blob_args = boatramp_node::blobs::blob_args_from_serve_config(&serve_cfg);
            let built = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                boatramp_node::blobs::build_blobs(&blob_args, &data_dir, None, None),
            )
            .await
            .map_err(|_| {
                "node-self-host local data plane: opening the object store under the backend.blob grant \
                 timed out after 30s — fail-closed"
                    .to_string()
            })?
            .map_err(|e| {
                format!("opening the object store under the backend.blob grant (local serve): {e}")
            })?;
            Some(built.storage)
        } else {
            None
        };

        if gate.may_materialize(HostAuthority::BackendBlob) {
            let storage = storage
                .clone()
                .expect("the object store is built when backend.blob is held");
            server = server.with_blob(ServedBlobDataPlane::new(Arc::new(GlobalBlobBackend::new(
                storage,
            ))));
        }

        if gate.may_materialize(HostAuthority::BackendMessaging) {
            let storage = storage
                .clone()
                .expect("the object store is built when backend.messaging is held");
            // REUSE the node's control-plane KV handle for the messaging index — NEVER a second kv-slate
            // writer in-process (the writer-epoch fence would kill one). A messaging holder co-resides
            // backend.kv (the MessagingWithoutKvBlobCoResidency lint), so the control plane IS present.
            let NodeDataPlane::Deploy(store) = data_plane else {
                return Err(format!(
                    "node-self-host local messaging serve ({label}): backend.messaging held but no \
                     backend.kv control plane to layer the message bus on (the \
                     MessagingWithoutKvBlobCoResidency lint should preclude this) — fail-closed"
                ));
            };
            let kv = store.kv().clone();
            server = server.with_messaging(ServedMessagingDataPlane::new(Arc::new(
                LogMessaging::new(storage, kv),
            )));
        }

        if server.serves_any() {
            tracing::info!(
                instance = %label,
                sql = gate.may_materialize(HostAuthority::BackendSql),
                blob = gate.may_materialize(HostAuthority::BackendBlob),
                messaging = gate.may_materialize(HostAuthority::BackendMessaging),
                "[privsep] node-self-host: LOCAL served data plane built for the held backend(s) — a \
                 /_node/* data-plane request for a held backend serves in-process under the end-principal \
                 auth gate + structural tenant confinement (held → local; split → relay)"
            );
            Ok(Some(server))
        } else {
            Ok(None)
        }
    }

    /// Serve the P5-4 CONTROL-AUTHORIZE grammar for a SPLIT `control.admin-api` instance on each
    /// root-wired control-authorize-serve link (design §Phase-5 P5-4) — the group-E analog of
    /// [`run_authority_serve`]. Builds the end-principal [`ContextVerifier`] from the PUBLIC trust root
    /// (fail-closed if absent — an authorizer with no verifier serves nothing), a node-wide anti-replay
    /// [`ReplayCache`], and the node's built-in DEFAULT RBAC policy — used ONLY when a relayed request
    /// conveys [`RelayedPolicy::Default`]; a stored CUSTOM operator doc arrives per-call from the
    /// backend.kv store authority and is evaluated instead (INFO-B — see [`ControlAuthorizer`]'s
    /// policy-source note). Serves [`ControlAuthorizer::authorize`] on one blocking thread per link.
    /// Each call is re-validated AT THE DESTINATION (context + per-call PoP) and answered with a
    /// DECISION — NEVER key material. Fail-closed: a missing trust root / a designated link with no
    /// root-wired fd returns `Err` → the instance exits → FailNodeClosed.
    fn run_control_authority_serve(
        label: &str,
        fds: &PrivsepChildFds,
        config: &ServerConfig,
        control_links: &BTreeSet<String>,
    ) -> Result<(), String> {
        // The PUBLIC trust root (never a signer key — a split control instance holds no crown jewel;
        // `resolve_trust_root(_, None)` requires the public `serve.auth_root_public_key`). Fail-closed.
        let trust_root = resolve_trust_root(config, None).map_err(|e| {
            format!(
                "node-self-host control-authorize ({label}): no public trust root to re-validate \
                 relayed end-principal authorize calls — set serve.auth_root_public_key (fail-closed: \
                 a control.admin-api authorizer MUST have a verifier). {e}"
            )
        })?;
        let authorizer = ControlAuthorizer::new(
            ContextVerifier::new(trust_root),
            Arc::new(ReplayCache::with_defaults()),
            Arc::new(AuthzPolicy::default_policy()),
        );
        tracing::info!(
            instance = %label,
            links = control_links.len(),
            "[privsep] node-self-host control-authorize (P5-4): serving the cross-instance authorize \
             grammar (context+PoP re-validated at the destination, default-deny, no key response)"
        );
        let mut threads = Vec::new();
        for link_name in control_links {
            let Some(link_fd) = fds.links.get(link_name).copied() else {
                return Err(format!(
                    "node-self-host control-authorize ({label}): the designated control-authorize link \
                     {link_name:?} has no root-wired fd (composition/fd-map drift) — fail-closed"
                ));
            };
            // SAFETY: `link_fd` is the fd the root dup'd into this child + named in the fd map.
            let link = unsafe { LinkEndpoint::from_inherited_fd(link_fd) };
            let authorizer = authorizer.clone();
            let link_name = link_name.clone();
            let label = label.to_string();
            threads.push(std::thread::spawn(move || {
                serve_control_authorize_link(&label, &link_name, &link, &authorizer);
            }));
        }
        for t in threads {
            let _ = t.join();
        }
        // Every peer closed its link — the authorizer's grammar is done; park (authority held inert).
        park();
    }

    /// Serve the Phase-5 SERVED guest DATA-PLANE grammar for a split `backend.*` DATA-HOLDER (the
    /// group-B analog of [`run_control_authority_serve`]): a node-self-host `backend.sql` holder the
    /// composition designated a [`LinkPurpose::BackendDataPlaneServe`](boatramp_core::privsep::LinkPurpose::BackendDataPlaneServe)
    /// link serves the typed guest SQL data plane over that link — receiving a relayed
    /// [`BackendDataPlaneCall`] (the VERIFIED tenant + the op), serving it UNDER that tenant through the
    /// held, tenant-scoping [`SqlBackends`](boatramp_core::sql::SqlBackends) (structural DB resolution +
    /// RLS GUC + AST tenant-predicate injection — ZERO cross-tenant reach), and answering a bounded
    /// reply (NEVER a credential, NEVER another tenant's bytes). It opens the node's already-CONFIGURED
    /// DEFAULT SQL backends (DSN-serve — the EXACT [`SqlBackends`] the monolith + the boot
    /// [`validate_node_sql_plane`] self-validation open, single source of truth) under this instance's
    /// installed per-capability Landlock/seccomp profile. Fail-closed: a store open failure returns
    /// `Err` → the instance exits → the root's `FailNodeClosed`. Each per-link serve loop runs on its
    /// own blocking thread (the recv is blocking) and drives the async serve on the handed multi-thread
    /// runtime. `is_wired(NodeSelfHost)` stays `false` (additive admitted-mode; the P5-6 flip is separate).
    #[cfg(feature = "handlers")]
    fn run_backend_data_plane_serve(
        label: &str,
        fds: &PrivsepChildFds,
        gate: &MaterializationGate,
        config: &ServerConfig,
        links: &BTreeSet<String>,
    ) -> Result<(), String> {
        use boatramp_core::blob_backends::GlobalBlobBackend;

        // LOW-2: a SPLIT data-plane holder (this serve path) is NEVER a `backend.messaging` holder.
        // messaging has no own store — its index layers on the control-plane kv-slate and its payloads on
        // the object store — and MUST co-reside `backend.kv` (`MessagingWithoutKvBlobCoResidency`); a kv
        // holder is the RELAYER, not a designated split holder (`compute_backend_dataplane_links`'s
        // kv-XOR), and it serves messaging LOCALLY in-process (held → local), reusing the SHARED
        // control-plane kv handle — NEVER a second kv-slate writer. So a designated split holder that
        // somehow holds `backend.messaging` is a composition bug: REFUSE fail-closed here rather than
        // reach a fresh `build_kv` that would writer-epoch-fence the control plane. (`backend.sql` — no
        // kv dependency — and `backend.blob` may still legitimately split.)
        if gate.may_materialize(HostAuthority::BackendMessaging) {
            return Err(format!(
                "node-self-host backend-data-plane ({label}): a designated SPLIT data-plane holder must \
                 NOT hold `backend.messaging` — messaging co-resides `backend.kv` and is served LOCALLY \
                 on the kv holder (held → local), never split/relayed; refusing fail-closed (the \
                 MessagingWithoutKvBlobCoResidency lint + the kv-XOR holder discriminator should preclude \
                 reaching here — never a second kv-slate writer)"
            ));
        }

        let data_dir = {
            let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
            super::normalized_data_dir(config, &cwd)
        };
        let sql_cfg: Option<crate::config::SqlBindingConfig> = config
            .handlers
            .as_ref()
            .and_then(|h| h.bindings.sql.clone());
        let serve_cfg = config.serve.clone().unwrap_or_default();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("building the Tokio runtime for the data-plane serve: {e}"))?;
        // Build ONE server holding every SPLITTABLE served data-plane backend this holder HOLDS
        // (`backend.sql` and/or `backend.blob` — `backend.messaging` is refused above, never split).
        // Each store opens UNDER this instance's per-capability Landlock grant — the EXACT resolvers the
        // monolith + the boot self-validations open (SQL via `build_default_sql_backends`, the object
        // store via `build_blobs`). A store-open failure fails the node closed (the boot self-validations
        // already proved each opens, so a failure here is a real fault); bounded by a fail-loud 30s timeout.
        let server = rt.block_on(async {
            let mut server = BackendDataPlaneServer::default();

            if gate.may_materialize(HostAuthority::BackendSql) {
                let backends = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    boatramp_node::handlers::build_default_sql_backends(
                        sql_cfg.as_ref(),
                        &data_dir,
                        &boatramp_core::env::SystemEnv,
                    ),
                )
                .await
                .map_err(|_| {
                    "node-self-host data-plane serve: opening the configured SQL backends under the \
                     backend.sql Landlock grant timed out after 30s — fail-closed"
                        .to_string()
                })?
                .map_err(|e| format!("opening the SQL backends under the backend.sql grant: {e}"))?;
                server = server.with_sql(ServedSqlDataPlane::new(backends));
            }

            // The object store backs `backend.blob` (guest objects) — build it if blob is held, via the
            // SAME `build_blobs` the monolith + the boot self-validation use.
            if gate.may_materialize(HostAuthority::BackendBlob) {
                let blob_args = boatramp_node::blobs::blob_args_from_serve_config(&serve_cfg);
                let built = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    boatramp_node::blobs::build_blobs(&blob_args, &data_dir, None, None),
                )
                .await
                .map_err(|_| {
                    "node-self-host data-plane serve: opening the configured object store under the \
                     backend.blob Landlock grant timed out after 30s — fail-closed"
                        .to_string()
                })?
                .map_err(|e| format!("opening the object store under the backend.blob grant: {e}"))?;
                server = server.with_blob(ServedBlobDataPlane::new(Arc::new(GlobalBlobBackend::new(
                    built.storage,
                ))));
            }

            Ok::<_, String>(server)
        })?;

        // A designated holder that holds NO served data-plane backend is a composition bug — refuse
        // rather than spin an idle serve loop (fail-closed, loud at boot).
        if !server.serves_any() {
            return Err(format!(
                "node-self-host backend-data-plane ({label}): the instance was designated a \
                 data-plane-serve link but holds NO served data-plane backend \
                 (backend.sql/blob/messaging) — fail-closed"
            ));
        }
        tracing::info!(
            instance = %label,
            links = links.len(),
            sql = gate.may_materialize(HostAuthority::BackendSql),
            blob = gate.may_materialize(HostAuthority::BackendBlob),
            "[privsep] node-self-host backend-data-plane (SPLIT holder): serving the typed guest \
             data-plane grammar for the held split backend(s) (tenant re-validated + structurally \
             enforced at the destination — tenant-qualified DB/RLS/AST for SQL, scoped key-prefix for \
             blob; fail-closed, no cross-tenant reach; messaging is never split — it serves LOCALLY)"
        );
        let handle = rt.handle().clone();
        let mut threads = Vec::new();
        for link_name in links {
            let Some(link_fd) = fds.links.get(link_name).copied() else {
                return Err(format!(
                    "node-self-host backend-data-plane ({label}): the designated data-plane-serve link \
                     {link_name:?} has no root-wired fd (composition/fd-map drift) — fail-closed"
                ));
            };
            // SAFETY: `link_fd` is the fd the root dup'd into this child + named in the fd map.
            let link = unsafe { LinkEndpoint::from_inherited_fd(link_fd) };
            let server = server.clone();
            let link_name = link_name.clone();
            let label = label.to_string();
            let handle = handle.clone();
            threads.push(std::thread::spawn(move || {
                serve_backend_data_plane_link(&label, &link_name, &link, &server, &handle);
            }));
        }
        for t in threads {
            let _ = t.join();
        }
        // Every peer closed its link — the data-plane grammar is done; park (authority held inert).
        park();
    }

    /// Fail-closed stub for a build with NO handler SQL engine (the `handlers` feature off): a
    /// node-self-host composition that designates a `backend.sql` data-plane-serve link on a build that
    /// cannot open a SQL data plane is a misconfiguration — refuse rather than stand up a holder that
    /// claims to serve SQL it has no code for. Mirrors [`run_node_sql_plane_self_validation`]'s stub.
    #[cfg(not(feature = "handlers"))]
    fn run_backend_data_plane_serve(
        label: &str,
        _fds: &PrivsepChildFds,
        _gate: &MaterializationGate,
        _config: &ServerConfig,
        _links: &BTreeSet<String>,
    ) -> Result<(), String> {
        Err(format!(
            "node-self-host composition designates a backend.* data-plane-serve link on instance \
             {label:?}, but this build has NO handler data plane (the `handlers` feature is off). \
             Refusing fail-closed; rebuild with `handlers` (the batteries-included default) or drop the \
             data-plane-serve link."
        ))
    }

    /// The blocking receiver-side serve loop for ONE control-authorize link: receive a bounded
    /// [`ControlAuthorizeRequest`] (the verbatim-client call + the backend-sourced operator policy),
    /// decide it ([`ControlAuthorizer::authorize`] — re-validate context + PoP AT THE DESTINATION,
    /// anti-replay, `rights_for` under the operator's effective policy), and reply a bounded
    /// [`ControlAuthorizeReply`] (a DECISION, never a key). A read deadline bounds an in-progress frame
    /// (slowloris); a malformed request is a non-secret `Refused`. Loops until the peer closes (EOF) or a
    /// transport error.
    pub(super) fn serve_control_authorize_link(
        label: &str,
        link_name: &str,
        link: &LinkEndpoint,
        authorizer: &ControlAuthorizer,
    ) {
        loop {
            let frame = match link.recv_frame_within(DEFAULT_LINK_READ_DEADLINE) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    tracing::debug!(instance = %label, link = %link_name, "[privsep] control-authorize: peer closed the link (EOF)");
                    return;
                }
                Err(e) => {
                    tracing::warn!(instance = %label, link = %link_name, error = %e, "[privsep] control-authorize: link recv ended (fail-closed)");
                    return;
                }
            };
            let reply = match serde_json::from_slice::<ControlAuthorizeRequest>(&frame) {
                Ok(request) => authorizer.authorize(&request, now_unix()),
                Err(e) => {
                    tracing::warn!(instance = %label, link = %link_name, error = %e, "[privsep] control-authorize: malformed request — refusing");
                    ControlAuthorizeReply::Refused {
                        reason: "malformed control-authorize request".to_string(),
                    }
                }
            };
            let bytes = match serde_json::to_vec(&reply) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(instance = %label, link = %link_name, error = %e, "[privsep] control-authorize: encoding the reply failed — ending peer");
                    return;
                }
            };
            if let Err(e) = link.send_frame(&bytes) {
                tracing::warn!(instance = %label, link = %link_name, error = %e, "[privsep] control-authorize: sending the reply failed — ending peer");
                return;
            }
        }
    }

    /// The node-self-host CONTROL-PLANE authorizer (P5-3-serve, design §4 item 6): the fail-closed
    /// end-principal gate a `control.admin-api` holder drives every client control-plane mutation
    /// through. It holds the receiver-side [`ContextVerifier`] (the PUBLIC trust root — re-validates
    /// every relayed end principal via `cose::verify` + the tightened freshness bound + holder-binding +
    /// a per-call PoP) and the per-call anti-replay [`ReplayCache`]. Held BY VALUE (not `Option`) so it
    /// is structurally impossible to construct the authorizer without a verifier — the compile-enforced
    /// missing-verifier refuse ([`NodeServeHandler::control`] is the only `Option`, gated at stand-up).
    /// Cheaply cloneable (the verifier is `Clone`; the cache is `Arc`-shared across connection clones so
    /// the replay witnesses are one node-wide set).
    #[derive(Clone)]
    pub(super) struct SelfHostControlPlane {
        verifier: ContextVerifier,
        replay: Arc<ReplayCache>,
    }

    impl SelfHostControlPlane {
        /// Build the authorizer around the end-principal [`ContextVerifier`] (from the resolved public
        /// trust root). The anti-replay cache is sized to the verifier's freshness window ([`ReplayCache`
        /// `::with_defaults`]) — a witness lives exactly as long as a replay could re-pass the freshness
        /// bound.
        pub(super) fn new(verifier: ContextVerifier) -> Self {
            Self {
                verifier,
                replay: Arc::new(ReplayCache::with_defaults()),
            }
        }
    }

    // =====================================================================================
    // P5-4: the cross-instance CONTROL-AUTHORIZE grammar (the group-E analog of the WS-E
    // crown-jewel grammar). The `rights_for` decision P5-3-serve does LOCALLY, now answerable
    // REMOTELY by a split `control.admin-api` holder over a verified control-authorize-serve link.
    // =====================================================================================

    /// The end-principal credential + request line a serving `backend.*`/app instance FORWARDS VERBATIM
    /// to the control-plane authorizer over a control-authorize-serve link (P5-4). It carries ONLY the
    /// relayed credential the ORIGINATING client itself signed — a signed bearer CONTEXT token, a
    /// per-call NONCE, and a per-call PoP bound to THIS mutation (via [`control_mutation_pop_bytes`]) —
    /// plus the request line (`method`/`path`/`host`) the PoP binds to. There is deliberately **NO
    /// asserted-id field and NO caller-supplied `Right`**: the authorizer RE-VALIDATES the context +
    /// PoP AT THE DESTINATION and DERIVES the required `Right` from the PoP-bound `method`+`path` itself
    /// ([`classify_control_op`]), so a relaying instance can neither assert an identity nor a right it
    /// cannot prove (the PoP seals `method`/`path`/`host` — a relay cannot tamper them without breaking
    /// it). Mirrors the WS-E [`AuthorityCall`](boatramp_server::privsep_authority) discipline over the
    /// control grammar.
    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    pub(super) struct ControlAuthorizeCall {
        /// The relayed end-principal bearer CONTEXT token (base64url COSE/CWT), re-validated at the
        /// destination against the public trust root before any decision.
        pub token: String,
        /// The client's per-call anti-replay NONCE (the authorizer records `(cti, nonce)`).
        pub nonce: u128,
        /// The client's per-call PoP (base64url), re-verified at the destination against the token's
        /// own `cnf` over the SAME control-mutation binding the client signed.
        pub pop: String,
        /// The request's method — part of the PoP binding (a relay cannot alter it).
        pub method: String,
        /// The request's path — part of the PoP binding; the authorizer derives the required `Right`
        /// from it.
        pub path: String,
        /// The request's transport `Host` — part of the PoP binding.
        pub host: String,
    }

    /// How the SERVING `backend.kv` holder conveys the operator's EFFECTIVE authz policy to the SPLIT
    /// `control.admin-api` authorizer over the control-authorize-serve relay (P5-4 INFO-B — the
    /// control→backend policy-read orchestrator). It is sourced ONLY from the backend.kv holder's own
    /// control-plane store ([`NodeDataPlane::load_custom_authz_policy`] reading [`POLICY_KEY`] — the SAME
    /// key the monolith (`crate::auth`) and the LOCAL [`NodeServeHandler::authorize_local`] read), NEVER
    /// from the originating client's request (the PoP-sealed credential in [`ControlAuthorizeCall`] is the
    /// CLIENT's; the policy is the OPERATOR's, read from the store). Carried as a SEPARATE element from
    /// the verbatim-client call ([`ControlAuthorizeRequest`]) so a frontend RCE can never assert a policy
    /// — only the backend.kv store authority supplies it.
    ///
    /// `Default` ⇒ NO custom doc is stored, so the authorizer evaluates under its OWN trusted
    /// [`AuthzPolicy::default_policy`] (no policy crosses the link in the common case — byte-identical to
    /// the pre-INFO-B default-policy behavior). `Custom(policy)` ⇒ a custom operator doc IS stored, read
    /// from the store; the authorizer evaluates `rights_for` under THAT (closing the over-restriction
    /// where ANY custom doc previously 503'd the relay path). An UNREADABLE / MALFORMED store never
    /// reaches here — the backend.kv holder fails the mutation CLOSED before relaying (M1 discipline).
    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    pub(super) enum RelayedPolicy {
        /// No custom operator policy doc is stored — the authorizer uses its own built-in default.
        Default,
        /// The operator's STORED custom RBAC policy, read from [`POLICY_KEY`] by the backend.kv holder.
        Custom(AuthzPolicy),
    }

    /// The full request a serving `backend.kv` holder relays to the SPLIT `control.admin-api` authorizer
    /// over a control-authorize-serve link (P5-4): the verbatim-client [`ControlAuthorizeCall`] credential
    /// PLUS the operator's effective [`RelayedPolicy`] the backend.kv holder sourced from its OWN store.
    /// The two are architecturally DISTINCT inputs: `call` is the CLIENT's PoP-sealed credential
    /// (re-validated at the destination, never trusted as an assertion); `policy` is the OPERATOR's
    /// store-sourced RBAC the authorizer evaluates `rights_for` under — so an in-process
    /// ([`NodeServeHandler::authorize_local`]) and a relayed decision reach the SAME result for the same
    /// stored policy + the same client context.
    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    pub(super) struct ControlAuthorizeRequest {
        /// The verbatim client credential + request line (unchanged — PoP-sealed, re-validated at the
        /// destination). NEVER carries policy.
        pub call: ControlAuthorizeCall,
        /// The operator's effective policy, sourced from the backend.kv holder's control-plane store.
        pub policy: RelayedPolicy,
    }

    /// The control-plane authorizer's REPLY to a [`ControlAuthorizeCall`] (P5-4). Mirrors the WS-E
    /// [`AuthorityResponse`](boatramp_server::privsep_authority) **no-key discipline**: every variant is
    /// a bounded DECISION or a non-secret refusal — there is NO variant that can carry a key, the RBAC
    /// policy bytes, or the token. [`Allowed`](Self::Allowed) returns the verified `cti` ONLY so the
    /// relaying `backend.kv` holder (the revocation-marker authority) can check `authz/revoked/<cti>` on
    /// the SAME principal the authorizer verified — a non-secret token id (already in the audit log),
    /// never any secret.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) enum ControlAuthorizeReply {
        /// The verified principal IS authorized for the op (the `Right` the authorizer derived from the
        /// PoP-bound method+path). Carries the verified `cti` for the caller's revocation check.
        Allowed { cti: String },
        /// The verified principal is NOT authorized (default-deny) — a bounded, non-secret decision.
        Denied,
        /// A fail-closed refusal: the context/PoP did not re-validate, a replay / cache saturation, an
        /// unmapped op, or an internal error. Carries a non-secret reason only (never the token / a key).
        Refused { reason: String },
    }

    /// The node-self-host CONTROL-PLANE AUTHORIZER served over a control-authorize-serve link (P5-4):
    /// the group-E analog of the WS-E crown-jewel grammar handler. It holds the receiver-side
    /// [`ContextVerifier`] (the PUBLIC trust root — re-validates every relayed end principal via
    /// `cose::verify` + the tightened freshness bound + holder-binding + the per-call PoP), a per-call
    /// anti-replay [`ReplayCache`], and the node's effective RBAC [`AuthzPolicy`]. Its sole job is the
    /// `rights_for` DECISION on the re-validated principal; the no-key reply type forecloses returning
    /// anything else.
    ///
    /// **Policy source (INFO-B closed).** A SPLIT `control.admin-api` authorizer holds no `backend.kv`,
    /// so it cannot read the operator's policy store itself. It evaluates `rights_for` under the operator's
    /// EFFECTIVE policy as CONVEYED per-call in the [`ControlAuthorizeRequest`]'s [`RelayedPolicy`]: the
    /// serving `backend.kv` holder — the store authority — reads the operator's own doc from [`POLICY_KEY`]
    /// ([`NodeDataPlane::load_custom_authz_policy`], the SAME source the monolith + the local
    /// [`NodeServeHandler::authorize_local`] read) and sends either `Custom(doc)` or `Default`. When
    /// `Default`, the authorizer uses its OWN trusted [`AuthzPolicy::default_policy`] (`default_policy`
    /// below) — no policy crosses the link in the common case. This closes the earlier over-restriction
    /// (any custom doc used to 503 the relay path) while keeping the policy sourced ONLY from the operator
    /// store, never from the client's request. An unreadable/malformed store fail-closes at the backend.kv
    /// holder BEFORE relaying. (The Cedar policy-doc deny/allow OVERLAY is still the surfaced remaining
    /// binding for BOTH the local and the relayed path — see [`NodeDataPlane::load_authz_policy`].)
    #[derive(Clone)]
    pub(super) struct ControlAuthorizer {
        verifier: ContextVerifier,
        replay: Arc<ReplayCache>,
        /// The authorizer's OWN trusted default, used ONLY when the relayed [`RelayedPolicy`] is
        /// `Default` (no custom operator doc stored). A stored custom doc arrives per-call and is
        /// evaluated instead — never this default.
        default_policy: Arc<AuthzPolicy>,
    }

    impl ControlAuthorizer {
        pub(super) fn new(
            verifier: ContextVerifier,
            replay: Arc<ReplayCache>,
            default_policy: Arc<AuthzPolicy>,
        ) -> Self {
            Self {
                verifier,
                replay,
                default_policy,
            }
        }

        /// Decide a relayed [`ControlAuthorizeRequest`], fail-closed-by-construction. Re-validates the
        /// end-principal context + PoP AT THE DESTINATION (the SAME binding the local P5-3-serve path
        /// uses — [`control_mutation_pop_bytes`] over op+method+path+host — so no asserted id is
        /// trusted), checks anti-replay, DERIVES the required `Right` from the PoP-bound method+path via
        /// the SAME `/api/*` map ([`classify_control_op`]), and applies `rights_for` under the OPERATOR's
        /// EFFECTIVE policy — the custom doc the backend.kv holder sourced and conveyed in
        /// `request.policy` ([`RelayedPolicy::Custom`]), else the authorizer's OWN trusted default
        /// ([`RelayedPolicy::Default`]). This is the SAME `AuthzPolicy::normalize_grants` + `rights_for`
        /// evaluator the monolith and the local [`NodeServeHandler::authorize_local`] run (INFO-B parity).
        /// Any verify/PoP failure, a replay, or an unmapped op ⇒ [`ControlAuthorizeReply::Refused`];
        /// a sound-but-unauthorized principal ⇒ [`ControlAuthorizeReply::Denied`]; else
        /// [`ControlAuthorizeReply::Allowed`] with the verified `cti`. Pure w.r.t. `now` (sync — all of
        /// `verify_context_and_pop` / `rights_for` are sync).
        pub(super) fn authorize(
            &self,
            request: &ControlAuthorizeRequest,
            now: u64,
        ) -> ControlAuthorizeReply {
            let call = &request.call;
            // (1) RE-VALIDATE the end principal AT THE DESTINATION — the control-mutation binding the
            //     client itself signed (NOT a relay-forwarded assertion). `VerifiedPrincipal` is the
            //     SOLE principal path.
            let pop_req_bytes = control_mutation_pop_bytes(&call.method, &call.path, &call.host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &call.token,
                nonce: call.nonce,
                request_bytes: &pop_req_bytes,
            };
            let context = AuthorityContext::from_token(call.token.clone());
            let principal = match self
                .verifier
                .verify_context_and_pop(&context, &call.pop, now, &binding)
            {
                Ok(p) => p,
                Err(rejection) => {
                    tracing::warn!(reason = %rejection.reason(), "[privsep] control-authorize REFUSED: end-principal did not re-validate at the destination (fail-closed)");
                    return ControlAuthorizeReply::Refused {
                        reason: format!(
                            "end-principal verification failed ({})",
                            rejection.reason()
                        ),
                    };
                }
            };
            let cti = principal.token().cti.clone();

            // (2) Anti-replay: the authorizer owns the one node-wide `(cti, nonce)` cache for the
            //     authorize grammar — a verbatim replay / saturation is refused here.
            if self.replay.check_and_record(&cti, call.nonce, now) != ReplayDecision::Fresh {
                tracing::warn!(
                    "[privsep] control-authorize REFUSED: anti-replay (duplicate call or cache saturated)"
                );
                return ControlAuthorizeReply::Refused {
                    reason: "anti-replay (duplicate call or cache saturated)".to_string(),
                };
            }

            // (3) DERIVE the required `Right` from the PoP-BOUND method+path (so a relay cannot forge it)
            //     via the SAME `/api/*` map the local path uses. An unmapped op has no served right ⇒
            //     default-deny.
            let (op, _mint) = classify_control_op(&call.method, &call.path);
            let Some(required) = op.required_right() else {
                tracing::warn!(op = ?op, "[privsep] control-authorize REFUSED: unmapped/unsupported control-plane op (default-deny)");
                return ControlAuthorizeReply::Refused {
                    reason:
                        "the request path is not a recognized, served deploy/routing operation \
                             (default-deny)"
                            .to_string(),
                };
            };

            // (4) `rights_for` under the OPERATOR's EFFECTIVE policy (INFO-B): the custom doc the
            //     backend.kv store authority sourced + conveyed, else the authorizer's OWN trusted
            //     default. The SAME `AuthzPolicy::normalize_grants` + `rights_for` the monolith + the
            //     local `authorize_local` run (I1 parity — normalize grants BEFORE expanding to rights).
            let effective_policy: &AuthzPolicy = match &request.policy {
                RelayedPolicy::Default => &self.default_policy,
                RelayedPolicy::Custom(policy) => policy,
            };
            let roles = effective_policy.normalize_grants(&principal.token().roles);
            if effective_policy.rights_for(&roles).allows(&required) {
                tracing::info!(principal = %principal.principal_id(), custom_policy = matches!(request.policy, RelayedPolicy::Custom(_)), "[privsep] control-authorize ALLOWED (cross-instance rights_for decision under the operator's effective policy)");
                ControlAuthorizeReply::Allowed { cti }
            } else {
                tracing::warn!(principal = %principal.principal_id(), required = ?required, "[privsep] control-authorize DENIED: the verified principal is not authorized (default-deny)");
                ControlAuthorizeReply::Denied
            }
        }
    }

    /// The RELAY CLIENT a serving `backend.*`/app instance uses to DRIVE a cross-instance authorize over
    /// its control-authorize-serve link (P5-4). Cheaply cloneable (the link is `Arc`-shared) so it is
    /// cloned into each connection task; the `Mutex` serializes the request/response pairs over the one
    /// link so concurrent relays cannot interleave frames. The relay NEVER carries key material — it
    /// forwards the client's own signed credential and receives a bounded [`ControlAuthorizeReply`].
    #[derive(Clone)]
    pub(super) struct ControlAuthorizeClient {
        /// The name of the control-authorize-serve link this client relays over (matched against the
        /// router's [`NodeRoute::RelayControlAuthority`] link so the handler relays over the RIGHT link).
        link_name: String,
        link: Arc<std::sync::Mutex<LinkEndpoint>>,
    }

    impl ControlAuthorizeClient {
        pub(super) fn new(link_name: String, link: LinkEndpoint) -> Self {
            Self {
                link_name,
                link: Arc::new(std::sync::Mutex::new(link)),
            }
        }

        /// The link name this client relays over.
        pub(super) fn link_name(&self) -> &str {
            &self.link_name
        }

        /// Relay ONE authorize request to the control-plane authorizer and return its typed reply. The
        /// request bundles the verbatim-client credential ([`ControlAuthorizeCall`]) with the operator's
        /// effective `policy` the backend.kv store authority sourced ([`RelayedPolicy`], INFO-B) — the
        /// policy is NEVER taken from the client's request, only conveyed here from the store. The link
        /// I/O is BLOCKING (so it runs on a `spawn_blocking` thread); the bounded read deadline turns a
        /// dead/stalled authorizer into a fail-closed `Err` rather than a hang. A transport / codec
        /// failure is an `Err` (⇒ the caller fails the mutation closed).
        pub(super) async fn authorize(
            &self,
            cred: &ControlMutationCredential,
            host: &str,
            policy: RelayedPolicy,
        ) -> Result<ControlAuthorizeReply, String> {
            let request = ControlAuthorizeRequest {
                call: ControlAuthorizeCall {
                    token: cred.token.clone(),
                    nonce: cred.nonce,
                    pop: cred.pop.clone(),
                    method: cred.method.clone(),
                    path: cred.path.clone(),
                    host: host.to_string(),
                },
                policy,
            };
            let link = Arc::clone(&self.link);
            let link_name = self.link_name.clone();
            tokio::task::spawn_blocking(move || {
                let guard = link
                    .lock()
                    .map_err(|_| "control-authorize link mutex poisoned".to_string())?;
                let bytes = serde_json::to_vec(&request)
                    .map_err(|e| format!("encoding the authorize request: {e}"))?;
                guard
                    .send_frame(&bytes)
                    .map_err(|e| format!("relaying the authorize call over {link_name:?}: {e}"))?;
                let reply = guard
                    .recv_frame_within(DEFAULT_LINK_READ_DEADLINE)
                    .map_err(|e| format!("reading the authorize reply over {link_name:?}: {e}"))?;
                serde_json::from_slice::<ControlAuthorizeReply>(&reply)
                    .map_err(|e| format!("decoding the authorize reply: {e}"))
            })
            .await
            .map_err(|e| format!("control-authorize relay task join: {e}"))?
        }
    }

    // =====================================================================================
    // P5-3-serve crown-mint-relay: the CROWN-JEWEL mint/sign relay CLIENT (group A). The
    // control-plane MINT/SIGN sub-op a served `/api/*` mutation drives (e.g. `POST /api/tokens`),
    // relayed over the INFO-1-verified `RelayCrownJewel` grammar endpoint to the `token.signer`.
    // =====================================================================================

    /// The RELAY CLIENT a serving control-plane instance uses to DRIVE a crown-jewel MINT/SIGN over its
    /// INFO-1-verified `RelayCrownJewel` grammar endpoint (P5-3-serve — the group-A analog of
    /// [`ControlAuthorizeClient`]; it mints a control-plane token/signature the way the authorize client
    /// relays a `rights_for` decision). It forwards the ORIGINATING end principal's OWN signed WS-E
    /// [`AuthorityCall`] VERBATIM (the frontend/relayer holds neither the issuer key nor the holder key,
    /// so it can neither mint the context nor sign the per-call PoP — exactly the [`AuthorityLink`]
    /// relay discipline) and receives a bounded [`AuthorityResponse`]. **No key material ever crosses
    /// the link: the [`AuthorityResponse`] type admits NO key-bearing variant (the compile tripwire);
    /// the reply is a minted token / a refusal, never the signing key.** Cheaply cloneable (the link is
    /// `Arc`-shared) so it is cloned into each connection task; the `Mutex` serializes the
    /// request/response pairs over the one link so concurrent relays cannot interleave frames.
    #[derive(Clone)]
    pub(super) struct CrownMintClient {
        /// The name of the crown-jewel authority-serve link this client relays over (matched against the
        /// router's [`NodeRoute::RelayCrownJewel`] link so the handler relays over the RIGHT link — the
        /// SAME [`super::derive_node_authority_serve_endpoints`] derivation the router routes on, so the
        /// routed link and the matched client's link cannot diverge).
        link_name: String,
        link: Arc<std::sync::Mutex<LinkEndpoint>>,
    }

    impl CrownMintClient {
        pub(super) fn new(link_name: String, link: LinkEndpoint) -> Self {
            Self {
                link_name,
                link: Arc::new(std::sync::Mutex::new(link)),
            }
        }

        /// The crown-jewel authority-serve link name this client relays over.
        pub(super) fn link_name(&self) -> &str {
            &self.link_name
        }

        /// Relay ONE already-signed WS-E [`AuthorityCall`] to the crown jewel and return its typed
        /// reply. The `call` carries the ORIGINATING client's re-validated end-principal CONTEXT + its
        /// OWN per-call PoP (bound to the WS-E mint/sign request) — this client NEVER mints the context
        /// or the PoP (it holds neither key); it forwards the client's signed call VERBATIM, and the
        /// crown jewel re-validates it AT THE SIGNER ([`AuthorityServe`]'s `verify_call` + anti-replay +
        /// revocation + the handler's scope/subset check) before minting. The link I/O is BLOCKING (so
        /// it runs on a `spawn_blocking` thread); the bounded read deadline turns a dead/stalled signer
        /// into a fail-closed `Err` rather than a hang. A transport / codec failure is an `Err` (⇒ the
        /// caller fails the mutation closed); an authorization refusal rides back as
        /// `Ok(`[`AuthorityResponse::Refused`]`)`.
        pub(super) async fn mint(&self, call: AuthorityCall) -> Result<AuthorityResponse, String> {
            let link = Arc::clone(&self.link);
            let link_name = self.link_name.clone();
            tokio::task::spawn_blocking(move || {
                let guard = link
                    .lock()
                    .map_err(|_| "crown-mint link mutex poisoned".to_string())?;
                let bytes = serde_json::to_vec(&call)
                    .map_err(|e| format!("encoding the crown-jewel mint call: {e}"))?;
                guard
                    .send_frame(&bytes)
                    .map_err(|e| format!("relaying the mint call over {link_name:?}: {e}"))?;
                let reply = guard
                    .recv_frame_within(DEFAULT_LINK_READ_DEADLINE)
                    .map_err(|e| format!("reading the mint reply over {link_name:?}: {e}"))?;
                serde_json::from_slice::<AuthorityResponse>(&reply)
                    .map_err(|e| format!("decoding the mint reply: {e}"))
            })
            .await
            .map_err(|e| format!("crown-mint relay task join: {e}"))?
        }
    }

    // =====================================================================================
    // Phase-5 — the SERVED guest DATA-PLANE relay (parameterized over the backend authority).
    //
    // The group-B analog of the P5-4 control-authorize grammar: a relaying `listen.*`/app instance
    // (holding NO served `backend.*` data authority) FORWARDS a bounded, TYPED data-plane request —
    // the VERIFIED tenant the relayer resolved from its held `backend.kv` control plane PLUS an
    // authority-specific op — to the `backend.*` DATA-HOLDER over a dedicated BackendDataPlaneServe
    // link; the holder serves it against its OWN held credential UNDER the request's verified tenant
    // (structural per-tenant+per-site DB resolution + RLS session GUC + AST-level tenant-predicate
    // injection — NEVER a `{scope}` text marker) and answers a bounded reply. `backend.sql` is wired
    // CONCRETELY here; `backend.blob`/`backend.messaging` are the clean seams (one `BackendDataPlaneOp`
    // variant + one `BackendDataPlaneServer` arm each) the next increment reuses — the relay/serve
    // plumbing, the dedicated-link soundness, and the fail-closed discipline are already parameterized.
    //
    // The invariants a Security reviewer checks (honored structurally here):
    // - MEDIATED LINK ONLY — the relayer NEVER holds the served backend in-process; it drives a typed
    //   relay over the dedicated link, and the holder (a SEPARATE instance) serves it.
    // - TENANCY — the holder serves under the VERIFIED tenant (the control-plane host→owner tag the
    //   relayer resolved), RE-VALIDATED fail-closed at the holder, and ENFORCED structurally with ZERO
    //   cross-tenant reach (tenant-qualified `SqlBackends::database` + RLS GUC + AST predicate).
    // - FAIL-CLOSED — any unroutable/unheld/unreachable op, or a tenant that cannot be verified, is a
    //   hard 5xx (Refused), never a partial or stubbed serve.
    // =====================================================================================

    /// The reserved RW DB name a served SQL data-plane op targets (Phase-5). The default managed DB for
    /// the resolved `(project, site)` tenant; the per-op named-DB selection + the per-project tenancy
    /// config (incl. the per-table tenant-column map) is the surfaced managed-DB follow-on — this
    /// increment serves the default DB with a reserved uniform tenant column.
    pub(super) const SQL_DATA_PLANE_DB_NAME: &str = "";

    /// The reserved tenant COLUMN the AST-level tenant-predicate injector confines every table on for a
    /// served SQL data-plane op (Phase-5). In the FULL managed-DB wiring this is sourced from the
    /// operator's per-project tenancy config (the `HostTenancy` per-table map), NEVER from the guest;
    /// this increment uses a fixed reserved column — enough to prove the STRUCTURAL injection (an
    /// AST-level `WHERE <col> = <verified tenant>` conjoined before any guest predicate, so a top-level
    /// `OR` cannot widen it) + ZERO cross-tenant leakage, which the two-tenant fixture asserts.
    pub(super) const SQL_DATA_PLANE_TENANT_COLUMN: &str = "tenant";

    /// A SQL op relayed to the `backend.sql` holder's guest data plane (Phase-5). The `statement` is the
    /// guest's raw SQL; it is NEVER executed verbatim — the serving holder injects the VERIFIED tenant
    /// predicate at the AST level ([`boatramp_core::target_sql::rewrite_own_read`] /
    /// [`rewrite_own_write`](boatramp_core::target_sql::rewrite_own_write)) and/or the RLS session GUC
    /// BEFORE it runs. `read_only` selects a read-only vs read-write transaction.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) struct SqlDataPlaneOp {
        /// The guest's raw SQL statement — tenant-predicate-injected at the holder, never run verbatim.
        pub statement: String,
        /// Read-only (a `SELECT` through a read-only txn) vs read-write (a write committed).
        pub read_only: bool,
    }

    /// A BLOB (object-store) op relayed to the `backend.blob` holder's guest data plane (Phase-5). The
    /// `key` is the guest's object name; it is NEVER reached verbatim — the serving holder prepends the
    /// VERIFIED `(project, site, tenant)` scope prefix (structural key-namespace confinement, the SAME
    /// isolation primitive the guest blob shim uses: a trusted prefix built from re-validated slugs +
    /// [`validate_object_key`](boatramp_core::project::validate_object_key) rejecting traversal) BEFORE
    /// any object reach. A READ (`write == false`) GETs the scoped object; a WRITE (`write == true`) PUTs
    /// the `body` under it.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) struct BlobDataPlaneOp {
        /// The guest object name — scope-prefixed + traversal-validated at the holder, never verbatim.
        pub key: String,
        /// A write (PUT the `body`) vs a read (GET the scoped object).
        pub write: bool,
        /// The object body for a write (the request body); `None` (ignored) for a read.
        pub body: Option<Vec<u8>>,
    }

    /// A MESSAGING (bus) op relayed to the `backend.messaging` holder's guest data plane (Phase-5). The
    /// `topic` is the guest's topic; it is NEVER reached verbatim — the serving holder prepends the
    /// VERIFIED `(project, site, tenant)` scope prefix (structural topic-namespace confinement) AND
    /// stamps the VERIFIED tenant as the per-message `signed_context` (host-stamped from the verified
    /// credential, NEVER guest-asserted — the signed_context model, memory bus-publish-tenant-propagation)
    /// BEFORE any bus reach. A PUBLISH (`publish == true`) publishes the `payload`; a CONSUME (`publish ==
    /// false`) reads the tenant-scoped backlog NON-destructively.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) struct MessagingDataPlaneOp {
        /// The guest topic — scope-prefixed + traversal-validated at the holder, never verbatim.
        pub topic: String,
        /// A publish (of `payload`) vs a consume (a non-destructive tenant-scoped backlog read).
        pub publish: bool,
        /// The message payload for a publish (the request body); `None` (ignored) for a consume.
        pub payload: Option<Vec<u8>>,
    }

    /// The authority-specific operation a [`BackendDataPlaneCall`] carries (parameterized over the served
    /// backend authority). All three served data-plane backends are wired through the SAME relay/serve
    /// plumbing + fail-closed discipline: a [`BackendDataPlaneServer`] holder dispatches on the call's
    /// `authority` to the matching served plane and REFUSES an op whose authority it does not provide.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) enum BackendDataPlaneOp {
        /// A SQL data-plane op — served by the `backend.sql` holder.
        Sql(SqlDataPlaneOp),
        /// A blob (object-store) op — served by the `backend.blob` holder through the per-project
        /// `BlobBackends` resolver under the verified tenant (structural key-namespace confinement).
        Blob(BlobDataPlaneOp),
        /// A messaging (bus) op — served by the `backend.messaging` holder through `LogMessaging` under
        /// the verified tenant (structural topic-namespace confinement + host-stamped `signed_context`).
        Messaging(MessagingDataPlaneOp),
    }

    /// The typed data-plane request a relaying instance FORWARDS over a
    /// [`LinkPurpose::BackendDataPlaneServe`](boatramp_core::privsep::LinkPurpose::BackendDataPlaneServe)
    /// link to the `backend.*` DATA-HOLDER (Phase-5 — the served guest data-plane relay). It carries the
    /// VERIFIED tenant the relayer resolved AUTHORITATIVELY from its held `backend.kv` control plane
    /// (host→owner, the per-domain tenant context tag — NEVER a frontend/guest assertion) PLUS the
    /// authority-specific op. There is deliberately **NO guest-named tenant**: the holder serves under
    /// THIS resolved tenant, re-validating it fail-closed and enforcing it structurally before any data
    /// reach. Mirrors the WS-E [`ControlAuthorizeCall`] discipline over the group-B data-plane grammar.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) struct BackendDataPlaneCall {
        /// Which served backend this op targets (`backend.sql`/`backend.blob`/`backend.messaging`). The
        /// holder REFUSES a mismatch (a call whose authority its served data plane does not provide).
        pub authority: HostAuthority,
        /// The owning PROJECT (from the control-plane host→owner resolution) — re-validated as a slug.
        pub project: String,
        /// The owning SITE (from the control-plane host→owner resolution) — re-validated as a slug.
        pub site: String,
        /// The VERIFIED in-site tenant value (`DomainOwner.context` — the control plane's per-domain
        /// tenant tag). Stamped as the RLS tenant GUC value AND the AST tenant-predicate value; NEVER
        /// guest input. A host that resolved no tenant tag fails closed at the relayer (never relayed).
        pub tenant: String,
        /// The authority-specific operation.
        pub op: BackendDataPlaneOp,
    }

    /// A served SQL data-plane result (the holder's answer to a [`SqlDataPlaneOp`]). Cells are rendered
    /// to display strings for the bounded wire reply (the increment proves the tenant-scoped serve +
    /// zero-leak, not a typed result codec); the rows are ALREADY tenant-confined — they are the
    /// requesting tenant's OWN slice (zero foreign-tenant bytes by the structural injection).
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) enum SqlDataPlaneResult {
        /// A read's rows (tenant-confined) — column names + stringified cells.
        Rows {
            columns: Vec<String>,
            rows: Vec<Vec<String>>,
        },
        /// A write's affected-row count (tenant-confined — the write touched only the tenant's rows).
        Affected(u64),
    }

    /// A served BLOB data-plane result (the holder's answer to a [`BlobDataPlaneOp`]). The bytes are the
    /// requesting tenant's OWN object slice (zero foreign-tenant bytes — the scoped-key confinement).
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) enum BlobDataPlaneResult {
        /// A read's object bytes (tenant-confined — the tenant's OWN object under its scope prefix).
        Object(Vec<u8>),
        /// A write's stored byte count (tenant-confined — the write landed ONLY under the tenant's scope).
        Written(u64),
    }

    /// A served MESSAGING data-plane result (the holder's answer to a [`MessagingDataPlaneOp`]). The
    /// messages are the requesting tenant's OWN backlog (zero foreign-tenant messages — the scoped-topic
    /// confinement).
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) enum MessagingDataPlaneResult {
        /// A publish's accepted-message count (`1` — the message landed under the tenant's scoped topic).
        Published(u64),
        /// A consume's tenant-scoped message payloads (a NON-destructive backlog read — zero foreign
        /// messages by the scoped-topic confinement).
        Messages(Vec<Vec<u8>>),
    }

    /// The bounded reply the `backend.*` holder answers a [`BackendDataPlaneCall`] with (Phase-5). It is
    /// EITHER a tenant-confined served result (one per served authority) OR a fail-closed
    /// [`Refused`](Self::Refused) (the holder could not verify the tenant, the op is unsupported/
    /// mismatched, or the data op failed) — NEVER a partial or stubbed serve. The relayer maps a served
    /// variant → the response, `Refused` → a hard 503.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub(super) enum BackendDataPlaneReply {
        /// A SQL op served under the verified tenant (tenant-confined result).
        Sql(SqlDataPlaneResult),
        /// A blob op served under the verified tenant (tenant-confined result).
        Blob(BlobDataPlaneResult),
        /// A messaging op served under the verified tenant (tenant-confined result).
        Messaging(MessagingDataPlaneResult),
        /// Fail-closed refusal with a non-secret reason (the relayer returns a hard 503).
        Refused { reason: String },
    }

    /// The RELAY CLIENT a serving `listen.*`/app instance uses to DRIVE a served data-plane op over its
    /// [`LinkPurpose::BackendDataPlaneServe`](boatramp_core::privsep::LinkPurpose::BackendDataPlaneServe)
    /// link to the `backend.*` holder (Phase-5 — the group-B analog of [`ControlAuthorizeClient`]).
    /// Cheaply cloneable (the link is `Arc`-shared) so it is cloned into each connection task; the
    /// `Mutex` serializes request/response pairs over the one link so concurrent relays cannot
    /// interleave frames. It NEVER holds the served backend's credential — it forwards the VERIFIED
    /// tenant + the op and receives a bounded [`BackendDataPlaneReply`].
    #[derive(Clone)]
    pub(super) struct BackendDataPlaneClient {
        link_name: String,
        link: Arc<std::sync::Mutex<LinkEndpoint>>,
    }

    impl BackendDataPlaneClient {
        pub(super) fn new(link_name: String, link: LinkEndpoint) -> Self {
            Self {
                link_name,
                link: Arc::new(std::sync::Mutex::new(link)),
            }
        }

        /// The data-plane-serve link name this client relays over (matched against the router's
        /// [`NodeRoute::RelayBackend`] link so the handler relays over the RIGHT dedicated link).
        pub(super) fn link_name(&self) -> &str {
            &self.link_name
        }

        /// Relay ONE data-plane op to the holder and return its typed reply. The link I/O is BLOCKING
        /// (so it runs on a `spawn_blocking` thread); the bounded read deadline turns a dead/stalled
        /// holder into a fail-closed `Err` rather than a hang. A transport / codec failure is an `Err`
        /// (⇒ the caller fails the request closed, a hard 503).
        pub(super) async fn serve(
            &self,
            call: BackendDataPlaneCall,
        ) -> Result<BackendDataPlaneReply, String> {
            let link = Arc::clone(&self.link);
            let link_name = self.link_name.clone();
            tokio::task::spawn_blocking(move || {
                let guard = link
                    .lock()
                    .map_err(|_| "backend-data-plane link mutex poisoned".to_string())?;
                let bytes = serde_json::to_vec(&call)
                    .map_err(|e| format!("encoding the data-plane call: {e}"))?;
                guard
                    .send_frame(&bytes)
                    .map_err(|e| format!("relaying the data-plane op over {link_name:?}: {e}"))?;
                let reply = guard
                    .recv_frame_within(DEFAULT_LINK_READ_DEADLINE)
                    .map_err(|e| format!("reading the data-plane reply over {link_name:?}: {e}"))?;
                serde_json::from_slice::<BackendDataPlaneReply>(&reply)
                    .map_err(|e| format!("decoding the data-plane reply: {e}"))
            })
            .await
            .map_err(|e| format!("backend-data-plane relay task join: {e}"))?
        }
    }

    /// The SERVED SQL data plane a `backend.sql` holder answers a [`BackendDataPlaneCall`] from: the
    /// held, tenant-scoping [`SqlBackends`](boatramp_core::sql::SqlBackends) — the EXACT resolver the
    /// monolith + the boot SQL self-validation ([`validate_node_sql_plane`]) reach SQL through, so the
    /// served path adds NO alternate, unfenced executor. `Arc`-backed ⇒ cheaply [`Clone`] across the
    /// per-link serve threads.
    #[derive(Clone)]
    pub(super) struct ServedSqlDataPlane {
        backends: Arc<dyn boatramp_core::sql::SqlBackends>,
    }

    impl ServedSqlDataPlane {
        pub(super) fn new(backends: Arc<dyn boatramp_core::sql::SqlBackends>) -> Self {
            Self { backends }
        }

        /// Serve one SQL op UNDER the verified tenant, with ZERO cross-tenant reach (design: the
        /// tenancy-critical invariant). The enforcement is PURELY structural — there is no un-fenced
        /// path:
        ///
        /// 1. **Re-validate the tenant fail-closed.** The relayed `(project, tenant)` arrived over the
        ///    link; re-validate the project as a slug ([`TenantScope::resolve`] — rejects empty/wildcard/
        ///    path-traversal) and REFUSE an empty tenant tag — never trusted because it arrived.
        /// 2. **Tenant-qualified DB resolution.** Reach SQL ONLY through
        ///    [`SqlBackends::database(project, site, db)`](boatramp_core::sql::SqlBackends::database) (the
        ///    per-tenant+per-site isolation resolver, `ProjectRef::qualified`) — the physical handle is
        ///    tenant-qualified.
        /// 3. **AST-level tenant-predicate injection.** Rewrite the guest statement via
        ///    [`rewrite_own_read`](boatramp_core::target_sql::rewrite_own_read) /
        ///    [`rewrite_own_write`](boatramp_core::target_sql::rewrite_own_write) — a per-table
        ///    `<col> = <verified tenant>` conjoined BEFORE any guest predicate (so a top-level `OR`
        ///    cannot widen it), REFUSING (never a `{scope}` text marker) on an undeclared table / no
        ///    principal / unparseable / a write in read position.
        /// 4. **RLS session GUC.** When the backend carries an operator RLS GUC (Postgres), stamp
        ///    `app.tenant_id` = the verified tenant via
        ///    [`begin_with_gucs`](boatramp_core::sql::SqlBackend::begin_with_gucs) (row-level enforcement
        ///    layered under the AST predicate); a libsql backend has none and fences by the AST predicate.
        ///
        /// Any failure (a refused rewrite, a store error) ⇒ [`BackendDataPlaneReply::Refused`] — a hard,
        /// fail-closed 503 at the relayer, never a partial serve.
        pub(super) async fn serve(&self, call: &BackendDataPlaneCall) -> BackendDataPlaneReply {
            use boatramp_core::sql::SqlValue;

            // The served SQL data plane answers ONLY a SQL op (parameterized dispatch: a blob/messaging
            // op reaching a SQL holder is a composition mismatch — refuse fail-closed).
            let BackendDataPlaneOp::Sql(op) = &call.op else {
                return BackendDataPlaneReply::Refused {
                    reason:
                        "served SQL data plane refused: the call carries a non-SQL op but this \
                             holder serves backend.sql (authority/op mismatch)"
                            .to_string(),
                };
            };
            if call.authority != HostAuthority::BackendSql {
                return BackendDataPlaneReply::Refused {
                    reason: format!(
                        "served SQL data plane refused: the call targets {} but this holder serves \
                         backend.sql",
                        call.authority.tag()
                    ),
                };
            }

            // (1) RE-VALIDATE the tenant fail-closed — never trusted because it arrived over the link.
            if boatramp_core::privsep::TenantScope::resolve(&call.project).is_err() {
                return BackendDataPlaneReply::Refused {
                    reason:
                        "served SQL data plane refused: the relayed project is not a valid tenant \
                             slug (fail-closed, unverifiable tenant)"
                            .to_string(),
                };
            }
            if !boatramp_core::project::is_valid_resource_slug(&call.site) {
                return BackendDataPlaneReply::Refused {
                    reason: "served SQL data plane refused: the relayed site is not a valid slug \
                             (fail-closed)"
                        .to_string(),
                };
            }
            if call.tenant.is_empty() {
                return BackendDataPlaneReply::Refused {
                    reason: "served SQL data plane refused: no verified in-site tenant tag (a host that \
                             resolves no tenant context fails closed — never an unscoped serve)"
                        .to_string(),
                };
            }

            // (2) TENANT-QUALIFIED DB resolution — the only way this path reaches SQL.
            let backend = match self
                .backends
                .database(&call.project, &call.site, SQL_DATA_PLANE_DB_NAME)
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    return BackendDataPlaneReply::Refused {
                        reason: format!(
                            "served SQL data plane refused: opening the tenant database for \
                             {}/{} failed ({e})",
                            call.project, call.site
                        ),
                    };
                }
            };
            let dialect = backend.dialect();

            // (3) AST-level tenant-predicate injection (STRUCTURAL — never a `{scope}` text marker).
            let tenant_value = SqlValue::Text(call.tenant.clone());
            let scope = boatramp_core::target_sql::OwnScope {
                own: Some(&tenant_value),
                session: None,
                mode: boatramp_core::orm::ScopeMode::Own,
                keys: boatramp_core::target_sql::OwnKeys::Uniform(
                    SQL_DATA_PLANE_TENANT_COLUMN.to_string(),
                ),
                pass_unresolved: false,
            };
            let confined = if op.read_only {
                boatramp_core::target_sql::rewrite_own_read(&op.statement, &scope, dialect)
            } else {
                boatramp_core::target_sql::rewrite_own_write(&op.statement, &scope, dialect)
            };
            let confined = match confined {
                Ok(sql) => sql,
                Err(e) => {
                    return BackendDataPlaneReply::Refused {
                        reason: format!(
                            "served SQL data plane refused: the guest statement could not be \
                             tenant-confined at the AST level ({}) — fail-closed, never run unscoped",
                            e.reason()
                        ),
                    };
                }
            };

            // (4) RLS session GUC (Postgres) layered under the AST predicate; libsql has none.
            let gucs: Vec<(String, SqlValue)> = match backend.rls_guc() {
                Some(rls) => vec![(rls.tenant.clone(), SqlValue::Text(call.tenant.clone()))],
                None => Vec::new(),
            };

            let mut txn = match backend.begin_with_gucs(op.read_only, &gucs).await {
                Ok(t) => t,
                Err(e) => {
                    return BackendDataPlaneReply::Refused {
                        reason: format!(
                            "served SQL data plane refused: opening the tenant-scoped transaction \
                             failed ({e})"
                        ),
                    };
                }
            };

            if op.read_only {
                let rows = match txn.query(&confined, &[]).await {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = txn.rollback().await;
                        return BackendDataPlaneReply::Refused {
                            reason: format!(
                                "served SQL data plane refused: the query failed ({e})"
                            ),
                        };
                    }
                };
                // Read-only: roll back (no residue; the rows are already in hand).
                let _ = txn.rollback().await;
                let columns = rows.columns.clone();
                let out: Vec<Vec<String>> = rows
                    .rows
                    .iter()
                    .map(|r| r.iter().map(sql_value_to_display).collect())
                    .collect();
                BackendDataPlaneReply::Sql(SqlDataPlaneResult::Rows { columns, rows: out })
            } else {
                let affected = match txn.execute(&confined, &[]).await {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = txn.rollback().await;
                        return BackendDataPlaneReply::Refused {
                            reason: format!(
                                "served SQL data plane refused: the write failed ({e})"
                            ),
                        };
                    }
                };
                if let Err(e) = txn.commit().await {
                    return BackendDataPlaneReply::Refused {
                        reason: format!(
                            "served SQL data plane refused: committing the tenant-scoped write failed \
                             ({e})"
                        ),
                    };
                }
                BackendDataPlaneReply::Sql(SqlDataPlaneResult::Affected(affected))
            }
        }
    }

    /// Render a [`SqlValue`](boatramp_core::sql::SqlValue) to a display string for the bounded wire
    /// reply (the increment proves the tenant-scoped serve + zero-leak, not a typed result codec).
    fn sql_value_to_display(v: &boatramp_core::sql::SqlValue) -> String {
        use boatramp_core::sql::SqlValue;
        match v {
            SqlValue::Null => String::new(),
            SqlValue::Boolean(b) => b.to_string(),
            SqlValue::Integer(i) => i.to_string(),
            SqlValue::Real(r) => r.to_string(),
            SqlValue::Text(s) | SqlValue::Json(s) => s.clone(),
            SqlValue::Blob(b) => format!("<{} bytes>", b.len()),
        }
    }

    /// The reserved object-key ROOT the served BLOB data plane confines every guest object under
    /// (Phase-5). STRUCTURALLY disjoint from every `hblob/{scope}/…` guest namespace (the blob shim's
    /// family), so a served op can never reach a guest object; keyed by the VERIFIED `(project, site,
    /// tenant)` so each tenant's objects live under a DISJOINT prefix — the key-namespace isolation
    /// primitive the monolith blob shim uses (a trusted prefix from re-validated components + a
    /// traversal-validated guest key), never a parseable text marker.
    pub(super) const SELF_HOST_BLOB_DATA_PLANE_ROOT: &str = "nodedp-blob";

    /// The reserved topic ROOT the served MESSAGING data plane confines every guest topic under
    /// (Phase-5) — the messaging analog of [`SELF_HOST_BLOB_DATA_PLANE_ROOT`], disjoint from every
    /// `{project}/bus/…` guest namespace, keyed by the VERIFIED `(project, site, tenant)`.
    pub(super) const SELF_HOST_MESSAGING_DATA_PLANE_ROOT: &str = "nodedp-msg";

    /// Re-validate the relayed tenant scope fail-closed — the SINGLE check EVERY served data plane
    /// (sql/blob/messaging) runs so none can diverge into an unscoped serve. The relayed `(project,
    /// site, tenant)` arrived over the link and is NEVER trusted because it arrived: the project must
    /// resolve as a tenant slug ([`TenantScope::resolve`](boatramp_core::privsep::TenantScope::resolve)
    /// — rejects empty/wildcard/path-traversal), the site must be a valid resource slug, and the in-site
    /// tenant tag must be non-empty. `Ok(())` ⇒ the scope is usable; `Err(reason)` ⇒ a non-secret
    /// refusal the serve returns as [`BackendDataPlaneReply::Refused`]. Pure.
    fn revalidate_tenant_scope(call: &BackendDataPlaneCall) -> Result<(), String> {
        if boatramp_core::privsep::TenantScope::resolve(&call.project).is_err() {
            return Err(
                "the relayed project is not a valid tenant slug (fail-closed, unverifiable tenant)"
                    .to_string(),
            );
        }
        if !boatramp_core::project::is_valid_resource_slug(&call.site) {
            return Err("the relayed site is not a valid slug (fail-closed)".to_string());
        }
        if call.tenant.is_empty() {
            return Err(
                "no verified in-site tenant tag (a host that resolves no tenant context fails \
                        closed — never an unscoped serve)"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// The SERVED BLOB data plane a `backend.blob` holder answers a [`BackendDataPlaneCall`] from: the
    /// held, per-project [`BlobBackends`](boatramp_core::blob_backends::BlobBackends) resolver — the
    /// EXACT seam the monolith + the boot blob self-validation
    /// ([`validate_node_blob_plane`]) reach the object store through, so the served path adds NO
    /// alternate, unconfined object executor. `Arc`-backed ⇒ cheaply [`Clone`] across the per-link serve
    /// threads. Gated on `handlers` (it builds a [`boatramp_core::ByteStream`] for a PUT via the
    /// `bytes` dep the `handlers` feature pulls, and a holder only opens an object store with `handlers`).
    #[cfg(feature = "handlers")]
    #[derive(Clone)]
    pub(super) struct ServedBlobDataPlane {
        backends: Arc<dyn boatramp_core::blob_backends::BlobBackends>,
    }

    #[cfg(feature = "handlers")]
    impl ServedBlobDataPlane {
        pub(super) fn new(backends: Arc<dyn boatramp_core::blob_backends::BlobBackends>) -> Self {
            Self { backends }
        }

        /// Serve one blob op UNDER the verified tenant with ZERO cross-tenant reach. The enforcement is
        /// PURELY structural — the object key the store ever sees is a TRUSTED scope prefix (built from
        /// the re-validated `(project, site, tenant)`) joined with a TRAVERSAL-VALIDATED guest key, so a
        /// guest can never climb out of its tenant's prefix into another tenant's objects:
        ///
        /// 1. **Re-validate the tenant** fail-closed ([`revalidate_tenant_scope`]) + validate the tenant
        ///    tag as a key SEGMENT (it keys the confinement prefix — a `/`/`..` in it would be ambiguous).
        /// 2. **Validate the guest key** ([`validate_object_key`](boatramp_core::project::validate_object_key)
        ///    — rejects traversal / absolute / reserved), refusing a verbatim guest key.
        /// 3. **Scope-confine** the object key to `nodedp-blob/{project}/{site}/{tenant}/{key}` and reach
        ///    the store ONLY through the per-project resolver
        ///    [`BlobBackends::backend`](boatramp_core::blob_backends::BlobBackends::backend).
        /// 4. A READ GETs the scoped object (a cross-tenant read resolves to the CALLER's own scope ⇒ a
        ///    miss ⇒ [`Refused`] — NEVER another tenant's bytes); a WRITE PUTs the body under it.
        pub(super) async fn serve(&self, call: &BackendDataPlaneCall) -> BackendDataPlaneReply {
            use boatramp_core::project::{validate_key_segment, validate_object_key};
            use futures::StreamExt;

            let BackendDataPlaneOp::Blob(op) = &call.op else {
                return BackendDataPlaneReply::Refused {
                    reason:
                        "served blob data plane refused: the call carries a non-blob op but this \
                             holder serves backend.blob (authority/op mismatch)"
                            .to_string(),
                };
            };
            if call.authority != HostAuthority::BackendBlob {
                return BackendDataPlaneReply::Refused {
                    reason: format!(
                        "served blob data plane refused: the call targets {} but this holder serves \
                         backend.blob",
                        call.authority.tag()
                    ),
                };
            }
            if let Err(why) = revalidate_tenant_scope(call) {
                return BackendDataPlaneReply::Refused {
                    reason: format!("served blob data plane refused: {why}"),
                };
            }
            // The tenant tag keys the confinement prefix — it MUST be a clean single segment (no `/`,
            // `..`, wildcard) so two tenants cannot collide / one cannot climb into the other.
            if validate_key_segment("tenant", &call.tenant).is_err() {
                return BackendDataPlaneReply::Refused {
                    reason: "served blob data plane refused: the verified tenant tag is not a valid key \
                             segment (fail-closed)"
                        .to_string(),
                };
            }
            if op.key.is_empty() || validate_object_key(&op.key).is_err() {
                return BackendDataPlaneReply::Refused {
                    reason: "served blob data plane refused: the guest object key is empty or not a \
                             valid object key (traversal/absolute/reserved — fail-closed, never verbatim)"
                        .to_string(),
                };
            }

            // STRUCTURAL confinement: the ONLY key the store ever sees is this trusted prefix joined with
            // the validated guest key, reached through the per-project resolver. A `tenant-A` call can
            // only ever name `nodedp-blob/<p>/<s>/A/<key>` — never `.../B/…`.
            let scoped_key = format!(
                "{SELF_HOST_BLOB_DATA_PLANE_ROOT}/{}/{}/{}/{}",
                call.project, call.site, call.tenant, op.key
            );
            let store = self
                .backends
                .backend(boatramp_core::project::ProjectRef::new(&call.project));

            if op.write {
                let body_bytes = op.body.clone().unwrap_or_default();
                let n = body_bytes.len() as u64;
                let stream: boatramp_core::ByteStream =
                    futures::stream::once(async move { Ok(bytes::Bytes::from(body_bytes)) })
                        .boxed();
                match store
                    .put(&scoped_key, stream, boatramp_core::PutMeta::default())
                    .await
                {
                    Ok(_) => BackendDataPlaneReply::Blob(BlobDataPlaneResult::Written(n)),
                    Err(e) => BackendDataPlaneReply::Refused {
                        reason: format!(
                            "served blob data plane refused: putting the tenant-scoped object failed ({e})"
                        ),
                    },
                }
            } else {
                match store.get(&scoped_key).await {
                    Ok(obj) => {
                        let mut body = obj.body;
                        let mut buf = Vec::new();
                        while let Some(chunk) = body.next().await {
                            match chunk {
                                Ok(c) => buf.extend_from_slice(&c),
                                Err(e) => {
                                    return BackendDataPlaneReply::Refused {
                                        reason: format!(
                                            "served blob data plane refused: streaming the \
                                             tenant-scoped object failed ({e})"
                                        ),
                                    };
                                }
                            }
                        }
                        BackendDataPlaneReply::Blob(BlobDataPlaneResult::Object(buf))
                    }
                    // A miss (incl. a cross-tenant key that resolves to the caller's OWN empty scope) or
                    // any store error ⇒ fail-closed refusal — NEVER another tenant's bytes.
                    Err(e) => BackendDataPlaneReply::Refused {
                        reason: format!(
                            "served blob data plane refused: the tenant-scoped object was not found or \
                             could not be read ({e})"
                        ),
                    },
                }
            }
        }
    }

    /// The SERVED MESSAGING data plane a `backend.messaging` holder answers a [`BackendDataPlaneCall`]
    /// from: the held [`Messaging`](boatramp_core::messaging::Messaging) bus — the EXACT bus the monolith
    /// and the boot messaging self-validation ([`validate_node_messaging_plane`]) serve through, so the
    /// served path adds NO alternate, unconfined bus executor. `Arc`-backed ⇒ cheaply [`Clone`]. Gated on
    /// `handlers` for symmetry with the blob plane and the holder build (a holder only constructs a bus
    /// with `handlers`).
    #[cfg(feature = "handlers")]
    #[derive(Clone)]
    pub(super) struct ServedMessagingDataPlane {
        bus: Arc<dyn boatramp_core::messaging::Messaging>,
    }

    #[cfg(feature = "handlers")]
    impl ServedMessagingDataPlane {
        pub(super) fn new(bus: Arc<dyn boatramp_core::messaging::Messaging>) -> Self {
            Self { bus }
        }

        /// The max messages a single CONSUME (a non-destructive backlog peek) returns — a bounded reply.
        const CONSUME_MAX_BATCH: usize = 256;

        /// Serve one messaging op UNDER the verified tenant with ZERO cross-tenant reach. The enforcement
        /// is PURELY structural — the topic the bus ever sees is a TRUSTED scope prefix (built from the
        /// re-validated `(project, site, tenant)`) joined with a TRAVERSAL-VALIDATED guest topic — AND
        /// the verified tenant is stamped as the per-message `signed_context` (host-stamped from the
        /// verified credential, NEVER guest-asserted — the signed_context tenant-propagation model):
        ///
        /// 1. **Re-validate the tenant** ([`revalidate_tenant_scope`]) + the tenant tag as a key segment.
        /// 2. **Validate the guest topic** (traversal/absolute rejected), refusing a verbatim topic.
        /// 3. **Scope-confine** the topic to `nodedp-msg/{project}/{site}/{tenant}/bus/{topic}` (a
        ///    `tenant-A` call can only ever name `.../A/bus/…`, never `.../B/…`).
        /// 4. A PUBLISH publishes the payload under the scoped topic WITH the verified-tenant
        ///    `signed_context`; a CONSUME reads the scoped topic's backlog NON-destructively ([`peek`] —
        ///    destructive `claim`/`ack` + consumer-group offsets are the flagged follow-on).
        pub(super) async fn serve(&self, call: &BackendDataPlaneCall) -> BackendDataPlaneReply {
            use boatramp_core::project::{validate_key_segment, validate_object_key};

            let BackendDataPlaneOp::Messaging(op) = &call.op else {
                return BackendDataPlaneReply::Refused {
                    reason:
                        "served messaging data plane refused: the call carries a non-messaging op \
                             but this holder serves backend.messaging (authority/op mismatch)"
                            .to_string(),
                };
            };
            if call.authority != HostAuthority::BackendMessaging {
                return BackendDataPlaneReply::Refused {
                    reason: format!(
                        "served messaging data plane refused: the call targets {} but this holder serves \
                         backend.messaging",
                        call.authority.tag()
                    ),
                };
            }
            if let Err(why) = revalidate_tenant_scope(call) {
                return BackendDataPlaneReply::Refused {
                    reason: format!("served messaging data plane refused: {why}"),
                };
            }
            if validate_key_segment("tenant", &call.tenant).is_err() {
                return BackendDataPlaneReply::Refused {
                    reason: "served messaging data plane refused: the verified tenant tag is not a valid \
                             key segment (fail-closed)"
                        .to_string(),
                };
            }
            if op.topic.is_empty() || validate_object_key(&op.topic).is_err() {
                return BackendDataPlaneReply::Refused {
                    reason: "served messaging data plane refused: the guest topic is empty or not a \
                             valid topic (traversal/absolute/reserved — fail-closed, never verbatim)"
                        .to_string(),
                };
            }

            let scoped_topic = format!(
                "{SELF_HOST_MESSAGING_DATA_PLANE_ROOT}/{}/{}/{}/bus/{}",
                call.project, call.site, call.tenant, op.topic
            );
            // The per-message tenant envelope — host-stamped from the VERIFIED credential's tenant, NEVER
            // a guest assertion (the signed_context model: a consumer declaring `sources:[signed_context]`
            // resolves THIS verified tenant, which the SQL binding injects into RLS as `app.tenant_id`).
            let signed_context = format!("{}/{}/{}", call.project, call.site, call.tenant);

            if op.publish {
                let payload = op.payload.clone().unwrap_or_default();
                match self
                    .bus
                    .publish_ctx(&scoped_topic, &payload, Some(&signed_context))
                    .await
                {
                    Ok(()) => {
                        BackendDataPlaneReply::Messaging(MessagingDataPlaneResult::Published(1))
                    }
                    Err(e) => BackendDataPlaneReply::Refused {
                        reason: format!(
                            "served messaging data plane refused: publishing to the tenant-scoped topic \
                             failed ({e})"
                        ),
                    },
                }
            } else {
                // CONSUME = a NON-destructive backlog peek on the tenant-scoped work-queue topic (no
                // lease taken, no attempt charged). Destructive `claim`/`ack` + consumer-group offset
                // tracking are the flagged follow-on (owner/Security eye — see the hand-back).
                match self.bus.peek(&scoped_topic, Self::CONSUME_MAX_BATCH).await {
                    Ok(msgs) => {
                        BackendDataPlaneReply::Messaging(MessagingDataPlaneResult::Messages(
                            msgs.into_iter().map(|m| m.payload).collect(),
                        ))
                    }
                    Err(e) => BackendDataPlaneReply::Refused {
                        reason: format!(
                            "served messaging data plane refused: reading the tenant-scoped backlog \
                             failed ({e})"
                        ),
                    },
                }
            }
        }
    }

    /// The SERVED backend data plane a `backend.*` holder stands up (Phase-5 — parameterized over the
    /// backend authority). A holder may serve ONE OR MORE served data-plane backends (whichever it
    /// HOLDS); [`serve`](Self::serve) dispatches on the call's `authority` to the matching held plane and
    /// REFUSES a call whose authority this holder does not provide (fail-closed — never a cross-authority
    /// serve). This is the group-B analog of a single parameterized serve surface.
    #[derive(Clone, Default)]
    pub(super) struct BackendDataPlaneServer {
        /// The served SQL plane, `Some` iff this holder holds `backend.sql`.
        sql: Option<ServedSqlDataPlane>,
        /// The served blob plane, `Some` iff this holder holds `backend.blob` (gated on `handlers`).
        #[cfg(feature = "handlers")]
        blob: Option<ServedBlobDataPlane>,
        /// The served messaging plane, `Some` iff this holder holds `backend.messaging` (gated on
        /// `handlers`).
        #[cfg(feature = "handlers")]
        messaging: Option<ServedMessagingDataPlane>,
    }

    impl BackendDataPlaneServer {
        /// Attach a served SQL plane (builder — a holder serves whichever backend(s) it HOLDS; start from
        /// [`Default`] and attach each held plane).
        #[must_use]
        pub(super) fn with_sql(mut self, plane: ServedSqlDataPlane) -> Self {
            self.sql = Some(plane);
            self
        }
        /// Attach a served blob plane (builder).
        #[cfg(feature = "handlers")]
        #[must_use]
        pub(super) fn with_blob(mut self, plane: ServedBlobDataPlane) -> Self {
            self.blob = Some(plane);
            self
        }
        /// Attach a served messaging plane (builder).
        #[cfg(feature = "handlers")]
        #[must_use]
        pub(super) fn with_messaging(mut self, plane: ServedMessagingDataPlane) -> Self {
            self.messaging = Some(plane);
            self
        }
        /// Does this holder serve at least one data-plane backend? (A server with no plane serves
        /// nothing — the stand-up refuses it, never a silent no-op loop.)
        pub(super) fn serves_any(&self) -> bool {
            if self.sql.is_some() {
                return true;
            }
            #[cfg(feature = "handlers")]
            if self.blob.is_some() || self.messaging.is_some() {
                return true;
            }
            false
        }

        /// Does this holder serve the given `authority`'s data plane? (Used by the LOCAL-serve route
        /// decision — a HELD served backend is served in-process iff its plane was built here.)
        pub(super) fn serves(&self, authority: HostAuthority) -> bool {
            match authority {
                HostAuthority::BackendSql => self.sql.is_some(),
                #[cfg(feature = "handlers")]
                HostAuthority::BackendBlob => self.blob.is_some(),
                #[cfg(feature = "handlers")]
                HostAuthority::BackendMessaging => self.messaging.is_some(),
                _ => false,
            }
        }

        /// Serve one received [`BackendDataPlaneCall`] against the held data plane (dispatch on the
        /// call's `authority`). A call whose authority this holder does not provide — or any non-served
        /// authority — is refused fail-closed (never a cross-authority serve).
        pub(super) async fn serve(&self, call: &BackendDataPlaneCall) -> BackendDataPlaneReply {
            match call.authority {
                HostAuthority::BackendSql => match self.sql.as_ref() {
                    Some(plane) => plane.serve(call).await,
                    None => BackendDataPlaneReply::Refused {
                        reason: "backend data plane refused: this holder does not serve backend.sql"
                            .to_string(),
                    },
                },
                #[cfg(feature = "handlers")]
                HostAuthority::BackendBlob => match self.blob.as_ref() {
                    Some(plane) => plane.serve(call).await,
                    None => BackendDataPlaneReply::Refused {
                        reason: "backend data plane refused: this holder does not serve backend.blob"
                            .to_string(),
                    },
                },
                #[cfg(feature = "handlers")]
                HostAuthority::BackendMessaging => match self.messaging.as_ref() {
                    Some(plane) => plane.serve(call).await,
                    None => BackendDataPlaneReply::Refused {
                        reason:
                            "backend data plane refused: this holder does not serve backend.messaging"
                                .to_string(),
                    },
                },
                other => BackendDataPlaneReply::Refused {
                    reason: format!(
                        "backend data plane refused: {} is not a served/holdable data-plane backend \
                         on this build",
                        other.tag()
                    ),
                },
            }
        }
    }

    /// The blocking receiver-side serve loop for ONE backend-data-plane-serve link (Phase-5 — the
    /// group-B analog of [`serve_control_authorize_link`]): receive a bounded [`BackendDataPlaneCall`],
    /// serve it under the verified tenant ([`BackendDataPlaneServer::serve`], driven on the handed
    /// runtime `rt` — the serve is async SQL I/O, the recv is blocking), and reply a bounded
    /// [`BackendDataPlaneReply`] (a tenant-confined result or a fail-closed refusal — NEVER key
    /// material, NEVER another tenant's bytes). A read deadline bounds an in-progress frame (slowloris);
    /// a malformed request is a non-secret `Refused`. Loops until the peer closes (EOF) or a transport
    /// error.
    pub(super) fn serve_backend_data_plane_link(
        label: &str,
        link_name: &str,
        link: &LinkEndpoint,
        server: &BackendDataPlaneServer,
        rt: &tokio::runtime::Handle,
    ) {
        loop {
            let frame = match link.recv_frame_within(DEFAULT_LINK_READ_DEADLINE) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    tracing::debug!(instance = %label, link = %link_name, "[privsep] backend-data-plane: peer closed the link (EOF)");
                    return;
                }
                Err(e) => {
                    tracing::warn!(instance = %label, link = %link_name, error = %e, "[privsep] backend-data-plane: link recv ended (fail-closed)");
                    return;
                }
            };
            let reply = match serde_json::from_slice::<BackendDataPlaneCall>(&frame) {
                Ok(call) => rt.block_on(server.serve(&call)),
                Err(e) => {
                    tracing::warn!(instance = %label, link = %link_name, error = %e, "[privsep] backend-data-plane: malformed request — refusing");
                    BackendDataPlaneReply::Refused {
                        reason: "malformed backend-data-plane request".to_string(),
                    }
                }
            };
            let bytes = match serde_json::to_vec(&reply) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(instance = %label, link = %link_name, error = %e, "[privsep] backend-data-plane: encoding the reply failed — ending peer");
                    return;
                }
            };
            if let Err(e) = link.send_frame(&bytes) {
                tracing::warn!(instance = %label, link = %link_name, error = %e, "[privsep] backend-data-plane: sending the reply failed — ending peer");
                return;
            }
        }
    }

    /// The minimum object age the boot write-plane GC pass uses (LOW-1). The self-host `backend.kv`
    /// holder opens a LOCAL, single-node control-plane store ([`build_routing_deploy_store`] opens
    /// SlateDB on the local FS — `slate_s3: None` — or a SQL KV; a shared/clustered VM/netns data-holder
    /// is REFUSED, design §3a / P5-5). For the LOCAL SlateDB store this returns `0`: the probe runs at
    /// stand-up BEFORE this node serves a byte and the local-FS store has no reader replica, so the
    /// instance is the confirmed SOLE writer — making `min_age = 0` safe AND the only value that makes
    /// the just-superseded probe object eligible for the GC DELETE pass (so the probe keeps its Landlock
    /// delete-syscall coverage). For a SQL KV `maintenance_gc` is a no-op, so `min_age` is moot there;
    /// return the node's never-zero [`gc_min_age()`](boatramp_node::config::KvConfig::gc_min_age) floor
    /// anyway (correct-by-contract). **FORWARD OBLIGATION:** if a later increment wires a SHARED /
    /// clustered SlateDB (object-store backed, reader replicas) for the self-host data plane, the
    /// sole-writer assumption breaks — gate the `0` on the confirmed non-shared shape then, or a reader
    /// mid-scan could have a needed object reclaimed (exactly the hazard `gc_min_age()` exists to close).
    fn probe_gc_min_age(config: &ServerConfig) -> std::time::Duration {
        match config.serve.as_ref().and_then(|s| s.kv.as_ref()) {
            // A SQL control-plane KV — `maintenance_gc` is a no-op; honor the never-zero floor anyway.
            Some(kv) if kv.sql.is_some() => kv.gc_min_age(),
            // The confirmed-local, single-node, sole-writer SlateDB control store (or no `[serve.kv]`,
            // which also resolves to the local SlateDB default) — `0` keeps the GC delete coverage.
            _ => std::time::Duration::ZERO,
        }
    }

    /// Build the node DATA PLANE for a data-holder instance (P5-2 read + P5-3 write): the held
    /// `backend.kv` control-plane store (a [`DeployStore`](boatramp_core::deploy::DeployStore) over the
    /// node KV + blob `Storage`), opened UNDER this instance's Landlock grant by REUSING
    /// [`build_routing_deploy_store`] (the exact node control-plane store the per-tenant router opens).
    /// An instance that does NOT hold `backend.kv` gets a [`NodeDataPlane::Refusing`] placeholder — the
    /// router never routes a data surface to it (a non-held surface is a relay/refuse, not a local
    /// serve), so the placeholder is defensive, never reached.
    ///
    /// **Live-gated (lighthouse).** Whether the real control-plane store actually opens + reads (P5-2)
    /// AND mutates (P5-3 — see [`NodeDataPlane::validate_write_plane`]) under the derived per-capability
    /// seccomp/Landlock profile (vs. a fail-closed `EPERM` the `MinimalHandler` stub never surfaced) can
    /// only be confirmed by a live run on Linux (design §5; memory `ship-the-fix-not-the-incident`).
    /// Host tests inject a [`NodeDataPlane::Deploy`] over an in-memory store, which exercises the router
    /// + serve on the real apply path WITHOUT the fork/sandbox/pool-open — that remains the live gate's job.
    async fn build_node_data_plane(
        label: &str,
        gate: &MaterializationGate,
        config: &ServerConfig,
    ) -> Result<NodeDataPlane, String> {
        if !gate.may_materialize(HostAuthority::BackendKv) {
            return Ok(NodeDataPlane::Refusing);
        }
        tracing::info!(
            instance = %label,
            "[privsep] node-self-host backend: opening the control-plane deploy store for the P5-2 \
             read plane (under the backend.kv Landlock grant)"
        );
        // Bound the control-plane store open with a fail-loud timeout, EXACTLY as the per-tenant
        // supervisor does (see `run_per_tenant_supervisor`): if the open stalls — a `backend.kv`
        // Landlock-grant/store-path mismatch makes SlateDB's retrying object store spin on EACCES
        // forever rather than returning Err — this self-host data-holder EXITS with a clear error so
        // the root's `FailNodeClosed` tears the node down (it fires on child DEATH, not on a hang),
        // instead of hanging alive-but-serving-nothing (the node looking up while serving nothing).
        // 30s is far beyond a healthy control-plane open (sub-second); it only ever fires on a real
        // stall. Matches the sibling supervisor's duration + error shape.
        let store = match tokio::time::timeout(
            std::time::Duration::from_secs(30),
            build_routing_deploy_store(config),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                return Err(
                    "node-self-host read plane: opening the control-plane deploy store under the \
                     backend.kv Landlock grant timed out after 30s — the store open is stuck. The \
                     most likely cause is that the `backend.kv` Landlock grant does not cover the \
                     store's real path (see `sandbox::backend_state_subdir(BackendKv)` vs \
                     `build_slatedb_kv`'s `data_dir.join(\"kv-slate\")`). Failing closed so the \
                     instance exits → FailNodeClosed fires."
                        .to_string(),
                );
            }
        };
        Ok(NodeDataPlane::Deploy(store))
    }

    /// Serve one received client connection with the hand-rolled HTTP/1+2 stack (the same
    /// `boatramp_http::serve_connection` the monolith's `serve_router_conn` wraps) + the backend's
    /// per-connection handler ([`BackendHandler`] — the guest-workloads stub or the node-self-host
    /// authority-scoped router, chosen once in [`run_backend`]).
    async fn serve_client_fd(fd: OwnedFd, handler: BackendHandler) {
        let std_stream = std::net::TcpStream::from(fd);
        if let Err(e) = std_stream.set_nonblocking(true) {
            tracing::debug!(error = %e, "[privsep] backend: set_nonblocking on a client fd");
            return;
        }
        let peer = std_stream
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let stream = match tokio::net::TcpStream::from_std(std_stream) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(error = %e, "[privsep] backend: adopting a client fd into Tokio");
                return;
            }
        };
        if let Err(e) = boatramp_http::serve_connection(stream, handler).await {
            tracing::debug!(%peer, error = %e, "[privsep] backend: connection served with error");
        }
    }

    /// The per-connection serve handler a `backend.*` instance uses. Cheaply cloneable (cloned into
    /// each connection task): [`MinimalHandler`] is unit, [`NodeServeHandler`] holds a [`Clone`] router
    /// + an `Arc`-backed read plane.
    #[derive(Clone)]
    pub(super) enum BackendHandler {
        /// `guest-workloads`: the Phase-1 byte-path stub (a fixed 200).
        Minimal,
        /// `node-self-host` (P5-2/P5-3): the authority-scoped node app router (real routing, the read
        /// serve, and the authorized control-plane mutation). `Box`ed to keep the `Minimal` variant
        /// small (`clippy::large_enum_variant`): the self-host handler carries the router's two maps
        /// plus the control-plane verifier.
        SelfHost(Box<NodeServeHandler>),
    }

    impl boatramp_http::Handler for BackendHandler {
        async fn handle(&self, req: boatramp_http::Request) -> boatramp_http::Response {
            match self {
                Self::Minimal => MinimalHandler.handle(req).await,
                Self::SelfHost(h) => h.handle(req).await,
            }
        }
    }

    /// The Phase-1 minimal backend handler: a fixed 200. It proves the end-to-end byte path
    /// (client → frontend listener fd → SCM_RIGHTS splice → backend → hand-rolled HTTP → response)
    /// with the sandbox enforced in both instances, and is the `guest-workloads` backend handler (the
    /// authority-scoped [`NodeServeHandler`] replaces it under `node-self-host`, P5-2).
    #[derive(Clone)]
    struct MinimalHandler;

    impl boatramp_http::Handler for MinimalHandler {
        async fn handle(&self, _req: boatramp_http::Request) -> boatramp_http::Response {
            boatramp_http::response(
                200,
                b"boatramp privsep backend instance (Phase 1 minimal serve)\n".to_vec(),
            )
        }
    }

    // =========================================================================
    // P5-2: the authority-scoped node app-router — WIRED LIVE (design §Phase-5 P5-2)
    // =========================================================================
    //
    // The typed seam P5-1 introduced is now WIRED LIVE on the backend serve path: under
    // `node_serve = node-self-host` [`run_backend`] builds a [`NodeServeHandler`] (this router + the
    // node read plane) and serves every received client fd through it (replacing the `MinimalHandler`
    // stub). The handler CLASSIFIES each request into its serve surface, makes the authority-scoped
    // [`NodeRoute`] decision from the gate-derived held set + the live-derived reachability map
    // ([`super::derive_node_reachability`]), and EXECUTES it: a HELD data-plane READ surface is served
    // from the node read plane (the control-plane KV), and every surface the P5-2 read plane does not
    // yet serve (a write/mutation, or a crown-jewel / backend RELAY — P5-3..P5-5) is refused fail-closed
    // (a 503, never a stubbed 200). `guest-workloads` is unchanged (it keeps `MinimalHandler`).
    //
    // The read plane itself (opening + reading the real control-plane KV under the instance's Landlock
    // grant) is the biggest live-gated P5-2 unknown — host tests exercise the router + read serve over
    // an in-memory KV on the real `serve_connection` apply path; the fork+sandbox+real-pool path is the
    // lighthouse live gate's job (design §5).

    /// The routing decision the node app-router makes for one serve surface, identified by the
    /// [`HostAuthority`] that surface needs (design §Phase-5 P5-1, §4 item 5). It encodes the
    /// materialization-by-construction discipline structurally: a surface whose authority this
    /// instance HOLDS is served LOCALLY (the instance may construct that authority object —
    /// [`MaterializationGate::ensure`] passes); every other surface is RELAYED over the instance's
    /// root-wired link to the peer that holds the authority (a crown-jewel WS-E grammar for a group-A
    /// authority, else a typed backend request); a surface whose authority is NEITHER held NOR
    /// reachable over any wired link is REFUSED fail-closed (a composition-closure bug, never a
    /// degraded serve — the node fails closed).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum NodeRoute {
        /// Serve LOCALLY: this instance HOLDS the authority, so it constructs and uses the authority
        /// object in-process (materialization-by-construction — never a dropped authority).
        Local(HostAuthority),
        /// RELAY to a crown-jewel (group A) holder over the named WS-E authority-grammar link: a
        /// bounded `AuthorityCall` with a re-validated end-principal context (results, never keys).
        RelayCrownJewel {
            authority: HostAuthority,
            link: String,
        },
        /// RELAY to a data-holder peer over the named backend feature-link: a typed request the peer
        /// serves against its OWN held credential (a non-crown-jewel data/exec/acme holder — group B
        /// `backend.*`, group D `exec.*`, group E `acme.*`).
        RelayBackend {
            authority: HostAuthority,
            link: String,
        },
        /// RELAY a `control.admin-api` AUTHORIZE sub-op to the control-plane authorizer (Phase-5 P5-4)
        /// over the named link that PROVABLY terminates at its control-authorize grammar endpoint
        /// ([`super::derive_node_control_authorize_endpoints`]) — the group-E analog of
        /// [`RelayCrownJewel`](Self::RelayCrownJewel). The authorizer re-validates the relayed
        /// end-principal context + per-call PoP AT THE DESTINATION and answers the `rights_for`
        /// decision (never key material). A `control.admin-api` reachable only over a raw splice is
        /// [`Refuse`](Self::Refuse)d — never relay an authorize decision to a bare backend socket.
        RelayControlAuthority {
            authority: HostAuthority,
            link: String,
        },
        /// REFUSE fail-closed: the surface's authority is neither HELD nor reachable over any wired
        /// link. The node-self-host composition-closure clause (design §4 item 5) must preclude this,
        /// so a serve-time refusal is a composition bug — it fails the node closed, never degrades.
        Refuse(HostAuthority),
    }

    /// The authority-scoped node app-router (design §Phase-5 P5-1): the typed seam a `backend.*` /
    /// authority instance constructs from its [`MaterializationGate`] to route the node's OWN serve
    /// surfaces. It holds the instance's HELD authority set and the map of which non-held authority is
    /// reachable over which named root-wired link, and makes the [`NodeRoute`] decision for each
    /// surface — routing ONLY to held authorities and relaying everything else (design §4 item 5).
    ///
    /// P5-1 scope was the routing DECISION + the "construct-only-what-you-hold" discipline, host-tested
    /// in isolation (the reachability map a constructor input). P5-2 wires it live: the reachability map
    /// is now derived from the live composition link topology ([`super::derive_node_reachability`]) and
    /// the router's decision is EXECUTED per request by [`NodeServeHandler`].
    #[derive(Debug, Clone)]
    pub(super) struct NodeServeRouter {
        /// The authorities this instance holds (from its [`MaterializationGate`]) — the ONLY surfaces
        /// it may serve locally.
        held: BTreeSet<HostAuthority>,
        /// Non-held authority → the named root-wired link that reaches its holder, derived from the
        /// live link topology by [`super::derive_node_reachability`]. Used for a NON-crown (data/
        /// control) relay — a backend feature-link / splice.
        reachable: BTreeMap<HostAuthority, String>,
        /// **INFO-1 crown-jewel-endpoint map.** A non-held CROWN-JEWEL authority → the named link that
        /// PROVABLY terminates at that authority's WS-E `serve_authority` grammar endpoint (the peer
        /// holds the crown jewel AND the link designates WS-E serve on it, per
        /// [`super::compute_authority_serve_links`]'s rule — NEVER a raw client-fd splice). Derived by
        /// [`super::derive_node_authority_serve_endpoints`]. A crown-jewel relay is sound ONLY over such
        /// a link (a mint/sign routed to a bare backend socket would be an authz BYPASS), so
        /// [`route`](Self::route) consults THIS map — not [`reachable`](Self::reachable) — for a crown
        /// jewel, and REFUSES a crown jewel reachable only over a splice.
        authority_serve: BTreeMap<HostAuthority, String>,
        /// **P5-4 control-authorize-endpoint map.** The group-E analog of
        /// [`authority_serve`](Self::authority_serve): a non-held `control.admin-api` authority → the
        /// named link that PROVABLY terminates at its control-authorize grammar endpoint
        /// ([`super::derive_node_control_authorize_endpoints`]) — the peer holds `control.admin-api` AND
        /// the link is explicitly [`LinkPurpose::ControlAuthorizeServe`](boatramp_core::privsep::LinkPurpose::ControlAuthorizeServe)-marked,
        /// NEVER a raw client-fd splice. A cross-instance authorize relay is sound ONLY over such a link
        /// (a decision routed to a bare backend socket would be an authz bypass), so
        /// [`route`](Self::route) consults THIS map — not [`reachable`](Self::reachable) — for
        /// `control.admin-api`, and REFUSES one reachable only over a splice.
        control_authorize: BTreeMap<HostAuthority, String>,
        /// **Phase-5 backend-data-plane-endpoint map.** The group-B analog of
        /// [`control_authorize`](Self::control_authorize): a non-held SERVED data-plane backend
        /// (`backend.sql`/`backend.blob`/`backend.messaging`) → the named link that PROVABLY terminates
        /// at its data-plane-serve grammar endpoint
        /// ([`super::derive_node_backend_dataplane_endpoints`]) — the peer holds the served backend AND
        /// the link is explicitly [`LinkPurpose::BackendDataPlaneServe`](boatramp_core::privsep::LinkPurpose::BackendDataPlaneServe)-marked,
        /// NEVER a raw client-fd splice. A served data-plane relay is sound ONLY over such a dedicated
        /// link (a typed op relayed to a bare splice would interleave with spliced fds AND bypass the
        /// serve loop's tenant enforcement), so [`route`](Self::route) consults THIS map ONLY for a
        /// served data-plane backend (Refuse if absent — NEVER the generic `reachable` splice
        /// fallback), and it is the SAME [`super::derive_node_backend_dataplane_endpoints`] map the
        /// relayer builds its [`BackendDataPlaneClient`] from in `run_backend`, so the routed link and
        /// the client's `link_name` cannot diverge. Defaults empty (set via
        /// [`with_backend_dataplane`](Self::with_backend_dataplane)).
        backend_dataplane: BTreeMap<HostAuthority, String>,
    }

    impl NodeServeRouter {
        /// Build the router from an instance's [`MaterializationGate`] (its held authority set), the
        /// data/control reachability map (non-held authority → the backend feature-link that reaches
        /// its holder, [`super::derive_node_reachability`]), and the INFO-1 crown-jewel-endpoint map
        /// (non-held crown jewel → the authority-serve link terminating at its grammar endpoint,
        /// [`super::derive_node_authority_serve_endpoints`]). The Phase-5 backend-data-plane-endpoint
        /// map defaults EMPTY; a serving instance sets it with
        /// [`with_backend_dataplane`](Self::with_backend_dataplane).
        pub(super) fn new(
            gate: &MaterializationGate,
            reachable: BTreeMap<HostAuthority, String>,
            authority_serve: BTreeMap<HostAuthority, String>,
            control_authorize: BTreeMap<HostAuthority, String>,
        ) -> Self {
            Self {
                held: gate.held().collect(),
                reachable,
                authority_serve,
                control_authorize,
                backend_dataplane: BTreeMap::new(),
            }
        }

        /// Attach the Phase-5 backend-data-plane-endpoint map (non-held served data-plane backend → the
        /// dedicated data-plane-serve link reaching its holder,
        /// [`super::derive_node_backend_dataplane_endpoints`]). A served data-plane backend then routes
        /// to [`NodeRoute::RelayBackend`] over that verified dedicated link.
        #[must_use]
        pub(super) fn with_backend_dataplane(
            mut self,
            backend_dataplane: BTreeMap<HostAuthority, String>,
        ) -> Self {
            self.backend_dataplane = backend_dataplane;
            self
        }

        /// The routing decision for a serve surface identified by the [`HostAuthority`] it needs.
        /// HELD ⇒ [`NodeRoute::Local`] (construct-only-what-you-hold). Else, for a CROWN JEWEL
        /// (group A): [`NodeRoute::RelayCrownJewel`] ONLY when the authority is reachable over a link
        /// that provably terminates at its WS-E `serve_authority` grammar endpoint (the INFO-1
        /// [`authority_serve`](Self::authority_serve) map) — a crown jewel reachable only over a raw
        /// splice is [`NodeRoute::Refuse`]d (never relay a mint/sign to a bare backend socket). Else,
        /// for a non-crown (data / control) authority: [`NodeRoute::RelayBackend`] over its backend
        /// feature-link ([`reachable`](Self::reachable)), or [`NodeRoute::Refuse`]. A HELD authority is
        /// NEVER relayed and a non-held one is NEVER served locally (design §4 item 5).
        pub(super) fn route(&self, surface: HostAuthority) -> NodeRoute {
            if self.held.contains(&surface) {
                return NodeRoute::Local(surface);
            }
            if surface.is_crown_jewel() {
                // INFO-1: a crown-jewel relay is sound ONLY over a verified grammar endpoint.
                return match self.authority_serve.get(&surface) {
                    Some(link) => NodeRoute::RelayCrownJewel {
                        authority: surface,
                        link: link.clone(),
                    },
                    None => NodeRoute::Refuse(surface),
                };
            }
            if surface == HostAuthority::ControlAdminApi {
                // P5-4: a cross-instance authorize relay is sound ONLY over a verified control-authorize
                // grammar endpoint — NEVER a raw splice (a decision relayed to a bare backend socket
                // would be an authz bypass), exactly as for a crown jewel above.
                return match self.control_authorize.get(&surface) {
                    Some(link) => NodeRoute::RelayControlAuthority {
                        authority: surface,
                        link: link.clone(),
                    },
                    None => NodeRoute::Refuse(surface),
                };
            }
            if super::is_served_data_plane_backend(surface) {
                // Phase-5: a served guest data-plane relay (backend.sql/blob/messaging) is sound ONLY
                // over a verified data-plane-serve grammar endpoint — a dedicated link, NEVER a raw
                // client-fd splice (a typed op relayed to a bare splice would interleave with spliced
                // fds AND bypass the serve loop's tenant enforcement), exactly as for a crown jewel /
                // control-authorize above. Consult the dedicated endpoint map ONLY — the SAME
                // [`super::derive_node_backend_dataplane_endpoints`] map the relayer builds its
                // [`BackendDataPlaneClient`] from in `run_backend`, so the ROUTED link and the CLIENT's
                // `link_name` CANNOT diverge; a served backend absent from the dedicated map is
                // [`Refuse`]d fail-closed (NEVER the generic `reachable` splice fallback, whose
                // purpose-agnostic mapping would route to a link no dedicated relay client exists for —
                // the live-only mismatch a `reachable` fallthrough would reintroduce).
                return match self.backend_dataplane.get(&surface) {
                    Some(link) => NodeRoute::RelayBackend {
                        authority: surface,
                        link: link.clone(),
                    },
                    None => NodeRoute::Refuse(surface),
                };
            }
            match self.reachable.get(&surface) {
                Some(link) => NodeRoute::RelayBackend {
                    authority: surface,
                    link: link.clone(),
                },
                None => NodeRoute::Refuse(surface),
            }
        }
    }

    /// The NODE-SCOPED wasm execution engine a node-self-host `exec.wasmtime` holder serves its OWN
    /// functions through (Phase-5 self-host — owner decision D4). It wraps one [`HandlerEngine`] built
    /// with the node's EXCLUSIVE compile cache (`<data_dir>/wasmtime-cache`, Landlock-exclusive to this
    /// instance), DISTINCT from the per-tenant guest templates: a template is a separate instance,
    /// instantiated on demand and scoped to ONE project (the guest boundary); this is the node's own
    /// engine, scoped to the NODE, serving the node's own functions. `Arc`-backed so the owning
    /// [`NodeServeHandler`] stays cheaply [`Clone`] across connection tasks.
    #[cfg(feature = "handlers")]
    #[derive(Clone)]
    pub(super) struct NodeOwnFnEngine {
        engine: std::sync::Arc<boatramp_handlers::HandlerEngine>,
    }

    #[cfg(feature = "handlers")]
    impl NodeOwnFnEngine {
        /// Invoke the node's OWN function on the node-scoped engine (compile + instantiate + call),
        /// returning the engine's answer. `Err(reason)` ⇒ a fail-closed 503 the caller surfaces. This
        /// is the minimal real node-own function (a fixed, in-binary, import-free component); serving
        /// the node's REAL functions (`wasi:http` + host interfaces) is the owner-gated follow-on.
        fn invoke(&self) -> Result<i32, String> {
            self.engine
                .invoke_node_own_probe()
                .map_err(|e| e.to_string())
        }

        /// A host-test node-scoped engine WITHOUT a persisted cache dir (the cache is a Landlock-live
        /// concern the lighthouse gate proves; a host test only needs the engine to compile + invoke
        /// the node-own function). Must run inside a Tokio runtime (the engine spawns an epoch ticker).
        #[cfg(test)]
        pub(super) fn in_memory_for_test() -> Self {
            Self {
                engine: std::sync::Arc::new(
                    boatramp_handlers::HandlerEngine::new(boatramp_handlers::Limits::default(), 1)
                        .expect("build an in-memory node-own function engine for the test"),
                ),
            }
        }
    }

    /// The node app-router HANDLER (design §Phase-5 P5-2/P5-3): the [`boatramp_http::Handler`] a
    /// data-holder instance constructs from its [`MaterializationGate`] + the live reachability map +
    /// the node data plane to serve the node's OWN serve path under `node_serve = node-self-host`,
    /// REPLACING [`MinimalHandler`]. For each request it decomposes the per-authority [`RequestPlan`]
    /// ([`classify_request`]), routes EACH sub-op through the authority-scoped [`NodeRoute`] decision,
    /// and EXECUTES it — serving a real read from the held data plane for a HELD data-plane READ
    /// surface, a node-own FUNCTION through the node-scoped engine for a HELD `exec.wasmtime`, and
    /// fail-closing every surface this cut does not yet serve (a client control mutation, a relay).
    /// Cheaply cloneable (the router is [`Clone`]; the data plane is `Arc`-backed) so it is cloned
    /// into each connection task.
    #[derive(Clone)]
    pub(super) struct NodeServeHandler {
        router: NodeServeRouter,
        data_plane: NodeDataPlane,
        /// The self-host control-plane authorizer — `Some` ONLY on an instance that HOLDS
        /// `control.admin-api` AND resolved a public trust root at stand-up. A control mutation serves
        /// ONLY through this (it holds the end-principal [`ContextVerifier`] + anti-replay cache); its
        /// ABSENCE fail-closes every mutation (a data-holder that is not also the control plane cannot
        /// authorize one). This is the compile-enforced missing-verifier refuse: [`SelfHostControlPlane`]
        /// cannot be constructed without a [`ContextVerifier`], and a mutation that finds `None` here
        /// returns 503 — there is NO serve path that authorizes a mutation without a verifier.
        control: Option<SelfHostControlPlane>,
        /// The P5-4 cross-instance authorize RELAY client — `Some` ONLY on an instance that does NOT
        /// hold `control.admin-api` locally but is wired to a `control.admin-api` control-authorize
        /// grammar endpoint over a verified link ([`derive_node_control_authorize_endpoints`]). A
        /// control mutation whose `authorize` sub-op routes to [`NodeRoute::RelayControlAuthority`] is
        /// driven over THIS client; its ABSENCE (or a link-name mismatch) fail-closes the mutation (a
        /// data-holder with no authorizer, local or relayed, cannot authorize one).
        control_relay: Option<ControlAuthorizeClient>,
        /// The NODE-SCOPED wasm execution engine for the node's OWN functions (Phase-5 self-host —
        /// owner decision D4) — `Some` ONLY on an instance that HOLDS `exec.wasmtime` under
        /// node-self-host (the node-own engine, NEVER a guest per-tenant template). Built ONCE at
        /// stand-up ([`build_self_host_backend_handler`]) with its EXCLUSIVE compile cache; a node-own
        /// function request serves through it ([`serve_node_function`](Self::serve_node_function)), and
        /// its ABSENCE fail-closes the request. `Arc`-backed so the handler stays cheaply [`Clone`].
        #[cfg(feature = "handlers")]
        node_fn_engine: Option<NodeOwnFnEngine>,
        /// The Phase-5 SERVED guest DATA-PLANE relay CLIENT MAP — one entry PER served data-plane
        /// backend (`backend.sql`/`backend.blob`/`backend.messaging`) this relayer is wired to over that
        /// backend's dedicated
        /// [`LinkPurpose::BackendDataPlaneServe`](boatramp_core::privsep::LinkPurpose::BackendDataPlaneServe)
        /// link ([`derive_node_backend_dataplane_endpoints`] — the SAME derivation
        /// [`NodeServeRouter::backend_dataplane`] routes on, so the route's link and the matched client's
        /// link cannot diverge). A served data-plane request whose surface routes to
        /// [`NodeRoute::RelayBackend`] is driven over the client FOR THAT AUTHORITY (whose link-name MUST
        /// match the routed link); a MISSING client for the authority / a link mismatch / a HELD-in-process
        /// backend ([`NodeRoute::Local`]) / a [`NodeRoute::Refuse`] all fail the request closed (the
        /// relayer NEVER holds the served backend in-process — the mediated-link invariant). Several
        /// authorities served by ONE holder over ONE link share ONE client (cheaply `Clone`d).
        backend_relays: BTreeMap<HostAuthority, BackendDataPlaneClient>,
        /// The P5-3-serve crown-jewel MINT/SIGN relay CLIENT MAP — one entry PER crown-jewel authority
        /// (`token.signer` and any future group-A signer) this control-plane instance is wired to over
        /// that authority's INFO-1-verified WS-E `serve_authority` grammar endpoint
        /// ([`derive_node_authority_serve_endpoints`] — the SAME derivation
        /// [`NodeServeRouter::authority_serve`] routes on, so the route's [`NodeRoute::RelayCrownJewel`]
        /// link and the matched client's link cannot diverge). A served control-plane mutation whose
        /// crown-jewel `mint`/`sign` sub-op routes to [`NodeRoute::RelayCrownJewel`] is driven over the
        /// client FOR THAT AUTHORITY (whose `link_name` MUST match the routed link); a MISSING client for
        /// the authority / a link mismatch / a non-crown route all fail the request closed (the serving
        /// instance NEVER mints in-process — the crown jewel is a SEPARATE instance reached only over the
        /// verified grammar; no key crosses the link). Several crown authorities served by ONE crown
        /// instance over ONE link share ONE client (cheaply `Clone`d).
        crown_mint_relays: BTreeMap<HostAuthority, CrownMintClient>,
        /// The Phase-5 SERVED guest DATA-PLANE composite server for the backends THIS instance HOLDS —
        /// `Some` iff a data-holder (built at stand-up by [`build_self_host_backend_handler`] for each
        /// held served backend: `backend.sql`/`backend.blob`/`backend.messaging`). A served data-plane
        /// request whose surface routes to [`NodeRoute::Local`] is served through THIS server in-process
        /// (the data-holder serving its OWN held backend, like the P5-2 read plane), under the SAME
        /// end-principal auth gate + structural tenant confinement as the relay path. The storage grouping
        /// forces `kv`+`blob`+`messaging` co-resident on the single `backend.kv` holder, so they are
        /// ALWAYS held → always local-served; only a SPLIT `backend.sql` relays. Its ABSENCE fail-closes a
        /// held served-backend request (defensive — a data-holder always builds it).
        local_data_plane: Option<BackendDataPlaneServer>,
    }

    impl NodeServeHandler {
        /// Construct the handler around the instance's [`NodeServeRouter`] + node data plane + the
        /// optional self-host control-plane authorizer (present iff the instance holds
        /// `control.admin-api` with a resolved trust root — see [`build_self_host_backend_handler`]).
        /// The node-scoped node-own-function engine + the served data-plane relay client map default to
        /// absent/empty; a node-self-host `exec.wasmtime` holder attaches the former with
        /// [`with_node_fn_engine`](Self::with_node_fn_engine), and a data-plane relayer the latter with
        /// [`with_backend_relays`](Self::with_backend_relays).
        pub(super) fn new(
            router: NodeServeRouter,
            data_plane: NodeDataPlane,
            control: Option<SelfHostControlPlane>,
            control_relay: Option<ControlAuthorizeClient>,
        ) -> Self {
            Self {
                router,
                data_plane,
                control,
                control_relay,
                #[cfg(feature = "handlers")]
                node_fn_engine: None,
                backend_relays: BTreeMap::new(),
                crown_mint_relays: BTreeMap::new(),
                local_data_plane: None,
            }
        }

        /// Attach the Phase-5 SERVED guest DATA-PLANE composite server for the backends THIS instance
        /// HOLDS (`Some` iff a data-holder). A held served-backend request then serves LOCALLY through it;
        /// absent, a held served-backend request fail-closes.
        #[must_use]
        pub(super) fn with_local_data_plane(
            mut self,
            server: Option<BackendDataPlaneServer>,
        ) -> Self {
            self.local_data_plane = server;
            self
        }

        /// Attach the Phase-5 SERVED guest DATA-PLANE relay client MAP (one entry per served data-plane
        /// backend this instance is wired to). A served data-plane request then relays over the client
        /// FOR ITS AUTHORITY; absent for that authority (or a routed-link mismatch), the request
        /// fail-closes.
        #[must_use]
        pub(super) fn with_backend_relays(
            mut self,
            relays: BTreeMap<HostAuthority, BackendDataPlaneClient>,
        ) -> Self {
            self.backend_relays = relays;
            self
        }

        /// Attach the P5-3-serve crown-jewel MINT/SIGN relay client MAP (one entry per crown-jewel
        /// authority this instance is wired to over its verified WS-E `serve_authority` grammar
        /// endpoint). A served control-plane mutation whose crown-jewel `mint`/`sign` sub-op routes to
        /// [`NodeRoute::RelayCrownJewel`] then drives the mint over the client FOR ITS AUTHORITY; absent
        /// for that authority (or a routed-link mismatch), the mutation fails closed (never a local mint).
        #[must_use]
        pub(super) fn with_crown_mint_relays(
            mut self,
            relays: BTreeMap<HostAuthority, CrownMintClient>,
        ) -> Self {
            self.crown_mint_relays = relays;
            self
        }

        /// Attach the NODE-SCOPED node-own-function engine (Phase-5 self-host — owner decision D4),
        /// `Some` iff this instance HOLDS `exec.wasmtime` under node-self-host. A node-own function
        /// request then serves through it; absent, a node-own function fail-closes.
        #[cfg(feature = "handlers")]
        #[must_use]
        pub(super) fn with_node_fn_engine(mut self, engine: Option<NodeOwnFnEngine>) -> Self {
            self.node_fn_engine = engine;
            self
        }

        /// Serve ONE classified request through the authority-scoped router (the live apply path). Takes
        /// the OWNED [`RequestPlan`] + `host` + the OWNED end-principal credential, all extracted from the
        /// request BEFORE any await, so the future holds no `&Request` across the await and stays `Send`
        /// (the `Handler` bound) — `http::Request<ReqBody>` is not `Sync`. Split out so host tests can
        /// drive it directly: it routes each of the plan's per-authority sub-ops and either serves the
        /// held read / the authorized mutation or fail-closes (never a stub 200 for a surface this cut
        /// does not serve).
        pub(super) async fn serve_request(
            &self,
            plan: RequestPlan,
            host: String,
            credential: Option<ControlMutationCredential>,
            body: Option<Vec<u8>>,
        ) -> boatramp_http::Response {
            match plan {
                RequestPlan::Read(surface) => self.serve_read(surface, host).await,
                RequestPlan::ControlMutation(mutation) => {
                    self.serve_control_mutation(mutation, host, credential, body)
                        .await
                }
                RequestPlan::NodeFunction(surface) => {
                    self.serve_node_function(surface, host, credential).await
                }
                RequestPlan::BackendDataPlane(route) => {
                    self.serve_backend_data_plane(route, body, host, credential)
                        .await
                }
            }
        }

        /// Serve a SERVED guest DATA-PLANE request (Phase-5 — the served `backend.*` data-plane relay),
        /// fail-closed-by-construction (classify → authority-scoped [`NodeRoute`] →
        /// execute-or-fail-closed, the P5-2/P5-3 shape; the mediated typed relay + serve-loop mirror the
        /// P5-4 control-authorize grammar). Parameterized over the served authority: the gate (steps 1-4)
        /// is IDENTICAL for `backend.sql`/`backend.blob`/`backend.messaging` — only the relayed op shape
        /// (step 5) + the rendered result differ. **This surface is INTERNAL-ONLY +
        /// END-PRINCIPAL-AUTHENTICATED (design §4 item 6):** a `/_node/{sql,blob,messaging}/*` request is
        /// reachable from the public listener, so a `Host`-header-derived tenant alone would let anyone
        /// who can reach the node name a tenant and reach its data. The steps CLOSE that: the served
        /// tenant is bound to a RE-VALIDATED end-principal credential, not the attacker-controlled `Host`
        /// alone. The steps:
        ///
        /// 1. **ROUTE: local-serve a HELD backend, relay a SPLIT one.** Route the served backend surface.
        ///    privsep's isolation boundary is *untrusted edge parser ↛ data-holder*; a data-holder serving
        ///    its OWN HELD backends in-process is exactly what the P5-2 read plane + the P5-3 control
        ///    mutation already do on the `backend.kv` holder — it is NOT a frontend holding a backend.
        ///    - [`NodeRoute::Local`] for a served data-plane backend ⇒ serve LOCALLY in-process via this
        ///      handler's held composite [`local_data_plane`](Self::local_data_plane) server (the storage
        ///      grouping forces `kv`+`blob`+`messaging` co-resident on the single `backend.kv` holder, so
        ///      they are ALWAYS held → always local-served). Held but no local plane ⇒ 503 (defensive).
        ///    - [`NodeRoute::RelayBackend`] for a SPLIT backend (e.g. `backend.sql` on its own instance) ⇒
        ///      RELAY over the dedicated data-plane-serve link that matches this handler's
        ///      [`backend_relays`](Self::backend_relays) client FOR THAT AUTHORITY (a non-matching link /
        ///      missing client fails closed; the relayer NEVER holds the split backend in-process — the
        ///      mediated-link invariant, over the dedicated verified endpoint, never a raw splice).
        ///    - A [`NodeRoute::Refuse`] (neither held nor reachable) ⇒ 503.
        /// 2. **DEFAULT-DENY AUTHENTICATION (requirement #1).** The request MUST present a signed
        ///    end-principal credential (bearer `AuthorityContext` + per-call nonce + PoP). An ABSENT
        ///    credential ⇒ 503 (so an unauthenticated external request is refused — the surface is
        ///    internal-only).
        /// 3. **VERIFIED TENANT (requirement #2 — NOT the Host header alone).** Resolve the request's
        ///    `(project, site)` owner + in-site tenant tag AUTHORITATIVELY from the held `backend.kv`
        ///    control plane ([`NodeDataPlane::resolve_tenant`] — host→owner, the SAME resolution the P5-2
        ///    read plane uses). The `host` is BOUND INTO the credential's PoP (step 4), so a compromised
        ///    relayer can no longer SUBSTITUTE a foreign host → foreign tenant. A host owned by nobody, a
        ///    domain carrying no tenant-context tag, or an unreadable store ⇒ 503.
        /// 4. **END-PRINCIPAL RE-VALIDATION + AUTHORIZATION (requirements #1 + #2).** Drive the SAME
        ///    [`authorize_local`](Self::authorize_local) chain the control-plane mutation path + the SQL
        ///    data plane use — re-validate context + per-call PoP (`cose::verify` + freshness +
        ///    holder-binding + a PoP bound to THIS exact op via [`control_mutation_pop_bytes`] over
        ///    `(method, path, host)`), anti-replay, token-revocation, and a DEFAULT-DENY `rights_for`
        ///    decision requiring `Site·{Read,Write}` scoped to the RESOLVED `<project>/<site>` — so the
        ///    served tenant is bound to the verified principal's PROVEN authority, NEVER a bare `Host`
        ///    assertion. Any failure ⇒ 503 BEFORE any relay. (The CROSS-INSTANCE relayed authorize for a
        ///    relayer that does NOT hold `backend.kv` locally is the flagged follow-on — this increment
        ///    authorizes on the `backend.kv` relayer, which holds the verifier + policy + revocation.)
        /// 5. **SERVE.** Build the typed [`BackendDataPlaneCall`] (the verified tenant + the
        ///    authority-specific op from the reserved path + the body), then — LOCAL: serve it against the
        ///    held composite server in-process; RELAY: forward it over the dedicated link to the split
        ///    holder. EITHER way it serves UNDER the verified tenant with ZERO cross-tenant reach
        ///    (tenant-qualified DB + RLS GUC + AST predicate for SQL; a scoped key-prefix for blob; a
        ///    scoped topic-prefix + host-stamped `signed_context` for messaging) and answers a bounded
        ///    reply. A served variant ⇒ the rendered response; `Refused` / a transport error ⇒ a hard 503.
        async fn serve_backend_data_plane(
            &self,
            route: BackendDataPlaneRoute,
            body: Option<Vec<u8>>,
            host: String,
            credential: Option<ControlMutationCredential>,
        ) -> boatramp_http::Response {
            let surface = route.authority;
            let surface_name = match surface {
                HostAuthority::BackendSql => "SQL data plane",
                HostAuthority::BackendBlob => "blob data plane",
                HostAuthority::BackendMessaging => "messaging data plane",
                _ => "backend data plane",
            };
            // The serve target decided at step 1, carried (CLONED client for relay) past the auth awaits.
            enum Serve {
                Local,
                Relay(BackendDataPlaneClient),
            }
            // (1) ROUTE: a HELD served backend → LOCAL serve (the data-holder serves its OWN backend
            // in-process, like the P5-2 read plane / P5-3 mutation); a SPLIT one → RELAY over the
            // dedicated client. The storage grouping forces kv+blob+messaging co-resident on the single
            // kv holder, so they are ALWAYS held → always local; backend.sql on its own instance relays.
            let node_route = self.router.route(surface);
            // `Serve::Relay` carries a CLONED client (cheap — the link is `Arc`-shared) so no borrow of
            // `self` is held across the auth awaits.
            let serve = match &node_route {
                NodeRoute::Local(authority) if super::is_served_data_plane_backend(*authority) => {
                    // HELD ⇒ local-serve iff this instance built a local plane for it (it does, for a
                    // data-holder — `build_self_host_backend_handler`). Absent ⇒ fail closed (defensive).
                    if self
                        .local_data_plane
                        .as_ref()
                        .is_some_and(|s| s.serves(surface))
                    {
                        Serve::Local
                    } else {
                        tracing::warn!(%host, surface = %surface.tag(), "[privsep] node-self-host data plane: held served backend with no local served plane — refusing fail-closed");
                        return fail_closed_response(&format!(
                            "{surface_name} refused: this instance holds {} but built no local served \
                             data plane for it — fail-closed",
                            surface.tag()
                        ));
                    }
                }
                NodeRoute::RelayBackend { authority, link } if authority.is_backend() => {
                    // SPLIT ⇒ relay over the dedicated client FOR THIS AUTHORITY (keyed on `surface` — the
                    // SAME `derive_node_backend_dataplane_endpoints` the router routes on, so the routed
                    // link and the matched client's link cannot diverge). A missing/mismatched client
                    // fails closed (the relayer NEVER holds the split backend in-process).
                    match self
                        .backend_relays
                        .get(&surface)
                        .filter(|r| r.link_name() == link)
                    {
                        Some(relay) => Serve::Relay(relay.clone()),
                        None => {
                            tracing::warn!(%host, %link, surface = %surface.tag(), "[privsep] node-self-host data plane: no relay client for the routed grammar-endpoint link/authority — refusing fail-closed");
                            return fail_closed_response(&format!(
                                "{surface_name} refused: the surface routes to a data-plane-serve endpoint \
                                 but this instance has no relay client wired to that link for this \
                                 authority — fail-closed"
                            ));
                        }
                    }
                }
                other => {
                    tracing::info!(
                        surface = %surface.tag(), route = ?other, %host,
                        "[privsep] node-self-host {surface_name}: surface neither held (local-serve) nor \
                         reachable over a dedicated data-plane-serve endpoint (relay) — refusing fail-closed"
                    );
                    return fail_closed_response(&format!(
                        "{surface_name} refused: the {} surface is neither held locally nor reachable \
                         over a dedicated data-plane-serve endpoint ({:?}) — fail-closed",
                        surface.tag(),
                        other
                    ));
                }
            };

            // (2) DEFAULT-DENY AUTHENTICATION (requirement #1): a served `/_node/*` data-plane op MUST
            // present an end-principal credential (bearer context + per-call nonce + PoP). Its ABSENCE
            // fail-closes BEFORE any control-plane read — an unauthenticated external request to the data
            // plane is refused, so the surface is internal-only (only a valid-credential holder reaches it).
            let Some(cred) = credential else {
                tracing::warn!(%host, surface = %surface.tag(), "[privsep] node-self-host data plane REFUSED: no end-principal credential relayed (default-deny)");
                return fail_closed_response(&format!(
                    "{surface_name} refused: no end-principal credential relayed (a bearer context \
                     token, a per-call nonce, and a proof-of-possession are REQUIRED — default-deny; the \
                     /_node/* namespace is internal-only + end-principal-authenticated)"
                ));
            };

            // (3) VERIFIED TENANT — resolved AUTHORITATIVELY from the held backend.kv control plane. The
            // `host` is BOUND INTO the credential's PoP (verified in step 4), so a compromised relayer can
            // no longer SUBSTITUTE a foreign host to name a foreign tenant.
            let owner = match self.data_plane.resolve_tenant(&host).await {
                TenantResolution::Resolved(owner) => owner,
                TenantResolution::NotFound => {
                    tracing::info!(%host, surface = %surface.tag(), "[privsep] node-self-host data plane: host resolves to no owner — refusing fail-closed (unverifiable tenant)");
                    return fail_closed_response(&format!(
                        "{surface_name} refused: the request host resolves to no registered deploy — no \
                         verifiable tenant (fail-closed)"
                    ));
                }
                TenantResolution::NoTenantContext => {
                    tracing::info!(%host, surface = %surface.tag(), "[privsep] node-self-host data plane: host resolves to an owner with NO tenant-context tag — refusing fail-closed");
                    return fail_closed_response(&format!(
                        "{surface_name} refused: the request host resolves to an owner that carries no \
                         in-site tenant context tag — no verifiable tenant (fail-closed, never an \
                         unscoped serve)"
                    ));
                }
                TenantResolution::Unavailable(why) => {
                    tracing::warn!(%host, surface = %surface.tag(), reason = %why, "[privsep] node-self-host data plane: tenant resolution failed — refusing fail-closed");
                    return fail_closed_response(&format!(
                        "{surface_name} refused: the tenant could not be resolved from the control plane \
                         (fail-closed): {why}"
                    ));
                }
            };

            // (4) END-PRINCIPAL RE-VALIDATION + AUTHORIZATION (requirements #1 + #2) — the SAME chain the
            // control-plane mutation path drives ([`authorize_local`]): re-validate the context + the
            // per-call PoP (bound to `(method, path, host)` — so the resolved tenant's host is sealed into
            // the credential), anti-replay, token-revocation, and a DEFAULT-DENY `rights_for` decision.
            // The required right is `Site·{Read,Write}` scoped to the RESOLVED `<project>/<site>` — a
            // read-class op needs `Site·Read`, a write-class `Site·Write` — so the served tenant is bound
            // to the verified principal's PROVEN authority over the host→owner the control plane resolved,
            // NEVER a bare `Host` assertion. A compromised relayer can present no credential that both
            // carries a PoP over a foreign host AND proves `Site·*` on that host's owner. Any failure ⇒ 503.
            let required_right = Right::new(
                Resource::Site,
                Some(format!("{}/{}", owner.project, owner.site)),
                if route.read_only {
                    Action::Read
                } else {
                    Action::Write
                },
            );
            let principal_label = match self
                .authorize_local(&cred, &host, &required_right, surface_name)
                .await
            {
                Ok(label) => label,
                Err(resp) => return resp,
            };

            // (5) Build the authority-specific op from the reserved path (the resource) + the request
            // body, then RELAY the typed call over the dedicated link; the holder serves UNDER the
            // verified tenant with ZERO cross-tenant reach and answers a bounded reply.
            let op = match surface {
                HostAuthority::BackendSql => {
                    // The SQL statement rides the request body; an absent/empty body is nothing to run.
                    let statement = match &body {
                        Some(b) if !b.is_empty() => match std::str::from_utf8(b) {
                            Ok(s) => s.to_string(),
                            Err(_) => {
                                return fail_closed_response(
                                    "SQL data plane refused: the request body (the SQL statement) is not \
                                     UTF-8",
                                );
                            }
                        },
                        _ => {
                            return fail_closed_response(
                                "SQL data plane refused: no SQL statement in the request body",
                            );
                        }
                    };
                    BackendDataPlaneOp::Sql(SqlDataPlaneOp {
                        statement,
                        read_only: route.read_only,
                    })
                }
                HostAuthority::BackendBlob => {
                    // The object KEY rides the reserved path; the body is the object (write only).
                    BackendDataPlaneOp::Blob(BlobDataPlaneOp {
                        key: route.resource.clone(),
                        write: !route.read_only,
                        body: if route.read_only { None } else { body },
                    })
                }
                HostAuthority::BackendMessaging => {
                    // The TOPIC rides the reserved path; the body is the payload (publish only).
                    BackendDataPlaneOp::Messaging(MessagingDataPlaneOp {
                        topic: route.resource.clone(),
                        publish: !route.read_only,
                        payload: if route.read_only { None } else { body },
                    })
                }
                other => {
                    return fail_closed_response(&format!(
                        "backend data plane refused: {} is not a served data-plane backend",
                        other.tag()
                    ));
                }
            };
            let call = BackendDataPlaneCall {
                authority: surface,
                project: owner.project.clone(),
                site: owner.site.clone(),
                tenant: owner.context.clone().unwrap_or_default(),
                op,
            };
            // LOCAL ⇒ serve against the held composite server in-process; RELAY ⇒ forward over the
            // dedicated link. Both answer a bounded tenant-confined reply (or a fail-closed refusal); a
            // relay transport error is itself a hard 503.
            let reply = match serve {
                Serve::Local => {
                    self.local_data_plane
                        .as_ref()
                        .expect("step 1 confirmed a local served plane for this surface")
                        .serve(&call)
                        .await
                }
                Serve::Relay(relay) => match relay.serve(call).await {
                    Ok(reply) => reply,
                    Err(why) => {
                        tracing::warn!(%host, surface = %surface.tag(), reason = %why, "[privsep] node-self-host data plane: the relay failed (unreachable/stalled holder / transport) — fail-closed");
                        return fail_closed_response(&format!(
                            "{surface_name} refused: the data-plane relay to the backend holder failed \
                             (an unreachable or unresponsive holder — fail-closed): {why}"
                        ));
                    }
                },
            };
            match &reply {
                BackendDataPlaneReply::Refused { .. } => {}
                _ => tracing::info!(
                    %host, surface = %surface.tag(), project = %owner.project, site = %owner.site, principal = %principal_label,
                    "[privsep] node-self-host data plane SERVED: served the op under the verified tenant \
                     (tenant-confined), for an authorized end principal"
                ),
            }
            match reply {
                BackendDataPlaneReply::Sql(result) => render_sql_data_plane_result(&result),
                BackendDataPlaneReply::Blob(result) => render_blob_data_plane_result(&result),
                BackendDataPlaneReply::Messaging(result) => {
                    render_messaging_data_plane_result(&result)
                }
                BackendDataPlaneReply::Refused { reason } => {
                    tracing::warn!(%host, surface = %surface.tag(), %reason, "[privsep] node-self-host data plane: the holder refused fail-closed");
                    fail_closed_response(&format!(
                        "{surface_name} refused by the backend holder: {reason}"
                    ))
                }
            }
        }

        /// Serve a NODE-OWN FUNCTION surface (Phase-5 self-host — owner decision D4). The owner decided
        /// node-own functions are INTERNAL-ONLY, so the `/_node/fn/*` surface is DEFAULT-DENY
        /// END-PRINCIPAL-AUTHENTICATED (design §4 item 6), exactly like the rest of the `/_node/*`
        /// namespace. An earlier version served it "authenticated by construction" (the node's OWN fixed
        /// component), but the surface is reachable from the PUBLIC listener, so an unauthenticated
        /// external request could invoke it. The gate now REFUSES one.
        ///
        /// Step one, DEFAULT-DENY AUTHENTICATION (requirement #1): the request MUST present a signed
        /// end-principal credential (bearer context + per-call nonce + PoP), RE-VALIDATED by
        /// [`authenticate_node_fn`](Self::authenticate_node_fn) — the SAME re-validation the control
        /// mutation uses (signature + freshness + holder-binding + per-call PoP + anti-replay). An
        /// absent / invalid / expired / replayed credential refuses fail-closed (503).
        ///
        /// Step two, ROUTE + SERVE: route the `exec.wasmtime` surface through the authority-scoped
        /// [`NodeServeRouter`]. A HELD `exec.wasmtime` is served LOCALLY by invoking the NODE-SCOPED
        /// engine (built ONCE at stand-up in [`build_self_host_backend_handler`], distinct from any
        /// per-tenant guest template); every other route — a RELAY to a non-held `exec.wasmtime` holder,
        /// or a REFUSE — fail-closes (503), never a stubbed 200. Relaying a node-own function to a split
        /// exec instance (the cross-instance exec relay) is the owner-gated follow-on.
        ///
        /// Token REVOCATION is checked (in [`authenticate_node_fn`]) ONLY when this serving instance also
        /// holds `backend.kv`, the revocation-marker authority. An `exec`-ONLY node-own-function holder
        /// has no revocation store, so for it the revocation check — and a fine-grained node-admin
        /// `rights_for` decision — is a flagged follow-on needing the cross-instance revocation/authorize
        /// relay, bounded meanwhile by the tightened freshness window.
        async fn serve_node_function(
            &self,
            surface: HostAuthority,
            host: String,
            credential: Option<ControlMutationCredential>,
        ) -> boatramp_http::Response {
            // (1) DEFAULT-DENY AUTHENTICATION — a node-own function request MUST present + re-validate an
            // end-principal credential; an absent/invalid one fail-closes (the surface is internal-only).
            let Some(cred) = credential else {
                tracing::warn!(%host, "[privsep] node-self-host node-own function REFUSED: no end-principal credential relayed (default-deny)");
                return fail_closed_response(
                    "node-own function refused: no end-principal credential relayed (a bearer context \
                     token, a per-call nonce, and a proof-of-possession are REQUIRED — default-deny; the \
                     /_node/* namespace is internal-only + end-principal-authenticated)",
                );
            };
            if let Err(resp) = self.authenticate_node_fn(&cred, &host).await {
                return resp;
            }

            // (2) ROUTE + SERVE.
            let route = self.router.route(surface);
            match &route {
                NodeRoute::Local(authority) if *authority == HostAuthority::ExecWasmtime => {
                    #[cfg(feature = "handlers")]
                    {
                        let Some(engine) = self.node_fn_engine.as_ref() else {
                            // HELD exec.wasmtime but no node-scoped engine built — a stand-up invariant
                            // break (build_self_host_backend_handler builds it for every held
                            // exec.wasmtime holder). Fail closed rather than serve without the engine.
                            tracing::warn!(
                                "[privsep] node-self-host: node-own function routed Local(exec.wasmtime) \
                                 but no node-scoped engine was built — refusing fail-closed"
                            );
                            return fail_closed_response(
                                "node-own function refused: this instance holds exec.wasmtime but built \
                                 no node-scoped engine (stand-up invariant break)",
                            );
                        };
                        // The invoke (compile + instantiate + call) is CPU-bound + synchronous; run it on
                        // the blocking pool so a cranelift compile never blocks an async worker.
                        let engine = engine.clone();
                        match tokio::task::spawn_blocking(move || engine.invoke()).await {
                            Ok(Ok(answer)) => {
                                tracing::info!(
                                    answer,
                                    "[privsep] node-self-host: served a NODE-OWN function through the \
                                     node-scoped exec.wasmtime engine (compile + instantiate + invoke \
                                     under the exec.wasmtime Landlock/seccomp profile)"
                                );
                                boatramp_http::response(
                                    200,
                                    format!(
                                        "boatramp privsep node-self-host node-own function \
                                         (exec.wasmtime): the node-scoped engine served answer={answer}\n"
                                    )
                                    .into_bytes(),
                                )
                            }
                            Ok(Err(why)) => {
                                tracing::warn!(reason = %why, "[privsep] node-self-host: node-own function invoke failed — refusing fail-closed");
                                fail_closed_response(&format!(
                                    "node-own function invoke failed on the node-scoped engine ({why})"
                                ))
                            }
                            Err(join) => {
                                tracing::warn!(error = %join, "[privsep] node-self-host: node-own function invoke task failed — refusing fail-closed");
                                fail_closed_response(
                                    "node-own function invoke task failed on the node-scoped engine",
                                )
                            }
                        }
                    }
                    #[cfg(not(feature = "handlers"))]
                    {
                        // No wasm engine in this build — a node-self-host exec.wasmtime holder already
                        // fail-closes at stand-up (`run_node_exec_engine_self_validation`), so this is
                        // unreachable in practice; refuse fail-closed for completeness.
                        fail_closed_response(
                            "node-own function refused: this build has no wasm execution engine (the \
                             handlers feature is off)",
                        )
                    }
                }
                other => {
                    tracing::info!(
                        surface = %surface.tag(),
                        route = ?other,
                        "[privsep] node-self-host: node-own function surface not served LOCALLY by this \
                         instance — refusing fail-closed (the cross-instance exec relay is the owner-gated \
                         follow-on)"
                    );
                    fail_closed_response(&format!(
                        "node-own function surface {} ({:?}) is not served by this node-self-host \
                         instance (a HELD exec.wasmtime serves locally; a relay is the follow-on)",
                        surface.tag(),
                        other
                    ))
                }
            }
        }

        /// Serve a P5-2 READ surface: a HELD `backend.kv` read is served from the held control-plane
        /// store; any other route (relay / refuse / a non-data held surface) fail-closes (503), never a
        /// stubbed 200 — the "no silent downgrade" invariant.
        async fn serve_read(
            &self,
            surface: HostAuthority,
            host: String,
        ) -> boatramp_http::Response {
            let route = self.router.route(surface);
            match &route {
                NodeRoute::Local(authority) if authority.is_backend() => {
                    match self.data_plane.resolve_domain(&host).await {
                        ReadOutcome::Resolved => boatramp_http::response(
                            200,
                            format!(
                                "boatramp privsep node-self-host read plane ({}): domain {host:?} \
                                 resolves\n",
                                authority.tag()
                            )
                            .into_bytes(),
                        ),
                        ReadOutcome::NotFound => boatramp_http::response(
                            404,
                            format!(
                                "boatramp privsep node-self-host read plane ({}): no deploy for \
                                 {host:?}\n",
                                authority.tag()
                            )
                            .into_bytes(),
                        ),
                        // A read-plane error is fail-closed (503) — never a degraded / empty 200.
                        ReadOutcome::Unavailable(why) => {
                            tracing::warn!(route = ?route, %host, reason = %why, "[privsep] node-self-host read plane: read failed — refusing fail-closed");
                            fail_closed_response(&format!(
                                "node read plane unavailable ({}): {why}",
                                authority.tag()
                            ))
                        }
                    }
                }
                other => {
                    tracing::info!(
                        surface = %surface.tag(),
                        route = ?other,
                        "[privsep] node-self-host: read surface not served by this instance — \
                         refusing fail-closed (relay reads are P5-4+)"
                    );
                    fail_closed_response(&format!(
                        "read surface {} ({:?}) is not served by this node-self-host instance",
                        surface.tag(),
                        other
                    ))
                }
            }
        }

        /// Serve a P5-3-serve control-plane MUTATION (design §4 item 6) — the SERVED, AUTHORIZED client
        /// mutation, fail-closed-by-construction. The decomposed [`ControlMutation`] is routed per-authority
        /// (INFO-2) and then, for a fully-LOCAL deploy/routing op, driven through the full authz chain:
        ///
        /// 1. **INFO-2/INFO-3 sub-op routing.** Route `authorize` (`control.admin-api`), `write`
        ///    (`backend.kv`), and any crown-jewel `mint` sub-op. ANY sub-op routing to `Refuse` fails the
        ///    WHOLE request closed (never a partial serve of the held half). A crown-jewel `mint` sub-op is
        ///    only ever `RelayCrownJewel` over an INFO-1-verified grammar endpoint (see
        ///    [`NodeServeRouter::route`]), and is now DRIVEN (P5-3-serve crown-mint-relay) by
        ///    [`serve_crown_mint`](Self::serve_crown_mint) — a DEDICATED path (a crown-jewel mint has no
        ///    `backend.kv` write; the minted token/signature IS the result) that re-validates the
        ///    end-principal at the authorize gate (local or relayed, `Tokens·Admin`) and relays the
        ///    client's OWN signed WS-E `AuthorityCall` to the crown jewel, which re-validates it AT THE
        ///    SIGNER and mints (no key crosses the link). The `authorize`/`write` of a non-mint mutation
        ///    is handled below: `authorize` either LOCAL or over the P5-4 relay; the `write` must be held
        ///    LOCALLY.
        /// 2. **End-principal verification, DEFAULT-DENY (requirement #1).** The mutation serves ONLY after
        ///    the inbound principal is re-validated via [`ContextVerifier::verify_context_and_pop`]
        ///    (`cose::verify` the role-bearer, alg-pinned to the public trust root, + the tightened
        ///    freshness bound + holder-binding + a per-call PoP bound to THIS exact mutation —
        ///    [`control_mutation_pop_bytes`]), re-validated EVERY call. No asserted-id trust: the
        ///    [`VerifiedPrincipal`] is the SOLE principal path. A missing credential / any verify failure
        ///    (bad sig / stale / no `cnf` / missing-or-bad PoP) ⇒ 503. A missing control plane (no verifier)
        ///    ⇒ 503 (compile-enforced: no [`SelfHostControlPlane`] ⇒ no serve path).
        /// 3. **Anti-replay (mechanism (b)).** A verbatim `(cti, nonce)` replay / cache saturation ⇒ 503.
        /// 4. **`control.admin-api` authorization, DEFAULT-DENY.** The verified principal must hold the
        ///    required control-plane [`Right`] for the op's target (the node's REAL RBAC — the policy
        ///    loaded from the held control-plane KV, else the default; fail-closed on a malformed policy).
        ///    No matching grant ⇒ 503.
        /// 5. **`backend.kv` write.** Apply the control-plane-store mutation (a routing upsert/delete, or
        ///    a token revocation) and CONFIRM it landed before replying 200 (or 404 for a token id that
        ///    matched nothing) — the write lands under the `backend.kv` Landlock profile.
        async fn serve_control_mutation(
            &self,
            mutation: ControlMutation,
            host: String,
            credential: Option<ControlMutationCredential>,
            body: Option<Vec<u8>>,
        ) -> boatramp_http::Response {
            let ControlMutation {
                authorize,
                write,
                mint,
                op,
            } = mutation;

            // (1) INFO-2: route EACH sub-op; a `Refuse` fails the WHOLE request closed (never a partial
            // serve of the held half). The crown-jewel `mint` sub-op is INFO-1-routed by `route`.
            let authorize_route = self.router.route(authorize);
            let write_route = self.router.route(write);
            let mint_route = mint.map(|c| (c, self.router.route(c)));
            let mut sub_ops: Vec<(&str, HostAuthority, &NodeRoute)> = vec![
                ("authorization", authorize, &authorize_route),
                ("data-write", write, &write_route),
            ];
            if let Some((c, r)) = &mint_route {
                sub_ops.push(("crown-jewel-mint", *c, r));
            }
            for (name, authority, route) in &sub_ops {
                if let NodeRoute::Refuse(_) = route {
                    tracing::warn!(
                        sub_op = name, surface = %authority.tag(), %host,
                        authorize_route = ?authorize_route, write_route = ?write_route, mint_route = ?mint_route,
                        "[privsep] node-self-host control mutation: a sub-op is neither held nor reachable \
                         (for a crown jewel: no INFO-1-verified serve_authority grammar endpoint) — \
                         refusing the WHOLE request fail-closed (INFO-2, never a partial serve)"
                    );
                    return fail_closed_response(&format!(
                        "control-plane mutation refused: the {name} sub-op ({}) is neither held nor \
                         reachable over a sound link in this composition (a crown-jewel sub-op requires a \
                         verified serve_authority grammar endpoint — INFO-1); the whole request fails \
                         closed, never a partial serve",
                        authority.tag()
                    ));
                }
            }

            // (1b) CROWN-JEWEL MINT/SIGN (P5-3-serve crown-mint-relay): a `mint`/`sign` sub-op is served
            // by DRIVING the WS-E `AuthorityCall` relay to the crown jewel (the `token.signer`) over the
            // INFO-1-verified `RelayCrownJewel` grammar endpoint. This is a DEDICATED path: a crown-jewel
            // mint has NO `backend.kv` write (the minted token/signature IS the result — `CrownMint`'s
            // `apply_control_op` errors, its `required_right` is the control-plane authorize gate only),
            // so it NEVER falls through to the `backend.kv` write path below. The `mint` sub-op was
            // already INFO-2-routed above (a `Refuse` already failed the whole request closed), so a
            // present `mint_route` here is a sound `RelayCrownJewel` over a verified endpoint.
            if let Some((mint_authority, mint_decision)) = mint_route {
                return self
                    .serve_crown_mint(
                        mint_authority,
                        &mint_decision,
                        &authorize_route,
                        &op,
                        host,
                        credential,
                        body,
                    )
                    .await;
            }
            // The `backend.kv` WRITE must be held LOCALLY (this instance IS the control-plane store
            // owner + its single writer). A cross-instance data-write relay is separate P5-4 work.
            if !matches!(write_route, NodeRoute::Local(w) if w.is_backend()) {
                return fail_closed_response(
                    "control-plane mutation refused: the backend.kv write sub-op is not held locally — a \
                     cross-instance data-write relay is the remaining P5-4 work",
                );
            }

            // DEFAULT-DENY: a mutation MUST present an end-principal credential (bearer + nonce + PoP),
            // whether the authorize decision is made LOCALLY or RELAYED (both re-validate it).
            let Some(cred) = credential else {
                tracing::warn!(%host, "[privsep] node-self-host control mutation REFUSED: no end-principal credential relayed (default-deny)");
                return fail_closed_response(
                    "control-plane mutation refused: no end-principal credential relayed (a bearer \
                     context token, a per-call nonce, and a proof-of-possession are REQUIRED — \
                     default-deny)",
                );
            };

            // The op must be a recognized, served deploy/routing mutation (default-deny on an unmapped
            // path — never guess an unmapped mutation into a write). Required for the LOCAL authz check
            // and the write below; the RELAYED authorizer re-derives it from the PoP-bound path itself.
            let required_right = match op.required_right() {
                Some(r) => r,
                None => {
                    tracing::warn!(%host, op = ?op, "[privsep] node-self-host control mutation REFUSED: unmapped/unsupported control-plane op (default-deny)");
                    return fail_closed_response(
                        "control-plane mutation refused: the request path is not a recognized, served \
                         deploy/routing operation (default-deny — the full /api/* map is the remaining work)",
                    );
                }
            };

            // AUTHORIZE — either LOCALLY (this instance HOLDS `control.admin-api`) or over the P5-4
            // cross-instance RELAY (the authorize sub-op routes to a verified control-authorize grammar
            // endpoint). Each branch re-validates the end-principal context + PoP, checks anti-replay +
            // revocation, and makes the `rights_for` decision; any failure fails the WHOLE request closed
            // BEFORE the write. On success it yields a non-secret principal label for the write log.
            let principal_label = match &authorize_route {
                NodeRoute::Local(_) => {
                    match self
                        .authorize_local(&cred, &host, &required_right, "control-plane mutation")
                        .await
                    {
                        Ok(label) => label,
                        Err(resp) => return resp,
                    }
                }
                NodeRoute::RelayControlAuthority { link, .. } => {
                    match self.authorize_relayed(&cred, &host, link).await {
                        Ok(label) => label,
                        Err(resp) => return resp,
                    }
                }
                other => {
                    tracing::warn!(%host, route = ?other, "[privsep] node-self-host control mutation REFUSED: the authorize sub-op routed to an unexpected decision (fail-closed)");
                    return fail_closed_response(
                        "control-plane mutation refused: the control.admin-api authorize sub-op is \
                         neither held locally nor reachable over a verified control-authorize grammar \
                         endpoint — fail-closed",
                    );
                }
            };

            // (5) `backend.kv` WRITE: apply the control-plane-store mutation + confirm it landed.
            match self.data_plane.apply_control_op(&op).await {
                Ok(ApplyOutcome::Applied(summary)) => {
                    tracing::info!(
                        %host, principal = %principal_label,
                        "[privsep] node-self-host control mutation SERVED: authorized control-plane \
                         write landed under the backend.kv Landlock profile ({summary})"
                    );
                    boatramp_http::response(
                        200,
                        format!(
                            "boatramp privsep node-self-host control plane: authorized mutation served \
                             ({summary})\n"
                        )
                        .into_bytes(),
                    )
                }
                // A resource the authorized mutation named does not exist (e.g. an unknown token id):
                // `404`, mirroring the monolith — NOT a fail-closed refuse (the principal WAS authorized
                // and the write path WAS reached).
                Ok(ApplyOutcome::NotFound(reason)) => {
                    tracing::info!(%host, principal = %principal_label, "[privsep] node-self-host control mutation: authorized, but the named resource does not exist ({reason})");
                    boatramp_http::response(
                        404,
                        format!("boatramp privsep node-self-host control plane: {reason}\n")
                            .into_bytes(),
                    )
                }
                Err(why) => {
                    tracing::warn!(%host, reason = %why, "[privsep] node-self-host control mutation: the authorized write failed — refusing fail-closed");
                    fail_closed_response(&format!(
                        "control-plane mutation refused: the authorized control-plane write failed \
                         ({why})"
                    ))
                }
            }
        }

        /// Serve a CROWN-JEWEL MINT/SIGN control-plane mutation (P5-3-serve crown-mint-relay — design §2
        /// P5-3 "the group-A crown-jewel relay: verified context + PoP on every mint/sign"). A mint op
        /// (e.g. `POST /api/tokens`) carries NO `backend.kv` write (the minted token/signature IS the
        /// result), so it is served on a DEDICATED path that never touches the write plane. The fail-
        /// closed chain, every link of which a Security reviewer checks (crown jewel — strict):
        ///
        /// 1. **Crown reach only over the verified grammar (INFO-1).** The `mint` sub-op must route to
        ///    [`NodeRoute::RelayCrownJewel`] over a link that PROVABLY terminates at the crown jewel's
        ///    WS-E `serve_authority` grammar endpoint ([`NodeServeRouter::route`] consults the INFO-1
        ///    `authority_serve` map, NEVER a raw splice). A non-`RelayCrownJewel` decision fails closed
        ///    (defensive — a crown jewel is NEVER co-resident with the control plane, so `Local` is
        ///    impossible, and `Refuse` was already caught in [`serve_control_mutation`]'s INFO-2 loop).
        /// 2. **End-principal credential REQUIRED (default-deny).** A mutation with no bearer + nonce +
        ///    PoP ⇒ 503 before any work (a frontend RCE cannot mint by naming a host).
        /// 3. **The op maps to a required control-plane `Right`** (`CrownMint` ⇒ `Tokens·Admin`; else
        ///    default-deny 503).
        /// 4. **AUTHORIZE the end principal at the serving instance, re-validated EVERY call** — reusing
        ///    the increment-2 primitives ([`authorize_local`](Self::authorize_local) when this instance
        ///    HOLDS `control.admin-api`, else [`authorize_relayed`](Self::authorize_relayed) over the
        ///    P5-4 control-authorize relay): `cose::verify` the context + the per-call PoP (bound to
        ///    `(op, method, path, host)`) + the tightened freshness bound + holder-binding + anti-replay +
        ///    token-revocation + a `rights_for` DEFAULT-DENY decision requiring `Tokens·Admin`. This is
        ///    the load-bearing guard that a compromised frontend/relayer cannot mint by ASSERTING an
        ///    authority it cannot prove — NEVER a relay-forwarded assertion. Any failure ⇒ 503 BEFORE the
        ///    crown jewel is reached.
        /// 5. **Obtain the ORIGINATING client's OWN signed WS-E [`AuthorityCall`]** from the request body
        ///    (the client signs the WS-E mint/sign request PoP with its holder (`cnf`) key — the key the
        ///    frontend does NOT hold; **producing it through the guest SDK is the cross-repo follow-on**,
        ///    and the in-repo live gate produces it with the `boatramp-core::cose` mint primitives). The
        ///    serving instance NEVER mints the context or the PoP (it holds neither key) — it forwards the
        ///    client's signed call. An absent / malformed body ⇒ 503.
        /// 6. **STRUCTURAL BINDING (no asserted authority).** The forwarded call's `context.token` MUST
        ///    equal the RE-VALIDATED authorize-gate bearer (`cred.token`) — so the principal the signer
        ///    will re-validate is EXACTLY the one the authorize gate authorized, never a foreign
        ///    principal a compromised frontend paired in (and the WS-E PoP must verify against THAT
        ///    token's own `cnf` at the signer anyway, so a swapped-principal call is refused at the
        ///    signer too). The request MUST require exactly the routed crown authority
        ///    (`request.required_authority() == Some(mint_authority)` — a `MintToken` for a `token.signer`
        ///    endpoint, never some other crown op). Either mismatch ⇒ 503.
        /// 7. **DRIVE the relay; the crown jewel re-validates AT THE SIGNER and mints.** Relay over the
        ///    [`CrownMintClient`] FOR the routed authority (whose `link_name` MUST match the routed link —
        ///    the SAME derivation the router routes on, so no divergence). The crown jewel's
        ///    [`AuthorityServe`] loop re-validates the WS-E context + per-call PoP + anti-replay +
        ///    revocation AND the handler's OWN subset check (the minted roles ⊆ the re-validated
        ///    principal's roles) before minting. **The reply carries NO key material — the
        ///    [`AuthorityResponse`] type admits no key-bearing variant (the compile tripwire); a
        ///    `Minted` reply is the token, a `Refused` a non-secret reason.** A missing relay client / a
        ///    link mismatch / a transport failure / a non-`Minted` reply all fail the mutation closed.
        #[allow(clippy::too_many_arguments)]
        async fn serve_crown_mint(
            &self,
            mint_authority: HostAuthority,
            mint_route: &NodeRoute,
            authorize_route: &NodeRoute,
            op: &ControlOp,
            host: String,
            credential: Option<ControlMutationCredential>,
            body: Option<Vec<u8>>,
        ) -> boatramp_http::Response {
            // (1) Crown reach ONLY over the INFO-1-verified grammar endpoint (a crown jewel is never held
            // locally by a control-plane instance — crown-jewel-exclusion — so `Local` is impossible, and
            // a `Refuse` was already caught; a non-`RelayCrownJewel` decision here is a defensive 503).
            let NodeRoute::RelayCrownJewel { link, .. } = mint_route else {
                tracing::warn!(%host, route = ?mint_route, "[privsep] node-self-host crown mint REFUSED: the mint sub-op did not route to a verified crown grammar endpoint (fail-closed)");
                return fail_closed_response(
                    "control-plane mint/sign op refused: the crown-jewel sub-op is not reachable over a \
                     verified serve_authority grammar endpoint (INFO-1) — fail-closed (no local mint by a \
                     non-signer instance)",
                );
            };

            // (2) DEFAULT-DENY: a mint MUST present an end-principal credential (bearer + nonce + PoP).
            let Some(cred) = credential else {
                tracing::warn!(%host, "[privsep] node-self-host crown mint REFUSED: no end-principal credential relayed (default-deny)");
                return fail_closed_response(
                    "control-plane mint/sign op refused: no end-principal credential relayed (a bearer \
                     context token, a per-call nonce, and a proof-of-possession are REQUIRED — \
                     default-deny)",
                );
            };

            // (3) The op must map to a served control-plane Right (a mint is `Tokens·Admin`, the monolith
            // `/api/tokens` gate); an unmapped op is default-deny (never guessed into a mint).
            let Some(required_right) = op.required_right() else {
                tracing::warn!(%host, op = ?op, "[privsep] node-self-host crown mint REFUSED: unmapped/unsupported mint op (default-deny)");
                return fail_closed_response(
                    "control-plane mint/sign op refused: the request path is not a recognized, served \
                     mint/sign operation (default-deny)",
                );
            };

            // (4) AUTHORIZE the end principal at the serving instance (reuse the increment-2 re-validation
            // — NEVER a relay-forwarded assertion). LOCAL when this instance HOLDS `control.admin-api`,
            // else over the P5-4 control-authorize relay. Either branch re-validates the context + PoP +
            // anti-replay + revocation + the `rights_for(Tokens·Admin)` decision; any failure fails the
            // WHOLE mint closed BEFORE the crown jewel is reached.
            let principal_label = match authorize_route {
                NodeRoute::Local(_) => {
                    match self
                        .authorize_local(&cred, &host, &required_right, "control-plane mint/sign")
                        .await
                    {
                        Ok(label) => label,
                        Err(resp) => return resp,
                    }
                }
                NodeRoute::RelayControlAuthority {
                    link: authz_link, ..
                } => match self.authorize_relayed(&cred, &host, authz_link).await {
                    Ok(label) => label,
                    Err(resp) => return resp,
                },
                other => {
                    tracing::warn!(%host, route = ?other, "[privsep] node-self-host crown mint REFUSED: the authorize sub-op routed to an unexpected decision (fail-closed)");
                    return fail_closed_response(
                        "control-plane mint/sign op refused: the control.admin-api authorize sub-op is \
                         neither held locally nor reachable over a verified control-authorize grammar \
                         endpoint — fail-closed",
                    );
                }
            };

            // (5) Obtain the ORIGINATING client's OWN signed WS-E `AuthorityCall` from the request body.
            // The serving instance NEVER mints the context or the per-call PoP (it holds neither the
            // issuer key nor the holder key) — it forwards the client's signed call VERBATIM. Producing
            // the WS-E mint-request PoP through the guest SDK is the cross-repo follow-on; absent (the
            // common case today) ⇒ fail-closed.
            let Some(raw) = body.filter(|b| !b.is_empty()) else {
                tracing::warn!(%host, principal = %principal_label, "[privsep] node-self-host crown mint REFUSED: no WS-E mint call relayed in the request body (the guest-SDK mint-request PoP is the cross-repo follow-on) — fail-closed");
                return fail_closed_response(
                    "control-plane mint/sign op refused: no crown-jewel mint call relayed (the request \
                     body must carry the originating client's own signed WS-E AuthorityCall — its \
                     mint-request proof-of-possession, signed with the client's holder key; producing it \
                     through the guest SDK is the cross-repo follow-on) — fail-closed",
                );
            };
            let call: AuthorityCall = match serde_json::from_slice(&raw) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(%host, principal = %principal_label, error = %e, "[privsep] node-self-host crown mint REFUSED: malformed WS-E mint call in the request body (fail-closed)");
                    return fail_closed_response(
                        "control-plane mint/sign op refused: the relayed crown-jewel mint call is \
                         malformed (expected the originating client's signed WS-E AuthorityCall) — \
                         fail-closed",
                    );
                }
            };

            // (6) STRUCTURAL BINDING — no asserted authority. The forwarded call's context MUST be the
            // SAME re-validated end-principal bearer the authorize gate validated (so the principal the
            // signer re-validates is EXACTLY the authorized one, never a foreign principal a compromised
            // frontend paired in — the signer would reject a PoP that does not match THIS token's `cnf`
            // anyway, but we refuse the cross-pairing here, before reaching the crown jewel). And the
            // request MUST require exactly the routed crown authority (a `MintToken` for a `token.signer`).
            if call.context.token != cred.token {
                tracing::warn!(%host, principal = %principal_label, "[privsep] node-self-host crown mint REFUSED: the relayed mint call's context is not the re-validated end-principal bearer (cross-pairing) — fail-closed");
                return fail_closed_response(
                    "control-plane mint/sign op refused: the relayed crown-jewel mint call's context \
                     token does not match the re-validated end-principal credential — a mint call may \
                     only be driven for the SAME principal the authorize gate validated (fail-closed)",
                );
            }
            if call.request.required_authority() != Some(mint_authority) {
                tracing::warn!(%host, principal = %principal_label, requested = ?call.request.required_authority(), routed = %mint_authority.tag(), "[privsep] node-self-host crown mint REFUSED: the relayed mint request does not require the routed crown authority (fail-closed)");
                return fail_closed_response(
                    "control-plane mint/sign op refused: the relayed crown-jewel request does not require \
                     the routed crown authority (a POST /api/tokens mint must be a token.signer MintToken) \
                     — fail-closed",
                );
            }

            // (7) DRIVE the relay over the client FOR the routed authority (whose link MUST match the
            // routed link — the SAME `derive_node_authority_serve_endpoints` the router routes on, so a
            // route can never name a link this instance built no client for). The crown jewel re-validates
            // the WS-E context + per-call PoP + anti-replay + revocation AND its OWN subset check AT THE
            // SIGNER, then mints. No key crosses the link (the `AuthorityResponse` type-foreclosure).
            let Some(relay) = self
                .crown_mint_relays
                .get(&mint_authority)
                .filter(|r| r.link_name() == link)
            else {
                tracing::warn!(%host, principal = %principal_label, %link, authority = %mint_authority.tag(), "[privsep] node-self-host crown mint REFUSED: no crown-mint relay client for the routed grammar-endpoint link (fail-closed)");
                return fail_closed_response(
                    "control-plane mint/sign op refused: the mint sub-op routes to a crown-jewel grammar \
                     endpoint but this instance has no relay client wired to that link — fail-closed",
                );
            };
            match relay.mint(call).await {
                Ok(AuthorityResponse::Minted { token }) => {
                    tracing::info!(
                        %host, principal = %principal_label, authority = %mint_authority.tag(),
                        "[privsep] node-self-host crown mint SERVED: an authorized control-plane mint \
                         relayed to the crown jewel + returned a minted token (no key — the \
                         AuthorityResponse type forecloses key material)"
                    );
                    boatramp_http::response(
                        200,
                        format!(
                            "boatramp privsep node-self-host control plane: authorized mint served \
                             (token.signer)\n{token}\n"
                        )
                        .into_bytes(),
                    )
                }
                Ok(AuthorityResponse::Refused { reason }) => {
                    tracing::warn!(%host, principal = %principal_label, %reason, "[privsep] node-self-host crown mint REFUSED: the crown jewel refused the mint fail-closed");
                    fail_closed_response(&format!(
                        "control-plane mint/sign op refused: the crown jewel refused the mint ({reason})"
                    ))
                }
                Ok(_other) => {
                    // A reply for a MintToken is ONLY `Minted`/`Refused`; any other variant is a protocol
                    // surprise — refuse fail-closed. CRUCIALLY, NO `AuthorityResponse` variant carries key
                    // material (the type-level exfiltration foreclosure), so even an unexpected reply can
                    // never leak the signing key; we simply never serve it.
                    tracing::warn!(%host, principal = %principal_label, "[privsep] node-self-host crown mint REFUSED: the crown jewel returned an unexpected (non-mint) reply variant — fail-closed (no key can cross: the AuthorityResponse type forecloses it)");
                    fail_closed_response(
                        "control-plane mint/sign op refused: the crown jewel returned an unexpected reply \
                         to the mint request — fail-closed",
                    )
                }
                Err(why) => {
                    tracing::warn!(%host, principal = %principal_label, reason = %why, "[privsep] node-self-host crown mint REFUSED: the crown-mint relay failed (unreachable/unresponsive signer / transport) — fail-closed");
                    fail_closed_response(&format!(
                        "control-plane mint/sign op refused: the crown-jewel mint relay failed (an \
                         unreachable or unresponsive token.signer — fail-closed): {why}"
                    ))
                }
            }
        }

        /// The LOCAL end-principal re-validation + authorize decision — the SINGLE primitive BOTH the
        /// control-plane `/api/*` MUTATION path AND the served `/_node/*` DATA-PLANE path drive on an
        /// instance that holds the end-principal verifier + the `backend.kv` policy/revocation store. The
        /// original P5-3-serve chain, parameterized on the `required_right` + a `surface` label (for
        /// accurate logs/messages): re-validate the end-principal context + PoP (requirement #1, every
        /// call — the PoP binds `(op, method, path, host)` so the request's host is SEALED into the
        /// credential), anti-replay, token-revocation (M1, read live from the held `backend.kv`), and the
        /// `rights_for` DEFAULT-DENY decision under the authoritative policy. `Ok(principal_id)` ⇒
        /// authorized; `Err(response)` ⇒ a fail-closed 503 the caller returns verbatim. No key, no serve
        /// without a verifier (the compile-enforced missing-verifier refuse: no [`SelfHostControlPlane`]
        /// ⇒ 503). This is the re-validation path the data plane REUSES verbatim — NOT a second scheme.
        async fn authorize_local(
            &self,
            cred: &ControlMutationCredential,
            host: &str,
            required_right: &Right,
            surface: &str,
        ) -> Result<String, boatramp_http::Response> {
            // (2) The end-principal authorizer MUST be present (a trust-root verifier resolved at
            // stand-up — built for a control.admin-api holder, a data-plane relayer, or a node-own-fn
            // holder). Its ABSENCE fail-closes (compile-enforced missing-verifier: no verifier, no serve).
            let Some(control) = self.control.as_ref() else {
                return Err(fail_closed_response(&format!(
                    "{surface} refused: this instance has no end-principal authorizer (no public trust \
                     root resolved to re-validate the end principal) — fail-closed (no verifier, no serve)"
                )));
            };

            let now = now_unix();

            // (2c) END-PRINCIPAL VERIFICATION (requirement #1), re-validated EVERY call. The PoP binds to
            // THIS exact request (op + method + path + the request Host) so a frontend RCE can neither
            // assert authority it cannot prove nor forge/replay a different request under an observed
            // context. `VerifiedPrincipal` is the SOLE principal path.
            let pop_req_bytes = control_mutation_pop_bytes(&cred.method, &cred.path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &cred.token,
                nonce: cred.nonce,
                request_bytes: &pop_req_bytes,
            };
            let context = AuthorityContext::from_token(cred.token.clone());
            let principal = match control
                .verifier
                .verify_context_and_pop(&context, &cred.pop, now, &binding)
            {
                Ok(p) => p,
                Err(rejection) => {
                    tracing::warn!(%host, %surface, reason = %rejection.reason(), "[privsep] node-self-host REFUSED: end-principal did not re-validate (fail-closed)");
                    return Err(fail_closed_response(&format!(
                        "{surface} refused: end-principal verification failed ({})",
                        rejection.reason()
                    )));
                }
            };

            // (3) Anti-replay (mechanism (b)): a verbatim (cti, nonce) replay / saturation is refused.
            let cti = principal.token().cti.clone();
            if control.replay.check_and_record(&cti, cred.nonce, now) != ReplayDecision::Fresh {
                tracing::warn!(%host, %surface, "[privsep] node-self-host REFUSED: anti-replay (duplicate nonce or cache saturated)");
                return Err(fail_closed_response(&format!(
                    "{surface} refused: anti-replay (duplicate call or cache saturated)"
                )));
            }

            // (4a) TOKEN-REVOCATION CHECK (parity with the monolith's EVERY-request revocation gate —
            // `crate::auth::AuthInner::revocation` / `is_revoked_or_unreadable`, boatramp-server/auth.rs).
            // This instance HOLDS `backend.kv`, so it reads the LIVE `authz/revoked/<cti>` marker DIRECTLY
            // from the same store the policy read + the write use. FAIL-CLOSED on present-OR-unreadable
            // (shed, MF-4), never silently honored.
            self.check_revocation(&cti, host).await?;

            // (4) AUTHORIZATION, DEFAULT-DENY: the verified principal must hold the required Right for the
            // op's target, per the node's REAL RBAC (the SAME policy the monolith reads from backend.kv).
            let policy = match self.data_plane.load_authz_policy().await {
                Ok(p) => p,
                Err(why) => {
                    tracing::warn!(%host, %surface, reason = %why, "[privsep] node-self-host REFUSED: authz policy unavailable (fail-closed)");
                    return Err(fail_closed_response(&format!(
                        "{surface} refused: authz policy unavailable ({why})"
                    )));
                }
            };
            // (I1 parity) NORMALIZE the verified grants BEFORE expanding them to rights.
            let roles = policy.normalize_grants(&principal.token().roles);
            if !policy.rights_for(&roles).allows(required_right) {
                tracing::warn!(
                    %host, %surface, principal = %principal.principal_id(), required = ?required_right,
                    "[privsep] node-self-host REFUSED: the verified principal is not authorized \
                     (default-deny)"
                );
                return Err(fail_closed_response(&format!(
                    "{surface} refused: the verified principal is not authorized for {} (default-deny)",
                    required_right.resource
                )));
            }
            Ok(principal.principal_id())
        }

        /// Authenticate a NODE-OWN FUNCTION request (`/_node/fn/*`) — the DEFAULT-DENY end-principal gate
        /// (design §4 item 6), reusing the SAME re-validation primitives as [`authorize_local`] (NOT a
        /// second scheme): `cose::verify` the context + the per-call PoP (bound to `(op, method, path,
        /// host)` via [`control_mutation_pop_bytes`]) + the tightened freshness bound + holder-binding,
        /// then anti-replay on `(cti, nonce)`. A node-own function is the node's OWN code (not per-tenant
        /// data), so there is no tenant to resolve + no per-tenant `rights_for`; the gate's job is to
        /// refuse an UNAUTHENTICATED external caller. `Ok(principal_id)` ⇒ a re-validated principal;
        /// `Err(response)` ⇒ a fail-closed 503. The verifier's ABSENCE fail-closes (no verifier, no serve).
        ///
        /// **Token REVOCATION + a fine-grained node-admin `rights_for` decision are a FLAGGED FOLLOW-ON**
        /// for an `exec`-ONLY node-own-function holder: it has no `backend.kv` revocation-marker / policy
        /// store (the mediated-link invariant), so enforcing them needs the cross-instance
        /// revocation/authorize relay (the same owner-gated cross-instance exec relay this surface already
        /// defers). Meanwhile the tightened freshness bound ([`DEFAULT_CONTEXT_MAX_AGE_SECS`]) bounds a
        /// revoked-but-still-fresh token's window. When the serving instance ALSO holds `backend.kv` (a
        /// co-resident composition), revocation IS checked here against the live marker.
        async fn authenticate_node_fn(
            &self,
            cred: &ControlMutationCredential,
            host: &str,
        ) -> Result<String, boatramp_http::Response> {
            let Some(control) = self.control.as_ref() else {
                return Err(fail_closed_response(
                    "node-own function refused: this instance has no end-principal authorizer (no public \
                     trust root resolved to re-validate the end principal) — fail-closed (no verifier, no \
                     serve)",
                ));
            };
            let now = now_unix();
            let pop_req_bytes = control_mutation_pop_bytes(&cred.method, &cred.path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &cred.token,
                nonce: cred.nonce,
                request_bytes: &pop_req_bytes,
            };
            let context = AuthorityContext::from_token(cred.token.clone());
            let principal = match control
                .verifier
                .verify_context_and_pop(&context, &cred.pop, now, &binding)
            {
                Ok(p) => p,
                Err(rejection) => {
                    tracing::warn!(%host, reason = %rejection.reason(), "[privsep] node-self-host node-own function REFUSED: end-principal did not re-validate (fail-closed)");
                    return Err(fail_closed_response(&format!(
                        "node-own function refused: end-principal verification failed ({})",
                        rejection.reason()
                    )));
                }
            };
            let cti = principal.token().cti.clone();
            if control.replay.check_and_record(&cti, cred.nonce, now) != ReplayDecision::Fresh {
                tracing::warn!(%host, "[privsep] node-self-host node-own function REFUSED: anti-replay (duplicate nonce or cache saturated)");
                return Err(fail_closed_response(
                    "node-own function refused: anti-replay (duplicate call or cache saturated)",
                ));
            }
            // Token-revocation ONLY when this serving instance holds the backend.kv revocation markers;
            // an exec-only holder has none (the cross-instance revocation relay is the flagged follow-on).
            if matches!(self.data_plane, NodeDataPlane::Deploy(_)) {
                self.check_revocation(&cti, host).await?;
            }
            Ok(principal.principal_id())
        }

        /// The P5-4 CROSS-INSTANCE authorize decision (this instance holds `backend.kv` but NOT
        /// `control.admin-api`): DRIVE the relay to the control-authorize grammar endpoint. The end-
        /// principal context + per-call PoP are re-validated AT THE DESTINATION (the authorizer re-runs
        /// `cose::verify` + the PoP check + anti-replay + `rights_for` on the client's OWN signed
        /// credential — never a relay-forwarded assertion). The REVOCATION check stays HERE (this
        /// instance is the `backend.kv`/revocation-marker authority; it checks `authz/revoked/<cti>` on
        /// the `cti` the authorizer verified — reusing [`boatramp_core::authz::revoked_key`]). The
        /// operator's EFFECTIVE policy is SOURCED HERE from the held `backend.kv` (INFO-B — the
        /// control→backend policy-read orchestrator: this instance is the store authority, so it reads
        /// the operator's own doc from [`POLICY_KEY`] via [`NodeDataPlane::load_custom_authz_policy`] and
        /// conveys it to the authorizer as the policy to decide under, custom-or-default) — so a relayed
        /// decision matches the local [`authorize_local`] one. Fail-closed on: no relay client / a link
        /// mismatch, an UNREADABLE / MALFORMED policy doc, a DENIED / REFUSED decision, an unreachable
        /// authorizer, or a revoked/unreadable marker. `Ok(label)` ⇒ authorized.
        async fn authorize_relayed(
            &self,
            cred: &ControlMutationCredential,
            host: &str,
            link: &str,
        ) -> Result<String, boatramp_http::Response> {
            // The relay client MUST be present AND wired to THIS link (the router resolved the authorize
            // to a verified control-authorize grammar endpoint; the handler must relay over the SAME
            // link). Its absence / a mismatch fail-closes (a data-holder with no reachable authorizer).
            let Some(relay) = self
                .control_relay
                .as_ref()
                .filter(|r| r.link_name() == link)
            else {
                tracing::warn!(%host, %link, "[privsep] node-self-host control mutation REFUSED: no control-authorize relay client for the routed grammar-endpoint link (fail-closed)");
                return Err(fail_closed_response(
                    "control-plane mutation refused: the control.admin-api authorize sub-op routes to a \
                     control-authorize grammar endpoint but this instance has no relay client wired to \
                     that link — fail-closed",
                ));
            };

            // SOURCE THE OPERATOR POLICY (INFO-B — the control→backend policy-read orchestrator). This
            // instance IS the backend.kv store authority, so it reads the operator's OWN authz policy doc
            // from the SAME POLICY_KEY the monolith + the local `authorize_local` read — NEVER from the
            // client's request. A stored CUSTOM doc is conveyed to the split authorizer as the policy to
            // decide under (closing the earlier over-restriction where ANY custom doc 503'd this path);
            // its ABSENCE conveys `Default` (the authorizer uses its OWN trusted default — no policy
            // crosses the link in the common case). An UNREADABLE / MALFORMED doc FAILS CLOSED HERE
            // (M1 discipline) — never relayed, never under-enforced (defaulting could be more permissive
            // than the operator's real/unparseable policy).
            let relayed_policy = match self.data_plane.load_custom_authz_policy().await {
                Ok(Some(policy)) => RelayedPolicy::Custom(policy),
                Ok(None) => RelayedPolicy::Default,
                Err(why) => {
                    tracing::warn!(%host, reason = %why, "[privsep] node-self-host control mutation REFUSED: could not source the operator authz policy from the held backend.kv for the cross-instance authorize relay (fail-closed)");
                    return Err(fail_closed_response(&format!(
                        "control-plane mutation refused: could not read the operator authz policy doc \
                         from the control-plane store to authorize the relayed mutation (fail-closed, \
                         never under-enforced): {why}"
                    )));
                }
            };

            // RELAY: the authorizer re-validates the end-principal context + PoP AT THE DESTINATION,
            // checks anti-replay, re-derives the required Right from the PoP-bound method+path, and
            // answers the `rights_for` decision UNDER THE OPERATOR POLICY sourced above. A transport
            // failure / an unreachable holder ⇒ 503.
            let cti = match relay.authorize(cred, host, relayed_policy).await {
                Ok(ControlAuthorizeReply::Allowed { cti }) => cti,
                Ok(ControlAuthorizeReply::Denied) => {
                    tracing::warn!(%host, "[privsep] node-self-host control mutation REFUSED: the cross-instance authorizer DENIED (default-deny)");
                    return Err(fail_closed_response(
                        "control-plane mutation refused: the verified principal is not authorized \
                         (default-deny, decided by the cross-instance control.admin-api authorizer)",
                    ));
                }
                Ok(ControlAuthorizeReply::Refused { reason }) => {
                    tracing::warn!(%host, %reason, "[privsep] node-self-host control mutation REFUSED: the cross-instance authorizer refused fail-closed");
                    return Err(fail_closed_response(&format!(
                        "control-plane mutation refused: the cross-instance control.admin-api authorizer \
                         refused ({reason})"
                    )));
                }
                Err(why) => {
                    tracing::warn!(%host, reason = %why, "[privsep] node-self-host control mutation REFUSED: the control-authorize relay failed (unreachable holder / transport) — fail-closed");
                    return Err(fail_closed_response(&format!(
                        "control-plane mutation refused: the cross-instance authorize relay failed \
                         (an unreachable or unresponsive control.admin-api holder — fail-closed): {why}"
                    )));
                }
            };

            // REVOCATION at the backend.kv holder (M1 parity), on the `cti` the authorizer VERIFIED.
            // This instance holds the authoritative `authz/revoked/<cti>` markers; FAIL-CLOSED on
            // present-OR-unreadable (shed, MF-4). (The authorizer re-validated the PRINCIPAL; this node
            // enforces its REVOCATION — the two authority holders each own their fact.)
            self.check_revocation(&cti, host).await?;
            Ok(format!("cti={cti} (cross-instance authorize)"))
        }

        /// The shared TOKEN-REVOCATION gate (M1): read the LIVE `authz/revoked/<cti>` marker from the
        /// held `backend.kv` and FAIL-CLOSED on present (revoked) OR unreadable (shed, MF-4) — never
        /// silently honored. `Ok(())` ⇒ not revoked; `Err(response)` ⇒ the fail-closed 503.
        async fn check_revocation(
            &self,
            cti: &str,
            host: &str,
        ) -> Result<(), boatramp_http::Response> {
            match self.data_plane.revocation_status(cti).await {
                RevocationStatus::NotRevoked => Ok(()),
                RevocationStatus::Revoked => {
                    tracing::warn!(%host, "[privsep] node-self-host control mutation REFUSED: the end-principal token is revoked (an authz/revoked/<cti> marker is present) — fail-closed");
                    Err(fail_closed_response(
                        "control-plane mutation refused: the end-principal token is revoked",
                    ))
                }
                RevocationStatus::Unreadable(why) => {
                    tracing::warn!(%host, reason = %why, "[privsep] node-self-host control mutation REFUSED: the token-revocation marker could not be read — shed fail-closed (MF-4), never silently honored");
                    Err(fail_closed_response(&format!(
                        "control-plane mutation refused: the token-revocation marker could not be read \
                         (fail-closed / shed, never silently honored): {why}"
                    )))
                }
            }
        }
    }

    /// The end-principal credential a control-plane mutation carries, extracted from the HTTP request
    /// headers SYNCHRONOUSLY (before any await, since the request is not `Sync`). All three parts are
    /// REQUIRED (default-deny — [`NodeServeHandler::serve_control_mutation`] refuses a `None`): a signed
    /// bearer CONTEXT token, a per-call NONCE, and a per-call proof-of-possession (PoP). The `method` +
    /// `path` are captured too (the PoP binds to them via [`control_mutation_pop_bytes`], so a captured
    /// proof cannot be re-paired with a different method / path).
    pub(super) struct ControlMutationCredential {
        pub token: String,
        pub nonce: u128,
        pub pop: String,
        pub method: String,
        pub path: String,
    }

    /// The HTTP headers the node's own `/api/*` end principal relays its credential in (design §4 item
    /// 6). `Authorization: Bearer <token>` is the standard bearer; the per-call nonce + PoP ride in
    /// `boatramp-privsep-*` headers (lower-case per HTTP/2). These mirror the WS-E [`AuthorityCall`]
    /// fields over HTTP — there is no asserted-id field, only the signed, PoP-bound credential.
    const CONTROL_POP_NONCE_HEADER: &str = "boatramp-privsep-nonce";
    const CONTROL_POP_HEADER: &str = "boatramp-privsep-pop";

    /// Extract the end-principal credential from a control-plane mutation request (synchronous — no
    /// await; the request is not `Sync`). Returns `None` (⇒ default-deny 503) unless ALL of a bearer
    /// context token, a well-formed per-call nonce, and a PoP are present. The `method`/`path` are the
    /// request's own, captured for the PoP binding.
    fn extract_control_credential(
        req: &boatramp_http::Request,
    ) -> Option<ControlMutationCredential> {
        let header = |name: &str| -> Option<String> {
            req.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        };
        let token = header("authorization").and_then(|v| {
            // `Bearer <token>` (case-insensitive scheme), else the bare value.
            v.split_once(' ')
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
                .map(|(_, tok)| tok.trim().to_string())
                .filter(|t| !t.is_empty())
        })?;
        let nonce = header(CONTROL_POP_NONCE_HEADER).and_then(|v| v.parse::<u128>().ok())?;
        let pop = header(CONTROL_POP_HEADER)?;
        Some(ControlMutationCredential {
            token,
            nonce,
            pop,
            method: req.method().as_str().to_string(),
            path: req.uri().path().to_string(),
        })
    }

    impl boatramp_http::Handler for NodeServeHandler {
        async fn handle(&self, req: boatramp_http::Request) -> boatramp_http::Response {
            // Extract everything from the (non-`Sync`) request SYNCHRONOUSLY, before any await, so no
            // `&Request` is held across the await (the `Handler::handle` future must be `Send`).
            let plan = classify_request(&req);
            let host = request_host(&req);
            let is_mutation = matches!(&plan, RequestPlan::ControlMutation(_));
            let is_data_plane = matches!(&plan, RequestPlan::BackendDataPlane(_));
            let is_node_function = matches!(&plan, RequestPlan::NodeFunction(_));
            // A CROWN-JEWEL MINT/SIGN mutation (`POST /api/tokens`) carries the ORIGINATING client's OWN
            // signed WS-E `AuthorityCall` (its mint-request PoP) in the BODY — the serving instance
            // forwards it to the crown jewel ([`serve_crown_mint`]). Only the mint shape needs the body;
            // a routing/revoke mutation does not, so we do not collect it for those.
            let is_crown_mint = matches!(
                &plan,
                RequestPlan::ControlMutation(m) if matches!(m.op, ControlOp::CrownMint)
            );
            // The end-principal credential gates EVERY AUTHENTICATED surface (design §4 item 6): an
            // `/api/*` control mutation AND the whole `/_node/*` namespace — the served data plane
            // (`/_node/sql/`) and the node-own functions (`/_node/fn/`). Extract it SYNCHRONOUSLY here
            // (before any await — the request is not `Sync`), so the gate sees the same headers the PoP
            // binds. Only a safe `GET`/`HEAD` READ ignores it (the P5-2 read plane is unauthenticated).
            let credential = if is_mutation || is_data_plane || is_node_function {
                extract_control_credential(&req)
            } else {
                None
            };
            // A SERVED SQL data-plane op carries its statement in the BODY, and a crown-jewel MINT carries
            // the client's signed WS-E `AuthorityCall` in the BODY (both collected async). `Parts` is
            // `Send`, so splitting the request and awaiting the body holds no `&Request` across the await.
            let body = if is_data_plane || is_crown_mint {
                let (_parts, body) = req.into_parts();
                body.collect().await.ok().map(|b| b.to_vec())
            } else {
                drop(req);
                None
            };
            self.serve_request(plan, host, credential, body).await
        }
    }

    /// A fail-closed response for a surface the P5-2 read plane does not serve (`503`, a clear body,
    /// never a 200). Centralized so every non-served route fails closed identically.
    fn fail_closed_response(reason: &str) -> boatramp_http::Response {
        boatramp_http::response(
            503,
            format!("boatramp privsep node-self-host: refused fail-closed — {reason}\n")
                .into_bytes(),
        )
    }

    /// Render a tenant-confined [`SqlDataPlaneResult`] as a `200` response (Phase-5). The body is a
    /// tab-separated rendering (header `# node-self-host SQL data plane (backend.sql)` + columns + rows,
    /// or an affected-row count) — the rows are ALREADY the requesting tenant's OWN slice (zero
    /// foreign-tenant bytes by the holder's structural tenant-predicate injection).
    fn render_sql_data_plane_result(result: &SqlDataPlaneResult) -> boatramp_http::Response {
        let mut body = String::from(
            "# boatramp privsep node-self-host SQL data plane (backend.sql): served under the verified \
             tenant (tenant-confined)\n",
        );
        match result {
            SqlDataPlaneResult::Rows { columns, rows } => {
                body.push_str(&columns.join("\t"));
                body.push('\n');
                for row in rows {
                    body.push_str(&row.join("\t"));
                    body.push('\n');
                }
            }
            SqlDataPlaneResult::Affected(n) => {
                body.push_str(&format!("affected={n}\n"));
            }
        }
        boatramp_http::response(200, body.into_bytes())
    }

    /// Render a tenant-confined [`BlobDataPlaneResult`] as a `200` response (Phase-5). A read returns the
    /// object's RAW bytes (the requesting tenant's OWN object — zero foreign-tenant bytes by the holder's
    /// scoped-key confinement); a write returns a short `written=<n>` acknowledgement.
    fn render_blob_data_plane_result(result: &BlobDataPlaneResult) -> boatramp_http::Response {
        match result {
            // Raw object bytes — binary-safe (the body is not wrapped in a text frame).
            BlobDataPlaneResult::Object(bytes) => boatramp_http::response(200, bytes.clone()),
            BlobDataPlaneResult::Written(n) => boatramp_http::response(
                200,
                format!(
                    "# boatramp privsep node-self-host blob data plane (backend.blob): wrote the \
                     tenant-scoped object (tenant-confined)\nwritten={n}\n"
                )
                .into_bytes(),
            ),
        }
    }

    /// Render a tenant-confined [`MessagingDataPlaneResult`] as a `200` response (Phase-5). A publish
    /// returns a short `published=<n>` acknowledgement; a consume returns the tenant-scoped message
    /// payloads, one per line (the requesting tenant's OWN backlog — zero foreign-tenant messages by the
    /// holder's scoped-topic confinement). Payloads are rendered lossily for the bounded wire reply.
    fn render_messaging_data_plane_result(
        result: &MessagingDataPlaneResult,
    ) -> boatramp_http::Response {
        match result {
            MessagingDataPlaneResult::Published(n) => boatramp_http::response(
                200,
                format!(
                    "# boatramp privsep node-self-host messaging data plane (backend.messaging): \
                     published to the tenant-scoped topic (tenant-confined)\npublished={n}\n"
                )
                .into_bytes(),
            ),
            MessagingDataPlaneResult::Messages(payloads) => {
                let mut body = String::from(
                    "# boatramp privsep node-self-host messaging data plane (backend.messaging): \
                     consumed the tenant-scoped backlog (tenant-confined)\n",
                );
                body.push_str(&format!("messages={}\n", payloads.len()));
                for p in payloads {
                    body.push_str(&String::from_utf8_lossy(p));
                    body.push('\n');
                }
                boatramp_http::response(200, body.into_bytes())
            }
        }
    }

    /// The outcome of resolving a request's VERIFIED tenant from the held `backend.kv` control plane
    /// (Phase-5 — the served SQL data-plane relay). The tenant is the control plane's answer to "who
    /// owns this host" — NEVER a frontend/guest assertion; every non-`Resolved` arm fails the request
    /// closed (a tenant that cannot be verified never reaches the data plane).
    pub(super) enum TenantResolution {
        /// The host resolved to a registered owner CARRYING an in-site tenant-context tag.
        Resolved(boatramp_core::project::DomainOwner),
        /// The host resolved to no registered deploy (no verifiable tenant) — fail-closed.
        NotFound,
        /// The host resolved to an owner that carries NO tenant-context tag — fail-closed (a domain
        /// with no bound tenant can never be served an un-scoped SQL op).
        NoTenantContext,
        /// The resolution could not be performed (store error / no read authority) — fail-closed.
        Unavailable(String),
    }

    /// The outcome of a node read-plane lookup (the held control-plane store).
    pub(super) enum ReadOutcome {
        /// The host resolved to a registered deploy (a real read that returned an owner).
        Resolved,
        /// The host is absent (a real read that found no deploy).
        NotFound,
        /// The read could not be performed (store error / no read authority) — fail-closed.
        Unavailable(String),
    }

    /// The reserved control-plane KV key the P5-3 write-plane boot self-validation round-trips. The
    /// `_`-prefix marks it a reserved INTERNAL feed — the same convention as the `_cp/` / `_inval/`
    /// coordination feeds [`boatramp_core::kv_dump::is_reserved_dump_key`] filters out — so it never
    /// collides with a `domain/` / `project/` / `manifests/` deploy key; the probe DELETES it when
    /// done, so a healthy node leaves only a GC-reclaimable tombstone. A `{pid}` suffix keeps two
    /// concurrent nodes / live-gate runs sharing a `data_dir` from racing the same key.
    pub(super) const WRITE_PLANE_PROBE_KEY_PREFIX: &str = "_privsep/selfhost/writeplane-probe";

    /// The outcome of the node WRITE plane's boot self-validation (the held control-plane store's
    /// MUTATION path). `Applied` ⇒ the full durable-write → checkpoint → GC → read-back → durable-
    /// delete round-trip completed under the sandbox; `Unavailable` ⇒ it could not (a store error — the
    /// load-bearing case being a `backend.kv` Landlock-grant/store-path mismatch EACCES) — fail-closed.
    pub(super) enum WriteOutcome {
        /// The control-plane store mutation round-trip completed durably under the sandbox.
        Applied,
        /// The mutation could not be performed (store error / no write authority) — fail-closed.
        Unavailable(String),
    }

    /// The token-revocation status the self-host control-plane serve path reads from the held
    /// `backend.kv` ([`NodeDataPlane::revocation_status`]). Mirrors the monolith's revocation gate
    /// (`crate::auth`, boatramp-server/auth.rs): a PRESENT `authz/revoked/<cti>` marker is `Revoked`, a
    /// clean absence is `NotRevoked`, and a store error / no authority is `Unreadable`. The serve path
    /// fails CLOSED on BOTH `Revoked` and `Unreadable` (shed-on-unreadable, MF-4) — only `NotRevoked`
    /// continues, so a revoked-but-still-fresh token can never be honored up to the freshness bound.
    pub(super) enum RevocationStatus {
        /// An `authz/revoked/<cti>` marker is present — the token is revoked (refuse).
        Revoked,
        /// No marker — the token is not revoked (continue; absence is read-through fresh).
        NotRevoked,
        /// The marker could not be read (store error / no authority) — fail CLOSED (shed), never honor.
        Unreadable(String),
    }

    /// The node DATA PLANE a `node-self-host` data-holder serves its own data plane from: the held
    /// `backend.kv` control-plane store (a [`DeployStore`](boatramp_core::deploy::DeployStore)), used for
    /// both the P5-2 READ surface ([`resolve_domain`](Self::resolve_domain)) and the P5-3 control-plane
    /// MUTATION surface ([`validate_write_plane`](Self::validate_write_plane)). Cloneable (the store is
    /// `Arc`-backed); [`NodeDataPlane::Refusing`] is the placeholder for an instance that holds no
    /// `backend.kv` (the router never routes a data surface to it, so it is never reached for a held one).
    #[derive(Clone)]
    pub(super) enum NodeDataPlane {
        /// Backed by the held control-plane deploy store (KV + blob): `resolve_site_by_host` reads it,
        /// and the P5-3 write-plane self-validation mutates it (durable put + checkpoint + GC).
        Deploy(boatramp_core::deploy::DeployStore),
        /// No data authority held — every surface fail-closes (defensive; never reached for a held one).
        Refusing,
    }

    impl NodeDataPlane {
        /// Resolve a `Host` against the control-plane deploy table via the PUBLIC
        /// [`DeployStore::resolve_site_by_host`](boatramp_core::deploy::DeployStore::resolve_site_by_host)
        /// read path (it canonicalizes the host and walks the control-plane KV — a genuine `backend.kv`
        /// read). `Some(owner)` ⇒ the host is a registered deploy ([`ReadOutcome::Resolved`]), `None` ⇒
        /// no deploy ([`ReadOutcome::NotFound`]), a store error / no read authority ⇒
        /// [`ReadOutcome::Unavailable`] (fail-closed). An empty host is `NotFound` (no host named).
        pub(super) async fn resolve_domain(&self, host: &str) -> ReadOutcome {
            if host.is_empty() {
                return ReadOutcome::NotFound;
            }
            match self {
                Self::Deploy(store) => match store.resolve_site_by_host(host).await {
                    Ok(Some(_owner)) => ReadOutcome::Resolved,
                    Ok(None) => ReadOutcome::NotFound,
                    Err(e) => ReadOutcome::Unavailable(format!("control-plane deploy read: {e}")),
                },
                Self::Refusing => ReadOutcome::Unavailable(
                    "this instance holds no backend.kv read authority".into(),
                ),
            }
        }

        /// Resolve a request's VERIFIED tenant from the held `backend.kv` control plane (Phase-5 — the
        /// served SQL data-plane relay): the AUTHORITATIVE host→owner resolution (the SAME
        /// [`resolve_site_by_host`](boatramp_core::deploy::DeployStore::resolve_site_by_host) the P2 read
        /// plane uses), returning the owning `(project, site)` + the per-domain in-site tenant tag
        /// ([`DomainOwner::context`]). The tenant is the control plane's answer — NEVER a frontend/guest
        /// assertion — so a compromised parser can at most NAME a host, which resolves to whatever tenant
        /// legitimately owns it (or nothing). Fail-closed: an empty/unowned host ⇒
        /// [`TenantResolution::NotFound`]; an owner with no tenant-context tag ⇒
        /// [`TenantResolution::NoTenantContext`]; a store error / no read authority ⇒
        /// [`TenantResolution::Unavailable`].
        pub(super) async fn resolve_tenant(&self, host: &str) -> TenantResolution {
            if host.is_empty() {
                return TenantResolution::NotFound;
            }
            let store = match self {
                Self::Deploy(store) => store,
                Self::Refusing => {
                    return TenantResolution::Unavailable(
                        "this instance holds no backend.kv control-plane store to resolve the tenant"
                            .into(),
                    );
                }
            };
            match store.resolve_site_by_host(host).await {
                Ok(Some(owner)) => {
                    if owner.context.as_deref().is_some_and(|c| !c.is_empty()) {
                        TenantResolution::Resolved(owner)
                    } else {
                        TenantResolution::NoTenantContext
                    }
                }
                Ok(None) => TenantResolution::NotFound,
                Err(e) => TenantResolution::Unavailable(format!("control-plane deploy read: {e}")),
            }
        }

        /// **P5-3 WRITE-PLANE boot self-validation (the Landlock MUTATION surface).** Exercise the REAL
        /// control-plane store MUTATION path end-to-end against the held `backend.kv` store, UNDER this
        /// instance's per-capability seccomp/Landlock profile, and fail closed on any error. This is the
        /// P5-3 counterpart to P5-2's read-plane open: a READ (`resolve_domain`) touches only the
        /// manifest + the referenced SSTs, but a MUTATION drives the SlateDB WAL write, the memtable
        /// freeze to an L0 SST + the manifest rewrite (`checkpoint`), and the online GC's directory
        /// list + delete (`maintenance_gc` → `kv_physical_stats` + `kv_gc_online`) — object-store paths a
        /// read never exercises. All of them live under `<data_dir>/kv-slate` (object_store's
        /// `LocalFileSystem` roots there; its atomic put writes a temp file + hard-links it, all within
        /// the prefix), which is exactly the `backend.kv` rw grant
        /// ([`sandbox::backend_state_subdir`](boatramp_server::sandbox::backend_state_subdir) = `kv-slate`,
        /// pre-created before the ruleset install so the grant canonicalizes). The seccomp ALLOW set a
        /// `backend.kv` holder keeps already includes `fsync`/`fdatasync`/`ftruncate`/`fallocate`/
        /// `rename*`/`unlink*`/`link*` (they are in the Phase-0 base, not capability-gated). So the wall
        /// SHOULD permit a mutation — but that is a claim only a LIVE run on a real Landlock kernel can
        /// settle (a grant/path mismatch EACCES-denies the write and the retrying object store spins on
        /// it forever); a host unit test over a tempdir is a FALSE GREEN here. The lighthouse live gate
        /// (`privsep_node_self_host_write_plane_serves_end_to_end`) is the decisive proof.
        ///
        /// **Authenticated by construction** — the node runs this at stand-up on a RESERVED, cleaned-up
        /// key ([`WRITE_PLANE_PROBE_KEY_PREFIX`]), NEVER on a client's behalf; it mirrors the signer's
        /// boot key self-test. It is NOT the served control-plane mutation path (that is gated on the
        /// end-principal re-validation + the `control.admin-api`→crown-jewel relay — the remaining P5-3
        /// work; a client mutation fails closed, see [`NodeServeHandler::serve_control_mutation`]). Its
        /// sole job is to prove the `backend.kv` Landlock MUTATION surface before the instance serves a
        /// byte, so a sandbox that denies a write FailNodeCloses the node LOUDLY at boot rather than
        /// silently refusing every future control-plane write.
        pub(super) async fn validate_write_plane(
            &self,
            gc_min_age: std::time::Duration,
        ) -> WriteOutcome {
            let store = match self {
                Self::Deploy(store) => store,
                // A non-`backend.kv` instance has no write plane to validate — the gate never routes a
                // data mutation to it. A no-op (never reached for a held data surface).
                Self::Refusing => return WriteOutcome::Applied,
            };
            let kv = store.kv();
            let probe = format!("{WRITE_PLANE_PROBE_KEY_PREFIX}/{}", std::process::id());
            let v1 = b"boatramp privsep node-self-host write-plane probe v1".to_vec();
            let v2 = b"boatramp privsep node-self-host write-plane probe v2".to_vec();

            // (1) Durable put (WAL write) + checkpoint (freeze the memtable to an L0 SST + rewrite the
            //     manifest), then a SECOND durable put that SUPERSEDES it — so the first version's SST +
            //     the superseded manifest become reclaimable, giving the GC pass below a real object to
            //     delete (not just a directory walk).
            if let Err(e) = kv.put_durable_checkpointed(&probe, v1).await {
                return WriteOutcome::Unavailable(format!("control-plane durable put (v1): {e}"));
            }
            if let Err(e) = kv.put_durable_checkpointed(&probe, v2.clone()).await {
                return WriteOutcome::Unavailable(format!("control-plane durable put (v2): {e}"));
            }
            // (2) Read-back: the acked write is durable AND visible (a real round-trip, not a blind put).
            match kv.get(&probe).await {
                Ok(Some(got)) if got == v2 => {}
                Ok(other) => {
                    return WriteOutcome::Unavailable(format!(
                        "control-plane write-plane read-back mismatch (got {} bytes, expected {})",
                        other.map(|v| v.len()).unwrap_or(0),
                        v2.len()
                    ));
                }
                Err(e) => {
                    return WriteOutcome::Unavailable(format!(
                        "control-plane write-plane read-back: {e}"
                    ));
                }
            }
            // (3) Online maintenance GC: list + delete over the `wal/`/`compacted/`/`manifest/`/
            //     `compactions/` subtrees (via `kv_physical_stats` + `kv_gc_online`) — the compaction/GC
            //     object-store surface a read never touches. `gc_min_age` is the caller's LOW-1-gated
            //     age (see `probe_gc_min_age`): `0` ONLY for the confirmed-local, sole-writer SlateDB
            //     control store (the P5-2/P5-3 wired shape), which makes the just-superseded v1 object
            //     eligible for the GC DELETE pass (exercising the delete path, not just the directory
            //     walk — the Landlock mutation-syscall coverage this probe exists for); the node's
            //     never-zero `gc_min_age()` floor otherwise, so a (future) shared/clustered store never
            //     reclaims an object a reader replica could be mid-scan on.
            if let Err(e) = kv.maintenance_gc(gc_min_age).await {
                return WriteOutcome::Unavailable(format!("control-plane maintenance GC: {e}"));
            }
            // (4) Durable delete (tombstone + checkpoint) — leave the control-plane store clean. A
            //     deploy export never copies the key (it is deleted + `_`-reserved-prefixed), so a
            //     healthy node leaves no durable trace of the probe.
            if let Err(e) = kv.delete_checkpointed(&probe).await {
                return WriteOutcome::Unavailable(format!("control-plane durable delete: {e}"));
            }
            WriteOutcome::Applied
        }

        /// Source the operator's CUSTOM RBAC policy doc from the HELD control-plane KV ([`POLICY_KEY`]) —
        /// the ONE KV-policy-read seam (the monolith's source, `crate::auth`, reads the SAME key).
        /// `Ok(Some(policy))` ⇒ a custom operator doc IS stored (honor it); `Ok(None)` ⇒ ABSENT (the
        /// built-in [`AuthzPolicy::default_policy`] is in effect); `Err` ⇒ the doc is present-but-MALFORMED
        /// **or** the store read ERRORED — BOTH fail-closed (never silently defaulted, which could be more
        /// permissive than the operator's real/unparseable policy). A `Refusing` plane holds no KV ⇒ `Err`
        /// (a non-`backend.kv` instance cannot source the policy).
        ///
        /// This is the sourcing primitive the P5-4 cross-instance authorize relay uses (INFO-B, the
        /// control→backend policy-read orchestrator): the `backend.kv` holder — the store authority —
        /// reads the operator's OWN policy here and conveys it to the SPLIT `control.admin-api` authorizer
        /// as the policy to evaluate `rights_for` under (custom-or-default), so a relayed decision matches
        /// the in-process [`NodeServeHandler::authorize_local`] one and a present custom doc no longer
        /// 503's the relay path. The policy is NEVER taken from the client's request — only from this key.
        pub(super) async fn load_custom_authz_policy(&self) -> Result<Option<AuthzPolicy>, String> {
            let store = match self {
                Self::Deploy(store) => store,
                Self::Refusing => {
                    return Err("this instance holds no backend.kv control-plane store".into());
                }
            };
            match store.kv().get(POLICY_KEY).await {
                Ok(Some(bytes)) => serde_json::from_slice::<AuthzPolicy>(&bytes)
                    .map(Some)
                    .map_err(|e| {
                        format!(
                            "authz/policy is present but malformed (fail-closed, not defaulted): {e}"
                        )
                    }),
                Ok(None) => Ok(None),
                Err(e) => Err(format!("reading authz/policy from the control-plane KV: {e}")),
            }
        }

        /// Load the node's EFFECTIVE RBAC [`AuthzPolicy`] from the HELD control-plane KV for the LOCAL
        /// `control.admin-api` authorize decision ([`NodeServeHandler::authorize_local`], P5-3-serve):
        /// the stored custom doc, else [`AuthzPolicy::default_policy`] when ABSENT. Delegates to
        /// [`load_custom_authz_policy`](Self::load_custom_authz_policy) — the ONE KV-read source of truth —
        /// so the LOCAL and the RELAYED (P5-4) paths resolve the operator's policy IDENTICALLY: a
        /// present-but-malformed / unreadable doc fail-closes (`Err`) in BOTH. (The Cedar policy-doc
        /// deny/allow OVERLAY — the monolith's `CompiledCedar` decision — is the surfaced remaining binding
        /// for BOTH the local and relayed paths; this cut decides the role→rights expansion, the common
        /// default-deny core.)
        pub(super) async fn load_authz_policy(&self) -> Result<AuthzPolicy, String> {
            Ok(self
                .load_custom_authz_policy()
                .await?
                .unwrap_or_else(AuthzPolicy::default_policy))
        }

        /// Read the end-principal token's revocation marker (`authz/revoked/<cti>`) from the HELD
        /// control-plane KV, for the P5-3-serve revocation gate. The DATA-PLANE counterpart of the
        /// monolith's EVERY-request revocation check (`crate::auth::AuthInner::revocation` /
        /// `is_revoked_or_unreadable`, boatramp-server/auth.rs): reuses the SHARED key-shape
        /// ([`boatramp_core::authz::revoked_key`] — `authz/revoked/<cti>`), so a revoke written by any
        /// writer is seen at once (the marker's absence is read-through fresh by construction, never
        /// negative-cached). A PRESENT marker ⇒ [`RevocationStatus::Revoked`]; a clean absence ⇒
        /// [`RevocationStatus::NotRevoked`]; a store error / no authority (a `Refusing` plane) ⇒
        /// [`RevocationStatus::Unreadable`]. The CALLER fails CLOSED on BOTH `Revoked` and `Unreadable`
        /// (shed-on-unreadable, MF-4) — a privileged control-plane WRITE never silently honors a token
        /// whose revocation marker it could not read (the pre-MF-4 hole the monolith closed).
        pub(super) async fn revocation_status(&self, cti: &str) -> RevocationStatus {
            let store = match self {
                Self::Deploy(store) => store,
                // No held `backend.kv` ⇒ the marker is UNREADABLE (fail-closed), never "not revoked".
                Self::Refusing => {
                    return RevocationStatus::Unreadable(
                        "this instance holds no backend.kv control-plane store".into(),
                    );
                }
            };
            match store
                .kv()
                .get(&boatramp_core::authz::revoked_key(cti))
                .await
            {
                Ok(Some(_)) => RevocationStatus::Revoked,
                Ok(None) => RevocationStatus::NotRevoked,
                Err(e) => RevocationStatus::Unreadable(format!(
                    "reading the token-revocation marker from the control-plane KV: {e}"
                )),
            }
        }

        /// Apply an AUTHORIZED control-plane-store mutation (P5-3-serve step 5) and CONFIRM it landed,
        /// returning a typed [`ApplyOutcome`] (applied / not-found) or an `Err` (a genuine store failure
        /// ⇒ fail-closed 503). Every arm goes through the held [`DeployStore`] typed API (a REAL
        /// control-plane mutation, under the `backend.kv` Landlock profile) — REUSING the exact write
        /// path the monolith runs (no duplicated authority/write logic): a routing mutation via
        /// `set_site_config` (the P2 read plane then resolves / stops resolving the host), a token
        /// revocation via [`DeployStore::revoke_token`](boatramp_core::deploy::DeployStore::revoke_token).
        /// Only the recognized served ops reach here (the handler refuses an unmapped / mint op before
        /// authorization); any other op is a defensive `Err`.
        pub(super) async fn apply_control_op(
            &self,
            op: &ControlOp,
        ) -> Result<ApplyOutcome, String> {
            let store = match self {
                Self::Deploy(store) => store,
                Self::Refusing => {
                    return Err("this instance holds no backend.kv control-plane store".into());
                }
            };
            match op {
                ControlOp::RoutingUpsert {
                    project,
                    site,
                    host,
                } => {
                    let project_ref = ProjectRef::new(project);
                    let mut cfg = store
                        .get_site_config(project_ref, site)
                        .await
                        .map_err(|e| format!("reading the current site config: {e}"))?
                        .unwrap_or_default();
                    if !cfg.domains.exact_hosts().any(|h| h == host.as_str()) {
                        cfg.domains.aliases.push(host.clone());
                    }
                    store
                        .set_site_config(project_ref, site, &cfg)
                        .await
                        .map_err(|e| format!("registering the routing entry: {e}"))?;
                    // Read-back CONFIRM: the host now resolves to an owner (the write landed durably).
                    match store.resolve_site_by_host(host).await {
                        Ok(Some(_)) => Ok(ApplyOutcome::Applied(format!(
                            "routing upsert {host} -> {project}/{site}"
                        ))),
                        Ok(None) => Err(format!(
                            "routing upsert for {host} did not resolve on read-back (write not durable?)"
                        )),
                        Err(e) => Err(format!("confirming the routing upsert: {e}")),
                    }
                }
                ControlOp::RoutingDelete {
                    project,
                    site,
                    host,
                } => {
                    let project_ref = ProjectRef::new(project);
                    let mut cfg = store
                        .get_site_config(project_ref, site)
                        .await
                        .map_err(|e| format!("reading the current site config: {e}"))?
                        .unwrap_or_default();
                    cfg.domains.primary = cfg.domains.primary.filter(|p| p != host);
                    cfg.domains.aliases.retain(|a| a != host);
                    store
                        .set_site_config(project_ref, site, &cfg)
                        .await
                        .map_err(|e| format!("removing the routing entry: {e}"))?;
                    // Read-back CONFIRM: the host no longer resolves to THIS owner.
                    match store.resolve_site_by_host(host).await {
                        Ok(None) => Ok(ApplyOutcome::Applied(format!(
                            "routing delete {host} from {project}/{site}"
                        ))),
                        Ok(Some(owner)) if owner.project != *project || owner.site != *site => {
                            Ok(ApplyOutcome::Applied(format!(
                                "routing delete {host} from {project}/{site}"
                            )))
                        }
                        Ok(Some(_)) => Err(format!(
                            "routing delete for {host} still resolves to {project}/{site} on read-back"
                        )),
                        Err(e) => Err(format!("confirming the routing delete: {e}")),
                    }
                }
                ControlOp::TokenRevoke { id } => {
                    // REUSE the monolith's EXACT revoke write path: `revoke_token` resolves the unique
                    // id (by prefix) and writes the `authz/revoked/<id>` marker via
                    // `put_durable_checkpointed` (the crown-jewel C2 durability the monolith relies on —
                    // frontier-synced BEFORE return, so the marker cannot be lost to a self-heal
                    // trailing-tail quarantine) + drops the token metadata. The durable checkpoint IS the
                    // landing confirm (strictly stronger than routing's post-write read-back, which could
                    // not re-resolve a token by prefix without re-running the same list); a store error
                    // ⇒ `Err` ⇒ fail-closed 503. A no-match ⇒ `NotFound` (404), mirroring the monolith's
                    // `token rm` of an unknown id — NOT a fail-closed refuse (the principal WAS authorized
                    // and the write path WAS reached), and revocation is idempotent-safe.
                    match store.revoke_token(id).await {
                        Ok(true) => Ok(ApplyOutcome::Applied(format!(
                            "token revoke: wrote the durable authz/revoked marker for the token matching \
                             id {id:?} (+ dropped its metadata)"
                        ))),
                        Ok(false) => Ok(ApplyOutcome::NotFound(format!(
                            "token revoke: no issued token matches id {id:?}"
                        ))),
                        Err(e) => Err(format!("revoking the token matching id {id:?}: {e}")),
                    }
                }
                ControlOp::CrownMint | ControlOp::Unsupported => Err(format!(
                    "apply_control_op reached for a non-served op {op:?} (a bug — the handler refuses \
                     these before the write)"
                )),
            }
        }
    }

    /// The typed outcome of an AUTHORIZED [`NodeDataPlane::apply_control_op`] — distinct from an `Err`
    /// (a genuine store failure ⇒ fail-closed 503). Keeps the serve path's status vocabulary faithful to
    /// the monolith: a mutation that applied is a `200`, one that addressed a non-existent resource is a
    /// `404` (idempotent-safe, NOT a fail-closed refuse — the principal WAS authorized and the write path
    /// WAS reached). Carries only a NON-SECRET summary / reason.
    pub(super) enum ApplyOutcome {
        /// The mutation applied + confirmed durable — a `200` with this non-secret summary.
        Applied(String),
        /// The mutation named a resource that does not exist (e.g. revoking an unknown token id) — a
        /// `404` with this non-secret reason. Mirrors the monolith; not a fail-closed refuse.
        NotFound(String),
    }

    /// The per-authority SUB-OPERATIONS a request decomposes into (P5-2 review INFO-2). A request may
    /// need MORE THAN ONE authority; the node app router must route EACH sub-op independently and fail
    /// the WHOLE request closed if ANY is unsatisfiable — NEVER collapse a multi-authority request to a
    /// single "dominant" authority (that would serve the held half of a request whose other half the
    /// composition cannot authorize). [`NodeServeHandler`] routes each surface below through the same
    /// [`NodeServeRouter`] and fail-closes the whole request if any routes to a non-served decision.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum RequestPlan {
        /// A SAFE READ (`GET`/`HEAD`): one sub-op — the `backend.kv` public data-plane read surface
        /// (the host→deploy map). Served by the P5-2 read plane when the surface is HELD.
        Read(HostAuthority),
        /// A control-plane MUTATION (any non-safe method). Decomposed (INFO-2) into its per-authority
        /// sub-ops: the `control.admin-api` AUTHORIZATION surface (the end-principal authz +
        /// orchestration), the `backend.kv` data-WRITE surface (the durable control-plane store
        /// mutation), and — for a mint/sign-shaped op (requirement #3) — a group-A crown-jewel
        /// `mint`/`sign` sub-op. ALL present sub-ops must be satisfiable (held locally, or soundly
        /// reachable) or the whole request fails closed (INFO-2/INFO-3). The deploy/routing authorized
        /// mutation is served by [`NodeServeHandler::serve_control_mutation`] (P5-3-serve); a crown-jewel
        /// relay stays fail-closed pending the P5-4 relay client (but is INFO-1-verified by `route`).
        ControlMutation(ControlMutation),
        /// A NODE-OWN FUNCTION request (Phase-5 self-host — owner decision D4): one sub-op — the
        /// `exec.wasmtime` EXECUTION surface. Classified by a reserved node-own-function PATH
        /// ([`NODE_OWN_FUNCTION_PATH_PREFIX`]) — the node serving ITS OWN functions (e.g. the dogfood
        /// console if served as a function), NEVER a guest tenant's. Served by
        /// [`NodeServeHandler::serve_node_function`] through the NODE-SCOPED engine when `exec.wasmtime`
        /// is HELD; relay/refuse otherwise (fail-closed). Carries the `HostAuthority` the surface needs
        /// (`exec.wasmtime`) — the router routes it exactly like any held/relayed surface.
        NodeFunction(HostAuthority),
        /// A SERVED guest DATA-PLANE request (Phase-5 — the served `backend.*` data-plane relay): one
        /// sub-op — a SERVED data-plane backend surface (`backend.sql`/`backend.blob`/`backend.messaging`).
        /// Classified by a reserved data-plane PATH ([`SQL_DATA_PLANE_PATH_PREFIX`] /
        /// [`BLOB_DATA_PLANE_PATH_PREFIX`] / [`MESSAGING_DATA_PLANE_PATH_PREFIX`]). The relayer resolves
        /// the VERIFIED tenant from its held `backend.kv` control plane (host→owner) and relays a typed
        /// [`BackendDataPlaneCall`] over the dedicated data-plane-serve link to the holder (which serves
        /// it under that tenant); a serving instance that HOLDS the backend in-process, or no dedicated
        /// relay client for the authority, fails closed (the frontend/relayer NEVER holds the served
        /// backend in-process — the mediated-link invariant). Carries the backend `HostAuthority`, the
        /// read-vs-write class, and the path-derived resource name.
        BackendDataPlane(BackendDataPlaneRoute),
    }

    /// The classified routing facts of a [`RequestPlan::BackendDataPlane`] (Phase-5). The request BODY
    /// (the SQL statement / the blob object / the messaging payload) is NOT here — it is collected
    /// asynchronously by the handler (the classifier is synchronous + body-blind); this carries only what
    /// the sync path can read from the method + reserved path.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct BackendDataPlaneRoute {
        /// The served data-plane backend the op needs (`backend.sql`/`backend.blob`/`backend.messaging`).
        pub authority: HostAuthority,
        /// The READ-vs-WRITE class, chosen by the reserved path segment (`/read/`|`/write/` for sql/blob,
        /// `/consume/`|`/publish/` for messaging) so it is explicit — a guest never selects it by op
        /// shape. Drives the required `Site·{Read,Write}` right AND the op's read/write/publish/consume
        /// mode. (`read_only == true` ⇒ a SQL read-only txn / a blob GET / a messaging CONSUME.)
        pub read_only: bool,
        /// The path-derived RESOURCE name: the object KEY for blob, the TOPIC for messaging (the part
        /// after the reserved `/_node/<backend>/<class>/` prefix). Scope-prefixed + traversal-validated
        /// at the HOLDER, never reached verbatim. Ignored for SQL (the statement rides the body).
        pub resource: String,
    }

    /// The decomposed sub-ops + parsed operation of a control-plane [`RequestPlan::ControlMutation`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct ControlMutation {
        /// The authorization / orchestration sub-op — always `control.admin-api`. For the served
        /// deploy/routing mutation this is held LOCALLY and performs the end-principal authz decision;
        /// a cross-instance authorize relay (to a `control.admin-api` WS-E grammar endpoint) is P5-4.
        pub authorize: HostAuthority,
        /// The data-write sub-op — `backend.kv` (the control-plane deploy/routing store).
        pub write: HostAuthority,
        /// A group-A CROWN-JEWEL `mint`/`sign` sub-op for a mint/sign-shaped op (requirement #3 — e.g. a
        /// `token.signer` mint), or `None` for a plain routing/deploy mutation. When present it is routed
        /// over the INFO-1-verified grammar endpoint (never a raw splice) and, this cut, fails closed
        /// (the relay client is P5-4).
        pub mint: Option<HostAuthority>,
        /// The parsed `/api/*` operation the write sub-op applies (the deploy/routing store mutation, or
        /// an unmapped/mint-shaped op the deploy/routing serve path does not apply).
        pub op: ControlOp,
    }

    /// The recognized `/api/*` control-plane operation a mutation names (requirement #3 — the
    /// method/path → operation map). Still NARROW, but it now covers TWO authority-state mutation
    /// families served through the SAME relay: the deploy/routing-store create/update/delete (the
    /// `Site·Write`, per-project family — P5-3) AND token REVOCATION (the `Tokens·Admin`, NODE-GLOBAL
    /// authz family — this increment: `DELETE /api/tokens/<id>` writes the `authz/revoked/<id>` marker
    /// the serve path ALREADY enforces on every read). Both are pure `backend.kv` control-plane-store
    /// mutations — no new egress, no new held authority. A mint/sign SHAPE is recognized but NOT served
    /// (the crown-jewel relay is cross-repo-blocked). The full `/api/*` surface + the Cedar policy-doc
    /// overlay + the backend-DATA-plane families that entangle a new egress / sealed credential
    /// (`backend.sql`/managed-db, `blob`, `messaging`, `acme.dns-control`) are the surfaced remaining
    /// work (each needs an owner/Security trust decision — see the `serve_control_mutation` note).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum ControlOp {
        /// Create/update a host→`(project, site)` routing entry:
        /// `PUT`/`POST /api/routing/<project>/<site>/<host>`. The authorized write the first piece
        /// serves — a real deploy/routing-store mutation readable back via the P5-2 read plane.
        RoutingUpsert {
            project: String,
            site: String,
            host: String,
        },
        /// Remove a host routing entry: `DELETE /api/routing/<project>/<site>/<host>`.
        RoutingDelete {
            project: String,
            site: String,
            host: String,
        },
        /// Revoke an issued API token by its revocation id (or a unique id prefix):
        /// `DELETE /api/tokens/<id>`. The authorized write this increment serves — a pure `backend.kv`
        /// control-plane-store mutation ([`DeployStore::revoke_token`](boatramp_core::deploy::DeployStore::revoke_token)):
        /// it writes the durable `authz/revoked/<id>` marker (+ drops the token's metadata) that the
        /// serve path's OWN revocation gate ([`NodeDataPlane::revocation_status`] / [`check_revocation`])
        /// reads on EVERY mutation — so this closes the loop (the node that ENFORCES revocation can now
        /// also EFFECT it, under the same authorize relay). Distinct from the `CrownMint` mint shape: a
        /// revoke needs NO signer key — only a KV marker write — so it is servable NOW without the
        /// cross-repo-blocked crown-jewel relay. NODE-GLOBAL (`Tokens·Admin`), unlike routing's
        /// per-project `Site·Write` — so it exercises the authorize relay + `rights_for` decision for a
        /// node-global admin right, not just a per-tenant one (see [`Self::required_right`]).
        TokenRevoke {
            /// The token revocation id (or a unique prefix of it) from the request PATH — the PoP binds
            /// the full path, so a relay cannot swap the targeted token (requirement #1).
            id: String,
        },
        /// A recognized mint/sign-SHAPED op (e.g. `POST /api/tokens`) — adds the crown-jewel `mint`
        /// sub-op to the decomposition (requirement #3). NOT served this cut (the crown-jewel relay
        /// client is P5-4); it is classified so the decomposition + INFO-1 routing are exercised.
        CrownMint,
        /// An unmapped / unsupported control-plane path — DEFAULT-DENY: a mutation the method/path map
        /// does not recognize is refused fail-closed, never guessed into a write.
        Unsupported,
    }

    impl ControlOp {
        /// The control-plane [`Right`] the verified end principal MUST hold for this op (the
        /// `control.admin-api` authorize decision — DEFAULT-DENY). A routing mutation requires
        /// `Site·Write` scoped to the `<project>/<site>` target (the per-project family); a token
        /// revocation requires NODE-GLOBAL `Tokens·Admin` (target-less — the exact right the monolith's
        /// `Right::required("DELETE", "/api/tokens/<id>")` yields, so a per-tenant principal holding only
        /// a `Site·*` grant is DENIED, never allowed to revoke another principal's token). An unmapped /
        /// mint op has no served right here (it fails closed before the authz check). This is the node's
        /// REAL RBAC `Right` shape ([`boatramp_core::authz`]) — the SAME value the LOCAL
        /// ([`NodeServeHandler::authorize_local`]) and the RELAYED ([`ControlAuthorizer::authorize`],
        /// which re-derives it from the PoP-bound method+path) decisions use, so they agree; the full
        /// Cedar policy-doc decision is the surfaced remaining binding.
        fn required_right(&self) -> Option<Right> {
            match self {
                Self::RoutingUpsert { project, site, .. }
                | Self::RoutingDelete { project, site, .. } => Some(Right::new(
                    Resource::Site,
                    Some(format!("{project}/{site}")),
                    Action::Write,
                )),
                // Token revocation is a NODE-GLOBAL admin op (no per-project target) — matches the
                // monolith's `/api/tokens/*` gate (`Resource::Tokens`, `None`, `Action::Admin`).
                Self::TokenRevoke { .. } => Some(Right::new(Resource::Tokens, None, Action::Admin)),
                // A crown-jewel MINT (`POST /api/tokens`) is ALSO gated NODE-GLOBAL `Tokens·Admin` — the
                // SAME right the monolith's `/api/tokens` POST requires (`Right::required` yields
                // `Resource::Tokens`, `None`, `Action::Admin`). This is the control-plane authorize gate
                // the serving instance re-validates the end principal against ([`authorize_local`] /
                // [`authorize_relayed`]) BEFORE driving the mint relay, so a frontend RCE cannot mint by
                // asserting an authority it cannot prove — ORTHOGONAL to (and layered with) the signer's
                // OWN subset check (the minted roles ⊆ the re-validated principal's roles, enforced at the
                // crown jewel). A per-tenant `Site·*` token is DENIED here, exactly as for a revoke.
                Self::CrownMint => Some(Right::new(Resource::Tokens, None, Action::Admin)),
                Self::Unsupported => None,
            }
        }
    }

    /// The reserved PATH prefix that identifies a NODE-OWN FUNCTION request (Phase-5 self-host — owner
    /// decision D4). The leading `_` marks it a reserved INTERNAL surface — the same convention as the
    /// `_privsep/`/`_cp/`/`_inval/` reserved KV feeds — so it can never collide with a guest `domain/`
    /// site route or an `/api/*` control-plane path. A request under it is the NODE serving ITS OWN
    /// function (the dogfood console, if served as a function vs. today's static assets), routed to the
    /// NODE-SCOPED `exec.wasmtime` engine — NEVER a guest tenant's workload. Greppable, single source of
    /// truth for both [`classify_request`] and the serve routing.
    pub(super) const NODE_OWN_FUNCTION_PATH_PREFIX: &str = "/_node/fn/";

    /// Is `path` a node-own-function path ([`NODE_OWN_FUNCTION_PATH_PREFIX`])? Matches the prefix
    /// (`/_node/fn/...`) OR the exact bare `/_node/fn` (no trailing slash). Pure.
    fn is_node_own_function_path(path: &str) -> bool {
        path.starts_with(NODE_OWN_FUNCTION_PATH_PREFIX)
            || path == NODE_OWN_FUNCTION_PATH_PREFIX.trim_end_matches('/')
    }

    /// The reserved PATH prefixes that identify a SERVED guest DATA-PLANE request (Phase-5 — the served
    /// `backend.*` data-plane relay). The leading `_` marks each a reserved INTERNAL surface (the
    /// `/_node/…` convention of [`NODE_OWN_FUNCTION_PATH_PREFIX`]), so none can ever collide with a guest
    /// `domain/` site route or an `/api/*` control-plane path. The shape is
    /// `/_node/<backend>/<class>/<resource>`: `<class>` chooses the read-vs-write txn/op class (NEVER the
    /// op's own shape) and `<resource>` is the object KEY (blob) / TOPIC (messaging). SQL's statement +
    /// blob's object + messaging's payload ride the request BODY. Greppable, single source of truth for
    /// [`classify_request`] + the serve routing.
    pub(super) const SQL_DATA_PLANE_PATH_PREFIX: &str = "/_node/sql/";
    /// Reserved prefix for the served `backend.blob` object data plane (`/_node/blob/{read,write}/<key>`).
    pub(super) const BLOB_DATA_PLANE_PATH_PREFIX: &str = "/_node/blob/";
    /// Reserved prefix for the served `backend.messaging` bus data plane
    /// (`/_node/messaging/{publish,consume}/<topic>`).
    pub(super) const MESSAGING_DATA_PLANE_PATH_PREFIX: &str = "/_node/messaging/";

    /// Is `path` under ANY reserved served-data-plane prefix? (Used to steer classification BEFORE the
    /// `GET`⇒read fallback.) Pure.
    fn is_data_plane_path(path: &str) -> bool {
        path.starts_with(SQL_DATA_PLANE_PATH_PREFIX)
            || path.starts_with(BLOB_DATA_PLANE_PATH_PREFIX)
            || path.starts_with(MESSAGING_DATA_PLANE_PATH_PREFIX)
    }

    /// Classify a reserved `/_node/<backend>/<class>/<resource>` data-plane path into its
    /// [`BackendDataPlaneRoute`] — the `<backend>` prefix selects the authority, the EXACT `<class>`
    /// segment the read-vs-write class (`read`|`write` for sql/blob, `consume`|`publish` for messaging),
    /// and the remainder the resource (object key / topic). `None` if `path` is under a data-plane prefix
    /// but names no recognized class (it then falls through to the `GET`⇒read / control-op map, both
    /// fail-closed for an unmapped surface). The class is chosen by the RESERVED segment, NEVER by the
    /// op's shape. Pure (host-testable).
    fn classify_data_plane_path(path: &str) -> Option<BackendDataPlaneRoute> {
        // (prefix, authority, read-class segment, write-class segment).
        const TABLE: [(&str, HostAuthority, &str, &str); 3] = [
            (
                SQL_DATA_PLANE_PATH_PREFIX,
                HostAuthority::BackendSql,
                "read",
                "write",
            ),
            (
                BLOB_DATA_PLANE_PATH_PREFIX,
                HostAuthority::BackendBlob,
                "read",
                "write",
            ),
            (
                MESSAGING_DATA_PLANE_PATH_PREFIX,
                HostAuthority::BackendMessaging,
                "consume",
                "publish",
            ),
        ];
        for (prefix, authority, read_seg, write_seg) in TABLE {
            let Some(rest) = path.strip_prefix(prefix) else {
                continue;
            };
            // `rest` = "<class>/<resource…>" or a bare "<class>".
            let (class, resource) = rest.split_once('/').unwrap_or((rest, ""));
            let read_only = if class == read_seg {
                true
            } else if class == write_seg {
                false
            } else {
                return None;
            };
            return Some(BackendDataPlaneRoute {
                authority,
                read_only,
                resource: resource.to_string(),
            });
        }
        None
    }

    /// Classify a request into its per-authority [`RequestPlan`] decomposition + the recognized
    /// [`ControlOp`]. A NODE-OWN FUNCTION path ([`NODE_OWN_FUNCTION_PATH_PREFIX`]) is classified FIRST
    /// (any method) as a single-sub-op `exec.wasmtime` EXECUTION surface — the node's own function,
    /// NEVER a guest's. Otherwise: a safe method (`GET`/`HEAD`) is a single-sub-op `backend.kv` READ; a
    /// mutating method maps its `/api/*` path to a [`ControlOp`] and decomposes into `control.admin-api`
    /// authorize + `backend.kv` write (+ a crown-jewel `mint` sub-op for a mint/sign op — requirement
    /// #3), per INFO-2. The method/path map is NARROW (the deploy/routing create/update/delete, token
    /// revocation, + a mint shape); an unmapped mutation is [`ControlOp::Unsupported`] (default-deny).
    /// Pure (host-testable).
    pub(super) fn classify_request(req: &boatramp_http::Request) -> RequestPlan {
        // Node-own function FIRST (by reserved path) — it must not be swallowed by the GET⇒Read
        // fallback below: a `GET /_node/fn/...` is a node-own function invoke, not a control-plane read.
        if is_node_own_function_path(req.uri().path()) {
            return RequestPlan::NodeFunction(HostAuthority::ExecWasmtime);
        }
        // SERVED guest data plane (by reserved `/_node/{sql,blob,messaging}/<class>/<resource>` path) —
        // before the GET⇒Read fallback (a `GET /_node/sql/read/…` is a SQL read op, a
        // `GET /_node/blob/read/…` a blob GET, etc., not a control-plane host read).
        if is_data_plane_path(req.uri().path())
            && let Some(route) = classify_data_plane_path(req.uri().path())
        {
            return RequestPlan::BackendDataPlane(route);
        }
        let method = req.method().as_str();
        if matches!(method, "GET" | "HEAD") {
            return RequestPlan::Read(HostAuthority::BackendKv);
        }
        let (op, mint) = classify_control_op(method, req.uri().path());
        RequestPlan::ControlMutation(ControlMutation {
            authorize: HostAuthority::ControlAdminApi,
            write: HostAuthority::BackendKv,
            mint,
            op,
        })
    }

    /// Map a mutating `(method, path)` to its [`ControlOp`] + optional crown-jewel `mint` sub-op. The
    /// map: `PUT`/`POST /api/routing/<project>/<site>/<host>` ⇒ routing upsert, `DELETE` ⇒ routing
    /// delete; `DELETE /api/tokens/<id>` ⇒ [`ControlOp::TokenRevoke`] (the token-revocation family — a
    /// pure `backend.kv` marker write, NO mint sub-op); a mint/sign shape (`POST /api/tokens`) ⇒
    /// [`ControlOp::CrownMint`] + a `token.signer` sub-op; everything else ⇒ [`ControlOp::Unsupported`]
    /// (default-deny). The `POST /api/tokens` (mint) and `DELETE /api/tokens/<id>` (revoke) cases are
    /// disjoint — a different method AND a different segment count — so revoke never collides with the
    /// crown-jewel mint shape. Segments are percent-literal (no decode) and must be non-empty. Pure
    /// (host-testable).
    fn classify_control_op(method: &str, path: &str) -> (ControlOp, Option<HostAuthority>) {
        let segs: Vec<&str> = path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        // `/api/routing/<project>/<site>/<host>`
        if let ["api", "routing", project, site, host] = segs.as_slice() {
            let (project, site, host) = (
                (*project).to_string(),
                (*site).to_string(),
                (*host).to_string(),
            );
            return match method {
                "PUT" | "POST" => (
                    ControlOp::RoutingUpsert {
                        project,
                        site,
                        host,
                    },
                    None,
                ),
                "DELETE" => (
                    ControlOp::RoutingDelete {
                        project,
                        site,
                        host,
                    },
                    None,
                ),
                _ => (ControlOp::Unsupported, None),
            };
        }
        // A mint/sign SHAPE: `POST /api/tokens` mints a control-plane token — the decomposition gains a
        // `token.signer` crown-jewel sub-op (requirement #3). Not served this cut (relay client = P5-4).
        if method == "POST" && matches!(segs.as_slice(), ["api", "tokens"]) {
            return (ControlOp::CrownMint, Some(HostAuthority::TokenSigner));
        }
        // Token REVOCATION: `DELETE /api/tokens/<id>` writes the `authz/revoked/<id>` marker — a pure
        // `backend.kv` control-plane-store mutation (NO signer key, so NO crown-jewel `mint` sub-op),
        // served through the SAME authorize relay as routing. The `<id>` is the revocation id (or a
        // unique prefix) the PoP binds via the path. Disjoint from the `POST /api/tokens` mint above.
        if method == "DELETE"
            && let ["api", "tokens", id] = segs.as_slice()
        {
            return (
                ControlOp::TokenRevoke {
                    id: (*id).to_string(),
                },
                None,
            );
        }
        (ControlOp::Unsupported, None)
    }

    /// Extract the request `Host` (HTTP/1.1 `Host` header, else the HTTP/2 `:authority`), lowercased
    /// with any port stripped. Empty when the request named no host. Pure (host-testable).
    pub(super) fn request_host(req: &boatramp_http::Request) -> String {
        if let Some(h) = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            // Strip a `:port` suffix on a non-bracketed authority (an IPv6 literal `[..]` keeps its
            // colons; the deploy-key canonicalizer normalizes it further).
            let host = if h.starts_with('[') {
                h
            } else {
                h.split(':').next().unwrap_or(h)
            };
            return host.to_ascii_lowercase();
        }
        req.uri()
            .authority()
            .map(|a| a.host().to_ascii_lowercase())
            .unwrap_or_default()
    }

    // =========================================================================
    // Phase-4 WS-C: the per-tenant TEMPLATE backend + the per-tenant ROUTER frontend
    // =========================================================================

    /// A PER-TENANT TEMPLATE instance the router instantiated on demand for ONE tenant (WS-C step 4).
    /// It establishes its UNFORGEABLE wired tenant identity from `BOATRAMP_PRIVSEP_TENANT_SCOPE`
    /// (re-validated fail-closed by [`WiredTenantIdentity::from_env`] — an `Unwired`/invalid/unreadable
    /// scope EXITS the instance → the router treats the dead instance as `NotReady` and re-instantiates),
    /// then serves received client fds with EVERY backend call scoped by that identity
    /// ([`scope_backend_call`]) — never a guest-named tenant (artifact #2). Same splice/serve shape as
    /// [`run_backend`], but scope-keyed and identity-fail-closed.
    fn run_per_tenant_backend(label: &str, fds: &PrivsepChildFds) -> Result<(), String> {
        // The UNFORGEABLE wired tenant identity FIRST — fail-closed (an instance that cannot prove its
        // own tenant must not reach a shared backend). Read SOLELY from the router-wired env + RE-VALIDATED.
        let wired = WiredTenantIdentity::from_env().map_err(|e| e.to_string())?;
        let (lname, link_fd) = fds.links.iter().next().ok_or_else(|| {
            "a per-tenant instance has no feature-link to receive client connections over"
                .to_string()
        })?;
        tracing::info!(
            instance = %label,
            project = %wired.scope().project(),
            link = %lname,
            "[privsep] per-tenant backend: wired tenant identity established + re-validated; serving \
             scope-keyed (fail-closed)"
        );
        // The marker the live gate greps — reached ONLY after a VALID wired identity (an Unwired /
        // invalid scope exits above), so it PROVES one isolated per-tenant instance stood up scoped.
        tracing::info!(instance = %label, project = %wired.scope().project(), "[privsep] PRIVSEP PER-TENANT OK");
        // SAFETY: `link_fd` is the fd the router dup'd into this child + named in its fd map.
        let link = unsafe { LinkEndpoint::from_inherited_fd(*link_fd) };
        let wired = Arc::new(wired);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("building the Tokio runtime: {e}"))?;
        rt.block_on(async move {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<(OwnedFd, Vec<u8>)>(64);
            // Blocking link-drain on a dedicated thread; hands each received (client fd, routing head)
            // to the async consumer. EOF/err ends the loop (the router went away).
            let drain = std::thread::spawn(move || {
                loop {
                    match link.recv_client_conn() {
                        Ok((fd, head)) => {
                            if tx.blocking_send((fd, head)).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "[privsep] per-tenant backend: link recv ended");
                            break;
                        }
                    }
                }
            });
            while let Some((fd, head)) = rx.recv().await {
                tokio::spawn(serve_per_tenant_client_fd(fd, head, wired.clone()));
            }
            let _ = drain.join();
        });
        Ok(())
    }

    /// Serve one received client fd for a per-tenant instance: the frontend's routing marker
    /// ([`routing_head`]) is a defence-in-depth consistency check (did the router splice us the right
    /// tenant's connection?) — a mismatch is logged loudly, but the WIRED identity stays authoritative
    /// (the head NEVER overrides the env). The request is served by a [`PerTenantHandler`] scoped to
    /// the wired identity.
    async fn serve_per_tenant_client_fd(
        fd: OwnedFd,
        head: Vec<u8>,
        wired: Arc<WiredTenantIdentity>,
    ) {
        if !head.is_empty() && !wired.matches_routed(&head) {
            tracing::warn!(
                project = %wired.scope().project(),
                "[privsep] per-tenant backend: routing head did not match the wired scope — serving by \
                 the (authoritative) wired identity, NOT the head"
            );
        }
        let std_stream = std::net::TcpStream::from(fd);
        if let Err(e) = std_stream.set_nonblocking(true) {
            tracing::debug!(error = %e, "[privsep] per-tenant backend: set_nonblocking on a client fd");
            return;
        }
        let peer = std_stream
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let stream = match tokio::net::TcpStream::from_std(std_stream) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(error = %e, "[privsep] per-tenant backend: adopting a client fd into Tokio");
                return;
            }
        };
        if let Err(e) = boatramp_http::serve_connection(stream, PerTenantHandler { wired }).await {
            tracing::debug!(%peer, error = %e, "[privsep] per-tenant backend: connection served with error");
        }
    }

    /// The per-tenant backend handler: EVERY backend call is scoped by the instance's UNFORGEABLE
    /// wired identity via [`scope_backend_call`] (a guest names no tenant — `None`), so a shared
    /// backend is keyed by the unforgeable scope, never a guest-supplied one (artifact #2). The body
    /// carries the resolved scope so TWO tenants produce TWO DISTINCT responses (the live gate asserts
    /// it). The full authority-scoped app router is the WS-D/WS-E per-tenant backend-call extension.
    struct PerTenantHandler {
        wired: Arc<WiredTenantIdentity>,
    }

    impl boatramp_http::Handler for PerTenantHandler {
        async fn handle(&self, _req: boatramp_http::Request) -> boatramp_http::Response {
            // The normal shape: a guest has NO tenant field, so `None`. The scope is ALWAYS the wired
            // identity; `scope_backend_call` would REFUSE a guest that named a foreign tenant.
            match scope_backend_call(&self.wired, None) {
                Ok(scope) => boatramp_http::response(
                    200,
                    format!(
                        "boatramp privsep per-tenant backend [project={} prefix={}]\n",
                        scope.project(),
                        scope.resource_prefix()
                    )
                    .into_bytes(),
                ),
                Err(e) => boatramp_http::response(403, e.to_string().into_bytes()),
            }
        }
    }

    /// The PER-TENANT PARSER (WS-D Finding-2): the public-listener holder in a per-tenant composition
    /// — `{listen.public-tls, listen.http-parse}`, holding NEITHER `backend.kv` NOR `exec.compute`
    /// (the composition-closure lint refuses co-locating them). It accepts on the inherited listener,
    /// peeks each connection's `Host` (Stage-0 `MSG_PEEK`, consuming NOTHING — its job as the
    /// http-parse holder), and FORWARDS the accepted client fd + the peeked Host inward to the
    /// non-public SUPERVISOR over the link. It resolves no tenant and forks nothing — the supervisor
    /// (which holds KV + spawn, off the public parse surface) does. The accept + peek are
    /// de-serialized (one task per connection) so a slow/silent peer never pins ingress (the slowloris
    /// fix); sends over the single supervisor link are SERIALIZED (the `SCM_RIGHTS` fd-pass + head
    /// frame of two connections must not interleave on one stream).
    fn run_per_tenant_parser(label: &str, listener_fd: i32, link_fd: i32) -> Result<(), String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("building the Tokio runtime: {e}"))?;
        rt.block_on(async move {
            // SAFETY: `link_fd` is the fd the root dup'd into this child + named in the fd map. The
            // Mutex serializes the fd-pass across concurrent per-connection tasks.
            let link = Arc::new(std::sync::Mutex::new(unsafe {
                LinkEndpoint::from_inherited_fd(link_fd)
            }));
            // SAFETY: `listener_fd` is the fd the root dup'd into this child + named in the fd map.
            // The parser NEVER forks (it holds no `exec.compute`), so the listener needs no CLOEXEC
            // guard against an inherited child (unlike the pre-WS-D co-located router).
            let std_listener = unsafe { std::net::TcpListener::from_raw_fd(listener_fd) };
            std_listener
                .set_nonblocking(true)
                .map_err(|e| format!("set_nonblocking on the listener: {e}"))?;
            let listener = tokio::net::TcpListener::from_std(std_listener)
                .map_err(|e| format!("adopting the listener into Tokio: {e}"))?;
            let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_PER_TENANT_ROUTING));
            tracing::info!(
                instance = %label,
                max_inflight = MAX_INFLIGHT_PER_TENANT_ROUTING,
                "[privsep] per-tenant parser: accepting (async, de-serialized) + peeking Host \
                 (Stage-0, MSG_PEEK); forwarding client fds + Host inward to the supervisor (holds \
                 NO backend.kv / exec.compute — WS-D Finding-2)"
            );
            loop {
                let (conn, _peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(e) => return Err::<(), String>(format!("accepting on the listener: {e}")),
                };
                let Ok(permit) = inflight.clone().try_acquire_owned() else {
                    tracing::warn!(
                        cap = MAX_INFLIGHT_PER_TENANT_ROUTING,
                        "[privsep] per-tenant parser: at the in-flight cap — dropping a connection \
                         (fail-closed, no unbounded queue)"
                    );
                    drop(conn);
                    continue;
                };
                let link = link.clone();
                // One task per connection: the host-peek runs OFF the accept loop, so a slow/silent
                // peer pins only its own task until the peek deadline.
                tokio::spawn(async move {
                    let _permit = permit;
                    forward_peeked_connection(conn, &link).await;
                });
            }
        })
    }

    /// Peek the `Host` (deadline-bounded) off ONE accepted connection and forward the raw client fd +
    /// the peeked Host (as the link head) inward to the supervisor. Consumes NOTHING from the client
    /// (`MSG_PEEK`), so the supervisor relays the fd onward and the per-tenant child re-reads the full
    /// request. An unpeekable Host forwards an EMPTY head — the supervisor then refuses it fail-closed
    /// (the resolve policy lives on the KV holder, never the parser). Fail-closed on a transport error
    /// (drop). The send is serialized under `link`'s Mutex so two connections' fd-passes never
    /// interleave on the single supervisor stream.
    async fn forward_peeked_connection(
        conn: tokio::net::TcpStream,
        link: &std::sync::Mutex<LinkEndpoint>,
    ) {
        let host = peek_host_async(&conn, PER_TENANT_PEEK_DEADLINE)
            .await
            .unwrap_or_default();
        let conn = match conn.into_std() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "[privsep] per-tenant parser: reclaiming the client fd from Tokio failed \
                     (dropping the connection, fail-closed)"
                );
                return;
            }
        };
        {
            let guard = link.lock().unwrap();
            if let Err(e) = guard.send_client_conn(conn.as_fd(), host.as_bytes()) {
                tracing::warn!(
                    error = %e,
                    "[privsep] per-tenant parser: forwarding a client fd to the supervisor failed \
                     (dropping the connection, fail-closed)"
                );
            }
        }
        // Our copy: a successful send SCM_RIGHTS-duplicated it to the supervisor; drop closes ours.
        drop(conn);
    }

    /// The PER-TENANT SUPERVISOR (WS-D Finding-2): the non-public backend holding `backend.kv` +
    /// `exec.compute`. It binds NO listener and parses NO raw client bytes. It RECEIVES client fds +
    /// the parser-peeked Host over the parser link, RE-RESOLVES Host→project against the control-plane
    /// KV (authoritative — the parser's Host is only an input, never selects the tenant on its own),
    /// instantiates / wakes the per-tenant `exec.wasmtime` child (lazy socketpair + fork via the
    /// root's own primitive, scale-to-zero pool), and relays the client fd onward to that child. This
    /// is the half the public parser's spawn + KV authority was split onto — the resolve + fork that
    /// the pre-WS-D co-located router performed in the same address space as the parse surface.
    /// Fail-closed throughout (no wildcard / default / fallback tenant).
    fn run_per_tenant_supervisor(
        label: &str,
        gate: &MaterializationGate,
        fds: &PrivsepChildFds,
        config: &ServerConfig,
        config_path: &Path,
    ) -> Result<(), String> {
        // It is the SOLE `backend.kv` holder (so opening the control-plane KV here does not
        // DOUBLE-OPEN the single-writer store) AND holds `exec.compute` (to fork the children). The
        // closure lint guarantees a `listen.http-parse` instance holds neither, so these live here.
        if !gate.may_materialize(HostAuthority::BackendKv) {
            return Err(
                "per-tenant supervisor holds no `backend.kv` — it cannot resolve Host→project to a \
                 tenant (the composition must place `backend.kv` + `exec.compute` on the supervisor)"
                    .to_string(),
            );
        }
        // The supervisor's single boot-wired link is the inbound parser link (the per-tenant relay
        // links to the templates are created LAZILY per tenant, not boot-wired). The supervisor assumes
        // EXACTLY one inbound link, so refuse fail-closed if it was wired more than one (an ambiguous
        // composition the root must reject rather than silently pick one via `.next()`) — F5.
        if fds.links.len() > 1 {
            let mut names: Vec<&String> = fds.links.keys().collect();
            names.sort();
            return Err(format!(
                "a per-tenant supervisor was wired {} inbound feature-links {names:?}, but it expects \
                 EXACTLY one (the parser relay); refusing the ambiguous composition fail-closed",
                fds.links.len(),
            ));
        }
        // Fail-closed if absent.
        let (link_name, inbound_fd) = fds
            .links
            .iter()
            .next()
            .map(|(n, fd)| (n.clone(), *fd))
            .ok_or_else(|| {
                "a per-tenant supervisor has no feature-link to receive client fds from the parser \
                 over (the composition must link the parser to it)"
                    .to_string()
            })?;
        // The supervisor FORKS per-tenant children, so the inbound parser link fd (NOT CLOEXEC — it
        // survived the supervisor's own exec) must be CLOEXEC'd so no per-tenant child inherits it
        // (F5: the only fd that ever reaches a per-tenant child is its own socketpair + client fds).
        set_cloexec(inbound_fd).map_err(|e| format!("CLOEXEC on the parser link fd: {e}"))?;
        // Re-derive the authorized plan IN THE SUPERVISOR so the template's spawn spec is built by the
        // SAME secret-scrubbed contract (F11-B) the root used — a per-tenant child inherits NO secret.
        let parent_env: Vec<(String, String)> = std::env::vars().collect();
        let plan = super::plan_root(config, config_path, parent_env).map_err(|e| e.to_string())?;
        // The supervisor instantiates EXACTLY one per-tenant template. Refuse fail-closed if the
        // composition defines more than one, rather than silently pick one via `.next()` — F5. (The
        // closure lint already constrains every template to be `{exec.wasmtime}`; this guards the
        // supervisor's single-template assumption against a multi-template composition.)
        if plan.templates.len() > 1 {
            let mut labels: Vec<&str> = plan.templates.iter().map(|t| t.label.as_str()).collect();
            labels.sort_unstable();
            return Err(format!(
                "the composition defines {} per-tenant template specs {labels:?}, but a supervisor \
                 instantiates EXACTLY one; refusing the ambiguous composition fail-closed",
                plan.templates.len(),
            ));
        }
        let template_spec = plan.templates.into_iter().next().ok_or_else(|| {
            "the composition defines no per-tenant template spec (a supervisor needs one)"
                .to_string()
        })?;
        let relay_link_name = per_tenant_relay_link_name(config, label, &template_spec.label)?;
        let current_exe =
            std::env::current_exe().map_err(|e| format!("resolving current exe: {e}"))?;
        let policy = config
            .privsep
            .as_ref()
            .map(|p| p.per_tenant)
            .unwrap_or_default();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("building the Tokio runtime: {e}"))?;
        rt.block_on(async move {
            // Bound the control-plane KV open with a fail-loud timeout: if the store open stalls
            // (e.g. a `backend.kv` Landlock-grant/store-path mismatch makes SlateDB's retrying object
            // store spin on EACCES forever), the supervisor EXITS with a clear error → the root's
            // FailNodeClosed tears the node down, rather than hanging up inert. 30s is far beyond a
            // healthy control-plane open (sub-second); it only ever fires on a real stall.
            let deploy = match tokio::time::timeout(
                std::time::Duration::from_secs(30),
                build_routing_deploy_store(config),
            )
            .await
            {
                Ok(res) => res?,
                Err(_) => {
                    return Err::<(), String>(
                        "per-tenant supervisor: opening the control-plane KV for Host→project \
                         routing timed out after 30s — the store open is stuck. The most likely \
                         cause is that the `backend.kv` Landlock grant does not cover the store's \
                         real path (see `sandbox::backend_state_subdir(BackendKv)` vs \
                         `build_slatedb_kv`'s `data_dir.join(\"kv-slate\")`). Failing closed."
                            .to_string(),
                    );
                }
            };
            let registry = Arc::new(ComputePlaneRegistry::new(
                current_exe,
                template_spec,
                relay_link_name,
                policy,
            ));
            // SAFETY: `inbound_fd` is the fd the root dup'd into this child + named in the fd map; we
            // CLOEXEC'd it above so forked children never inherit it.
            let link = unsafe { LinkEndpoint::from_inherited_fd(inbound_fd) };
            let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_PER_TENANT_ROUTING));
            tracing::info!(
                instance = %label,
                link = %link_name,
                idle_evict_secs = policy.idle_eviction_secs,
                max_instances = policy.max_instances,
                max_inflight = MAX_INFLIGHT_PER_TENANT_ROUTING,
                "[privsep] per-tenant supervisor: receiving client fds over the parser link; \
                 resolving Host→project (KV) + instantiating per-tenant instances (fail-closed — no \
                 wildcard / default / fallback tenant); parses NO raw client bytes"
            );
            // Blocking link-drain on a dedicated thread (recv is blocking); it hands each received
            // (client fd, peeked-Host head) to the async consumer. EOF/err ends the loop (parser gone).
            let (tx, mut rx) = tokio::sync::mpsc::channel::<(OwnedFd, Vec<u8>)>(64);
            let drain = std::thread::spawn(move || {
                loop {
                    match link.recv_client_conn() {
                        Ok((fd, head)) => {
                            if tx.blocking_send((fd, head)).is_err() {
                                break; // the consumer is gone
                            }
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "[privsep] per-tenant supervisor: parser link recv ended");
                            break;
                        }
                    }
                }
            });
            while let Some((fd, head)) = rx.recv().await {
                let Ok(permit) = inflight.clone().try_acquire_owned() else {
                    tracing::warn!(
                        cap = MAX_INFLIGHT_PER_TENANT_ROUTING,
                        "[privsep] per-tenant supervisor: at the in-flight cap — dropping a \
                         connection (fail-closed, no unbounded queue)"
                    );
                    drop(fd);
                    continue;
                };
                let deploy = deploy.clone();
                let registry = registry.clone();
                // One task per connection: resolve + cold-start + relay run OFF the drain loop, so one
                // tenant's fork never stalls routing for others.
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_supervised_connection(fd, head, &deploy, registry.as_ref()).await;
                });
            }
            let _ = drain.join();
            Ok::<(), String>(())
        })
    }

    /// Hard ceiling on concurrently in-flight per-tenant routing tasks (host-peek + route + relay +
    /// cold-start). Over the cap the router DROPS the connection fail-closed rather than queue
    /// unboundedly or spawn without bound — so a connection spray (including silent slowloris
    /// connections, each otherwise holding its task only until [`PER_TENANT_PEEK_DEADLINE`]) cannot
    /// exhaust memory / task slots.
    const MAX_INFLIGHT_PER_TENANT_ROUTING: usize = 256;

    /// The per-connection host-peek deadline (sub-second). A peer that sends no parseable `Host`
    /// within this window is refused fail-closed. Far shorter than the old inline 5s blocking
    /// `SO_RCVTIMEO`: with the peek now off the accept loop (one task per connection) a stall no
    /// longer pins ingress, and a tight deadline frees the task + its in-flight permit promptly.
    const PER_TENANT_PEEK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);

    /// Handle ONE client fd received over the parser link, OFF the drain loop (its own task): the
    /// parser already peeked the `Host` and sent it as the head → the supervisor RE-RESOLVES it
    /// against the KV (authoritative; the parser's Host is only an input) → on `Routed` relay, on
    /// `NotReady` cold-start-then-relay, on refusal drop. Fail-closed throughout — an
    /// unresolved/ambiguous/absent Host, a backed-off/rate-limited or failed cold start, or a relay
    /// error all DROP the connection; none falls back to another tenant. The cold-start `instantiate`
    /// runs HERE (never on the drain loop), so one tenant's fork never stalls routing for others. The
    /// supervisor parses NO raw client bytes: the Host rode in the head, and the client fd is passed
    /// onward opaquely (F5).
    async fn handle_supervised_connection(
        client_fd: OwnedFd,
        host_head: Vec<u8>,
        deploy: &boatramp_core::deploy::DeployStore,
        registry: &ComputePlaneRegistry,
    ) {
        // The Host the parser peeked (an INPUT, never the authority): an empty/invalid head resolves
        // to no tenant and is refused — the resolve policy lives HERE on the KV holder, not the parser.
        let host = String::from_utf8_lossy(&host_head).into_owned();
        // Adopt the received fd into a blocking std stream so the UNCHANGED SCM_RIGHTS relay path can
        // splice it onward; the per-tenant child re-reads the full request (nothing was consumed).
        let conn = std::net::TcpStream::from(client_fd);
        let _ = conn.set_nonblocking(false);
        match route_by_host(deploy, &host, registry).await {
            Ok(RouteOutcome::Routed(link)) => relay_client_to_tenant(&link, &conn),
            Ok(RouteOutcome::NotReady(scope)) => match registry.instantiate(&scope) {
                Ok(link) => relay_client_to_tenant(&link, &conn),
                // A backoff / rate-limit decline is EXPECTED under churn (warn); a socketpair/fork
                // failure is a genuine error. Either way the connection is refused fail-closed.
                Err(e) if e.is_admission_decline() => tracing::warn!(
                    project = %scope.project(),
                    error = %e,
                    "[privsep] per-tenant supervisor: cold-start declined by admission control \
                     (backoff / rate-limit) — refusing the connection (fail-closed)"
                ),
                Err(e) => tracing::error!(
                    project = %scope.project(),
                    error = %e,
                    "[privsep] per-tenant supervisor: cold-start instantiate FAILED — refusing the \
                     connection (fail-closed)"
                ),
            },
            Err(refusal) => tracing::warn!(
                host = %host,
                %refusal,
                "[privsep] per-tenant supervisor: refusing a connection (fail-closed, no fallback \
                 tenant)"
            ),
        }
        // Our copy: a relay SCM_RIGHTS-duplicated it to the tenant; a refusal closes it here.
        drop(conn);
    }

    /// Relay one accepted client fd to a tenant's instance over its wired link, with the
    /// non-authoritative routing marker ([`routing_head`]). Fail-closed on a transport error (the
    /// connection is dropped; the next request for that tenant re-instantiates if the instance died).
    fn relay_client_to_tenant(
        link: &boatramp_server::privsep_tenant::TenantInstanceLink,
        conn: &std::net::TcpStream,
    ) {
        let head = routing_head(link.scope());
        if let Err(e) = link.relay_client(conn.as_raw_fd(), &head) {
            tracing::warn!(
                project = %link.scope().project(),
                error = %e,
                "[privsep] per-tenant router: relaying the client fd to the tenant instance failed \
                 (connection dropped; a dead instance is re-instantiated on the next request)"
            );
        }
    }

    /// The declared relay link NAME between the per-tenant router and the template — the fd-map key
    /// under which each per-tenant child receives its socketpair end. Fail-closed: a composition with
    /// no such link cannot relay to its per-tenant instances.
    fn per_tenant_relay_link_name(
        config: &ServerConfig,
        router_label: &str,
        template_label: &str,
    ) -> Result<String, String> {
        let privsep = config
            .privsep
            .as_ref()
            .ok_or_else(|| "no [privsep] composition at router start".to_string())?;
        privsep
            .links
            .iter()
            .find(|(_, l)| {
                (l.from == router_label && l.to == template_label)
                    || (l.from == template_label && l.to == router_label)
            })
            .map(|(name, _)| name.clone())
            .ok_or_else(|| {
                format!(
                    "the composition declares no link between the per-tenant router {router_label:?} \
                     and the template {template_label:?} — add a `local` relay link so the router can \
                     splice client connections to each per-tenant instance"
                )
            })
    }

    /// Build the routing-only [`DeployStore`](boatramp_core::deploy::DeployStore) the per-tenant
    /// router resolves Host→project against, from the node's control-plane KV (the router is the SOLE
    /// `backend.kv` holder, so opening it here does NOT double-open the single-writer store). The blob
    /// `Storage` is a real FS backend that host resolution NEVER touches (it reads only the KV), so it
    /// is inert here (a KV-only resolve constructor would avoid even constructing it — flagged WS-D).
    /// The KV backend is derived from the resolved `[serve.kv]` (sql ⇒ Sql, else the Slatedb default),
    /// restart-class like the rest of the composition.
    #[cfg(feature = "fs")]
    async fn build_routing_deploy_store(
        config: &ServerConfig,
    ) -> Result<boatramp_core::deploy::DeployStore, String> {
        use boatramp_core::kv::KvOpenPolicy;
        use boatramp_node::backends::{KvBackend, build_kv};
        let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
        let data_dir = super::normalized_data_dir(config, &cwd);
        let sql = config
            .serve
            .as_ref()
            .and_then(|s| s.kv.as_ref())
            .and_then(|k| k.sql.clone());
        let backend = if sql.is_some() {
            KvBackend::Sql
        } else {
            KvBackend::Slatedb
        };
        // A privsep `backend.kv` holder opens the control-plane store UNDER its Landlock sandbox.
        // The store path (`<data_dir>/kv-slate` for Slatedb) MUST sit inside the `backend.kv` rw
        // grant (`sandbox::backend_state_subdir(BackendKv)`); a mismatch EACCES-denies the open and
        // SlateDB's retrying object store spins on it silently. Log the open at `info` so a stall is
        // visible at the default filter (the caller also bounds it with a fail-loud timeout).
        tracing::info!(
            data_dir = %data_dir.display(),
            backend = ?backend,
            "[privsep] per-tenant router: opening the control-plane KV for Host→project routing"
        );
        let kv = build_kv(
            backend,
            &data_dir,
            None,
            KvOpenPolicy::SelfHeal,
            sql.as_ref(),
        )
        .await
        .map_err(|e| format!("opening the control-plane KV for host routing: {e}"))?;
        let storage = Arc::new(boatramp_storage::FsStorage::new(data_dir.join("blobs")));
        Ok(boatramp_core::deploy::DeployStore::new(storage, kv))
    }

    /// Fail-closed fallback when the `fs` feature (the router's blob `Storage` backend) is not built.
    #[cfg(not(feature = "fs"))]
    async fn build_routing_deploy_store(
        _config: &ServerConfig,
    ) -> Result<boatramp_core::deploy::DeployStore, String> {
        Err(
            "per-tenant routing needs the `fs` feature for its blob Storage — build boatramp with \
             default features (fs on)"
                .to_string(),
        )
    }

    /// Async `MSG_PEEK` of the start of an HTTP/1.x request to extract the `Host` header, consuming
    /// NOTHING so the full request still reaches the backend over the spliced fd. Bounded by
    /// `deadline` (a sub-second async timeout) + a header cap. Because each connection is handled in
    /// its OWN task, a slow / silent peer can no longer pin the accept loop at all — the worst it can
    /// do is hold its own task until the deadline, after which it is refused fail-closed. `None` ⇒ no
    /// Host within the bound. HTTP/2 / TLS-SNI host extraction is a WS-D follow-on; the Phase-1 backend
    /// + the live gate use plaintext HTTP/1.1.
    pub(super) async fn peek_host_async(
        conn: &tokio::net::TcpStream,
        deadline: std::time::Duration,
    ) -> Option<String> {
        let scan = async {
            let mut buf = [0u8; 8192];
            let mut last_n = 0usize;
            loop {
                // `peek` awaits readability, then MSG_PEEKs the queued bytes (consumes nothing — the
                // backend still receives the full request over the spliced fd).
                let n = conn.peek(&mut buf).await.ok()?;
                if n == 0 {
                    return None; // peer closed before sending a request
                }
                if let Some(h) = parse_host_header(&buf[..n]) {
                    return Some(h);
                }
                // A complete header block with no Host ⇒ there is no host (refuse).
                if find_subslice(&buf[..n], b"\r\n\r\n").is_some() {
                    return None;
                }
                if n == buf.len() {
                    return None; // header block larger than the cap — refuse fail-closed
                }
                if n == last_n {
                    // No new bytes since the last peek (MSG_PEEK always re-reads from the start, and
                    // the readiness is not cleared by a peek that returns data): yield briefly so a
                    // peer that dribbles its header cannot busy-loop this task. Strictly bounded by
                    // `deadline` (the enclosing timeout), after which the peer is refused.
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                last_n = n;
            }
        };
        tokio::time::timeout(deadline, scan).await.ok().flatten()
    }

    /// Parse the `Host` header value (lowercased, port stripped) from a COMPLETE header line in `buf`
    /// (one terminated by CRLF, so a partial peek never yields a truncated host). Case-insensitive
    /// header name; returns `None` if the end-of-headers is reached without a complete Host line.
    fn parse_host_header(buf: &[u8]) -> Option<String> {
        let mut start = 0usize;
        while let Some(eol) = find_subslice(&buf[start..], b"\r\n") {
            let line = &buf[start..start + eol];
            start += eol + 2;
            if line.is_empty() {
                break; // end of the header block
            }
            if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
                let val = std::str::from_utf8(&line[5..]).ok()?.trim();
                let host = val
                    .split(':')
                    .next()
                    .unwrap_or(val)
                    .trim()
                    .to_ascii_lowercase();
                if host.is_empty() {
                    return None;
                }
                return Some(host);
            }
        }
        None
    }

    /// First index of `needle` in `hay` (small, allocation-free; the peeked header is bounded).
    fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() || hay.len() < needle.len() {
            return None;
        }
        hay.windows(needle.len()).position(|w| w == needle)
    }
}

#[cfg(not(unix))]
mod instance_serve {
    use std::path::Path;

    use super::{MaterializationGate, PrivsepChildFds, ServerConfig};

    pub(super) fn run(
        _label: &str,
        _gate: &MaterializationGate,
        _fds: &PrivsepChildFds,
        _config: &ServerConfig,
        _config_path: &Path,
    ) -> Result<(), String> {
        Err(
            "privsep instance serving (socketpair/SCM_RIGHTS) is Unix-only; privsep is Linux-only \
             in Phase 1"
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use boatramp_core::privsep::{
        InstanceLifecycle, InstanceSubstrate, LinkPurpose, LinkTransport, NodeServeMode,
        PerTenantPolicy, PrivsepConfig, PrivsepLink, SandboxPosture,
    };

    use super::*;

    // ---- argv dispatch (F10) ----

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().copied().map(String::from).collect()
    }

    #[test]
    fn classify_argv_matches_root_and_instance_exactly() {
        assert_eq!(
            classify_argv(&argv(&["boatramp", "__root"])),
            ArgvEntry::Root
        );
        assert_eq!(
            classify_argv(&argv(&["boatramp", "__instance", "edge"])),
            ArgvEntry::Instance("edge".to_string())
        );
        // An ordinary command is Normal (the monolith path is untouched).
        assert_eq!(
            classify_argv(&argv(&["boatramp", "serve"])),
            ArgvEntry::Normal
        );
        assert_eq!(classify_argv(&argv(&["boatramp"])), ArgvEntry::Normal);
        // A near-miss is NOT the privsep entry (exact match only — the clap enum never
        // sees `__root`/`__instance`, and a lookalike stays a normal, clap-rejected arg).
        assert_eq!(
            classify_argv(&argv(&["boatramp", "__roots"])),
            ArgvEntry::Normal
        );
        assert_eq!(
            classify_argv(&argv(&["boatramp", "root"])),
            ArgvEntry::Normal
        );
    }

    #[test]
    fn config_path_from_argv_reads_flag_or_defaults() {
        assert_eq!(
            config_path_from_argv(&argv(&["boatramp", "__root", "--config", "/etc/br.cfg"])),
            PathBuf::from("/etc/br.cfg")
        );
        assert_eq!(
            config_path_from_argv(&argv(&["boatramp", "__root", "--config=/etc/br.cfg"])),
            PathBuf::from("/etc/br.cfg")
        );
        assert_eq!(
            config_path_from_argv(&argv(&["boatramp", "__root"])),
            PathBuf::from("boatramp.cfg")
        );
    }

    // ---- composition fixtures ----

    fn inst(caps: &[HostAuthority], links: &[&str]) -> PrivsepInstanceConfig {
        PrivsepInstanceConfig {
            capabilities: caps.to_vec(),
            sandbox: SandboxPosture::Derived,
            substrate: InstanceSubstrate::OsProcess,
            links: links.iter().copied().map(String::from).collect(),
            ..Default::default()
        }
    }

    /// A clean least-authority composition whose union == ALL. Restructured for the WIDENED WS-D
    /// Finding-2 lint (a public listener holds no `exec.compute`/`control.admin-api`/`backend.*`):
    /// parser=public-tls+http-parse, edge=the other listeners + `exec.wasmtime` + `acme.dns-control`
    /// (none a forbidden partner), compute=`exec.compute`+`control.admin-api` (off every listener),
    /// data=B, signer=A.
    fn clean_privsep() -> PrivsepConfig {
        let mut instances = BTreeMap::new();
        // The public HTTP parse surface on its OWN instance, holding NO spawn/KV (WS-D Finding-2).
        instances.insert(
            "parser".to_string(),
            inst(
                &[
                    HostAuthority::ListenPublicTls,
                    HostAuthority::ListenHttpParse,
                ],
                &[],
            ),
        );
        // The other public listeners. Keep `exec.wasmtime` (the inverted-frontend exception) and
        // `acme.dns-control` (cert issuance) here — neither is a Finding-2 forbidden partner — but NOT
        // `exec.compute`/`control.admin-api` (those move to `compute`, off every untrusted-byte surface).
        instances.insert(
            "edge".to_string(),
            inst(
                &[
                    HostAuthority::ListenMail,
                    HostAuthority::ListenOverlay,
                    HostAuthority::ListenS3Ingress,
                    HostAuthority::ListenInboundTcp,
                    HostAuthority::ListenGateway,
                    HostAuthority::ExecWasmtime,
                    HostAuthority::AcmeDnsControl,
                ],
                &["to-signer"],
            ),
        );
        // The spawn + control plane, off every public listener (WS-D Finding-2, widened): no listener,
        // no backend, no crown ⇒ no violation and no F8 warning.
        instances.insert(
            "compute".to_string(),
            inst(
                &[HostAuthority::ExecCompute, HostAuthority::ControlAdminApi],
                &[],
            ),
        );
        instances.insert(
            "data".to_string(),
            inst(
                &[
                    HostAuthority::BackendKv,
                    HostAuthority::BackendSql,
                    HostAuthority::BackendBlob,
                    HostAuthority::BackendMessaging,
                ],
                &[],
            ),
        );
        instances.insert(
            "signer".to_string(),
            inst(
                &[
                    HostAuthority::SecretsSealer,
                    HostAuthority::TokenSigner,
                    HostAuthority::ImageSigner,
                    HostAuthority::OverlayDialSigner,
                    HostAuthority::S3IngressRoot,
                    HostAuthority::ClusterJoinSigner,
                ],
                &[],
            ),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "to-signer".to_string(),
            PrivsepLink {
                from: "edge".to_string(),
                to: "signer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Unspecified,
            },
        );
        PrivsepConfig {
            instances,
            links,
            supervisor: None,
            per_tenant: PerTenantPolicy::default(),
            node_serve: NodeServeMode::default(),
        }
    }

    fn cfg_with(privsep: Option<PrivsepConfig>) -> ServerConfig {
        ServerConfig {
            serve: Some(config::ServeConfig::default()),
            privsep,
            ..Default::default()
        }
    }

    fn fake_env() -> Vec<(String, String)> {
        vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("VAULT_TOKEN".to_string(), "s.LIVE".to_string()),
            (
                "BOATRAMP_AUTH_ROOT_PRIVATE_KEY".to_string(),
                "ed25519:LIVE".to_string(),
            ),
        ]
    }

    // ---- plan_root: the lint-before-spawn authorization gate ----

    #[test]
    fn plan_root_refuses_a_non_privsep_node() {
        let cfg = cfg_with(None);
        let err = plan_root(&cfg, Path::new("boatramp.cfg"), fake_env()).unwrap_err();
        assert!(matches!(err, PrivsepError::NotComposed));
    }

    #[test]
    fn plan_root_authorizes_a_clean_composition_with_minimal_env() {
        let cfg = cfg_with(Some(clean_privsep()));
        let plan = plan_root(&cfg, Path::new("/etc/boatramp.cfg"), fake_env())
            .expect("clean composition authorized");
        // clean_privsep has NO per-tenant template, so all five instances are STATIC (boot-forked).
        assert_eq!(plan.static_instances.len(), 5);
        assert!(plan.templates.is_empty());
        for spec in &plan.static_instances {
            // The re-exec argv is the __instance tail with the config path.
            assert_eq!(spec.argv[0], INSTANCE_SUBCOMMAND);
            assert_eq!(&spec.argv[1], &spec.label);
            assert_eq!(spec.argv[2], "--config");
            assert_eq!(spec.argv[3], "/etc/boatramp.cfg");
            // The spawn env is minimal + scrubbed: no live secret is couriered in.
            assert!(!spec.env.contains_key("VAULT_TOKEN"), "{}", spec.label);
            assert!(
                !spec.env.contains_key("BOATRAMP_AUTH_ROOT_PRIVATE_KEY"),
                "{}",
                spec.label
            );
            assert_eq!(spec.env.get("PATH").map(String::as_str), Some("/usr/bin"));
        }
    }

    #[test]
    fn plan_root_refuses_a_bad_composition_before_any_spawn_spec() {
        // Co-reside a crown jewel with a listener → the closure lint REFUSES; no spawn
        // spec is produced (a bad composition never spawns).
        let mut privsep = clean_privsep();
        privsep
            .instances
            .get_mut("edge")
            .unwrap()
            .capabilities
            .retain(|a| *a != HostAuthority::ListenHttpParse);
        privsep
            .instances
            .get_mut("signer")
            .unwrap()
            .capabilities
            .push(HostAuthority::ListenHttpParse);
        let cfg = cfg_with(Some(privsep));
        let err = plan_root(&cfg, Path::new("boatramp.cfg"), fake_env()).unwrap_err();
        assert!(
            matches!(err, PrivsepError::Composition(_)),
            "a crown-jewel co-residency is a composition refusal, got {err:?}"
        );
    }

    // ---- Phase-5 P5-2 + P5-3: the node self-hosting data-plane gate ----

    #[test]
    fn node_self_host_data_plane_admits_lightweight_and_refuses_vm_data_holder() {
        // The DEFAULT mode (guest-workloads) is the Phase-1..4 wired behavior — the gate is a no-op
        // and a clean composition still authorizes (no running composition changes).
        assert_eq!(NodeServeMode::default(), NodeServeMode::GuestWorkloads);
        assert!(NodeServeMode::GuestWorkloads.is_wired());
        // `is_wired(NodeSelfHost)` stays FALSE: it tracks the FULL self-host serve path (the SERVED
        // control mutation / gateway / node-own exec — P5-3-serve..P5-5), which is NOT wired. This cut
        // wires the read plane + the write SURFACE under the sandbox, admitted by the gate's data-plane
        // shape lint, not by `is_wired`.
        assert!(!NodeServeMode::NodeSelfHost.is_wired());
        assert!(NodeServeMode::NodeSelfHost.is_node_self_host());
        let clean = clean_privsep();
        assert_eq!(clean.node_serve, NodeServeMode::GuestWorkloads);
        check_node_self_host_gate(&clean).expect("the default guest-workloads mode is a no-op");
        plan_root(
            &cfg_with(Some(clean)),
            Path::new("boatramp.cfg"),
            fake_env(),
        )
        .expect("a clean guest-workloads composition still authorizes");

        // P5-2/P5-3: node self-hosting with every `backend.*` data-holder on a LIGHTWEIGHT substrate
        // (`clean_privsep`'s `data` is on the default OsProcess) is ADMITTED — the data plane runs.
        let mut lightweight = clean_privsep();
        lightweight.node_serve = NodeServeMode::NodeSelfHost;
        check_node_self_host_gate(&lightweight)
            .expect("admits node-self-host with data-holders on a lightweight substrate");
        plan_root(
            &cfg_with(Some(lightweight)),
            Path::new("boatramp.cfg"),
            fake_env(),
        )
        .expect("a data-plane composition (lightweight data-holders) authorizes end-to-end");

        // A `backend.*` data-holder on the `vm` substrate is REFUSED fail-closed. The pure P5-2 gate
        // refuses directly with the greppable VM-data-holder marker...
        let mut vm = clean_privsep();
        vm.node_serve = NodeServeMode::NodeSelfHost;
        vm.instances
            .get_mut("data")
            .expect("the data-holder instance")
            .substrate = InstanceSubstrate::Vm;
        let gate_err = check_node_self_host_gate(&vm)
            .expect_err("a backend.* data-holder on vm must be refused under node-self-host");
        assert!(
            matches!(&gate_err, PrivsepError::NodeSelfHostVmDataHolder(_)),
            "a VM data-holder is its own fail-closed refusal, got {gate_err:?}"
        );
        assert!(
            gate_err
                .to_string()
                .contains(NODE_SELF_HOST_VM_DATA_HOLDER_MARKER),
            "the refusal must carry the marker {NODE_SELF_HOST_VM_DATA_HOLDER_MARKER:?}, got: {gate_err}"
        );
        assert!(
            gate_err.to_string().contains("data"),
            "the refusal must name the offending data-holder instance, got: {gate_err}"
        );

        // ...and `plan_root` refuses a VM data-holder end-to-end before any spawn. The structural S2
        // VM-secret-blindness scope lint (step 2b-vm, `VmInstanceOutsideApprovedScope`) fires BEFORE
        // the data-plane gate (step 2d) — defence in depth — so either refusal is acceptable; what
        // matters is that NO spawn plan is produced for a VM data-holder.
        let err = plan_root(&cfg_with(Some(vm)), Path::new("boatramp.cfg"), fake_env())
            .expect_err("plan_root must refuse a VM data-holder before any spawn");
        assert!(
            matches!(
                err,
                PrivsepError::Composition(_) | PrivsepError::NodeSelfHostVmDataHolder(_)
            ),
            "plan_root must refuse a VM data-holder (S2 scope lint or the data-plane gate), got {err:?}"
        );
    }

    #[test]
    fn plan_root_refuses_an_inline_secret_before_any_spawn_spec() {
        // An inline §1.2 key input (auth_root_private_key) fails the secret-blind screen
        // BEFORE the lint / any spawn spec.
        let mut cfg = cfg_with(Some(clean_privsep()));
        cfg.serve.as_mut().unwrap().auth_root_private_key = Some("ed25519:LIVE".to_string());
        let err = plan_root(&cfg, Path::new("boatramp.cfg"), fake_env()).unwrap_err();
        assert!(
            matches!(err, PrivsepError::SecretBlind(_)),
            "an inline secret is a secret-blindness refusal, got {err:?}"
        );
    }

    #[test]
    fn spawn_spec_to_command_clears_env_and_re_execs() {
        let cfg = cfg_with(Some(clean_privsep()));
        let plan = plan_root(&cfg, Path::new("boatramp.cfg"), fake_env()).unwrap();
        let spec = &plan.static_instances[0];
        let cmd = spec.to_command(Path::new("/usr/local/bin/boatramp"));
        // The program is the current binary (re-exec), args carry the __instance tail.
        assert_eq!(
            cmd.get_program(),
            std::ffi::OsStr::new("/usr/local/bin/boatramp")
        );
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[0], INSTANCE_SUBCOMMAND);
        // `env_clear()` means the child inherits ONLY the explicitly-built minimal env.
        let env: Vec<_> = cmd.get_envs().collect();
        assert!(
            env.iter()
                .all(|(k, _)| k.to_string_lossy() != "VAULT_TOKEN"),
            "no live secret is couriered to the child"
        );
    }

    // ---- instance-slice resolution: the __instance refusal gate (F10) ----

    #[test]
    fn resolve_instance_slice_refuses_a_non_privsep_node() {
        let cfg = cfg_with(None);
        let err = resolve_instance_slice(&cfg, "edge").unwrap_err();
        assert!(
            matches!(err, PrivsepError::NotComposed),
            "__instance on a non-privsep node is refused, got {err:?}"
        );
    }

    #[test]
    fn resolve_instance_slice_refuses_an_unknown_label() {
        let cfg = cfg_with(Some(clean_privsep()));
        let err = resolve_instance_slice(&cfg, "ghost").unwrap_err();
        assert!(matches!(err, PrivsepError::InstanceNotFound(l) if l == "ghost"));
    }

    #[test]
    fn resolve_instance_slice_returns_the_declared_slice() {
        let cfg = cfg_with(Some(clean_privsep()));
        let inst = resolve_instance_slice(&cfg, "signer").expect("signer slice resolves");
        assert!(inst.capabilities.contains(&HostAuthority::SecretsSealer));
        // The instance's gate holds ONLY its own slice (no listener / exec / control).
        let gate = MaterializationGate::new(&inst.capabilities);
        assert!(!gate.may_materialize(HostAuthority::ListenHttpParse));
        assert!(gate.may_materialize(HostAuthority::TokenSigner));
    }

    // ---- MaterializationGate (§2.2) ----

    #[test]
    fn gate_permits_only_held_authorities() {
        let gate = MaterializationGate::new(&[
            HostAuthority::ListenHttpParse,
            HostAuthority::ExecWasmtime,
        ]);
        assert!(gate.may_materialize(HostAuthority::ListenHttpParse));
        assert!(gate.ensure(HostAuthority::ExecWasmtime).is_ok());
        // A dropped authority must never be constructed.
        assert!(!gate.may_materialize(HostAuthority::SecretsSealer));
        let err = gate.ensure(HostAuthority::SecretsSealer).unwrap_err();
        assert_eq!(err.0, HostAuthority::SecretsSealer);
        // dropped() is exactly ALL minus held.
        let dropped: BTreeSet<_> = gate.dropped().into_iter().collect();
        assert!(dropped.contains(&HostAuthority::SecretsSealer));
        assert!(!dropped.contains(&HostAuthority::ListenHttpParse));
        assert_eq!(dropped.len(), HostAuthority::ALL.len() - 2);
    }

    // ---- signer-key unlock: the root-wired per-link unseal allowlist ----

    /// A split composition: edge=C∪D∪E, data=B, sealer=A∖{token.signer}, signer={token.signer},
    /// with a `to-signer` link between the sealer and the signer.
    fn split_signer_privsep() -> PrivsepConfig {
        let mut p = clean_privsep();
        // Remove the all-A "signer" instance; replace with a split sealer + signer.
        p.instances.remove("signer");
        p.instances.insert(
            "sealer".to_string(),
            inst(
                &[
                    HostAuthority::SecretsSealer,
                    HostAuthority::ImageSigner,
                    HostAuthority::OverlayDialSigner,
                    HostAuthority::S3IngressRoot,
                    HostAuthority::ClusterJoinSigner,
                ],
                &["to-signer"],
            ),
        );
        p.instances.insert(
            "signer".to_string(),
            inst(&[HostAuthority::TokenSigner], &["to-signer"]),
        );
        // edge's `to-signer` link in clean_privsep connected edge→signer; rewire for the split.
        p.instances.get_mut("edge").unwrap().links = vec![];
        p.links.clear();
        p.links.insert(
            "to-signer".to_string(),
            PrivsepLink {
                from: "sealer".to_string(),
                to: "signer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Unspecified,
            },
        );
        p
    }

    #[test]
    fn unseal_allowlist_wires_only_the_sealer_end_of_a_sealer_signer_link() {
        let mut cfg = cfg_with(Some(split_signer_privsep()));
        cfg.serve.as_mut().unwrap().signer = Some(config::AuthSignerConfig::Sealed {
            key_ref: "path:/srv/node/secrets/signer.sealed".to_string(),
        });
        let allow = compute_unseal_allowlists(&cfg);
        // The SEALER end is wired to unseal the signer key ref over `to-signer`.
        let sealer_allow = allow.get("sealer").expect("sealer has an allowlist");
        assert!(sealer_allow.permits("to-signer", "path:/srv/node/secrets/signer.sealed"));
        // The SIGNER end gets NO allowlist (it is the asker, not the sealer).
        assert!(!allow.contains_key("signer"));
        // A name not wired, or the wrong link, is denied.
        assert!(!sealer_allow.permits("to-signer", "boatramp:something-else"));
        assert!(!sealer_allow.permits("to-core", "path:/srv/node/secrets/signer.sealed"));
    }

    #[test]
    fn unseal_allowlist_is_empty_for_a_non_sealed_signer() {
        // No `[serve.signer]` sealed source ⇒ no allowlist wired at all (AwsKms/ambient/absent).
        let cfg = cfg_with(Some(split_signer_privsep()));
        assert!(compute_unseal_allowlists(&cfg).is_empty());
    }

    // ---- WS-E residual #5: the signer selects its SEALER link explicitly (by purpose) ----

    #[test]
    fn select_sealer_link_picks_the_bootstrap_link_for_a_split_signer() {
        let cfg = cfg_with(Some(split_signer_privsep()));
        // The root wired the signer exactly the `to-signer` bootstrap-unseal link (fd 7).
        let mut wired = BTreeMap::new();
        wired.insert("to-signer".to_string(), 7);
        let (name, fd) =
            super::select_sealer_link(&cfg, "signer", &wired).expect("one sealer link");
        assert_eq!(name, "to-signer");
        assert_eq!(fd, 7);
    }

    #[test]
    fn select_sealer_link_ignores_an_authority_serve_minting_link() {
        // The signer gains a WS-E minting-consumer link (frontend→signer, AuthorityServe). The selector
        // must IGNORE it and still pick the bootstrap-unseal link — never send the key request there.
        let mut p = split_signer_privsep();
        p.instances.insert(
            "frontend".to_string(),
            inst(&[HostAuthority::ListenPublicTls], &["to-mint"]),
        );
        p.links.insert(
            "to-mint".to_string(),
            PrivsepLink {
                from: "frontend".to_string(),
                to: "signer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::AuthorityServe,
            },
        );
        let cfg = cfg_with(Some(p));
        let mut wired = BTreeMap::new();
        wired.insert("to-signer".to_string(), 7);
        wired.insert("to-mint".to_string(), 9); // the minting-consumer link is also wired
        let (name, fd) =
            super::select_sealer_link(&cfg, "signer", &wired).expect("one sealer link");
        assert_eq!(
            name, "to-signer",
            "must pick the bootstrap link, not the mint link"
        );
        assert_eq!(fd, 7);
    }

    #[test]
    fn select_sealer_link_refused_when_absent() {
        // A signer with no root-wired link to a secrets.sealer is refused fail-closed.
        let cfg = cfg_with(Some(split_signer_privsep()));
        let wired = BTreeMap::new(); // nothing wired
        let err = super::select_sealer_link(&cfg, "signer", &wired).unwrap_err();
        assert!(err.contains("no root-wired feature-link"), "got {err}");
    }

    #[test]
    fn select_sealer_link_refused_when_ambiguous() {
        // Two sealer-shaped links to the signer ⇒ ambiguous ⇒ refuse rather than `.next()`.
        let mut p = split_signer_privsep();
        // A second, separate sealer instance also linked to the signer (an unusual, ambiguous shape).
        p.instances.insert(
            "sealer2".to_string(),
            inst(&[HostAuthority::SecretsSealer], &["to-sealer2"]),
        );
        p.links.insert(
            "to-sealer2".to_string(),
            PrivsepLink {
                from: "sealer2".to_string(),
                to: "signer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Unspecified,
            },
        );
        let cfg = cfg_with(Some(p));
        let mut wired = BTreeMap::new();
        wired.insert("to-signer".to_string(), 7);
        wired.insert("to-sealer2".to_string(), 8);
        let err = super::select_sealer_link(&cfg, "signer", &wired).unwrap_err();
        assert!(err.contains("ambiguous"), "got {err}");
    }

    #[test]
    fn unseal_allowlist_empty_when_signer_co_resides_the_sealer() {
        // clean_privsep's "signer" holds BOTH secrets.sealer and token.signer → it resolves its key
        // in-process; no cross-instance link, so no allowlist is wired.
        let mut cfg = cfg_with(Some(clean_privsep()));
        cfg.serve.as_mut().unwrap().signer = Some(config::AuthSignerConfig::Sealed {
            key_ref: "path:/srv/node/secrets/signer.sealed".to_string(),
        });
        assert!(
            compute_unseal_allowlists(&cfg).is_empty(),
            "a co-resident signer+sealer needs no root-wired cross-link allowlist"
        );
    }

    #[test]
    fn unseal_allowlist_and_s2_lint_share_one_edge_set() {
        // Obligation (a) LOCKSTEP drift-guard: `compute_unseal_allowlists` (the root's per-link unseal
        // wiring) and the S2 VM secret-blindness lint's clause-1 edge set are BOTH derived from the one
        // shared `PrivsepConfig::sealer_signer_unseal_edges` predicate, so a future widening of the
        // unseal model cannot be mirrored into one but not the other (silently under-refusing in the
        // lint). This asserts they enumerate the SAME set of links on a topology seeded with decoys
        // that MUST be excluded: an `AuthorityServe` minting link (frontend→signer, not a sealer edge)
        // and a `sealer→data` link (data holds no `token.signer`).
        let mut p = split_signer_privsep();
        p.instances.insert(
            "frontend".to_string(),
            inst(&[HostAuthority::ListenPublicTls], &["to-mint"]),
        );
        p.links.insert(
            "to-mint".to_string(),
            PrivsepLink {
                from: "frontend".to_string(),
                to: "signer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::AuthorityServe,
            },
        );
        p.instances
            .get_mut("sealer")
            .unwrap()
            .links
            .push("sealer-data".to_string());
        p.links.insert(
            "sealer-data".to_string(),
            PrivsepLink {
                from: "sealer".to_string(),
                to: "data".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Unspecified,
            },
        );

        let mut cfg = cfg_with(Some(p));
        cfg.serve.as_mut().unwrap().signer = Some(config::AuthSignerConfig::Sealed {
            key_ref: "path:/srv/node/secrets/signer.sealed".to_string(),
        });

        // The shared predicate's edge set — exactly what the S2 lint's clause 1 keys off.
        let predicate_links: BTreeSet<String> = cfg
            .privsep
            .as_ref()
            .unwrap()
            .sealer_signer_unseal_edges()
            .iter()
            .map(|e| e.link.to_string())
            .collect();
        // The set `compute_unseal_allowlists` actually wires onto the sealer end(s).
        let allowlist_links: BTreeSet<String> = compute_unseal_allowlists(&cfg)
            .values()
            .flat_map(|a| a.by_link.keys().cloned())
            .collect();

        assert_eq!(
            predicate_links, allowlist_links,
            "the S2 lint clause-1 edge set and compute_unseal_allowlists must enumerate the SAME links"
        );
        // And it is EXACTLY the real sealer↔signer unseal edge — the decoys are excluded on both sides.
        assert_eq!(
            predicate_links,
            BTreeSet::from(["to-signer".to_string()]),
            "only the real sealer↔signer unseal edge, never the mint/decoy links"
        );
    }

    // ---- WS-C: the root→instance fd-pass contract ----

    #[test]
    fn privsep_child_fds_round_trips_through_env_value() {
        let mut fds = PrivsepChildFds::default();
        fds.links.insert("to-core".to_string(), 3);
        fds.links.insert("to-signer".to_string(), 4);
        fds.listener = Some(5);
        let value = fds.to_env_value();
        let back: PrivsepChildFds = serde_json::from_str(&value).unwrap();
        assert_eq!(back, fds);
        // An empty map (an instance wired no fds) round-trips as the default.
        let empty = PrivsepChildFds::default();
        assert_eq!(
            serde_json::from_str::<PrivsepChildFds>(&empty.to_env_value()).unwrap(),
            empty
        );
    }

    #[test]
    fn instance_listener_addr_only_for_public_listener_holders() {
        let addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let mut cfg = cfg_with(Some(clean_privsep()));
        cfg.serve.as_mut().unwrap().addr = Some(addr);

        // A public-listener holder (public-tls / http-parse) binds serve.addr.
        assert_eq!(
            instance_listener_addr(&[HostAuthority::ListenHttpParse], &cfg),
            Some(addr)
        );
        assert_eq!(
            instance_listener_addr(&[HostAuthority::ListenPublicTls], &cfg),
            Some(addr)
        );
        // A backend / signer / non-public-listener instance binds nothing here (Phase 1).
        assert_eq!(
            instance_listener_addr(&[HostAuthority::BackendKv], &cfg),
            None
        );
        assert_eq!(
            instance_listener_addr(&[HostAuthority::ListenMail], &cfg),
            None,
            "only the PUBLIC listener is wired in the Phase-1 cut"
        );
        // A public holder with no serve.addr configured binds nothing (nothing to pass).
        cfg.serve.as_mut().unwrap().addr = None;
        assert_eq!(
            instance_listener_addr(&[HostAuthority::ListenHttpParse], &cfg),
            None
        );
    }

    // ---- WS-E: the authority-serve link designation (Phase 2 Wave 1) ----

    #[test]
    fn authority_serve_links_empty_for_the_phase1_compositions() {
        // clean_privsep: the `to-signer` link is edge (a LISTENER frontend) → signer (crown). The
        // listener-peer exclusion drops it (that frontend→signer shape needs the purpose marker —
        // the flagged follow-on), so no WS-E serve is designated — the live test is unchanged.
        assert!(
            compute_authority_serve_links(&cfg_with(Some(clean_privsep()))).is_empty(),
            "a listener-frontend → crown link must not be auto-designated for WS-E"
        );
        // split_signer_privsep: the `to-signer` link is sealer ↔ signer — crown ↔ crown (bootstrap
        // unseal), excluded (not exactly-one crown).
        assert!(
            compute_authority_serve_links(&cfg_with(Some(split_signer_privsep()))).is_empty(),
            "a crown ↔ crown bootstrap link must not be designated for WS-E"
        );
    }

    #[test]
    fn authority_serve_links_designate_a_crown_to_nonlistener_relay() {
        // A crown jewel linked to a NON-listener relay (a control-plane client) is the unambiguous
        // WS-E shape: the crown jewel serves its grammar; the relay is the client.
        let mut instances = BTreeMap::new();
        instances.insert(
            "ctl".to_string(),
            inst(&[HostAuthority::ControlAdminApi], &["to-sign"]),
        );
        instances.insert(
            "signer".to_string(),
            inst(&[HostAuthority::TokenSigner], &["to-sign"]),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "to-sign".to_string(),
            PrivsepLink {
                from: "ctl".to_string(),
                to: "signer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Unspecified,
            },
        );
        let p = PrivsepConfig {
            instances,
            links,
            supervisor: None,
            per_tenant: PerTenantPolicy::default(),
            node_serve: NodeServeMode::default(),
        };
        let out = compute_authority_serve_links(&cfg_with(Some(p)));
        // The crown-jewel SIGNER end is designated to serve WS-E on `to-sign`.
        assert!(
            out.get("signer").is_some_and(|s| s.contains("to-sign")),
            "the crown jewel must serve WS-E on the link to the relay: {out:?}"
        );
        // The relay is the CLIENT — it serves nothing.
        assert!(
            !out.contains_key("ctl"),
            "the relay must not serve: {out:?}"
        );
    }

    /// Security re-review: even a crown↔(control/exec) link that IS designated for WS-E must NOT stand
    /// up a live serve — the stand-up gate refuses it (code-fail-closed) until the Phase-3 wiring-gate
    /// preconditions (PoP/cnf verifier + per-link PURPOSE marker) exist. And the two Phase-1
    /// compositions designate NOTHING, so they never reach the gate (stand up no authority serve).
    #[test]
    fn authority_serve_stand_up_is_code_fail_closed_until_preconditions_met() {
        // A designated crown↔(control relay) composition...
        let mut instances = BTreeMap::new();
        instances.insert(
            "ctl".to_string(),
            inst(&[HostAuthority::ControlAdminApi], &["to-sign"]),
        );
        instances.insert(
            "signer".to_string(),
            inst(&[HostAuthority::TokenSigner], &["to-sign"]),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "to-sign".to_string(),
            PrivsepLink {
                from: "ctl".to_string(),
                to: "signer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Unspecified,
            },
        );
        let cfg = cfg_with(Some(PrivsepConfig {
            instances,
            links,
            supervisor: None,
            per_tenant: PerTenantPolicy::default(),
            node_serve: NodeServeMode::default(),
        }));
        // ...IS designated (so the designation is not what stops it)...
        assert!(
            compute_authority_serve_links(&cfg)
                .get("signer")
                .is_some_and(|s| s.contains("to-sign")),
            "the crown↔control link must be designated"
        );
        // ...yet the STAND-UP gate refuses it (fail-closed) — no PoP verifier + no purpose marker.
        assert!(
            check_authority_serve_preconditions(&cfg).is_err(),
            "the stand-up gate must refuse until the Phase-3 preconditions are met"
        );

        // The two Phase-1 compositions designate no authority-serve link at all (never reach the gate).
        assert!(compute_authority_serve_links(&cfg_with(Some(clean_privsep()))).is_empty());
        assert!(compute_authority_serve_links(&cfg_with(Some(split_signer_privsep()))).is_empty());
        // An UNMARKED composition is not purpose-marked; the PoP half is the sibling layer's and
        // remains structurally false (so the gate is closed regardless of the marker half).
        assert!(!pop_cnf_verifier_configured(&cfg));
        assert!(!authority_link_purpose_marked(&cfg));
    }

    // ---- Phase-3 foundation: the per-link PURPOSE marker ----

    /// An EXPLICIT `authority-serve` marker on a listener-FRONTEND → signer link (the design's primary
    /// WS-E shape that the conservative inference refused to auto-designate) IS now designated — yet
    /// the stand-up gate STILL refuses it, because the PoP/`cnf` half of the AND-gate (the sibling
    /// authority layer's) is not configured. This is the required invariant: the marker ALONE never
    /// makes the serve go live without PoP.
    #[test]
    fn authority_serve_marker_designates_but_the_and_gate_stays_closed_without_pop() {
        let mut instances = BTreeMap::new();
        instances.insert(
            "frontend".to_string(),
            inst(
                &[
                    HostAuthority::ListenPublicTls,
                    HostAuthority::ListenHttpParse,
                    HostAuthority::ExecWasmtime,
                ],
                &["to-signer"],
            ),
        );
        instances.insert(
            "signer".to_string(),
            inst(&[HostAuthority::TokenSigner], &["to-signer"]),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "to-signer".to_string(),
            PrivsepLink {
                from: "frontend".to_string(),
                to: "signer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::AuthorityServe,
            },
        );
        let cfg = cfg_with(Some(PrivsepConfig {
            instances,
            links,
            supervisor: None,
            per_tenant: PerTenantPolicy::default(),
            node_serve: NodeServeMode::default(),
        }));

        // The marker designates the crown-jewel SIGNER to serve on the link EVEN THOUGH the peer is a
        // listener frontend (the shape the inference excluded).
        let designated = compute_authority_serve_links(&cfg);
        assert!(
            designated
                .get("signer")
                .is_some_and(|s| s.contains("to-signer")),
            "an authority-serve-marked listener-frontend → signer link must be designated: {designated:?}"
        );
        assert!(
            !designated.contains_key("frontend"),
            "the frontend relay is the caller — it serves nothing: {designated:?}"
        );

        // The purpose-marker half of the AND-gate is now satisfied...
        assert!(authority_link_purpose_marked(&cfg));
        // ...but the PoP/cnf half (the sibling authority layer's) is not, so the gate stays CLOSED.
        assert!(!pop_cnf_verifier_configured(&cfg));
        let err = check_authority_serve_preconditions(&cfg)
            .expect_err("the stand-up gate must still refuse without a PoP/cnf verifier");
        assert!(
            err.contains("PoP"),
            "the only unmet precondition must be the PoP/cnf verifier, got: {err}"
        );
    }

    // ---- Phase-3: the operator-selectable substrate spawn-backend dispatch ----

    #[test]
    fn resolve_spawn_backend_wires_os_process_container_and_the_scoped_vm_frontend() {
        // OS-process is the Phase-1 wired backend; Container is the Phase-3 wired backend (the SIMPLE
        // model — the SAME fork+exec, with the child unsharing NS/IPC/UTS/CGROUP in its pre_exec).
        resolve_spawn_backend(
            "frontend",
            InstanceSubstrate::OsProcess,
            &[HostAuthority::ListenHttpParse],
        )
        .expect("os-process is a wired spawn backend");
        resolve_spawn_backend(
            "core",
            InstanceSubstrate::Container,
            &[HostAuthority::BackendKv],
        )
        .expect("container is a wired spawn backend (Phase-3 simple model)");
        assert!(InstanceSubstrate::OsProcess.is_wired());
        assert!(InstanceSubstrate::Container.is_wired());
        // `Vm` is NOW WIRED for the owner-greenlit scoped first cut (live-proven serve +
        // kill→FailNodeClosed, Security review SHIP). `is_wired` is capability-free; the per-instance VM
        // SCOPE gate is enforced in `resolve_spawn_backend` itself (below) + the `plan_root` S2 lint.
        assert!(InstanceSubstrate::Vm.is_wired());

        // A VM that IS the owner-greenlit scoped shape — a key-free static-parser frontend (group-C
        // `listen.*`-only) — now DISPATCHES (the supervise loop boots the guest + forks the separate
        // `__vm-relay`). No silent OS-process downgrade: an in-scope VM is served as a VM.
        resolve_spawn_backend(
            "edge-vm",
            InstanceSubstrate::Vm,
            &[HostAuthority::ListenHttpParse],
        )
        .expect("a scoped key-free static-parser VM frontend is now a wired spawn backend");

        // A VM that is NOT a key-free static-parser frontend (it holds a backend credential) is OUTSIDE
        // the approved scope entirely — it needs the owner-GATED vsock key-relay, refused fail-closed
        // (defence-in-depth behind `plan_root`'s scope lint). Never a silent OS-process downgrade.
        let oos =
            resolve_spawn_backend("bad-vm", InstanceSubstrate::Vm, &[HostAuthority::BackendKv])
                .unwrap_err();
        let PrivsepError::Supervise(o) = &oos else {
            panic!("a non-scoped vm must be refused as a Supervise error, got {oos:?}");
        };
        assert!(
            o.contains("key-relay") && o.contains("fail-closed"),
            "the out-of-scope VM refusal must name the owner-gated key-relay + stay fail-closed: {o:?}"
        );
        assert!(
            o.contains("OsProcess") && o.contains("Container"),
            "the refusal must offer the wired OsProcess/Container fallbacks: {o:?}"
        );
        // A VM holding BOTH a listener AND a non-listener authority is NOT key-free — still out of scope.
        let mixed = resolve_spawn_backend(
            "mixed-vm",
            InstanceSubstrate::Vm,
            &[HostAuthority::ListenHttpParse, HostAuthority::BackendKv],
        )
        .unwrap_err();
        assert!(
            matches!(&mixed, PrivsepError::Supervise(m) if m.contains("outside the approved scope")),
            "a VM mixing a listener with a backend credential must stay refused out-of-scope: {mixed:?}"
        );
    }

    // ---- Finding 2 (acpi=off Security review): the guest-kernel-config boot-time guard parser ----

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_config_guard_passes_on_the_shipped_preconditions() {
        // The shape the shipped Landlock-V5 `boatramp-vmlinux` config carries: X86_MPPARSE OFF (as a
        // `# ... is not set` line) + VIRTIO_MMIO_CMDLINE_DEVICES=y.
        let config = "\
CONFIG_SECURITY_LANDLOCK=y
# CONFIG_X86_MPPARSE is not set
CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y
CONFIG_VIRTIO=y
";
        check_kernel_config_preconditions(config)
            .expect("the shipped X86_MPPARSE-off + CMDLINE_DEVICES=y config must PASS");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_config_guard_refuses_x86_mpparse_on() {
        // Mutation: X86_MPPARSE back ON — with acpi=off the kernel hunts for an MPTABLE firecracker
        // never emits, so device IRQs die (the -22 vsock-probe failure). MUST refuse fail-closed.
        let config = "\
CONFIG_X86_MPPARSE=y
CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y
";
        let err =
            check_kernel_config_preconditions(config).expect_err("X86_MPPARSE=y must be refused");
        assert!(
            err.contains("X86_MPPARSE") && err.contains("fail-closed"),
            "the refusal must name X86_MPPARSE + stay fail-closed: {err:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_config_guard_refuses_missing_cmdline_devices() {
        // Mutation: CMDLINE_DEVICES dropped — with ACPI off the virtio-mmio devices (vsock included)
        // are never discovered. MUST refuse fail-closed.
        let config = "\
# CONFIG_X86_MPPARSE is not set
# CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES is not set
";
        let err = check_kernel_config_preconditions(config)
            .expect_err("a missing CMDLINE_DEVICES=y must be refused");
        assert!(
            err.contains("VIRTIO_MMIO_CMDLINE_DEVICES") && err.contains("fail-closed"),
            "the refusal must name VIRTIO_MMIO_CMDLINE_DEVICES + stay fail-closed: {err:?}"
        );
    }

    // ---- S1: the separate least-authority `__vm-relay` process boundary contract ----

    #[test]
    fn vm_relay_descriptor_round_trips_through_its_env_value() {
        let d = VmRelayDescriptor {
            label: "edge-parser".to_string(),
            uds_path: PathBuf::from("/run/brvsk-3-4242.sock"),
            guest_port: crate::privsep_vm::DEFAULT_GUEST_VSOCK_PORT,
        };
        let back = VmRelayDescriptor::from_env_value(&d.to_env_value())
            .expect("the non-secret descriptor round-trips through its env value");
        assert_eq!(d, back);
    }

    #[test]
    fn plan_vm_relay_spec_is_secret_blind_and_wires_the_boundary() {
        // A root environment mixing: a kept non-secret (PATH), a kept non-secret BOATRAMP_* overlay,
        // a name-allowlisted-but-secret BOATRAMP_* (scrubbed by the secret screen), a config-DECLARED
        // BYO credential var (scrubbed by the Finding-1 declared set even though `_URL` is no secret
        // suffix), and a plain cloud credential (dropped by the allowlist). NONE of the three secrets
        // may cross to the relay — it splices untrusted client bytes and must carry no credential.
        let parent = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("BOATRAMP_LOG_FORMAT".to_string(), "json".to_string()),
            ("BOATRAMP_SQL_TOKEN".to_string(), "live-token".to_string()),
            (
                "BOATRAMP_MAIN_DB_URL".to_string(),
                "postgres://u:p@h/db".to_string(),
            ),
            ("AWS_SECRET_ACCESS_KEY".to_string(), "AKIA...".to_string()),
        ];
        let declared: BTreeSet<String> = ["BOATRAMP_MAIN_DB_URL".to_string()].into_iter().collect();
        let descriptor = VmRelayDescriptor {
            label: "edge".to_string(),
            uds_path: PathBuf::from("/run/brvsk-3-7.sock"),
            guest_port: 5201,
        };

        let spec = plan_vm_relay_spec("edge", &descriptor, 7, parent, &declared);

        // argv mirrors `__instance`: the internal token + the label, nothing else.
        assert_eq!(
            spec.argv,
            vec![VM_RELAY_SUBCOMMAND.to_string(), "edge".to_string()]
        );
        assert_eq!(spec.label, "edge");

        // Secret-blind: NOT ONE of the three secret-bearing vars crossed to the relay.
        assert!(
            !spec.env.contains_key("BOATRAMP_SQL_TOKEN"),
            "secret token scrubbed"
        );
        assert!(
            !spec.env.contains_key("BOATRAMP_MAIN_DB_URL"),
            "config-declared BYO credential scrubbed (Finding-1 parity)"
        );
        assert!(
            !spec.env.contains_key("AWS_SECRET_ACCESS_KEY"),
            "cloud credential never crosses"
        );
        // The kept non-secrets are present (the relay resolves the same non-secret config the root saw).
        assert_eq!(spec.env.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(
            spec.env.get("BOATRAMP_LOG_FORMAT").map(String::as_str),
            Some("json")
        );

        // The non-secret descriptor rode PRIVSEP_VM_RELAY_ENV, intact.
        let back = VmRelayDescriptor::from_env_value(
            spec.env
                .get(PRIVSEP_VM_RELAY_ENV)
                .expect("the descriptor env var is set"),
        )
        .expect("the descriptor parses back");
        assert_eq!(back, descriptor);

        // The pre-bound public TCP listener rode the ONE fd-pass mechanism: links empty, listener=7.
        let fds: PrivsepChildFds = serde_json::from_str(
            spec.env
                .get(PRIVSEP_FDS_ENV)
                .expect("the fd map env var is set"),
        )
        .expect("the fd map parses back");
        assert_eq!(fds.listener, Some(7));
        assert!(
            fds.links.is_empty(),
            "the relay holds no feature-links — only the listener fd"
        );
    }

    /// The `__vm-relay` process installs a profile derived from ITS launch descriptor's vsock UDS (+
    /// its own binary) and NOTHING else — tying the S1 boundary contract (the descriptor) to the
    /// least-authority wall [`run_vm_relay`] installs. Pure (the live seccomp/Landlock install is the
    /// Linux gate): the FS view is exactly own-binary + the ONE UDS (no config/data_dir/key), and the
    /// seccomp shape is the secret-blind relay shape (accept+dial, but no bind/listen/socketpair, no
    /// key-lock, `execve`/`fork` hard-killed).
    #[test]
    fn vm_relay_descriptor_drives_a_least_authority_secret_blind_profile() {
        let exe = PathBuf::from("/usr/local/bin/boatramp");
        let descriptor = VmRelayDescriptor {
            label: "edge".to_string(),
            uds_path: PathBuf::from("/run/brvsk-3-7.sock"),
            guest_port: crate::privsep_vm::DEFAULT_GUEST_VSOCK_PORT,
        };
        // The EXACT derivation `run_vm_relay` performs (own binary + the descriptor's UDS).
        let profile = boatramp_server::sandbox::derive_relay_profile(&exe, &descriptor.uds_path);

        // FS view = own binary (read+execute) + the DIRECTORY holding the ONE vsock UDS, nothing else
        // (Landlock cannot O_PATH-open a socket inode on static-musl, so the relay grants the uds's
        // dedicated per-VM parent dir, which holds only that socket).
        assert_eq!(
            profile.policy.read_only_paths,
            vec![
                exe.clone(),
                descriptor.uds_path.parent().unwrap().to_path_buf()
            ],
            "the relay sees only its own binary + the dir holding the one vsock UDS — no config/data_dir/key"
        );
        assert_eq!(profile.policy.execute_paths, vec![exe]);
        assert!(profile.policy.read_write_paths.is_empty());
        // F1: the relay walls off ALL TCP (Landlock AccessNet, deny-all) — its one legitimate dial
        // is the AF_UNIX vsock UDS, which AccessNet does not govern.
        assert!(
            profile.policy.deny_all_tcp,
            "the __vm-relay profile must deny all TCP (AccessNet) — it dials only the AF_UNIX vsock"
        );

        let allows = |n: &str| profile.seccomp_allow.iter().any(|x| x == n);
        let kills = |n: &str| profile.seccomp_kill.iter().any(|x| x == n);
        // Accepts clients + dials the guest, but binds/listens/execs nothing and locks no key.
        for keep in ["accept4", "connect", "socket", "shutdown"] {
            assert!(allows(keep), "relay keeps the byte-pipe verb {keep}");
        }
        for deny in [
            "bind",
            "listen",
            "socketpair",
            "mlock",
            "munlock",
            "execve",
            "execveat",
        ] {
            assert!(
                !allows(deny),
                "relay must DENY {deny} (secret-blind least-authority)"
            );
        }
        for kill in ["execve", "execveat", "fork", "vfork"] {
            assert!(kills(kill), "relay must hard-kill {kill}");
        }
    }

    /// An explicit `relay` marker (a serving splice) is NEVER designated for the authority grammar —
    /// even on a crown↔non-listener shape that the UNSPECIFIED inference WOULD designate.
    #[test]
    fn relay_marker_is_never_designated_for_the_authority_grammar() {
        let mut instances = BTreeMap::new();
        instances.insert(
            "ctl".to_string(),
            inst(&[HostAuthority::ControlAdminApi], &["to-sign"]),
        );
        instances.insert(
            "signer".to_string(),
            inst(&[HostAuthority::TokenSigner], &["to-sign"]),
        );
        let link = |purpose| {
            let mut links = BTreeMap::new();
            links.insert(
                "to-sign".to_string(),
                PrivsepLink {
                    from: "ctl".to_string(),
                    to: "signer".to_string(),
                    transport: LinkTransport::Local,
                    purpose,
                },
            );
            links
        };
        // Unspecified: the inference designates the crown↔(non-listener) shape.
        let unspec = cfg_with(Some(PrivsepConfig {
            instances: instances.clone(),
            links: link(LinkPurpose::Unspecified),
            supervisor: None,
            per_tenant: PerTenantPolicy::default(),
            node_serve: NodeServeMode::default(),
        }));
        assert!(
            compute_authority_serve_links(&unspec)
                .get("signer")
                .is_some_and(|s| s.contains("to-sign"))
        );
        // Relay: the SAME topology is NOT designated (an explicit serving splice).
        let relay = cfg_with(Some(PrivsepConfig {
            instances,
            links: link(LinkPurpose::Relay),
            supervisor: None,
            per_tenant: PerTenantPolicy::default(),
            node_serve: NodeServeMode::default(),
        }));
        assert!(
            compute_authority_serve_links(&relay).is_empty(),
            "a relay-marked link must never be an authority-serve link"
        );
    }

    // ---- Phase-4 WS-C: the static/template partition + the per-tenant registry ----

    fn template_inst(caps: &[HostAuthority], links: &[&str]) -> PrivsepInstanceConfig {
        PrivsepInstanceConfig {
            capabilities: caps.to_vec(),
            sandbox: SandboxPosture::Derived,
            substrate: InstanceSubstrate::OsProcess,
            lifecycle: InstanceLifecycle::PerTenantTemplate,
            links: links.iter().copied().map(String::from).collect(),
        }
    }

    /// A valid Phase-4 WS-C + WS-D composition (union == ALL), with the public parser DE-COUPLED from
    /// spawn + KV (Finding-2): `parser` = `{listen.public-tls, listen.http-parse}` (the most-exposed
    /// instance, NO spawn/KV) forwards client fds inward; `supervisor` =
    /// `{backend.kv, exec.compute, control.admin-api}` (non-public, binds no listener) resolves
    /// Host→project + forks the per-tenant children and holds the control-plane mutation surface off
    /// every public listener (WIDENED Finding-2); `tenant-wasm` = `{exec.wasmtime}` PER-TENANT
    /// TEMPLATE; `core` = crown jewels + the other backends; `aux` = the other listeners + acme.
    /// `parser-sup` relays client fds parser→supervisor; `to-tenant` relays them supervisor→template.
    fn phase4_privsep() -> PrivsepConfig {
        let mut instances = BTreeMap::new();
        instances.insert(
            "parser".to_string(),
            inst(
                &[
                    HostAuthority::ListenPublicTls,
                    HostAuthority::ListenHttpParse,
                ],
                &["parser-sup"],
            ),
        );
        instances.insert(
            "supervisor".to_string(),
            inst(
                &[
                    // The non-public per-tenant SUPERVISOR: `backend.kv` to resolve Host→project and
                    // `exec.compute` to fork the per-tenant `exec.wasmtime` children. It binds no
                    // listener and parses no raw client bytes — it is reached over `parser-sup`
                    // (Finding-2: spawn + KV live OFF the public parser). `control.admin-api` rides
                    // here (off every public listener, per the WIDENED Finding-2), not on `aux`.
                    // `backend.blob` + `backend.messaging` co-reside the `backend.kv` HERE: the default
                    // message bus has NO own store (it layers its indexes on kv-slate + its payloads on
                    // blobs), so the storage-layer co-residency invariant requires the bus to sit with
                    // the kv + blob it reaches through — the `MessagingWithoutKvBlobCoResidency` lint.
                    HostAuthority::BackendKv,
                    HostAuthority::BackendBlob,
                    HostAuthority::BackendMessaging,
                    HostAuthority::ExecCompute,
                    HostAuthority::ControlAdminApi,
                ],
                &["parser-sup", "to-tenant"],
            ),
        );
        instances.insert(
            "tenant-wasm".to_string(),
            template_inst(&[HostAuthority::ExecWasmtime], &["to-tenant"]),
        );
        instances.insert(
            "core".to_string(),
            inst(
                &[
                    HostAuthority::SecretsSealer,
                    HostAuthority::TokenSigner,
                    HostAuthority::ImageSigner,
                    HostAuthority::OverlayDialSigner,
                    HostAuthority::S3IngressRoot,
                    HostAuthority::ClusterJoinSigner,
                    // `backend.sql` is self-contained (its own `handlers-sql` store), so it may sit with
                    // the crown jewels here; `backend.kv`/`backend.blob`/`backend.messaging` co-reside on
                    // `supervisor` (the bus's storage-layer co-residency — see there).
                    HostAuthority::BackendSql,
                ],
                &[],
            ),
        );
        instances.insert(
            "aux".to_string(),
            inst(
                &[
                    HostAuthority::ListenMail,
                    HostAuthority::ListenOverlay,
                    HostAuthority::ListenS3Ingress,
                    HostAuthority::ListenInboundTcp,
                    HostAuthority::ListenGateway,
                    // `acme.dns-control` (cert issuance) is NOT a Finding-2 forbidden partner, so it
                    // may ride the listener instance; `control.admin-api` moved to `supervisor`.
                    HostAuthority::AcmeDnsControl,
                ],
                &[],
            ),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "parser-sup".to_string(),
            PrivsepLink {
                from: "parser".to_string(),
                to: "supervisor".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Relay,
            },
        );
        links.insert(
            "to-tenant".to_string(),
            PrivsepLink {
                from: "supervisor".to_string(),
                to: "tenant-wasm".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Relay,
            },
        );
        PrivsepConfig {
            instances,
            links,
            supervisor: None,
            per_tenant: PerTenantPolicy::default(),
            node_serve: NodeServeMode::default(),
        }
    }

    #[test]
    fn plan_root_partitions_static_instances_from_on_demand_templates() {
        let cfg = cfg_with(Some(phase4_privsep()));
        let plan = plan_root(&cfg, Path::new("/etc/boatramp.cfg"), fake_env())
            .expect("the Phase-4 WS-C composition is authorized");
        // The per-tenant TEMPLATE is in `templates` (instantiated on demand), NOT in the boot fork
        // set `static_instances` (the bug step 2 fixes: a boot-forked template with no wired scope
        // would die Unwired → FailNodeClosed).
        let template_labels: Vec<&str> = plan.templates.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(template_labels, vec!["tenant-wasm"]);
        let static_labels: std::collections::BTreeSet<&str> = plan
            .static_instances
            .iter()
            .map(|s| s.label.as_str())
            .collect();
        assert!(
            !static_labels.contains("tenant-wasm"),
            "a per-tenant template must NOT be in the boot fork set"
        );
        assert_eq!(
            static_labels,
            ["aux", "core", "parser", "supervisor"]
                .into_iter()
                .collect::<std::collections::BTreeSet<&str>>(),
            "every non-template instance is boot-forked"
        );
        // The template's spec still inherits NO secret (the SAME env_clear/scrub contract).
        let t = &plan.templates[0];
        assert!(!t.env.contains_key("VAULT_TOKEN"));
        assert!(!t.env.contains_key("BOATRAMP_AUTH_ROOT_PRIVATE_KEY"));
    }

    #[test]
    fn plan_root_refuses_a_zero_concurrency_policy_when_a_template_exists() {
        // Fail-closed: a per-tenant template composition with max_instances == 0 could never
        // instantiate any tenant — the root refuses BEFORE any spawn.
        let mut p = phase4_privsep();
        p.per_tenant = PerTenantPolicy {
            idle_eviction_secs: 300,
            max_instances: 0,
            ..PerTenantPolicy::default()
        };
        let cfg = cfg_with(Some(p));
        let err = plan_root(&cfg, Path::new("boatramp.cfg"), fake_env()).unwrap_err();
        assert!(
            matches!(err, PrivsepError::PerTenantPolicy(_)),
            "a 0 concurrency cap with a template is a fail-closed refusal, got {err:?}"
        );
    }

    #[test]
    fn plan_root_ignores_the_per_tenant_policy_without_a_template() {
        // A no-template composition never reads the policy — even a (would-be-invalid) 0 cap passes,
        // so every pre-Phase-4 composition is byte-unchanged.
        let mut p = clean_privsep();
        p.per_tenant = PerTenantPolicy {
            idle_eviction_secs: 0,
            max_instances: 0,
            ..PerTenantPolicy::default()
        };
        let cfg = cfg_with(Some(p));
        let plan = plan_root(&cfg, Path::new("boatramp.cfg"), fake_env())
            .expect("a no-template composition ignores the per_tenant policy");
        assert!(plan.templates.is_empty());
        assert_eq!(plan.static_instances.len(), 5);
    }

    /// An empty [`per_tenant::ComputePlaneRegistry`] resolves EVERY scope to `None` — the WS-C
    /// `NotReady` wake/cold-start seam; a tenant with no live instance is NEVER a fallback for
    /// another. (The live instantiate path forks a real `__instance` and is exercised by the Linux
    /// live gate, not here.)
    #[cfg(unix)]
    #[test]
    fn compute_plane_registry_resolves_an_unseen_tenant_to_not_ready() {
        use boatramp_core::privsep::TenantScope;
        use boatramp_server::privsep_tenant::PerTenantInstanceRegistry;

        let spec = InstanceSpawnSpec {
            label: "tenant-wasm".to_string(),
            capabilities: vec![HostAuthority::ExecWasmtime],
            substrate: InstanceSubstrate::OsProcess,
            argv: vec![
                INSTANCE_SUBCOMMAND.to_string(),
                "tenant-wasm".to_string(),
                "--config".to_string(),
                "boatramp.cfg".to_string(),
            ],
            env: BTreeMap::new(),
        };
        let reg = super::per_tenant::ComputePlaneRegistry::new(
            PathBuf::from("/usr/local/bin/boatramp"),
            spec,
            "to-tenant".to_string(),
            PerTenantPolicy::default(),
        );
        let scope = TenantScope::resolve("acme").expect("valid scope");
        assert!(
            reg.resolve(&scope).is_none(),
            "an empty registry must resolve to NotReady, never a fallback instance"
        );
    }

    /// The HIGH de-serialization property, proven portably (no fork / sandbox / fd wiring needed):
    /// the router accepts in an async loop and handles EACH connection in its OWN task, so a silent
    /// (slowloris) peer pins only its own task until the peek deadline — it NEVER blocks the accept
    /// loop or another connection's host-peek. This mirrors the production accept-loop shape
    /// (`accept → spawn one task per conn → `[`per_tenant::...peek_host_async`]). The full live
    /// serve path (real listener fd + SCM_RIGHTS splice + per-tenant fork under the sandbox) stays
    /// on the `#[ignore]` Linux live gate (`privsep_per_tenant_serves_end_to_end`).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_silent_connection_does_not_block_routing_a_second_connection() {
        use std::time::Duration;

        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind an ephemeral local listener");
        let addr = listener.local_addr().expect("local addr");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Option<String>>();

        // The de-serialized accept loop: accept two connections, each peeked in its own task.
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (conn, _) = listener.accept().await.expect("accept");
                let tx = tx.clone();
                tokio::spawn(async move {
                    let host =
                        super::instance_serve::peek_host_async(&conn, Duration::from_secs(1)).await;
                    let _ = tx.send(host);
                });
            }
        });

        // A: connect and send NOTHING (slowloris). Held open for the whole test so its peek task
        // stays pinned until the 1s deadline.
        let _silent = tokio::net::TcpStream::connect(addr)
            .await
            .expect("silent peer connects");
        // B: connect and send a real request with a Host.
        let mut real = tokio::net::TcpStream::connect(addr)
            .await
            .expect("real peer connects");
        real.write_all(b"GET / HTTP/1.1\r\nHost: acme.example\r\n\r\n")
            .await
            .expect("write the real request");

        // B's host MUST resolve promptly — well within the 1s peek deadline — even though A is still
        // silent. The silent peer can only ever yield `None`, and only after ~1s (past this window),
        // so the first result delivered here is necessarily B's.
        let got = tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .expect("a connection resolves promptly despite the silent peer")
            .expect("the channel delivered a result");
        assert_eq!(
            got.as_deref(),
            Some("acme.example"),
            "the real connection routes while the silent peer is still pinned (de-serialized)"
        );

        server.abort();
    }

    // ---- P5-1: the authority-scoped node app-router seam (design §Phase-5 P5-1) ----
    //
    // These are PURE / host-level tests (no fork, no sandbox, no Linux, no live serve path): they
    // exercise the routing DECISION and the drop-in HANDLER shape in isolation on the host. The full
    // self-host serve path stays REFUSED fail-closed at the root gate and on the `#[ignore]` live gate.

    /// The P5-1/P5-3/P5-4 router routes ONLY to held authorities and relays everything else — the
    /// "construct-only-what-you-hold" discipline (design §4 item 5) + the INFO-1 crown-jewel-endpoint
    /// guard + the P5-4 control-authorize-endpoint guard, proven structurally:
    /// - a HELD surface ⇒ `Local` (served in-process);
    /// - a non-held CROWN-JEWEL (group A) reachable over a VERIFIED `serve_authority` grammar endpoint ⇒
    ///   `RelayCrownJewel` (WS-E grammar); a crown jewel reachable ONLY over a splice ⇒ `Refuse` (INFO-1);
    /// - a non-held `control.admin-api` (group E) reachable over a VERIFIED control-authorize grammar
    ///   endpoint ⇒ `RelayControlAuthority`; reachable ONLY over a splice ⇒ `Refuse` (the P5-4 guard);
    /// - any OTHER non-held authority reachable over a link ⇒ `RelayBackend` (typed backend request);
    /// - a non-held, UNREACHABLE surface ⇒ `Refuse` fail-closed (a composition-closure bug).
    #[cfg(unix)]
    #[test]
    fn p5_1_node_router_serves_held_relays_the_rest_refuses_unreachable() {
        use super::instance_serve::{NodeRoute, NodeServeRouter};

        // This instance HOLDS backend.kv only; it can REACH the blob backend (group B) + acme control
        // (group E non-control) over named backend links, the signer (crown jewel, group A) over a
        // VERIFIED authority-serve grammar endpoint, and the control plane (control.admin-api, group E)
        // over a VERIFIED control-authorize grammar endpoint.
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let reachable = BTreeMap::from([
            (HostAuthority::AcmeDnsControl, "to-acme".to_string()),
            // A served data-plane backend (blob) ALSO appearing in the splice reachability map (e.g. a
            // mis-marked link): it must NOT be relayed over a splice — only over a verified
            // backend-data-plane-serve endpoint (the dedicated `backend_dataplane` map below).
            (HostAuthority::BackendBlob, "to-splice".to_string()),
            // A served backend reachable ONLY over the splice (present here, ABSENT from the dedicated
            // endpoint map): it must be REFUSED, never relayed over the raw splice.
            (HostAuthority::BackendMessaging, "to-splice".to_string()),
            // control.admin-api ALSO appearing in the splice reachability map (e.g. a mis-marked link):
            // it must NOT be relayed over a splice — only over a verified control-authorize endpoint.
            (HostAuthority::ControlAdminApi, "to-splice".to_string()),
            // A crown jewel ALSO appearing in the splice reachability map (e.g. a mis-marked link): it
            // must NOT be relayed as a crown jewel unless it is ALSO a verified grammar endpoint (INFO-1).
            (HostAuthority::ImageSigner, "to-splice".to_string()),
        ]);
        let authority_serve =
            BTreeMap::from([(HostAuthority::TokenSigner, "to-signer".to_string())]);
        let control_authorize =
            BTreeMap::from([(HostAuthority::ControlAdminApi, "to-control".to_string())]);
        // The Phase-5 backend-data-plane endpoint map: blob reachable over a VERIFIED data-plane-serve
        // endpoint (`to-blob-dp`) — this WINS over the splice it also appears in under `reachable`.
        let backend_dataplane =
            BTreeMap::from([(HostAuthority::BackendBlob, "to-blob-dp".to_string())]);
        let router = NodeServeRouter::new(&gate, reachable, authority_serve, control_authorize)
            .with_backend_dataplane(backend_dataplane);

        // HELD ⇒ served locally; it is NEVER relayed.
        assert_eq!(
            router.route(HostAuthority::BackendKv),
            NodeRoute::Local(HostAuthority::BackendKv),
            "a HELD authority must be served locally (construct-only-what-you-hold)"
        );

        // Non-held crown jewel reachable over a VERIFIED grammar endpoint ⇒ the WS-E crown-jewel relay.
        assert_eq!(
            router.route(HostAuthority::TokenSigner),
            NodeRoute::RelayCrownJewel {
                authority: HostAuthority::TokenSigner,
                link: "to-signer".to_string(),
            },
            "a non-held crown jewel relays over its VERIFIED WS-E grammar endpoint, never served locally"
        );

        // INFO-1: a crown jewel reachable ONLY over a splice (present in `reachable`, absent from the
        // authority-serve endpoint map) is REFUSED — never relayed to a raw backend socket.
        assert_eq!(
            router.route(HostAuthority::ImageSigner),
            NodeRoute::Refuse(HostAuthority::ImageSigner),
            "a crown jewel with no verified serve_authority grammar endpoint must be refused (INFO-1), \
             never relayed over a splice"
        );

        // Phase-5: a non-held SERVED data-plane backend (blob) relays over its VERIFIED
        // backend-data-plane-serve endpoint (`to-blob-dp`) — NOT the splice it also appears in under
        // `reachable` (`to-splice`): the dedicated `backend_dataplane` map wins, never a raw splice.
        assert_eq!(
            router.route(HostAuthority::BackendBlob),
            NodeRoute::RelayBackend {
                authority: HostAuthority::BackendBlob,
                link: "to-blob-dp".to_string(),
            },
            "a non-held served data-plane backend relays over its VERIFIED data-plane-serve endpoint, \
             never over the splice it also appears in"
        );

        // The served-data-plane guard, isolated: a served backend (messaging) reachable ONLY over a
        // splice (present in `reachable`, ABSENT from the dedicated endpoint map) is REFUSED — never a
        // raw splice (the group-B analog of the crown-jewel INFO-1 / control-authorize P5-4 guards).
        assert_eq!(
            router.route(HostAuthority::BackendMessaging),
            NodeRoute::Refuse(HostAuthority::BackendMessaging),
            "a served data-plane backend with no verified data-plane-serve endpoint must be refused, \
             never relayed over the generic reachable splice"
        );

        // P5-4: a non-held `control.admin-api` reachable over a VERIFIED control-authorize grammar
        // endpoint ⇒ `RelayControlAuthority` over THAT link — NOT the splice it also appears in under
        // `reachable` (`to-splice`): the control_authorize map wins, never a raw backend socket.
        assert_eq!(
            router.route(HostAuthority::ControlAdminApi),
            NodeRoute::RelayControlAuthority {
                authority: HostAuthority::ControlAdminApi,
                link: "to-control".to_string(),
            },
            "a non-held control.admin-api relays over its VERIFIED control-authorize grammar endpoint, \
             never over the splice it also appears in"
        );

        // Group-E NON-control (acme.dns-control) reachable over a backend link ⇒ a typed backend relay
        // (only control.admin-api is gated on the control-authorize grammar endpoint; acme is not).
        assert_eq!(
            router.route(HostAuthority::AcmeDnsControl),
            NodeRoute::RelayBackend {
                authority: HostAuthority::AcmeDnsControl,
                link: "to-acme".to_string(),
            },
            "a non-held group-E non-control authority relays a typed backend request"
        );

        // The P5-4 guard, isolated: a `control.admin-api` reachable ONLY over a splice (present in
        // `reachable`, ABSENT from the control-authorize endpoint map) is REFUSED — never a bare socket.
        let splice_only = NodeServeRouter::new(
            &gate,
            BTreeMap::from([(HostAuthority::ControlAdminApi, "to-splice".to_string())]),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        assert_eq!(
            splice_only.route(HostAuthority::ControlAdminApi),
            NodeRoute::Refuse(HostAuthority::ControlAdminApi),
            "a control.admin-api with no verified control-authorize grammar endpoint must be refused, \
             never relayed over a splice (the P5-4 authz-bypass guard)"
        );

        // Non-held AND unreachable ⇒ REFUSE fail-closed (never a silent local serve or degraded path).
        assert_eq!(
            router.route(HostAuthority::BackendSql),
            NodeRoute::Refuse(HostAuthority::BackendSql),
            "a surface neither held nor reachable fails the node closed"
        );
    }

    /// The router NEVER serves a non-held authority locally and NEVER relays a held one — the
    /// structural invariant swept across EVERY `HostAuthority`, for an instance holding a mixed set.
    #[cfg(unix)]
    #[test]
    fn p5_1_node_router_never_serves_a_dropped_authority_nor_relays_a_held_one() {
        use super::instance_serve::{NodeRoute, NodeServeRouter};

        // A mixed instance: holds a crown jewel + a backend; everything else is reachable over one
        // shared link (so no surface is `Refuse` — isolating the hold-vs-relay invariant).
        let held = [HostAuthority::SecretsSealer, HostAuthority::BackendKv];
        let gate = MaterializationGate::new(&held);
        // Non-held NON-crown, NON-control, NON-served-data-plane authorities are reachable over a
        // backend link; non-held CROWN jewels over a VERIFIED authority-serve grammar endpoint (INFO-1);
        // non-held `control.admin-api` over a VERIFIED control-authorize grammar endpoint (P5-4); non-held
        // SERVED data-plane backends (sql/blob/messaging) over a VERIFIED backend-data-plane-serve
        // endpoint (Phase-5) — so no surface is `Refuse` and the hold-vs-relay invariant is isolated
        // (each kind only ever relays over its proper endpoint).
        let reachable: BTreeMap<HostAuthority, String> = HostAuthority::ALL
            .iter()
            .copied()
            .filter(|a| {
                !held.contains(a)
                    && !a.is_crown_jewel()
                    && *a != HostAuthority::ControlAdminApi
                    && !super::is_served_data_plane_backend(*a)
            })
            .map(|a| (a, "to-peer".to_string()))
            .collect();
        let authority_serve: BTreeMap<HostAuthority, String> = HostAuthority::ALL
            .iter()
            .copied()
            .filter(|a| !held.contains(a) && a.is_crown_jewel())
            .map(|a| (a, "to-grammar".to_string()))
            .collect();
        let control_authorize = BTreeMap::from([(
            HostAuthority::ControlAdminApi,
            "to-control-grammar".to_string(),
        )]);
        let backend_dataplane: BTreeMap<HostAuthority, String> = HostAuthority::ALL
            .iter()
            .copied()
            .filter(|a| !held.contains(a) && super::is_served_data_plane_backend(*a))
            .map(|a| (a, "to-dp-grammar".to_string()))
            .collect();
        let router = NodeServeRouter::new(&gate, reachable, authority_serve, control_authorize)
            .with_backend_dataplane(backend_dataplane);

        for &a in HostAuthority::ALL {
            let route = router.route(a);
            if held.contains(&a) {
                assert_eq!(
                    route,
                    NodeRoute::Local(a),
                    "{}: a held authority must serve locally, never relay",
                    a.tag()
                );
            } else {
                assert!(
                    !matches!(route, NodeRoute::Local(_)),
                    "{}: a DROPPED authority must never be served locally (it is not constructed)",
                    a.tag()
                );
                // Non-held ⇒ a relay whose kind follows the authority's group (crown jewel ⇒ WS-E
                // grammar; control.admin-api ⇒ the control-authorize grammar; else a backend request).
                match route {
                    NodeRoute::RelayCrownJewel { authority, .. } => {
                        assert!(
                            authority.is_crown_jewel(),
                            "{}: WS-E relay only for group A",
                            a.tag()
                        );
                    }
                    NodeRoute::RelayControlAuthority { authority, .. } => {
                        assert_eq!(
                            authority,
                            HostAuthority::ControlAdminApi,
                            "{}: a control-authorize relay is ONLY for control.admin-api",
                            a.tag()
                        );
                    }
                    NodeRoute::RelayBackend { authority, .. } => {
                        assert!(
                            !authority.is_crown_jewel()
                                && authority != HostAuthority::ControlAdminApi,
                            "{}: a backend-request relay is never a crown jewel or control.admin-api",
                            a.tag()
                        );
                    }
                    other => panic!(
                        "{}: expected a relay for a reachable non-held authority, got {other:?}",
                        a.tag()
                    ),
                }
            }
        }
    }

    /// Drive ONE HTTP/1.1 request through a [`NodeServeHandler`] over an in-process `socketpair` — the
    /// SAME `boatramp_http::serve_connection` call `serve_client_fd` makes on the live backend path,
    /// minus only the fork / listener / SCM_RIGHTS splice / sandbox. This is the REAL apply-path
    /// exercise (not a serve-proof / one-view false-green): the router classifies, routes, and executes
    /// against the handler's read plane for real.
    #[cfg(unix)]
    async fn p5_2_roundtrip(
        handler: super::instance_serve::NodeServeHandler,
        request: &[u8],
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::net::UnixStream::pair().expect("socketpair");
        let serve = tokio::spawn(async move {
            let _ = boatramp_http::serve_connection(server, handler).await;
        });
        client.write_all(request).await.expect("write the request");
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.expect("read response");
        serve.await.expect("serve task joins");
        String::from_utf8_lossy(&resp).into_owned()
    }

    // =====================================================================================
    // Phase-5 — the SERVED guest SQL DATA-PLANE relay (host tests). The classify/route are pure;
    // the serve + relay + two-tenant zero-leak run over a REAL libsql backend on this host. The
    // fork+sandbox dimension is the `#[ignore]`d live gate's job (`PRIVSEP NODE SELF-HOST SQL
    // DATA-PLANE OK`).
    // =====================================================================================

    /// `classify_request` recognizes the reserved SQL data-plane path `/_node/sql/{read,write}/…` FIRST
    /// (before the GET⇒Read fallback) and maps the read/write segment to the txn class. Pure.
    #[test]
    fn p5_sql_data_plane_classify_recognizes_the_reserved_path() {
        use super::instance_serve::{BackendDataPlaneRoute, RequestPlan, classify_request};
        let classify = |m: &str, uri: &str| {
            let req = http::Request::builder()
                .method(m)
                .uri(uri)
                .body(boatramp_http::ReqBody::empty())
                .expect("build a test request");
            classify_request(&req)
        };
        // `/_node/sql/read/…` ⇒ a read-only SQL data-plane op (even a GET — not swallowed by GET⇒Read).
        for m in ["GET", "POST"] {
            assert_eq!(
                classify(m, "/_node/sql/read/x"),
                RequestPlan::BackendDataPlane(BackendDataPlaneRoute {
                    authority: HostAuthority::BackendSql,
                    read_only: true,
                    resource: "x".to_string(),
                }),
                "{m} /_node/sql/read/.. is a read-only SQL data-plane op"
            );
        }
        // `/_node/sql/write/…` ⇒ a read-write SQL data-plane op.
        assert_eq!(
            classify("POST", "/_node/sql/write/x"),
            RequestPlan::BackendDataPlane(BackendDataPlaneRoute {
                authority: HostAuthority::BackendSql,
                read_only: false,
                resource: "x".to_string(),
            }),
            "POST /_node/sql/write/.. is a read-write SQL data-plane op"
        );
        // A plain GET is still a control-plane read (the SQL prefix is required).
        assert_eq!(
            classify("GET", "/"),
            RequestPlan::Read(HostAuthority::BackendKv),
            "a non-SQL GET stays a backend.kv read"
        );
    }

    /// `classify_request` recognizes the reserved BLOB + MESSAGING data-plane paths, mapping the reserved
    /// class segment to the read/write class and the remainder to the resource (object key / topic).
    /// Pure.
    #[test]
    fn p5_blob_messaging_data_plane_classify_recognizes_the_reserved_paths() {
        use super::instance_serve::{BackendDataPlaneRoute, RequestPlan, classify_request};
        let classify = |m: &str, uri: &str| {
            let req = http::Request::builder()
                .method(m)
                .uri(uri)
                .body(boatramp_http::ReqBody::empty())
                .expect("build a test request");
            classify_request(&req)
        };
        // `/_node/blob/read/<key>` ⇒ a read-only blob op whose resource is the object key (incl. slashes).
        assert_eq!(
            classify("GET", "/_node/blob/read/dir/obj.bin"),
            RequestPlan::BackendDataPlane(BackendDataPlaneRoute {
                authority: HostAuthority::BackendBlob,
                read_only: true,
                resource: "dir/obj.bin".to_string(),
            }),
            "GET /_node/blob/read/<key> is a read-only blob op carrying the object key"
        );
        // `/_node/blob/write/<key>` ⇒ a write blob op.
        assert_eq!(
            classify("POST", "/_node/blob/write/obj"),
            RequestPlan::BackendDataPlane(BackendDataPlaneRoute {
                authority: HostAuthority::BackendBlob,
                read_only: false,
                resource: "obj".to_string(),
            }),
            "POST /_node/blob/write/<key> is a write blob op"
        );
        // `/_node/messaging/publish/<topic>` ⇒ a write-class (publish) messaging op.
        assert_eq!(
            classify("POST", "/_node/messaging/publish/orders.created"),
            RequestPlan::BackendDataPlane(BackendDataPlaneRoute {
                authority: HostAuthority::BackendMessaging,
                read_only: false,
                resource: "orders.created".to_string(),
            }),
            "POST /_node/messaging/publish/<topic> is a publish messaging op"
        );
        // `/_node/messaging/consume/<topic>` ⇒ a read-class (consume) messaging op.
        assert_eq!(
            classify("GET", "/_node/messaging/consume/orders.created"),
            RequestPlan::BackendDataPlane(BackendDataPlaneRoute {
                authority: HostAuthority::BackendMessaging,
                read_only: true,
                resource: "orders.created".to_string(),
            }),
            "GET /_node/messaging/consume/<topic> is a consume messaging op"
        );
        // An unrecognized class under a data-plane prefix falls through (GET ⇒ a backend.kv read).
        assert_eq!(
            classify("GET", "/_node/blob/bogus/x"),
            RequestPlan::Read(HostAuthority::BackendKv),
            "an unrecognized class under a data-plane prefix is not a data-plane op"
        );
    }

    /// The router routes a served data-plane backend (`backend.sql`) to `RelayBackend` ONLY over the
    /// dedicated backend-data-plane endpoint; absent it, it falls through to `reachable`/`Refuse`
    /// (never served locally). Plus the derivation designates EXACTLY ONE data-holder endpoint. Pure.
    #[test]
    fn p5_sql_data_plane_routes_over_the_dedicated_endpoint_only() {
        use super::instance_serve::{NodeRoute, NodeServeRouter};

        // (a) A relayer holding backend.kv, with a dedicated backend.sql data-plane endpoint.
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let backend_dp = BTreeMap::from([(HostAuthority::BackendSql, "to-sql".to_string())]);
        let router = NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new())
            .with_backend_dataplane(backend_dp);
        assert_eq!(
            router.route(HostAuthority::BackendSql),
            NodeRoute::RelayBackend {
                authority: HostAuthority::BackendSql,
                link: "to-sql".to_string(),
            },
            "backend.sql routes to RelayBackend over the dedicated data-plane endpoint"
        );

        // (b) No dedicated endpoint + no reachability ⇒ Refuse (never served locally, never a splice).
        let router = NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
        assert_eq!(
            router.route(HostAuthority::BackendSql),
            NodeRoute::Refuse(HostAuthority::BackendSql),
            "backend.sql with no dedicated endpoint + no reachability is Refused fail-closed"
        );
    }

    /// `compute_backend_dataplane_links` + `derive_node_backend_dataplane_endpoints`: an explicit
    /// `BackendDataPlaneServe` link with EXACTLY ONE served-backend endpoint designates the holder; the
    /// relayer (holding backend.kv, not backend.sql) derives backend.sql reachable over it. A `Relay`
    /// (splice) link between the same pair is NOT designated. Pure.
    #[test]
    fn p5_sql_data_plane_endpoint_derivation() {
        use boatramp_core::privsep::LinkPurpose;

        // relayer (backend.kv) --BackendDataPlaneServe--> sqlholder (backend.sql)
        let mut instances = BTreeMap::new();
        instances.insert(
            "relayer".to_string(),
            inst(&[HostAuthority::BackendKv], &["to-sql"]),
        );
        instances.insert(
            "sqlholder".to_string(),
            inst(&[HostAuthority::BackendSql], &["to-sql"]),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "to-sql".to_string(),
            PrivsepLink {
                from: "relayer".to_string(),
                to: "sqlholder".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::BackendDataPlaneServe,
            },
        );
        let mut privsep = clean_privsep();
        privsep.instances = instances;
        privsep.links = links;
        let cfg = cfg_with(Some(privsep));

        // The holder is designated the serve link; the relayer is not.
        let serve_links = super::compute_backend_dataplane_links(&cfg);
        assert_eq!(
            serve_links.get("sqlholder"),
            Some(&BTreeSet::from(["to-sql".to_string()])),
            "the backend.sql holder is designated the data-plane-serve link"
        );
        assert!(
            !serve_links.contains_key("relayer"),
            "the relaying endpoint is NOT designated (it holds no served data-plane backend)"
        );
        // The relayer derives backend.sql reachable over the serve link.
        let endpoints = super::derive_node_backend_dataplane_endpoints(&cfg, "relayer");
        assert_eq!(
            endpoints.get(&HostAuthority::BackendSql),
            Some(&"to-sql".to_string()),
            "the relayer reaches backend.sql over the dedicated data-plane-serve endpoint"
        );

        // A `Relay` (splice) link between the same pair is NOT a data-plane-serve endpoint.
        let mut privsep2 = clean_privsep();
        privsep2.instances = cfg.privsep.as_ref().unwrap().instances.clone();
        privsep2.links = BTreeMap::from([(
            "to-sql".to_string(),
            PrivsepLink {
                from: "relayer".to_string(),
                to: "sqlholder".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Relay,
            },
        )]);
        let cfg2 = cfg_with(Some(privsep2));
        assert!(
            super::derive_node_backend_dataplane_endpoints(&cfg2, "relayer").is_empty(),
            "a Relay splice link is NEVER a data-plane-serve endpoint (dedicated marker required)"
        );
    }

    /// REGRESSION (the live-only wiring class the socketpair round-trip test blinded us to): given a
    /// composition/link TOPOLOGY like the live gate's — a relayer holding `backend.kv` **co-resident
    /// with `backend.blob` + `backend.messaging`** (the messaging store MUST co-reside) linked to a
    /// split `backend.sql` holder over a `BackendDataPlaneServe` link — the link-topology→derivation
    /// MUST designate the holder and reconcile the ROUTER's routed endpoint with the CLIENT link
    /// `run_backend` keys its `BackendDataPlaneClient` on. The bug this guards: a coarse
    /// "holds any served backend" XOR saw BOTH endpoints as holders (the relayer co-resides blob/msg),
    /// FAILED to designate `to-sql`, so the client was empty while the router still routed to `to-sql`
    /// via the purpose-agnostic `reachable` fallback — a live mismatch that fail-closed on every request.
    /// This test uses NO hand-wired socketpair — it exercises the derivation from the topology directly.
    #[test]
    fn p5_sql_data_plane_relayer_client_link_matches_router_route() {
        use boatramp_core::privsep::LinkPurpose;

        use super::instance_serve::{NodeRoute, NodeServeRouter};

        // edge(listener) --Relay--> relayer{kv,blob,messaging} --BackendDataPlaneServe--> sqlholder{sql}
        let mut instances = BTreeMap::new();
        instances.insert(
            "edge".to_string(),
            inst(&[HostAuthority::ListenHttpParse], &["to-relayer"]),
        );
        instances.insert(
            "relayer".to_string(),
            inst(
                &[
                    HostAuthority::BackendKv,
                    HostAuthority::BackendBlob,
                    HostAuthority::BackendMessaging,
                ],
                &["to-relayer", "to-sql"],
            ),
        );
        instances.insert(
            "sqlholder".to_string(),
            inst(&[HostAuthority::BackendSql], &["to-sql"]),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "to-relayer".to_string(),
            PrivsepLink {
                from: "edge".to_string(),
                to: "relayer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Relay,
            },
        );
        links.insert(
            "to-sql".to_string(),
            PrivsepLink {
                from: "relayer".to_string(),
                to: "sqlholder".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::BackendDataPlaneServe,
            },
        );
        let mut privsep = clean_privsep();
        privsep.instances = instances;
        privsep.links = links;
        let cfg = cfg_with(Some(privsep));

        // The holder is designated DESPITE the relayer co-residing blob+messaging (the regression); the
        // relayer (the backend.kv holder) is NOT designated.
        let serve_links = super::compute_backend_dataplane_links(&cfg);
        assert_eq!(
            serve_links.get("sqlholder"),
            Some(&BTreeSet::from(["to-sql".to_string()])),
            "the backend.sql holder must be designated even though the relayer co-resides blob+messaging"
        );
        assert!(
            !serve_links.contains_key("relayer"),
            "the relayer (the backend.kv tenant-resolver) is NOT a data-plane-serve holder"
        );

        // The CLIENT link `run_backend` keys its BackendDataPlaneClient on — computed EXACTLY as
        // `run_backend` does (from `derive_node_backend_dataplane_endpoints`).
        let client_link = super::derive_node_backend_dataplane_endpoints(&cfg, "relayer")
            .get(&HostAuthority::BackendSql)
            .cloned();
        assert_eq!(
            client_link,
            Some("to-sql".to_string()),
            "run_backend must build the data-plane relay client for `to-sql`"
        );

        // The ROUTER's routed endpoint — built EXACTLY as `build_self_host_backend_handler` does, with
        // the SAME held set + the generic `reachable` map PRESENT (the old mismatch routed via it). It
        // must still route via the dedicated map, to the SAME link the client is keyed on.
        let gate = MaterializationGate::new(&[
            HostAuthority::BackendKv,
            HostAuthority::BackendBlob,
            HostAuthority::BackendMessaging,
        ]);
        let router = NodeServeRouter::new(
            &gate,
            super::derive_node_reachability(&cfg, "relayer"),
            super::derive_node_authority_serve_endpoints(&cfg, "relayer"),
            super::derive_node_control_authorize_endpoints(&cfg, "relayer"),
        )
        .with_backend_dataplane(super::derive_node_backend_dataplane_endpoints(
            &cfg, "relayer",
        ));
        let routed = router.route(HostAuthority::BackendSql);
        assert_eq!(
            routed,
            NodeRoute::RelayBackend {
                authority: HostAuthority::BackendSql,
                link: "to-sql".to_string(),
            },
            "the router must route backend.sql to RelayBackend over the dedicated `to-sql` endpoint, \
             NOT the purpose-agnostic reachable fallback"
        );

        // THE RECONCILIATION: the router's routed link == the client's keyed link. A divergence here is
        // the live-only bug (router routes to a link the relayer built no client for).
        let NodeRoute::RelayBackend {
            link: routed_link, ..
        } = routed
        else {
            unreachable!("asserted RelayBackend above");
        };
        assert_eq!(
            Some(routed_link),
            client_link,
            "the router's routed link and the relay client's link_name MUST agree (reconciled via the \
             SAME derive_node_backend_dataplane_endpoints derivation)"
        );

        // And the routed/client link is incident to the relayer (so `run_backend`'s fds.links carries
        // its fd) — the relayer is an endpoint of `to-sql`.
        let to_sql = &cfg.privsep.as_ref().unwrap().links["to-sql"];
        assert!(
            to_sql.from == "relayer" || to_sql.to == "relayer",
            "the data-plane-serve link must be incident to the relayer (its fd is wired into fds.links)"
        );
    }

    /// THE L4 multi-authority guard (the Security review's forward obligation): given a MULTI-authority
    /// topology — a relayer holding `backend.kv` wired to a split `backend.sql` holder over one dedicated
    /// link AND to a split `backend.blob`+`backend.messaging` holder over ANOTHER dedicated link — the
    /// relayer's per-authority CLIENT MAP (built EXACTLY as `run_backend` builds it: ONE client per
    /// DISTINCT link, each authority mapped to its link's client) must RECONCILE with the ROUTER's
    /// per-authority routed link (`NodeServeRouter::route`), both derived from the SAME
    /// `derive_node_backend_dataplane_endpoints`. This guards the increment-1 route↔client mismatch,
    /// generalized to MANY authorities + the shared-link DEDUP (two authorities over one holder/link
    /// share ONE client — the link fd is adopted ONCE). Pure (no fds / sockets — the DERIVATION +
    /// routing + dedup are composition-lint-independent; the messaging co-residency lint is tested
    /// separately).
    #[test]
    fn p5_data_plane_multi_authority_topology_reconciles_router_and_clients() {
        use std::collections::BTreeMap;

        use boatramp_core::privsep::LinkPurpose;

        use super::instance_serve::{NodeRoute, NodeServeRouter};

        // edge --Relay--> relayer{kv} --BackendDataPlaneServe--> sqlholder{sql}         (link "to-sql")
        //                        \----BackendDataPlaneServe----> bmholder{blob,messaging} (link "to-bm")
        let mut instances = BTreeMap::new();
        instances.insert(
            "edge".to_string(),
            inst(&[HostAuthority::ListenHttpParse], &["to-relayer"]),
        );
        instances.insert(
            "relayer".to_string(),
            inst(
                &[HostAuthority::BackendKv],
                &["to-relayer", "to-sql", "to-bm"],
            ),
        );
        instances.insert(
            "sqlholder".to_string(),
            inst(&[HostAuthority::BackendSql], &["to-sql"]),
        );
        // ONE holder serving TWO served authorities over ONE link (the shared-link DEDUP case).
        instances.insert(
            "bmholder".to_string(),
            inst(
                &[HostAuthority::BackendBlob, HostAuthority::BackendMessaging],
                &["to-bm"],
            ),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "to-relayer".to_string(),
            PrivsepLink {
                from: "edge".to_string(),
                to: "relayer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Relay,
            },
        );
        links.insert(
            "to-sql".to_string(),
            PrivsepLink {
                from: "relayer".to_string(),
                to: "sqlholder".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::BackendDataPlaneServe,
            },
        );
        links.insert(
            "to-bm".to_string(),
            PrivsepLink {
                from: "relayer".to_string(),
                to: "bmholder".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::BackendDataPlaneServe,
            },
        );
        let mut privsep = clean_privsep();
        privsep.instances = instances;
        privsep.links = links;
        let cfg = cfg_with(Some(privsep));

        // The relayer's OUTBOUND endpoint map — EACH served authority → its dedicated link.
        let eps = super::derive_node_backend_dataplane_endpoints(&cfg, "relayer");
        assert_eq!(
            eps.get(&HostAuthority::BackendSql),
            Some(&"to-sql".to_string()),
            "backend.sql is reachable over its own dedicated link"
        );
        assert_eq!(
            eps.get(&HostAuthority::BackendBlob),
            Some(&"to-bm".to_string()),
            "backend.blob is reachable over the shared bmholder link"
        );
        assert_eq!(
            eps.get(&HostAuthority::BackendMessaging),
            Some(&"to-bm".to_string()),
            "backend.messaging is reachable over the SAME shared bmholder link as blob"
        );

        // CLIENT CONSTRUCTION, EXACTLY as `run_backend`: ONE entry per DISTINCT link (the fd is adopted
        // once per link), each authority mapped to ITS link's client. Here the "client" is just the link
        // name (no fd) so we can assert the grouping + dedup purely.
        let mut client_by_link: BTreeMap<String, u32> = BTreeMap::new();
        let mut by_authority: BTreeMap<HostAuthority, String> = BTreeMap::new();
        for (&authority, link_name) in &eps {
            *client_by_link.entry(link_name.clone()).or_insert(0) += 1;
            by_authority.insert(authority, link_name.clone());
        }
        assert_eq!(
            client_by_link.len(),
            2,
            "THREE served authorities over TWO distinct links ⇒ exactly TWO relay clients (the shared \
             link is NOT double-adopted)"
        );
        assert_eq!(
            by_authority.get(&HostAuthority::BackendBlob),
            by_authority.get(&HostAuthority::BackendMessaging),
            "blob + messaging over one holder/link share the SAME relay client (dedup)"
        );

        // The ROUTER (built as `build_self_host_backend_handler`) routes EACH served authority to
        // RelayBackend over the SAME link the client is keyed on — reconciliation, for all three.
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let router = NodeServeRouter::new(
            &gate,
            super::derive_node_reachability(&cfg, "relayer"),
            super::derive_node_authority_serve_endpoints(&cfg, "relayer"),
            super::derive_node_control_authorize_endpoints(&cfg, "relayer"),
        )
        .with_backend_dataplane(super::derive_node_backend_dataplane_endpoints(
            &cfg, "relayer",
        ));
        for authority in [
            HostAuthority::BackendSql,
            HostAuthority::BackendBlob,
            HostAuthority::BackendMessaging,
        ] {
            let routed = router.route(authority);
            let NodeRoute::RelayBackend {
                authority: ra,
                link: routed_link,
            } = routed
            else {
                panic!(
                    "{} must route to RelayBackend, got {routed:?}",
                    authority.tag()
                );
            };
            assert_eq!(ra, authority);
            assert_eq!(
                Some(&routed_link),
                by_authority.get(&authority),
                "{}: the router's routed link MUST equal the relay client's keyed link (reconciled via \
                 the SAME derivation — no route↔client mismatch)",
                authority.tag()
            );
        }

        // Each holder is designated its serve link(s); the relayer (the kv tenant-resolver) is NOT.
        let serve_links = super::compute_backend_dataplane_links(&cfg);
        assert_eq!(
            serve_links.get("sqlholder"),
            Some(&BTreeSet::from(["to-sql".to_string()]))
        );
        assert_eq!(
            serve_links.get("bmholder"),
            Some(&BTreeSet::from(["to-bm".to_string()]))
        );
        assert!(!serve_links.contains_key("relayer"));
    }

    /// Build a REAL libsql `SqlBackends` (tempdir) with a SHARED table seeded for TWO tenants — the
    /// fixture every served-SQL host test + the two-tenant zero-leak assertion uses. Returns the
    /// tempdir (dropped by the caller, cleaning up) + the backends.
    #[cfg(feature = "handlers")]
    async fn seed_two_tenant_sql(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        std::sync::Arc<dyn boatramp_core::sql::SqlBackends>,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "boatramp-privsep-sqldp-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the sql-data-plane test data dir");
        let backends = boatramp_node::handlers::build_default_sql_backends(
            None,
            &dir,
            &boatramp_core::env::SystemEnv,
        )
        .await
        .expect("build the libsql SQL backends");
        // Seed a SHARED keyspace: ONE table (project `shop`, site `main`) with rows for tenant A AND
        // tenant B, distinguished only by the reserved tenant column — a single-tenant fixture would be
        // blind to a leak (memory: tenancy-gate-needs-a-multi-tenant-fixture).
        let backend = backends
            .database(
                "shop",
                "main",
                super::instance_serve::SQL_DATA_PLANE_DB_NAME,
            )
            .await
            .expect("open the shop/main database");
        backend
            .run_script(
                "CREATE TABLE t (tenant TEXT NOT NULL, v TEXT NOT NULL); \
                 INSERT INTO t (tenant, v) VALUES ('A', 'secretA'); \
                 INSERT INTO t (tenant, v) VALUES ('B', 'secretB');",
            )
            .await
            .expect("seed the two-tenant table");
        (dir, backends)
    }

    /// THE tenancy-critical host test: the served SQL data plane serves EACH tenant's read UNDER its
    /// verified tenant with ZERO foreign-tenant bytes — the AST-level tenant predicate confines every
    /// query to the caller's own rows. A tenant-A read returns only `secretA` (NEVER `secretB`), and
    /// vice-versa; a mutation affects only the caller's rows; an unverifiable/mismatched call is refused.
    #[cfg(all(unix, feature = "handlers"))]
    #[tokio::test]
    async fn p5_sql_data_plane_server_confines_each_tenant_zero_leak() {
        use super::instance_serve::{
            BackendDataPlaneCall, BackendDataPlaneOp, BackendDataPlaneReply, ServedSqlDataPlane,
            SqlDataPlaneOp, SqlDataPlaneResult,
        };

        let (dir, backends) = seed_two_tenant_sql("server").await;
        let server = ServedSqlDataPlane::new(backends.clone());

        let read_call = |tenant: &str| BackendDataPlaneCall {
            authority: HostAuthority::BackendSql,
            project: "shop".to_string(),
            site: "main".to_string(),
            tenant: tenant.to_string(),
            op: BackendDataPlaneOp::Sql(SqlDataPlaneOp {
                statement: "SELECT v FROM t".to_string(),
                read_only: true,
            }),
        };

        // Tenant A reads — ONLY A's rows (zero foreign-tenant bytes).
        let flat = |reply: BackendDataPlaneReply| -> Vec<String> {
            match reply {
                BackendDataPlaneReply::Sql(SqlDataPlaneResult::Rows { rows, .. }) => {
                    rows.into_iter().flatten().collect()
                }
                other => panic!("expected served rows, got {other:?}"),
            }
        };
        let a = flat(server.serve(&read_call("A")).await);
        assert!(
            a.contains(&"secretA".to_string()) && !a.contains(&"secretB".to_string()),
            "tenant A's read must return ONLY A's rows (zero foreign-tenant bytes), got: {a:?}"
        );
        let b = flat(server.serve(&read_call("B")).await);
        assert!(
            b.contains(&"secretB".to_string()) && !b.contains(&"secretA".to_string()),
            "tenant B's read must return ONLY B's rows (zero foreign-tenant bytes), got: {b:?}"
        );

        // A served MUTATION is tenant-confined: tenant A's UPDATE touches only A's row; B's is unchanged.
        let update = BackendDataPlaneCall {
            authority: HostAuthority::BackendSql,
            project: "shop".to_string(),
            site: "main".to_string(),
            tenant: "A".to_string(),
            op: BackendDataPlaneOp::Sql(SqlDataPlaneOp {
                statement: "UPDATE t SET v = 'updatedA'".to_string(),
                read_only: false,
            }),
        };
        match server.serve(&update).await {
            BackendDataPlaneReply::Sql(SqlDataPlaneResult::Affected(n)) => assert_eq!(
                n, 1,
                "the tenant-confined UPDATE must affect ONLY tenant A's single row, affected={n}"
            ),
            other => panic!("expected a served affected-count, got {other:?}"),
        }
        let b_after = flat(server.serve(&read_call("B")).await);
        assert!(
            b_after.contains(&"secretB".to_string()),
            "tenant B's row must be UNCHANGED by tenant A's confined write, got: {b_after:?}"
        );

        // Fail-closed: an empty (unverifiable) tenant tag is REFUSED, never an unscoped serve.
        let mut empty_tenant = read_call("A");
        empty_tenant.tenant = String::new();
        assert!(
            matches!(
                server.serve(&empty_tenant).await,
                BackendDataPlaneReply::Refused { .. }
            ),
            "an empty tenant tag must be refused fail-closed (never an unscoped serve)"
        );

        // Fail-closed: a call whose authority this SQL server does not provide is REFUSED.
        let mut mismatched = read_call("A");
        mismatched.authority = HostAuthority::BackendBlob;
        assert!(
            matches!(
                server.serve(&mismatched).await,
                BackendDataPlaneReply::Refused { .. }
            ),
            "a non-backend.sql call must be refused by the SQL server (authority mismatch)"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The MEDIATED relay: a `BackendDataPlaneClient` ↔ `serve_backend_data_plane_link` over a real
    /// socketpair, server over the two-tenant libsql. A relayed tenant-A read serves tenant-confined
    /// rows (zero leak) across the link — proving the typed relay + serve loop end-to-end.
    #[cfg(all(unix, feature = "handlers"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_sql_data_plane_relay_round_trip() {
        use boatramp_server::privsep_link::LinkEndpoint;

        use super::instance_serve::{
            BackendDataPlaneCall, BackendDataPlaneClient, BackendDataPlaneOp,
            BackendDataPlaneReply, BackendDataPlaneServer, ServedSqlDataPlane, SqlDataPlaneOp,
            SqlDataPlaneResult, serve_backend_data_plane_link,
        };

        let (dir, backends) = seed_two_tenant_sql("relay").await;
        let server = BackendDataPlaneServer::default().with_sql(ServedSqlDataPlane::new(backends));
        let (server_ep, client_ep) = LinkEndpoint::socketpair().expect("socketpair");
        let handle = tokio::runtime::Handle::current();
        let serve = std::thread::spawn(move || {
            serve_backend_data_plane_link("sqlholder", "to-sql", &server_ep, &server, &handle);
        });

        let client = BackendDataPlaneClient::new("to-sql".to_string(), client_ep);
        let reply = client
            .serve(BackendDataPlaneCall {
                authority: HostAuthority::BackendSql,
                project: "shop".to_string(),
                site: "main".to_string(),
                tenant: "A".to_string(),
                op: BackendDataPlaneOp::Sql(SqlDataPlaneOp {
                    statement: "SELECT v FROM t".to_string(),
                    read_only: true,
                }),
            })
            .await
            .expect("relay the SQL read");
        match reply {
            BackendDataPlaneReply::Sql(SqlDataPlaneResult::Rows { rows, .. }) => {
                let cells: Vec<String> = rows.into_iter().flatten().collect();
                assert!(
                    cells.contains(&"secretA".to_string())
                        && !cells.contains(&"secretB".to_string()),
                    "the relayed tenant-A read must be tenant-confined (zero leak), got: {cells:?}"
                );
            }
            other => panic!("expected served rows over the relay, got {other:?}"),
        }
        drop(client); // closes the client end → the serve loop sees EOF and returns
        let _ = serve.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The full handler path over `serve_connection` for the END-PRINCIPAL-AUTHENTICATED,
    /// INTERNAL-ONLY `/_node/sql/*` data plane (design §4 item 6): classify → DEFAULT-DENY authenticate +
    /// AUTHORIZE the re-validated end principal for `Site·{Read,Write}` on the control-plane-resolved
    /// `<project>/<site>` → relay over the dedicated link → serve under the VERIFIED tenant. The served
    /// tenant is bound to the verified credential (the PoP binds the request HOST; the principal must
    /// PROVE `Site·*` on the host→owner), NOT the attacker-controlled `Host` header alone. Covers:
    /// POSITIVE (tenant A + tenant B — two-tenant ZERO-leak), and FAIL-CLOSED for an UNAUTHENTICATED
    /// request, a FORGED principal, a credential naming a FOREIGN tenant (a role for a different site), a
    /// REPLAYED nonce, a REVOKED token, an unverifiable-tenant host, and a missing relay client.
    #[cfg(all(unix, feature = "handlers"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_sql_data_plane_handler_authenticates_binds_tenant_and_fails_closed() {
        use std::sync::Arc;

        use boatramp_core::authz::{GrantedRole, revoked_key};
        use boatramp_core::cose::{
            AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg,
            mint_authority_pop, mint_delegatable, verify,
        };
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::kv::{KvStore, MemoryKv};
        use boatramp_core::project::DomainOwner;
        use boatramp_server::privsep_authority::{
            CONTROL_MUTATION_POP_OP, ContextVerifier, control_mutation_pop_bytes,
        };
        use boatramp_server::privsep_link::LinkEndpoint;
        use boatramp_storage::FsStorage;

        use super::instance_serve::{
            BackendDataPlaneClient, BackendDataPlaneServer, NodeDataPlane, NodeServeHandler,
            NodeServeRouter, SelfHostControlPlane, ServedSqlDataPlane,
            serve_backend_data_plane_link,
        };

        let (dir, backends) = seed_two_tenant_sql("handler").await;

        // The control-plane trust root (the test holds the PRIVATE half; the handler's verifier gets the
        // PUBLIC half) + the end principal's holder key (a frontend relay never holds it) + a forger key.
        let root = LocalSigner::generate(TokenAlg::Es256);
        let holder = LocalSigner::generate(TokenAlg::Es256);
        let forger = LocalSigner::generate(TokenAlg::Es256);
        let now = boatramp_core::time::now_unix();

        // Mint a cnf-bound role token + a per-call PoP bound to THIS exact op (op + POST + path + host),
        // signed by `signer` (the trust root for a genuine principal, a forger for the forged negative).
        async fn mint_cred(
            signer: &LocalSigner,
            holder: &LocalSigner,
            role: GrantedRole,
            nonce: u128,
            now: u64,
            req: (&str, &str, &str),
        ) -> (String, String) {
            let (method, path, host) = req;
            let claims = Claims {
                roles: vec![role],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes(method, path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        }
        // Build a `POST /_node/sql/read/t` with the end-principal credential HEADERS (a `None` PoP omits
        // it, and an empty token omits the Authorization header — the unauthenticated case).
        let post_req = |host: &str,
                        token: Option<&str>,
                        nonce: u128,
                        pop: Option<&str>|
         -> Vec<u8> {
            let body = "SELECT v FROM t";
            let auth_line = match token {
                Some(t) => format!("authorization: Bearer {t}\r\n"),
                None => String::new(),
            };
            let nonce_line = match token {
                Some(_) => format!("boatramp-privsep-nonce: {nonce}\r\n"),
                None => String::new(),
            };
            let pop_line = match pop {
                Some(p) => format!("boatramp-privsep-pop: {p}\r\n"),
                None => String::new(),
            };
            format!(
                "POST /_node/sql/read/t HTTP/1.1\r\nHost: {host}\r\n{auth_line}{nonce_line}{pop_line}\
                 Content-Length: {len}\r\nConnection: close\r\n\r\n{body}",
                len = body.len()
            )
            .into_bytes()
        };

        // The relayer's held backend.kv control plane: seed BOTH domains → owners carrying DISTINCT
        // in-site tenant tags (`aone.example`→A, `btwo.example`→B, both under `shop/main`). Confirm the
        // resolver reads them back (a key-shape drift fails the precondition loudly, not falsely).
        let kv = Arc::new(MemoryKv::new());
        let host_a = "aone.example";
        let host_b = "btwo.example";
        for (host, tag) in [(host_a, "A"), (host_b, "B")] {
            kv.put(
                &format!("domain/{host}"),
                DomainOwner::new("shop", "main")
                    .with_context(tag)
                    .to_bytes(),
            )
            .await
            .expect("seed the domain owner");
        }
        let store = DeployStore::new(
            Arc::new(FsStorage::new(dir.join("inert-blobs"))),
            kv.clone(),
        );
        for (host, tag) in [(host_a, "A"), (host_b, "B")] {
            let resolved = store
                .resolve_site_by_host(host)
                .await
                .expect("resolve the seeded host");
            assert_eq!(
                resolved.as_ref().and_then(|o| o.context.as_deref()),
                Some(tag),
                "precondition: {host} must resolve to an owner carrying tenant tag {tag}"
            );
        }

        // Stand up the backend.sql serve loop over the two-tenant libsql.
        let server = BackendDataPlaneServer::default().with_sql(ServedSqlDataPlane::new(backends));
        let (server_ep, client_ep) = LinkEndpoint::socketpair().expect("socketpair");
        let handle = tokio::runtime::Handle::current();
        let serve = std::thread::spawn(move || {
            serve_backend_data_plane_link("sqlholder", "to-sql", &server_ep, &server, &handle);
        });

        // The relayer: holds backend.kv, has the dedicated backend.sql data-plane endpoint + relay
        // client, AND an end-principal verifier built from the PUBLIC trust root (as
        // `build_self_host_backend_handler` builds for a data-plane relayer). Its data plane (the held
        // backend.kv) supplies the authz policy (default) + the revocation markers.
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let router = NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new())
            .with_backend_dataplane(BTreeMap::from([(
                HostAuthority::BackendSql,
                "to-sql".to_string(),
            )]));
        let relay = BackendDataPlaneClient::new("to-sql".to_string(), client_ep);
        let control = SelfHostControlPlane::new(ContextVerifier::new(root.public_key()));
        let handler = NodeServeHandler::new(
            router,
            NodeDataPlane::Deploy(store.clone()),
            Some(control),
            None,
        )
        .with_backend_relays(BTreeMap::from([(HostAuthority::BackendSql, relay)]));

        let path = "/_node/sql/read/t";

        // POSITIVE (tenant A): an authorized publisher@shop/main, PoP over host_a ⇒ 200 + ONLY A's rows.
        let (tok_a, pop_a) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            1,
            now,
            ("POST", path, host_a),
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post_req(host_a, Some(&tok_a), 1, Some(&pop_a)),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200")
                && resp.contains("secretA")
                && !resp.contains("secretB"),
            "an AUTHENTICATED + AUTHORIZED read for tenant A must serve ONLY A's rows (200, zero \
             foreign-tenant bytes), got:\n{resp}"
        );

        // POSITIVE (tenant B — two-tenant ZERO-leak): the SAME principal, PoP over host_b ⇒ ONLY B's rows.
        let (tok_b, pop_b) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            2,
            now,
            ("POST", path, host_b),
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post_req(host_b, Some(&tok_b), 2, Some(&pop_b)),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200")
                && resp.contains("secretB")
                && !resp.contains("secretA"),
            "the read for tenant B must serve ONLY B's rows (zero foreign-tenant bytes — the verified \
             tenant keyed the AST fence), got:\n{resp}"
        );

        // FAIL-CLOSED (UNAUTHENTICATED): no credential ⇒ 503 default-deny (the surface is internal-only).
        let resp = p5_2_roundtrip(handler.clone(), &post_req(host_a, None, 0, None)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("no end-principal credential"),
            "an UNAUTHENTICATED /_node/sql/* request must be REFUSED 503 (default-deny), got:\n{resp}"
        );

        // FAIL-CLOSED (FORGED principal): a token signed by a non-trust-root key ⇒ 503.
        let (ftok, fpop) = mint_cred(
            &forger,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            3,
            now,
            ("POST", path, host_a),
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post_req(host_a, Some(&ftok), 3, Some(&fpop)),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("end-principal verification failed"),
            "a FORGED principal (not trust-root-signed) must be REFUSED 503, got:\n{resp}"
        );

        // FAIL-CLOSED (FOREIGN tenant): a VALID credential whose role targets a DIFFERENT site than the
        // host→owner resolves to ⇒ 503 not-authorized (a compromised relayer cannot name a foreign tenant).
        let (utok, upop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "other/zone"),
            4,
            now,
            ("POST", path, host_a),
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post_req(host_a, Some(&utok), 4, Some(&upop)),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("not authorized"),
            "a credential naming a FOREIGN tenant (role for a different site) must be REFUSED 503, \
             got:\n{resp}"
        );

        // FAIL-CLOSED (REPLAY): re-send the positive tenant-A call verbatim (same cti + nonce) ⇒ 503.
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post_req(host_a, Some(&tok_a), 1, Some(&pop_a)),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("anti-replay"),
            "a REPLAYED (cti, nonce) must be REFUSED 503 (anti-replay), got:\n{resp}"
        );

        // FAIL-CLOSED (REVOKED): mint a fresh credential, write its `authz/revoked/<cti>` marker, send ⇒ 503.
        let (rtok, rpop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            5,
            now,
            ("POST", path, host_a),
        )
        .await;
        let cti = verify(&rtok, &root.public_key(), now)
            .expect("verify the revoked-negative token to read its cti")
            .cti;
        kv.put(&revoked_key(&cti), b"1".to_vec())
            .await
            .expect("write the token-revocation marker");
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post_req(host_a, Some(&rtok), 5, Some(&rpop)),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("revoked"),
            "a REVOKED token must be REFUSED 503, got:\n{resp}"
        );

        // FAIL-CLOSED (unverifiable tenant): a VALID credential whose PoP binds an unseeded host that
        // resolves to no owner ⇒ 503 (no verifiable tenant — checked before authz).
        let (ntok, npop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            6,
            now,
            ("POST", path, "nobody.example"),
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post_req("nobody.example", Some(&ntok), 6, Some(&npop)),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503"),
            "a host that resolves to no owner must fail closed (unverifiable tenant), got: {:?}",
            &resp[..resp.len().min(120)]
        );

        drop(handler);
        let _ = serve.join();

        // FAIL-CLOSED (mediated-link invariant): a relayer WITH the endpoint but NO relay client ⇒ 503
        // (refused at the mediated-link check, before auth — the relayer never holds the backend).
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let router = NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new())
            .with_backend_dataplane(BTreeMap::from([(
                HostAuthority::BackendSql,
                "to-sql".to_string(),
            )]));
        let handler_no_relay = NodeServeHandler::new(
            router,
            NodeDataPlane::Deploy(store),
            Some(SelfHostControlPlane::new(ContextVerifier::new(
                root.public_key(),
            ))),
            None,
        );
        let resp = p5_2_roundtrip(
            handler_no_relay,
            &post_req(host_a, Some(&tok_a), 7, Some(&pop_a)),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503"),
            "a relayer with no data-plane relay client must fail closed (unreachable), got: {:?}",
            &resp[..resp.len().min(120)]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // =====================================================================================
    // Phase-5 — the SERVED guest BLOB + MESSAGING DATA-PLANE relay (host tests). The classify is pure
    // (tested above); the serve + mediated relay + two-tenant zero-leak run over a REAL fs object store
    // / local LogMessaging on this host. The fork+sandbox dimension is the `#[ignore]`d live gate's job
    // (`PRIVSEP NODE SELF-HOST BLOB/MESSAGING DATA-PLANE OK`).
    // =====================================================================================

    /// Build a `ServedBlobDataPlane` over a REAL default fs object store in a fresh tempdir (the SAME
    /// `build_blobs` + per-project `GlobalBlobBackend` the monolith serves through). Returns the dir to
    /// clean up + the plane.
    #[cfg(all(unix, feature = "handlers", feature = "fs"))]
    async fn build_test_blob_plane(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        super::instance_serve::ServedBlobDataPlane,
    ) {
        use boatramp_core::blob_backends::GlobalBlobBackend;
        let dir =
            std::env::temp_dir().join(format!("boatramp-dp-blob-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the blob data-plane test dir");
        let blob_args = boatramp_node::blobs::blob_args_from_serve_config(
            &crate::config::ServeConfig::default(),
        );
        let built = boatramp_node::blobs::build_blobs(&blob_args, &dir, None, None)
            .await
            .expect("build the default fs object store");
        let plane = super::instance_serve::ServedBlobDataPlane::new(std::sync::Arc::new(
            GlobalBlobBackend::new(built.storage),
        ));
        (dir, plane)
    }

    /// Build a `ServedMessagingDataPlane` over a REAL default `LogMessaging` (fs blob payloads + Slatedb
    /// KV indices) in a fresh tempdir — the SAME construction the monolith serves through. Returns the
    /// dir + the plane.
    #[cfg(all(unix, feature = "handlers", feature = "fs", feature = "slatedb"))]
    async fn build_test_messaging_plane(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        super::instance_serve::ServedMessagingDataPlane,
    ) {
        use boatramp_core::kv::KvOpenPolicy;
        use boatramp_core::messaging::LogMessaging;
        use boatramp_node::backends::{KvBackend, build_kv};
        let dir =
            std::env::temp_dir().join(format!("boatramp-dp-msg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the messaging data-plane test dir");
        let blob_args = boatramp_node::blobs::blob_args_from_serve_config(
            &crate::config::ServeConfig::default(),
        );
        let built = boatramp_node::blobs::build_blobs(&blob_args, &dir, None, None)
            .await
            .expect("build the default fs object store (messaging payloads)");
        let kv = build_kv(KvBackend::Slatedb, &dir, None, KvOpenPolicy::SelfHeal, None)
            .await
            .expect("build the default Slatedb KV (messaging indices)");
        let plane = super::instance_serve::ServedMessagingDataPlane::new(std::sync::Arc::new(
            LogMessaging::new(built.storage, kv),
        ));
        (dir, plane)
    }

    /// THE tenancy-critical host test (blob): the served blob data plane serves EACH tenant's object
    /// UNDER its verified tenant with ZERO foreign-tenant bytes — the scoped key-prefix confines every
    /// read/write to the caller's OWN tenant/site slice. Both tenants write the SAME guest key; each
    /// reads back ONLY its own object (a single-tenant fixture would be blind to a leak). Unverifiable /
    /// mismatched / traversal ops are refused fail-closed.
    #[cfg(all(unix, feature = "handlers", feature = "fs"))]
    #[tokio::test]
    async fn p5_blob_data_plane_server_confines_each_tenant_zero_leak() {
        use super::instance_serve::{
            BackendDataPlaneOp, BackendDataPlaneReply, BlobDataPlaneOp, BlobDataPlaneResult,
        };

        let (dir, server) = build_test_blob_plane("server").await;

        let write =
            |tenant: &str, key: &str, body: &str| super::instance_serve::BackendDataPlaneCall {
                authority: HostAuthority::BackendBlob,
                project: "shop".to_string(),
                site: "main".to_string(),
                tenant: tenant.to_string(),
                op: BackendDataPlaneOp::Blob(BlobDataPlaneOp {
                    key: key.to_string(),
                    write: true,
                    body: Some(body.as_bytes().to_vec()),
                }),
            };
        let read = |tenant: &str, key: &str| super::instance_serve::BackendDataPlaneCall {
            authority: HostAuthority::BackendBlob,
            project: "shop".to_string(),
            site: "main".to_string(),
            tenant: tenant.to_string(),
            op: BackendDataPlaneOp::Blob(BlobDataPlaneOp {
                key: key.to_string(),
                write: false,
                body: None,
            }),
        };
        let object = |reply: BackendDataPlaneReply| -> Vec<u8> {
            match reply {
                BackendDataPlaneReply::Blob(BlobDataPlaneResult::Object(b)) => b,
                other => panic!("expected a served object, got {other:?}"),
            }
        };

        // Both tenants write the SAME guest key "doc" — into DISJOINT scoped prefixes.
        assert!(
            matches!(
                server.serve(&write("A", "doc", "secretA")).await,
                BackendDataPlaneReply::Blob(BlobDataPlaneResult::Written(7))
            ),
            "tenant A's write must land (7 bytes)"
        );
        assert!(
            matches!(
                server.serve(&write("B", "doc", "secretB")).await,
                BackendDataPlaneReply::Blob(BlobDataPlaneResult::Written(7))
            ),
            "tenant B's write must land (7 bytes)"
        );
        // Each reads back ONLY its OWN object (zero foreign-tenant bytes — the scoped-key confinement).
        assert_eq!(
            object(server.serve(&read("A", "doc")).await),
            b"secretA".to_vec(),
            "tenant A must read back ONLY its own object"
        );
        assert_eq!(
            object(server.serve(&read("B", "doc")).await),
            b"secretB".to_vec(),
            "tenant B must read back ONLY its own object (zero foreign-tenant bytes)"
        );

        // Fail-closed: an empty (unverifiable) tenant tag is REFUSED.
        assert!(
            matches!(
                server.serve(&read("", "doc")).await,
                BackendDataPlaneReply::Refused { .. }
            ),
            "an empty tenant tag must be refused fail-closed"
        );
        // Fail-closed: a traversal key is REFUSED (never reached verbatim).
        assert!(
            matches!(
                server.serve(&read("A", "../../etc/passwd")).await,
                BackendDataPlaneReply::Refused { .. }
            ),
            "a traversal object key must be refused fail-closed"
        );
        // Fail-closed: an authority mismatch (a blob op tagged backend.sql) is REFUSED.
        let mut mismatched = read("A", "doc");
        mismatched.authority = HostAuthority::BackendSql;
        assert!(
            matches!(
                server.serve(&mismatched).await,
                BackendDataPlaneReply::Refused { .. }
            ),
            "a non-backend.blob call must be refused by the blob server (authority mismatch)"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// THE tenancy-critical host test (messaging): the served messaging data plane serves EACH tenant's
    /// topic UNDER its verified tenant with ZERO foreign-tenant messages — the scoped topic-prefix
    /// confines publish + consume to the caller's OWN tenant/site namespace. Both tenants publish to the
    /// SAME guest topic; each consumes ONLY its own messages. Unverifiable / mismatched / traversal ops
    /// are refused fail-closed.
    #[cfg(all(unix, feature = "handlers", feature = "fs", feature = "slatedb"))]
    #[tokio::test]
    async fn p5_messaging_data_plane_server_confines_each_tenant_zero_leak() {
        use super::instance_serve::{
            BackendDataPlaneOp, BackendDataPlaneReply, MessagingDataPlaneOp,
            MessagingDataPlaneResult,
        };

        let (dir, server) = build_test_messaging_plane("server").await;

        let publish = |tenant: &str, topic: &str, payload: &str| {
            super::instance_serve::BackendDataPlaneCall {
                authority: HostAuthority::BackendMessaging,
                project: "shop".to_string(),
                site: "main".to_string(),
                tenant: tenant.to_string(),
                op: BackendDataPlaneOp::Messaging(MessagingDataPlaneOp {
                    topic: topic.to_string(),
                    publish: true,
                    payload: Some(payload.as_bytes().to_vec()),
                }),
            }
        };
        let consume = |tenant: &str, topic: &str| super::instance_serve::BackendDataPlaneCall {
            authority: HostAuthority::BackendMessaging,
            project: "shop".to_string(),
            site: "main".to_string(),
            tenant: tenant.to_string(),
            op: BackendDataPlaneOp::Messaging(MessagingDataPlaneOp {
                topic: topic.to_string(),
                publish: false,
                payload: None,
            }),
        };
        let payloads = |reply: BackendDataPlaneReply| -> Vec<Vec<u8>> {
            match reply {
                BackendDataPlaneReply::Messaging(MessagingDataPlaneResult::Messages(m)) => m,
                other => panic!("expected served messages, got {other:?}"),
            }
        };

        // Both tenants publish to the SAME guest topic "orders" — into DISJOINT scoped namespaces.
        assert!(
            matches!(
                server.serve(&publish("A", "orders", "secretA")).await,
                BackendDataPlaneReply::Messaging(MessagingDataPlaneResult::Published(1))
            ),
            "tenant A's publish must be accepted"
        );
        assert!(
            matches!(
                server.serve(&publish("B", "orders", "secretB")).await,
                BackendDataPlaneReply::Messaging(MessagingDataPlaneResult::Published(1))
            ),
            "tenant B's publish must be accepted"
        );
        // Each consumes ONLY its OWN messages (zero foreign-tenant messages — scoped-topic confinement).
        let a = payloads(server.serve(&consume("A", "orders")).await);
        assert!(
            a.contains(&b"secretA".to_vec()) && !a.contains(&b"secretB".to_vec()),
            "tenant A must consume ONLY its own messages, got: {a:?}"
        );
        let b = payloads(server.serve(&consume("B", "orders")).await);
        assert!(
            b.contains(&b"secretB".to_vec()) && !b.contains(&b"secretA".to_vec()),
            "tenant B must consume ONLY its own messages (zero foreign-tenant messages), got: {b:?}"
        );

        // Fail-closed: empty tenant, traversal topic, authority mismatch.
        assert!(matches!(
            server.serve(&consume("", "orders")).await,
            BackendDataPlaneReply::Refused { .. }
        ));
        assert!(matches!(
            server.serve(&consume("A", "../escape")).await,
            BackendDataPlaneReply::Refused { .. }
        ));
        let mut mismatched = consume("A", "orders");
        mismatched.authority = HostAuthority::BackendSql;
        assert!(matches!(
            server.serve(&mismatched).await,
            BackendDataPlaneReply::Refused { .. }
        ));

        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The MEDIATED relay (blob): a `BackendDataPlaneClient` ↔ `serve_backend_data_plane_link` over a
    /// real socketpair, server over a `BackendDataPlaneServer::blob`. A relayed write then read serves
    /// the tenant's OWN object across the link — proving the typed relay + serve loop end-to-end.
    #[cfg(all(unix, feature = "handlers", feature = "fs"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_blob_data_plane_relay_round_trip() {
        use boatramp_server::privsep_link::LinkEndpoint;

        use super::instance_serve::{
            BackendDataPlaneCall, BackendDataPlaneClient, BackendDataPlaneOp,
            BackendDataPlaneReply, BackendDataPlaneServer, BlobDataPlaneOp, BlobDataPlaneResult,
            serve_backend_data_plane_link,
        };

        let (dir, plane) = build_test_blob_plane("relay").await;
        let server = BackendDataPlaneServer::default().with_blob(plane);
        let (server_ep, client_ep) = LinkEndpoint::socketpair().expect("socketpair");
        let handle = tokio::runtime::Handle::current();
        let serve = std::thread::spawn(move || {
            serve_backend_data_plane_link("blobholder", "to-blob", &server_ep, &server, &handle);
        });

        let client = BackendDataPlaneClient::new("to-blob".to_string(), client_ep);
        let call = |write: bool, body: Option<Vec<u8>>| BackendDataPlaneCall {
            authority: HostAuthority::BackendBlob,
            project: "shop".to_string(),
            site: "main".to_string(),
            tenant: "A".to_string(),
            op: BackendDataPlaneOp::Blob(BlobDataPlaneOp {
                key: "k".to_string(),
                write,
                body,
            }),
        };
        assert!(
            matches!(
                client.serve(call(true, Some(b"hello".to_vec()))).await,
                Ok(BackendDataPlaneReply::Blob(BlobDataPlaneResult::Written(5)))
            ),
            "the relayed write must land over the mediated link"
        );
        match client
            .serve(call(false, None))
            .await
            .expect("relay the read")
        {
            BackendDataPlaneReply::Blob(BlobDataPlaneResult::Object(b)) => {
                assert_eq!(
                    b,
                    b"hello".to_vec(),
                    "the relayed read must return the tenant's object"
                );
            }
            other => panic!("expected a served object over the relay, got {other:?}"),
        }
        drop(client);
        let _ = serve.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The MEDIATED relay (messaging): a `BackendDataPlaneClient` ↔ `serve_backend_data_plane_link` over
    /// a real socketpair, server over a `BackendDataPlaneServer::messaging`. A relayed publish then
    /// consume serves the tenant's OWN message across the link.
    #[cfg(all(unix, feature = "handlers", feature = "fs", feature = "slatedb"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_messaging_data_plane_relay_round_trip() {
        use boatramp_server::privsep_link::LinkEndpoint;

        use super::instance_serve::{
            BackendDataPlaneCall, BackendDataPlaneClient, BackendDataPlaneOp,
            BackendDataPlaneReply, BackendDataPlaneServer, MessagingDataPlaneOp,
            MessagingDataPlaneResult, serve_backend_data_plane_link,
        };

        let (dir, plane) = build_test_messaging_plane("relay").await;
        let server = BackendDataPlaneServer::default().with_messaging(plane);
        let (server_ep, client_ep) = LinkEndpoint::socketpair().expect("socketpair");
        let handle = tokio::runtime::Handle::current();
        let serve = std::thread::spawn(move || {
            serve_backend_data_plane_link("msgholder", "to-msg", &server_ep, &server, &handle);
        });

        let client = BackendDataPlaneClient::new("to-msg".to_string(), client_ep);
        let call = |publish: bool, payload: Option<Vec<u8>>| BackendDataPlaneCall {
            authority: HostAuthority::BackendMessaging,
            project: "shop".to_string(),
            site: "main".to_string(),
            tenant: "A".to_string(),
            op: BackendDataPlaneOp::Messaging(MessagingDataPlaneOp {
                topic: "orders".to_string(),
                publish,
                payload,
            }),
        };
        assert!(
            matches!(
                client.serve(call(true, Some(b"m1".to_vec()))).await,
                Ok(BackendDataPlaneReply::Messaging(
                    MessagingDataPlaneResult::Published(1)
                ))
            ),
            "the relayed publish must be accepted over the mediated link"
        );
        match client
            .serve(call(false, None))
            .await
            .expect("relay the consume")
        {
            BackendDataPlaneReply::Messaging(MessagingDataPlaneResult::Messages(m)) => {
                assert!(
                    m.contains(&b"m1".to_vec()),
                    "the relayed consume must return the tenant's message, got {m:?}"
                );
            }
            other => panic!("expected served messages over the relay, got {other:?}"),
        }
        drop(client);
        let _ = serve.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mint a cnf-bound role token + a per-call PoP bound to `(op, method, path, host)` for a data-plane
    /// host test — the SAME end-principal credential the control mutation + the SQL data plane use.
    #[cfg(all(unix, feature = "handlers", feature = "fs"))]
    #[allow(clippy::too_many_arguments)] // a test helper: signer/holder/role/nonce/now + method/path/host
    async fn mint_dp_cred(
        signer: &boatramp_core::cose::LocalSigner,
        holder: &boatramp_core::cose::LocalSigner,
        role: boatramp_core::authz::GrantedRole,
        nonce: u128,
        now: u64,
        method: &str,
        path: &str,
        host: &str,
    ) -> (String, String) {
        use boatramp_core::cose::{
            AuthorityPopBinding, Claims, KIND_ROLE, Signer, mint_authority_pop, mint_delegatable,
        };
        use boatramp_server::privsep_authority::{
            CONTROL_MUTATION_POP_OP, control_mutation_pop_bytes,
        };
        let claims = Claims {
            roles: vec![role],
            kind: KIND_ROLE.to_string(),
            ttl_secs: Some(300),
            now_unix: now,
        };
        let token = mint_delegatable(&claims, &holder.public_key(), signer)
            .await
            .expect("mint the role token");
        let req_bytes = control_mutation_pop_bytes(method, path, host);
        let binding = AuthorityPopBinding {
            op: CONTROL_MUTATION_POP_OP,
            context_token: &token,
            nonce,
            request_bytes: &req_bytes,
        };
        let pop = mint_authority_pop(&binding, holder, now)
            .await
            .expect("mint the PoP");
        (token, pop)
    }

    /// Build a raw HTTP/1.1 data-plane request (optionally carrying the end-principal credential headers;
    /// `None` omits them — the unauthenticated case) with the given body.
    #[cfg(all(unix, feature = "handlers", feature = "fs"))]
    fn dp_request(
        method: &str,
        path: &str,
        host: &str,
        cred: Option<(&str, u128, &str)>,
        body: &[u8],
    ) -> Vec<u8> {
        let (auth, nonce_line, pop_line) = match cred {
            Some((tok, nonce, pop)) => (
                format!("authorization: Bearer {tok}\r\n"),
                format!("boatramp-privsep-nonce: {nonce}\r\n"),
                format!("boatramp-privsep-pop: {pop}\r\n"),
            ),
            None => (String::new(), String::new(), String::new()),
        };
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{auth}{nonce_line}{pop_line}Content-Length: \
             {len}\r\nConnection: close\r\n\r\n",
            len = body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        out
    }

    /// The full handler path (blob), LOCAL-serve (held → local): classify → DEFAULT-DENY authenticate +
    /// AUTHORIZE the re-validated end principal for `Site·{Read,Write}` on the control-plane-resolved
    /// `<project>/<site>` → serve IN-PROCESS against the HELD composite server UNDER the verified tenant
    /// (the data-holder serving its OWN backend, like the P5-2 read plane). The served tenant is bound to
    /// the verified credential (the PoP binds the request HOST; the principal must PROVE `Site·*` on the
    /// host→owner), NOT the Host header alone. Covers: two-tenant ZERO-leak (A writes+reads secretA, B
    /// reads its own), an UNAUTHENTICATED request refused (503), and a FOREIGN-tenant credential refused.
    #[cfg(all(unix, feature = "handlers", feature = "fs"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_blob_data_plane_handler_authenticates_binds_tenant_and_fails_closed() {
        use boatramp_core::authz::GrantedRole;
        use boatramp_core::cose::{LocalSigner, Signer, TokenAlg};
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::kv::{KvStore, MemoryKv};
        use boatramp_core::project::DomainOwner;
        use boatramp_server::privsep_authority::ContextVerifier;
        use boatramp_storage::FsStorage;

        use super::instance_serve::{
            BackendDataPlaneServer, NodeDataPlane, NodeServeHandler, NodeServeRouter,
            SelfHostControlPlane,
        };

        let (dir, plane) = build_test_blob_plane("handler").await;
        let root = LocalSigner::generate(TokenAlg::Es256);
        let holder = LocalSigner::generate(TokenAlg::Es256);
        let now = boatramp_core::time::now_unix();
        let host_a = "aone.example";
        let host_b = "btwo.example";

        // The data-holder's held backend.kv control plane: two domains → owners with DISTINCT tenant tags.
        let kv = std::sync::Arc::new(MemoryKv::new());
        for (host, tag) in [(host_a, "A"), (host_b, "B")] {
            kv.put(
                &format!("domain/{host}"),
                DomainOwner::new("shop", "main")
                    .with_context(tag)
                    .to_bytes(),
            )
            .await
            .expect("seed the domain owner");
        }
        let store = DeployStore::new(
            std::sync::Arc::new(FsStorage::new(dir.join("inert-blobs"))),
            kv.clone(),
        );

        // The data-holder HOLDS backend.kv + backend.blob → backend.blob routes LOCAL and serves
        // in-process through the held composite server (held → local; NO relay client / split holder).
        let gate =
            MaterializationGate::new(&[HostAuthority::BackendKv, HostAuthority::BackendBlob]);
        let router = NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
        let handler = NodeServeHandler::new(
            router,
            NodeDataPlane::Deploy(store),
            Some(SelfHostControlPlane::new(ContextVerifier::new(
                root.public_key(),
            ))),
            None,
        )
        .with_local_data_plane(Some(BackendDataPlaneServer::default().with_blob(plane)));

        // POSITIVE (tenant A): write "secretA" then read it back ⇒ 200 + ONLY A's bytes.
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            1,
            now,
            "POST",
            "/_node/blob/write/doc",
            host_a,
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "POST",
                "/_node/blob/write/doc",
                host_a,
                Some((&tok, 1, &pop)),
                b"secretA",
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "an authenticated+authorized blob WRITE for tenant A must serve 200, got:\n{resp}"
        );
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            2,
            now,
            "GET",
            "/_node/blob/read/doc",
            host_a,
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "GET",
                "/_node/blob/read/doc",
                host_a,
                Some((&tok, 2, &pop)),
                b"",
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200")
                && resp.contains("secretA")
                && !resp.contains("secretB"),
            "tenant A must read back ONLY secretA (zero foreign-tenant bytes), got:\n{resp}"
        );

        // POSITIVE (tenant B — two-tenant ZERO-leak): B writes its own "secretB" under the SAME key, then
        // reads ⇒ ONLY B's bytes (A's object is NOT reachable — a different scoped prefix).
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            3,
            now,
            "POST",
            "/_node/blob/write/doc",
            host_b,
        )
        .await;
        let _ = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "POST",
                "/_node/blob/write/doc",
                host_b,
                Some((&tok, 3, &pop)),
                b"secretB",
            ),
        )
        .await;
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            4,
            now,
            "GET",
            "/_node/blob/read/doc",
            host_b,
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "GET",
                "/_node/blob/read/doc",
                host_b,
                Some((&tok, 4, &pop)),
                b"",
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200")
                && resp.contains("secretB")
                && !resp.contains("secretA"),
            "tenant B must read back ONLY secretB (zero foreign-tenant bytes), got:\n{resp}"
        );

        // FAIL-CLOSED (UNAUTHENTICATED): no credential ⇒ 503 default-deny (internal-only surface).
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request("GET", "/_node/blob/read/doc", host_a, None, b""),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("no end-principal credential"),
            "an UNAUTHENTICATED /_node/blob/* request must be REFUSED 503, got:\n{resp}"
        );

        // FAIL-CLOSED (FOREIGN tenant): a valid credential whose role targets a DIFFERENT site ⇒ 503.
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "other/zone"),
            5,
            now,
            "GET",
            "/_node/blob/read/doc",
            host_a,
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "GET",
                "/_node/blob/read/doc",
                host_a,
                Some((&tok, 5, &pop)),
                b"",
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("not authorized"),
            "a FOREIGN-tenant credential must be REFUSED 503, got:\n{resp}"
        );

        drop(handler);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The full handler path (messaging), LOCAL-serve (held → local): the messaging analog of the blob
    /// handler test — classify → authenticate + authorize → serve IN-PROCESS against the HELD composite
    /// server under the verified tenant. Covers two-tenant ZERO-leak (A publishes+consumes secretA, B
    /// consumes its own), an UNAUTHENTICATED request refused (503), and a FOREIGN-tenant credential
    /// refused. (The test's held messaging plane opens its OWN Slatedb index + a `MemoryKv` control
    /// plane, so there is no intra-process kv-slate conflict here; reusing the node's KV is a stand-up
    /// detail validated by the live gate.)
    #[cfg(all(unix, feature = "handlers", feature = "fs", feature = "slatedb"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_messaging_data_plane_handler_authenticates_binds_tenant_and_fails_closed() {
        use boatramp_core::authz::GrantedRole;
        use boatramp_core::cose::{LocalSigner, Signer, TokenAlg};
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::kv::{KvStore, MemoryKv};
        use boatramp_core::project::DomainOwner;
        use boatramp_server::privsep_authority::ContextVerifier;
        use boatramp_storage::FsStorage;

        use super::instance_serve::{
            BackendDataPlaneServer, NodeDataPlane, NodeServeHandler, NodeServeRouter,
            SelfHostControlPlane,
        };

        let (dir, plane) = build_test_messaging_plane("handler").await;
        let root = LocalSigner::generate(TokenAlg::Es256);
        let holder = LocalSigner::generate(TokenAlg::Es256);
        let now = boatramp_core::time::now_unix();
        let host_a = "aone.example";
        let host_b = "btwo.example";

        let kv = std::sync::Arc::new(MemoryKv::new());
        for (host, tag) in [(host_a, "A"), (host_b, "B")] {
            kv.put(
                &format!("domain/{host}"),
                DomainOwner::new("shop", "main")
                    .with_context(tag)
                    .to_bytes(),
            )
            .await
            .expect("seed the domain owner");
        }
        let store = DeployStore::new(
            std::sync::Arc::new(FsStorage::new(dir.join("inert-blobs"))),
            kv.clone(),
        );

        // The data-holder HOLDS backend.kv + backend.blob + backend.messaging → backend.messaging routes
        // LOCAL and serves in-process through the held composite server (held → local; no relay/split).
        let gate = MaterializationGate::new(&[
            HostAuthority::BackendKv,
            HostAuthority::BackendBlob,
            HostAuthority::BackendMessaging,
        ]);
        let router = NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
        let handler = NodeServeHandler::new(
            router,
            NodeDataPlane::Deploy(store),
            Some(SelfHostControlPlane::new(ContextVerifier::new(
                root.public_key(),
            ))),
            None,
        )
        .with_local_data_plane(Some(
            BackendDataPlaneServer::default().with_messaging(plane),
        ));

        // POSITIVE (tenant A): publish "secretA" then consume ⇒ ONLY A's message.
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            1,
            now,
            "POST",
            "/_node/messaging/publish/orders",
            host_a,
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "POST",
                "/_node/messaging/publish/orders",
                host_a,
                Some((&tok, 1, &pop)),
                b"secretA",
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains("published="),
            "an authenticated+authorized PUBLISH for tenant A must serve 200, got:\n{resp}"
        );
        // Tenant B publishes its own message under the SAME topic (a DISJOINT scoped namespace).
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            2,
            now,
            "POST",
            "/_node/messaging/publish/orders",
            host_b,
        )
        .await;
        let _ = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "POST",
                "/_node/messaging/publish/orders",
                host_b,
                Some((&tok, 2, &pop)),
                b"secretB",
            ),
        )
        .await;
        // Tenant A consumes ⇒ ONLY secretA (zero foreign-tenant messages).
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            3,
            now,
            "GET",
            "/_node/messaging/consume/orders",
            host_a,
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "GET",
                "/_node/messaging/consume/orders",
                host_a,
                Some((&tok, 3, &pop)),
                b"",
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200")
                && resp.contains("secretA")
                && !resp.contains("secretB"),
            "tenant A must consume ONLY secretA (zero foreign-tenant messages), got:\n{resp}"
        );
        // Tenant B consumes ⇒ ONLY secretB.
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "shop/main"),
            4,
            now,
            "GET",
            "/_node/messaging/consume/orders",
            host_b,
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "GET",
                "/_node/messaging/consume/orders",
                host_b,
                Some((&tok, 4, &pop)),
                b"",
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200")
                && resp.contains("secretB")
                && !resp.contains("secretA"),
            "tenant B must consume ONLY secretB (zero foreign-tenant messages), got:\n{resp}"
        );

        // FAIL-CLOSED (UNAUTHENTICATED) ⇒ 503 default-deny.
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request("GET", "/_node/messaging/consume/orders", host_a, None, b""),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("no end-principal credential"),
            "an UNAUTHENTICATED /_node/messaging/* request must be REFUSED 503, got:\n{resp}"
        );

        // FAIL-CLOSED (FOREIGN tenant) ⇒ 503.
        let (tok, pop) = mint_dp_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "other/zone"),
            5,
            now,
            "GET",
            "/_node/messaging/consume/orders",
            host_a,
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &dp_request(
                "GET",
                "/_node/messaging/consume/orders",
                host_a,
                Some((&tok, 5, &pop)),
                b"",
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("not authorized"),
            "a FOREIGN-tenant credential must be REFUSED 503, got:\n{resp}"
        );

        drop(handler);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// TRIO-HOLDER STAND-UP (host) — the regression guard for the class that previously surfaced ONLY
    /// live (seven privsep stand-up gates FailNodeClosed): `build_self_host_backend_handler` must STAND
    /// UP a data-holder that HOLDS the `backend.kv`+`backend.blob`+`backend.messaging` trio (the shape
    /// the read/write/sql/blob/messaging/exec/gateway live gates use) in BOTH configs. Runs the REAL
    /// stand-up (opens the control-plane SlateDB + the fs object store in a tempdir — no sandbox; that
    /// stays the live gate's job), so it catches BOTH the verifier regression AND a kv double-open
    /// host-side (the host handler/serve tests inject a `Deploy` over `MemoryKv` + a pre-built plane, so
    /// they bypass `build_self_host_backend_handler`/`build_local_served_backends` entirely — the gap
    /// that let this break while the host suite stayed green).
    ///
    /// (a) NO `serve.auth_root_public_key`: the holder builds NO verifier and NO local data plane (it
    ///     serves only the unauthenticated read plane) and STANDS UP — it must NOT fail closed merely for
    ///     HOLDING the backends (the regression: forcing a trust root on every trio-holder → core exits).
    /// (b) WITH a trust root: the holder builds the verifier + the LOCAL served data plane, reusing the
    ///     node's SINGLE control-plane kv handle for the messaging index — a second kv-slate writer would
    ///     writer-epoch-fence + exceed the 30s store-open bound. It must STAND UP (fast).
    #[cfg(all(unix, feature = "handlers", feature = "fs", feature = "slatedb"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_trio_holder_stands_up_with_and_without_auth_no_kv_double_open() {
        use boatramp_core::cose::{LocalSigner, Signer, TokenAlg};

        use super::instance_serve::build_self_host_backend_handler;

        let base =
            std::env::temp_dir().join(format!("boatramp-trio-standup-{}", std::process::id()));
        let gate = MaterializationGate::new(&[
            HostAuthority::BackendKv,
            HostAuthority::BackendBlob,
            HostAuthority::BackendMessaging,
        ]);

        // (a) NO trust root → STANDS UP (read plane only; no verifier, no local data plane). Before the
        // fix this returned Err (serves_authenticated_surface forced resolve_trust_root) → core exited.
        let dir_a = base.join("noauth");
        let _ = std::fs::remove_dir_all(&dir_a);
        std::fs::create_dir_all(&dir_a).expect("create the no-auth trio data dir");
        let cfg_a = ServerConfig {
            serve: Some(config::ServeConfig {
                data_dir: Some(dir_a.clone()),
                ..Default::default()
            }),
            ..Default::default()
        };
        build_self_host_backend_handler(
            "core",
            &gate,
            &cfg_a,
            None,
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .await
        .expect(
            "a trio-holder with NO serve.auth_root_public_key must STAND UP (read plane only, no \
             local data plane) — NEVER fail closed merely for holding the backends",
        );
        let _ = std::fs::remove_dir_all(&dir_a);

        // (b) WITH a trust root → STANDS UP + builds the verifier + the LOCAL data plane, reusing the
        // SINGLE control-plane kv handle for the messaging index (no second kv-slate writer — a
        // double-open would writer-epoch-fence and blow the 30s store-open bound).
        let dir_b = base.join("auth");
        let _ = std::fs::remove_dir_all(&dir_b);
        std::fs::create_dir_all(&dir_b).expect("create the with-auth trio data dir");
        let root = LocalSigner::generate(TokenAlg::Es256);
        let cfg_b = ServerConfig {
            serve: Some(config::ServeConfig {
                data_dir: Some(dir_b.clone()),
                auth_root_public_key: Some(root.public_key().to_hex()),
                ..Default::default()
            }),
            ..Default::default()
        };
        build_self_host_backend_handler(
            "core",
            &gate,
            &cfg_b,
            None,
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .await
            .expect(
                "a trio-holder WITH a trust root must STAND UP + build the LOCAL data plane (the \
                 messaging bus reuses the single control-plane kv handle — NO second kv-slate writer; a \
                 double-open would fence + time out)",
            );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// P5-2 LIVE apply-path: a `node-self-host` data-holder holding `backend.kv` serves a real READ
    /// from its held control-plane deploy store. The router classifies the GET → `backend.kv` read
    /// surface → `Local` → the read plane does a REAL `DeployStore::resolve_site_by_host` lookup against
    /// the (empty) control-plane KV → a genuine `NotFound` ⇒ 404 from the READ PLANE (NOT the Phase-1
    /// stub, NOT a canned 200). Exercises the router + read serve end-to-end over `serve_connection`
    /// with an in-memory store — the fork+sandbox+real-pool-open stays the lighthouse live gate's job.
    /// (`fs`-gated: the in-memory `DeployStore` uses a `FsStorage` for its inert blob half — the
    /// resolve reads only the KV.)
    #[cfg(all(unix, feature = "fs"))]
    #[tokio::test]
    async fn p5_2_node_serve_handler_serves_a_held_read_on_the_live_apply_path() {
        use std::sync::Arc;

        use boatramp_core::deploy::DeployStore;
        use boatramp_core::kv::MemoryKv;
        use boatramp_storage::FsStorage;

        use super::instance_serve::{NodeDataPlane, NodeServeHandler, NodeServeRouter};

        // An in-memory control-plane deploy store (empty KV + an inert FS blob half the resolve never
        // touches). The data-holder holds `backend.kv`, so the read surface is HELD → served locally.
        let store = DeployStore::new(
            Arc::new(FsStorage::new(
                std::env::temp_dir().join("boatramp-p5-2-readplane-inert-blobs"),
            )),
            Arc::new(MemoryKv::new()),
        );
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let router = NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
        // A pure data-holder (no control.admin-api) ⇒ no control plane authorizer (reads need none).
        let handler = NodeServeHandler::new(router, NodeDataPlane::Deploy(store), None, None);

        // Two GETs (distinct hosts) → the router classifies each → `Local(backend.kv)` → a REAL
        // `resolve_site_by_host` read against the empty store → 404 from the read plane. A real read
        // (per request), NOT the guest-workloads stub, NOT a canned 200.
        for host in ["node.local", "absent.example"] {
            let req =
                format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes();
            let resp = p5_2_roundtrip(handler.clone(), &req).await;
            assert!(
                resp.starts_with("HTTP/1.1 404"),
                "an unregistered host is a real 404 from the read plane, got: {:?}",
                &resp[..resp.len().min(80)]
            );
            assert!(
                resp.contains("node-self-host read plane"),
                "the body must be the node read-plane result (the authority-scoped router ran live), \
                 got: {resp}"
            );
            assert!(
                !resp.contains("Phase 1 minimal serve"),
                "the node-self-host handler must NOT serve the guest-workloads stub body, got: {resp}"
            );
        }
    }

    /// Fail-closed: every surface the data plane does NOT serve is a 503 (never a stubbed 200) —
    /// a WRITE (a mutating method → the `control.admin-api`+`backend.kv` mutation decomposition), a
    /// RELAY (a read surface held by a PEER, reachable over a link), and a REFUSE (a read surface
    /// neither held nor reachable). Exercised over the live `serve_connection` apply path.
    #[cfg(unix)]
    #[tokio::test]
    async fn p5_2_node_serve_handler_fail_closes_write_relay_and_refuse() {
        use super::instance_serve::{NodeDataPlane, NodeServeHandler, NodeServeRouter};

        // (a) WRITE — a POST decomposes (INFO-2) into {control.admin-api authorize, backend.kv write}.
        //     This data-holder HOLDS backend.kv (write → Local) but neither holds nor can reach
        //     control.admin-api (authorize → Refuse) → the WHOLE request fails closed 503 (never a
        //     partial serve of the held write half). The data plane is never mutated via this path, so
        //     a `Refusing` placeholder is fine.
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Refusing,
            None,
            None,
        );
        let resp = p5_2_roundtrip(
            handler,
            b"POST / HTTP/1.1\r\nHost: node.local\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503"),
            "a control mutation with an unsatisfiable authorize sub-op must fail closed (503), got: {:?}",
            &resp[..resp.len().min(80)]
        );

        // (a2) WRITE, both sub-ops held but NO control-plane authorizer — a data-holder holding BOTH
        //      backend.kv AND control.admin-api routes both sub-ops `Local`, yet a client mutation STILL
        //      fails closed 503: this handler was built with `control = None` (no trust-root verifier), so
        //      the compile-enforced missing-verifier refuse fires (a mutation that finds no authorizer
        //      can never serve). (A built control plane + a valid credential is the positive host test
        //      `p5_3_serve_authorized_mutation_*` + the lighthouse live gate.)
        let gate =
            MaterializationGate::new(&[HostAuthority::BackendKv, HostAuthority::ControlAdminApi]);
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Refusing,
            None,
            None,
        );
        let resp = p5_2_roundtrip(
            handler,
            b"POST / HTTP/1.1\r\nHost: node.local\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503"),
            "a client control mutation must fail closed when there is no control-plane verifier, got: {:?}",
            &resp[..resp.len().min(80)]
        );

        // (b) RELAY — an instance NOT holding `backend.kv` but able to REACH it over a link: a GET read
        //     surface routes to `RelayBackend`, which this cut does not execute → 503.
        let gate = MaterializationGate::new(&[HostAuthority::ControlAdminApi]);
        let reachable = BTreeMap::from([(HostAuthority::BackendKv, "to-data".to_string())]);
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, reachable, BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Refusing,
            None,
            None,
        );
        let resp = p5_2_roundtrip(
            handler,
            b"GET / HTTP/1.1\r\nHost: node.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503"),
            "a relayed read surface must fail closed in this cut (503), got: {:?}",
            &resp[..resp.len().min(80)]
        );

        // (c) REFUSE — a read surface neither held nor reachable → Refuse → 503 (a composition bug fails
        //     the serve closed, never degrades).
        let gate = MaterializationGate::new(&[HostAuthority::ControlAdminApi]);
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Refusing,
            None,
            None,
        );
        let resp = p5_2_roundtrip(
            handler,
            b"GET / HTTP/1.1\r\nHost: node.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503"),
            "an unreachable read surface must fail closed (503), got: {:?}",
            &resp[..resp.len().min(80)]
        );
    }

    /// P5-3 classification decomposes a MUTATION into its per-authority sub-ops (INFO-2) + maps the
    /// `/api/*` path to a [`ControlOp`] (requirement #3): a safe method is a single `backend.kv` READ;
    /// a deploy/routing mutation is `{control.admin-api authorize, backend.kv write}` with `mint: None`;
    /// a mint/sign-shaped op ADDS the crown-jewel `mint` sub-op; an unmapped mutation is `Unsupported`
    /// (default-deny). Never a single collapsed "dominant" authority for a mutation. Pure.
    #[cfg(unix)]
    #[test]
    fn p5_3_classify_request_decomposes_a_mutation_and_maps_the_api() {
        use super::instance_serve::{ControlMutation, ControlOp, RequestPlan, classify_request};

        let classify = |m: &str, uri: &str| {
            let req = http::Request::builder()
                .method(m)
                .uri(uri)
                .body(boatramp_http::ReqBody::empty())
                .expect("build a test request");
            classify_request(&req)
        };

        // GET/HEAD ⇒ a single-sub-op backend.kv read.
        for m in ["GET", "HEAD"] {
            assert_eq!(
                classify(m, "/anything"),
                RequestPlan::Read(HostAuthority::BackendKv),
                "{m} is a single-sub-op backend.kv read"
            );
        }

        // A deploy/routing create/update ⇒ ControlMutation{authorize, write, mint:None, RoutingUpsert}.
        for m in ["PUT", "POST"] {
            assert_eq!(
                classify(m, "/api/routing/acme/blog/node.local"),
                RequestPlan::ControlMutation(ControlMutation {
                    authorize: HostAuthority::ControlAdminApi,
                    write: HostAuthority::BackendKv,
                    mint: None,
                    op: ControlOp::RoutingUpsert {
                        project: "acme".into(),
                        site: "blog".into(),
                        host: "node.local".into(),
                    },
                }),
                "{m} /api/routing/.. is a routing upsert decomposed into authorize + write (no mint)"
            );
        }

        // DELETE ⇒ a routing delete.
        assert_eq!(
            classify("DELETE", "/api/routing/acme/blog/node.local"),
            RequestPlan::ControlMutation(ControlMutation {
                authorize: HostAuthority::ControlAdminApi,
                write: HostAuthority::BackendKv,
                mint: None,
                op: ControlOp::RoutingDelete {
                    project: "acme".into(),
                    site: "blog".into(),
                    host: "node.local".into(),
                },
            }),
            "DELETE /api/routing/.. is a routing delete"
        );

        // A mint/sign shape ⇒ ADDS the crown-jewel (token.signer) mint sub-op (requirement #3).
        assert_eq!(
            classify("POST", "/api/tokens"),
            RequestPlan::ControlMutation(ControlMutation {
                authorize: HostAuthority::ControlAdminApi,
                write: HostAuthority::BackendKv,
                mint: Some(HostAuthority::TokenSigner),
                op: ControlOp::CrownMint,
            }),
            "POST /api/tokens adds the token.signer crown-jewel sub-op to the decomposition"
        );

        // Token REVOCATION: `DELETE /api/tokens/<id>` ⇒ TokenRevoke, decomposed into authorize + write
        // with NO crown-jewel mint sub-op (a revoke needs no signer key — just a backend.kv marker).
        assert_eq!(
            classify("DELETE", "/api/tokens/abc123def"),
            RequestPlan::ControlMutation(ControlMutation {
                authorize: HostAuthority::ControlAdminApi,
                write: HostAuthority::BackendKv,
                mint: None,
                op: ControlOp::TokenRevoke {
                    id: "abc123def".into(),
                },
            }),
            "DELETE /api/tokens/<id> is a token revocation (authorize + backend.kv write, NO mint)"
        );
        // The mint shape and the revoke shape are DISJOINT: `POST /api/tokens/<id>` is NOT a revoke
        // (wrong method) and NOT the mint shape (wrong segment count) ⇒ Unsupported (default-deny).
        assert_eq!(
            classify("POST", "/api/tokens/abc123def"),
            RequestPlan::ControlMutation(ControlMutation {
                authorize: HostAuthority::ControlAdminApi,
                write: HostAuthority::BackendKv,
                mint: None,
                op: ControlOp::Unsupported,
            }),
            "POST /api/tokens/<id> is neither the mint shape nor a revoke ⇒ Unsupported"
        );

        // An unmapped mutating path ⇒ Unsupported (default-deny — never guessed into a write).
        assert_eq!(
            classify("POST", "/"),
            RequestPlan::ControlMutation(ControlMutation {
                authorize: HostAuthority::ControlAdminApi,
                write: HostAuthority::BackendKv,
                mint: None,
                op: ControlOp::Unsupported,
            }),
            "an unmapped mutation is Unsupported (default-deny)"
        );
    }

    /// P5-4 (owner decision D4) classification: a NODE-OWN FUNCTION path
    /// ([`NODE_OWN_FUNCTION_PATH_PREFIX`]) classifies to the `exec.wasmtime` EXECUTION surface FIRST —
    /// for ANY method (a `GET /_node/fn/..` is a node-own function invoke, NOT swallowed by the GET⇒Read
    /// fallback) — while every other path keeps its prior classification (a normal GET is still a
    /// `backend.kv` read; a path that merely CONTAINS the prefix is not a node-own function). Pure.
    #[cfg(unix)]
    #[test]
    fn p5_4_classify_request_routes_node_own_function_path_to_exec_wasmtime() {
        use super::instance_serve::{RequestPlan, classify_request};

        let classify = |m: &str, uri: &str| {
            let req = http::Request::builder()
                .method(m)
                .uri(uri)
                .body(boatramp_http::ReqBody::empty())
                .expect("build a test request");
            classify_request(&req)
        };

        // The node-own function path ⇒ the exec.wasmtime surface, for ANY method (incl. GET).
        for m in ["GET", "HEAD", "POST", "PUT", "DELETE"] {
            assert_eq!(
                classify(m, "/_node/fn/console"),
                RequestPlan::NodeFunction(HostAuthority::ExecWasmtime),
                "{m} /_node/fn/.. is a node-own function on the exec.wasmtime surface"
            );
        }
        // The bare prefix (no trailing slash) also classifies as a node-own function.
        assert_eq!(
            classify("GET", "/_node/fn"),
            RequestPlan::NodeFunction(HostAuthority::ExecWasmtime),
            "the bare /_node/fn is a node-own function"
        );
        // A normal GET is still a backend.kv read (the node-fn check does not shadow it).
        assert_eq!(
            classify("GET", "/"),
            RequestPlan::Read(HostAuthority::BackendKv),
            "a normal GET is unchanged — a backend.kv read"
        );
        // A path that merely CONTAINS the prefix (not a prefix match) is NOT a node-own function.
        assert_eq!(
            classify("GET", "/x/_node/fn/y"),
            RequestPlan::Read(HostAuthority::BackendKv),
            "a mid-path /_node/fn/ is not a node-own function (prefix match only)"
        );
    }

    /// P5-4 (owner decision D4) node-own-function SERVE routing (host apply path), now DEFAULT-DENY
    /// END-PRINCIPAL-AUTHENTICATED + INTERNAL-ONLY (design §4 item 6): an UNAUTHENTICATED `/_node/fn/*`
    /// request is REFUSED (503, default-deny) and a FORGED credential too; an AUTHENTICATED request on a
    /// HELD `exec.wasmtime` + a node-scoped engine SERVES a node-own function (answer=42, a real compile +
    /// instantiate + invoke) — NOT a stubbed 200; an AUTHENTICATED request on a HELD `exec.wasmtime` with
    /// NO engine fail-closes (stand-up invariant); and `exec.wasmtime` NOT held (reachable only as a
    /// relay) fail-closes (503) — the cross-instance exec relay is the owner-gated follow-on. Whether the
    /// invoke runs under the real per-capability sandbox is the LIGHTHOUSE live gate's job.
    #[cfg(all(unix, feature = "handlers"))]
    #[tokio::test]
    async fn p5_4_node_serve_handler_authenticates_and_serves_a_node_own_function() {
        use boatramp_core::authz::GrantedRole;
        use boatramp_core::cose::{
            AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg,
            mint_authority_pop, mint_delegatable,
        };
        use boatramp_server::privsep_authority::{
            CONTROL_MUTATION_POP_OP, ContextVerifier, control_mutation_pop_bytes,
        };

        use super::instance_serve::{
            NodeDataPlane, NodeOwnFnEngine, NodeServeHandler, NodeServeRouter, SelfHostControlPlane,
        };

        let root = LocalSigner::generate(TokenAlg::Es256);
        let holder = LocalSigner::generate(TokenAlg::Es256);
        let forger = LocalSigner::generate(TokenAlg::Es256);
        let now = boatramp_core::time::now_unix();
        let fn_path = "/_node/fn/console";
        let fn_host = "node.local";

        // Mint a cnf-bound role token + a PoP bound to the node-own-function request (GET + path + host).
        // The role is irrelevant (a node-own function needs only a valid authenticated principal this
        // cut — the fine-grained node-admin right is a flagged follow-on), so any cnf role token serves.
        async fn mint(
            signer: &LocalSigner,
            holder: &LocalSigner,
            nonce: u128,
            now: u64,
            host: &str,
            path: &str,
        ) -> (String, String) {
            let claims = Claims {
                roles: vec![GrantedRole::scoped("viewer", "any/site")],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes("GET", path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        }
        let get_req = |token: Option<&str>, nonce: u128, pop: Option<&str>| -> Vec<u8> {
            let auth = token
                .map(|t| format!("authorization: Bearer {t}\r\n"))
                .unwrap_or_default();
            let n = token
                .map(|_| format!("boatramp-privsep-nonce: {nonce}\r\n"))
                .unwrap_or_default();
            let p = pop
                .map(|p| format!("boatramp-privsep-pop: {p}\r\n"))
                .unwrap_or_default();
            format!(
                "GET {fn_path} HTTP/1.1\r\nHost: {fn_host}\r\n{auth}{n}{p}Connection: close\r\n\r\n"
            )
            .into_bytes()
        };
        // Build a HELD-exec.wasmtime handler with an end-principal verifier (as
        // `build_self_host_backend_handler` builds for a node-own-function holder) + a node-scoped engine.
        let held_handler = || {
            let gate = MaterializationGate::new(&[HostAuthority::ExecWasmtime]);
            NodeServeHandler::new(
                NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
                NodeDataPlane::Refusing,
                Some(SelfHostControlPlane::new(ContextVerifier::new(
                    root.public_key(),
                ))),
                None,
            )
            .with_node_fn_engine(Some(NodeOwnFnEngine::in_memory_for_test()))
        };

        // (a) UNAUTHENTICATED → 503 default-deny (the surface is internal-only, even with a held engine).
        let resp = p5_2_roundtrip(held_handler(), &get_req(None, 0, None)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("no end-principal credential"),
            "an UNAUTHENTICATED /_node/fn/* request must be REFUSED 503 (default-deny), got:\n{resp}"
        );

        // (b) FORGED principal (not trust-root-signed) → 503.
        let (ftok, fpop) = mint(&forger, &holder, 1, now, fn_host, fn_path).await;
        let resp = p5_2_roundtrip(held_handler(), &get_req(Some(&ftok), 1, Some(&fpop))).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("end-principal verification failed"),
            "a FORGED node-own-function credential must be REFUSED 503, got:\n{resp}"
        );

        // (c) AUTHENTICATED + HELD engine → a node-own function is SERVED (answer=42).
        let (tok, pop) = mint(&root, &holder, 2, now, fn_host, fn_path).await;
        let resp = p5_2_roundtrip(held_handler(), &get_req(Some(&tok), 2, Some(&pop))).await;
        assert!(
            resp.starts_with("HTTP/1.1 200")
                && resp.contains("node-own function")
                && resp.contains("answer=42"),
            "an AUTHENTICATED node-own function on a HELD exec.wasmtime with a node-scoped engine must \
             serve the engine's result (200, answer=42), got:\n{resp}"
        );
        assert!(
            !resp.contains("Phase 1 minimal serve") && !resp.contains("read plane"),
            "a node-own function must not serve the stub body nor the read-plane body, got: {resp}"
        );

        // (d) AUTHENTICATED, HELD exec.wasmtime but NO engine built → 503 (stand-up invariant break).
        let gate = MaterializationGate::new(&[HostAuthority::ExecWasmtime]);
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Refusing,
            Some(SelfHostControlPlane::new(ContextVerifier::new(
                root.public_key(),
            ))),
            None,
        );
        let (tok, pop) = mint(&root, &holder, 3, now, fn_host, fn_path).await;
        let resp = p5_2_roundtrip(handler, &get_req(Some(&tok), 3, Some(&pop))).await;
        assert!(
            resp.starts_with("HTTP/1.1 503"),
            "an authenticated node-own function with no node-scoped engine must fail closed (503), got: {:?}",
            &resp[..resp.len().min(80)]
        );

        // (e) AUTHENTICATED, exec.wasmtime NOT held — only REACHABLE over a link (relay) → 503 (the
        //     cross-instance exec relay is the owner-gated follow-on; never a stub).
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let reachable = BTreeMap::from([(HostAuthority::ExecWasmtime, "to-exec".to_string())]);
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, reachable, BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Refusing,
            Some(SelfHostControlPlane::new(ContextVerifier::new(
                root.public_key(),
            ))),
            None,
        );
        let (tok, pop) = mint(&root, &holder, 4, now, fn_host, fn_path).await;
        let resp = p5_2_roundtrip(handler, &get_req(Some(&tok), 4, Some(&pop))).await;
        assert!(
            resp.starts_with("HTTP/1.1 503"),
            "a node-own function whose exec.wasmtime is only relay-reachable must fail closed (503), got: {:?}",
            &resp[..resp.len().min(80)]
        );
    }

    /// P5-3 WRITE PLANE apply-path (host): the boot write-plane self-validation runs the REAL
    /// control-plane store MUTATION round-trip (durable put ×2 + checkpoint + maintenance GC + read-back
    /// + durable delete) against an in-memory `backend.kv` store and reports `Applied`; the reserved
    /// probe key is cleaned up (no durable trace). This proves the mutation LOGIC end-to-end; whether it
    /// survives the per-capability seccomp/Landlock profile (the write/compaction/GC object-store paths
    /// a read never touches) is the LIGHTHOUSE live gate's job — a host test over a tempdir is a FALSE
    /// GREEN for the sandbox question (design §5). A `Refusing` plane (no backend.kv) is a no-op `Applied`.
    #[cfg(all(unix, feature = "fs"))]
    #[tokio::test]
    async fn p5_3_write_plane_self_validation_round_trips_a_control_plane_mutation() {
        use std::sync::Arc;

        use boatramp_core::deploy::DeployStore;
        use boatramp_core::kv::{KvStore, MemoryKv};
        use boatramp_storage::FsStorage;

        use super::instance_serve::{NodeDataPlane, WRITE_PLANE_PROBE_KEY_PREFIX, WriteOutcome};

        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(
            Arc::new(FsStorage::new(
                std::env::temp_dir().join("boatramp-p5-3-writeplane-inert-blobs"),
            )),
            kv.clone(),
        );
        let plane = NodeDataPlane::Deploy(store);
        // `min_age = 0` (the confirmed-local SlateDB shape, LOW-1) so the just-superseded probe object
        // is eligible for the GC delete pass — exercising the full round-trip the host test asserts.
        assert!(
            matches!(
                plane.validate_write_plane(std::time::Duration::ZERO).await,
                WriteOutcome::Applied
            ),
            "the control-plane store mutation round-trip must complete (Applied)"
        );
        // The probe key is cleaned up — a healthy node leaves no durable write-plane trace.
        let leftover = kv
            .list_prefix(WRITE_PLANE_PROBE_KEY_PREFIX)
            .await
            .expect("list the reserved probe prefix");
        assert!(
            leftover.is_empty(),
            "the write-plane probe must delete its reserved key(s), found: {leftover:?}"
        );

        // A non-backend instance's data plane is `Refusing` → the write-plane validation is a no-op.
        assert!(
            matches!(
                NodeDataPlane::Refusing
                    .validate_write_plane(std::time::Duration::ZERO)
                    .await,
                WriteOutcome::Applied
            ),
            "a Refusing plane (no backend.kv) self-validates as a no-op"
        );
    }

    /// `backend.sql` SELF-HOST apply-path (host): the node-self-host SQL DATA-PLANE boot self-validation
    /// opens the node's DEFAULT libsql store (`cfg = None` ⇒ `<data_dir>/handlers-sql`) through the SAME
    /// tenant-scoping [`boatramp_core::sql::SqlBackends::database`] seam + [`begin_with_gucs`] the monolith
    /// serves through, runs an RLS-preserving `SELECT 1`, and reports `Ok`. This proves the DSN-serve
    /// LOGIC end-to-end over a REAL libsql tempdir (the self-host path reaches SQL only through the
    /// tenant-scoping resolver — no alternate, unfenced executor). Whether it survives the per-capability
    /// seccomp/Landlock profile (the libsql open + SQLite syscalls under the `backend.sql` grant) is the
    /// LIGHTHOUSE live gate's job — a host test over a tempdir is a FALSE GREEN for the sandbox question
    /// (design §5 / memory `ship-the-fix-not-the-incident`).
    #[cfg(all(unix, feature = "handlers"))]
    #[tokio::test]
    async fn node_self_host_sql_plane_self_validates_over_a_local_libsql_store() {
        let tmp = std::env::temp_dir().join(format!(
            "boatramp-selfhost-sqlplane-hosttest-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("create the host-test data dir");

        // DSN-serve the DEFAULT libsql store (cfg = None ⇒ `<data_dir>/handlers-sql`), open the reserved
        // probe DB through the tenant-scoping resolver, SELECT 1 under an (empty, libsql) RLS GUC set,
        // roll back. Fail-closed ⇒ `Err`, which this asserts does NOT happen for a healthy libsql store.
        super::instance_serve::validate_node_sql_plane(None, &tmp)
            .await
            .expect(
                "the configured SQL data plane must stand up + answer SELECT 1 (DSN-serve logic)",
            );

        // The libsql store landed under the `backend.sql` grant subtree (`<data_dir>/handlers-sql`) — the
        // SAME path `sandbox::backend_state_subdir(BackendSql)` grants, so a live sandbox run opens it
        // inside the Landlock wall (not a sibling path a grant/path mismatch would force).
        assert!(
            tmp.join("handlers-sql").exists(),
            "the libsql default store must open under <data_dir>/handlers-sql (the backend.sql grant)"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// `backend.blob` SELF-HOST apply-path (host): the node-self-host OBJECT-STORAGE DATA-PLANE boot
    /// self-validation opens the node's DEFAULT `fs` object store (`ServeConfig` default ⇒
    /// `BlobBackend::Fs` ⇒ `<data_dir>/blobs`) through the SAME per-project
    /// [`boatramp_core::blob_backends::BlobBackends::backend`] resolver the monolith serves through, runs a
    /// reserved `put` + `head` + `delete` round-trip, and reports `Ok`. This proves the DSN-serve LOGIC
    /// end-to-end over a REAL fs tempdir (the self-host path reaches the store only through the per-project
    /// resolver on a reserved, prefix-disjoint key — no alternate, unconfined object executor). Whether it
    /// survives the per-capability seccomp/Landlock profile (the object-store syscalls under the
    /// `backend.blob` grant) is the LIGHTHOUSE live gate's job — a host test over a tempdir is a FALSE
    /// GREEN for the sandbox question (design §5 / memory `ship-the-fix-not-the-incident`).
    #[cfg(all(unix, feature = "handlers", feature = "fs"))]
    #[tokio::test]
    async fn node_self_host_blob_plane_self_validates_over_a_local_fs_store() {
        let tmp = std::env::temp_dir().join(format!(
            "boatramp-selfhost-blobplane-hosttest-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("create the host-test data dir");

        // DSN-serve the DEFAULT fs object store (ServeConfig default ⇒ BlobBackend::Fs ⇒
        // `<data_dir>/blobs`) via the SAME `blob_args_from_serve_config` + `build_blobs` the monolith uses,
        // resolve the reserved `default` project through the per-project resolver, and put+head+delete a
        // reserved probe object. Fail-closed ⇒ `Err`, which this asserts does NOT happen for a healthy store.
        let blob_args = boatramp_node::blobs::blob_args_from_serve_config(
            &crate::config::ServeConfig::default(),
        );
        super::instance_serve::validate_node_blob_plane(&blob_args, &tmp)
            .await
            .expect(
                "the configured object store must stand up + answer a put/head/delete round-trip \
                 (DSN-serve logic)",
            );

        // The fs default store landed under the `backend.blob` grant subtree (`<data_dir>/blobs`) — the
        // SAME path `sandbox::backend_state_subdir(BackendBlob)` grants (the leaf is now `blobs`, not the
        // former mismatched `blob`), so a live sandbox run opens it inside the Landlock wall.
        assert!(
            tmp.join("blobs").exists(),
            "the fs default object store must open under <data_dir>/blobs (the backend.blob grant)"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// `backend.messaging` SELF-HOST apply-path (host): the node-self-host MESSAGING DATA-PLANE boot
    /// self-validation constructs the node's DEFAULT message bus — `LogMessaging` over the SAME default
    /// blob (`<data_dir>/blobs`) + KV (`<data_dir>/kv-slate`) stores the monolith builds — runs a reserved
    /// `publish` + `backlog` + `purge` round-trip, and reports `Ok`. This proves the DSN-serve LOGIC over
    /// REAL local stores (the self-host path routes through the SAME `LogMessaging` on a reserved,
    /// prefix-disjoint topic — no alternate, unscoped messaging executor; and it confirms the default
    /// messaging backend has no own store but reuses kv-slate + blobs). Whether the stores open + round-trip
    /// under the per-capability seccomp/Landlock profile (the co-resident `backend.kv`+`backend.blob`
    /// grants) is the LIGHTHOUSE live gate's job — a host test over tempdirs is a FALSE GREEN for that.
    #[cfg(all(unix, feature = "handlers", feature = "fs", feature = "slatedb"))]
    #[tokio::test]
    async fn node_self_host_messaging_plane_self_validates_over_local_kv_and_blob_stores() {
        let tmp = std::env::temp_dir().join(format!(
            "boatramp-selfhost-msgplane-hosttest-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("create the host-test data dir");

        // DSN-serve the DEFAULT message bus (LogMessaging over the fs blob store + the Slatedb KV, both
        // built the SAME way the monolith serve path does), publish→backlog→purge a reserved probe topic.
        // Fail-closed ⇒ `Err`, which this asserts does NOT happen for healthy local stores.
        let blob_args = boatramp_node::blobs::blob_args_from_serve_config(
            &crate::config::ServeConfig::default(),
        );
        super::instance_serve::validate_node_messaging_plane(&blob_args, None, &tmp)
            .await
            .expect(
                "the configured message bus must stand up + answer a publish/backlog/purge round-trip \
                 (DSN-serve logic)",
            );

        // The default LogMessaging has NO own store: its payloads landed under the `backend.blob` grant
        // (`<data_dir>/blobs`, keys `mqp/…`) and its indices under the `backend.kv` grant
        // (`<data_dir>/kv-slate`, keys `mq*/…`) — the SAME subtrees the co-resident backend.kv+backend.blob
        // authorities grant, which is why a messaging self-host holder must be co-resident with them.
        assert!(
            tmp.join("blobs").exists(),
            "messaging payloads must land under <data_dir>/blobs (the backend.blob grant)"
        );
        assert!(
            tmp.join("kv-slate").exists(),
            "messaging indices must land under <data_dir>/kv-slate (the backend.kv grant)"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// P5-3-serve AUTHZ-CHAIN apply-path (host): the SERVED authorized control-plane mutation + its
    /// fail-closed negatives, on the REAL `serve_connection` apply path (minus only the fork/sandbox —
    /// the lighthouse live gate proves the sandbox). A `control.admin-api`+`backend.kv` holder with a
    /// trust-root verifier:
    /// - SERVES an AUTHORIZED `PUT /api/routing/<p>/<s>/<host>` (valid cnf-bound role token + a per-call
    ///   PoP bound to the mutation + the required `publisher` grant) ⇒ 200, and the write LANDS (a
    ///   follow-up read-plane GET resolves the host);
    /// - REFUSES (503) a FORGED principal (token signed by a non-trust-root key), a MISSING PoP, and an
    ///   UNAUTHORIZED principal (valid token, but a role for a DIFFERENT site).
    ///
    /// This proves the authz-chain LOGIC (verify → PoP → anti-replay → default-deny authz → write); it
    /// is NOT the sandbox proof (that is the decisive `#[ignore]` live gate — a host test is a false
    /// green for the Landlock question, memory `ship-the-fix-not-the-incident`).
    #[cfg(all(unix, feature = "fs"))]
    #[tokio::test]
    async fn p5_3_serve_authorized_mutation_serves_and_fail_closes_the_negatives() {
        use std::sync::Arc;

        use boatramp_core::authz::{GrantedRole, revoked_key};
        use boatramp_core::cose::{
            AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg,
            mint_authority_pop, mint_delegatable, verify_credential,
        };
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::error::KvError;
        use boatramp_core::kv::{KvStore, MemoryKv};
        use boatramp_core::time::now_unix;
        use boatramp_server::privsep_authority::{
            CONTROL_MUTATION_POP_OP, ContextVerifier, control_mutation_pop_bytes,
        };
        use boatramp_storage::FsStorage;

        use super::instance_serve::{
            NodeDataPlane, NodeServeHandler, NodeServeRouter, SelfHostControlPlane,
        };

        // The node's PUBLIC trust root (the `auth_root_public_key` a split control instance carries) +
        // the end principal's holder key (the key a frontend relay does NOT hold).
        let root = LocalSigner::generate(TokenAlg::Es256);
        let holder = LocalSigner::generate(TokenAlg::Es256);
        let now = now_unix();

        // A `control.admin-api` + `backend.kv` holder: serves the authorized mutation LOCALLY (both
        // sub-ops held), with the end-principal verifier from the trust root.
        let gate =
            MaterializationGate::new(&[HostAuthority::BackendKv, HostAuthority::ControlAdminApi]);
        // Keep the backing KV handle: the revocation negative (NEGATIVE 5) writes a live
        // `authz/revoked/<cti>` marker into the SAME store the serve path reads.
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(
            Arc::new(FsStorage::new(
                std::env::temp_dir().join("boatramp-p5-3-serve-inert-blobs"),
            )),
            kv.clone(),
        );
        let control = SelfHostControlPlane::new(ContextVerifier::new(root.public_key()));
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Deploy(store),
            Some(control),
            None,
        );

        // The mutation: register `node.local` under `acme/blog`. The transport Host is `node-admin`
        // (what the PoP binds); the registered domain rides in the path.
        let method = "PUT";
        let path = "/api/routing/acme/blog/node.local";
        let transport_host = "node-admin";

        // Build a PUT request with the end-principal credential headers, for a given token/nonce/pop.
        let put_req = |token: &str, nonce: u128, pop: &str| -> Vec<u8> {
            format!(
                "PUT {path} HTTP/1.1\r\nHost: {transport_host}\r\nauthorization: Bearer {token}\r\n\
                 boatramp-privsep-nonce: {nonce}\r\nboatramp-privsep-pop: {pop}\r\n\
                 content-length: 0\r\nconnection: close\r\n\r\n"
            )
            .into_bytes()
        };
        // Mint a cnf-bound role token + a per-call PoP bound to THIS mutation, signed by `signer` (the
        // trust root for a genuine principal, a different key for the forged-principal negative).
        async fn mint_cred(
            signer: &LocalSigner,
            holder: &LocalSigner,
            role: GrantedRole,
            nonce: u128,
            now: u64,
            req: (&str, &str, &str),
        ) -> (String, String) {
            let (method, path, host) = req;
            let claims = Claims {
                roles: vec![role],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes(method, path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        }

        // --- POSITIVE: an authorized publisher@acme/blog serves the mutation (200) + the write lands.
        let (token, pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            1,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &put_req(&token, 1, &pop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "an AUTHORIZED mutation must serve (200), got:\n{resp}"
        );
        assert!(
            resp.contains("authorized mutation served"),
            "the 200 body must name the served authorized mutation, got:\n{resp}"
        );
        // The write LANDED: the P5-2 read plane now resolves `node.local` (a follow-up GET → 200).
        let read = p5_2_roundtrip(
            handler.clone(),
            b"GET / HTTP/1.1\r\nHost: node.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            read.starts_with("HTTP/1.1 200") && read.contains("resolves"),
            "the authorized write must land + be readable via the read plane (GET resolves), got:\n{read}"
        );

        // --- NEGATIVE 1: a FORGED principal (token signed by a non-trust-root key) ⇒ 503.
        let forger = LocalSigner::generate(TokenAlg::Es256);
        let (ftoken, fpop) = mint_cred(
            &forger,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            2,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &put_req(&ftoken, 2, &fpop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("end-principal verification failed"),
            "a forged principal (not trust-root-signed) must fail closed (503), got:\n{resp}"
        );

        // --- NEGATIVE 2: a MISSING PoP (no boatramp-privsep-pop header) ⇒ 503 (default-deny).
        let (token2, _pop2) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            3,
            now,
            (method, path, transport_host),
        )
        .await;
        let no_pop = format!(
            "PUT {path} HTTP/1.1\r\nHost: {transport_host}\r\nauthorization: Bearer {token2}\r\n\
             boatramp-privsep-nonce: 3\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
        .into_bytes();
        let resp = p5_2_roundtrip(handler.clone(), &no_pop).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("no end-principal credential"),
            "a missing PoP must fail closed (503, default-deny), got:\n{resp}"
        );

        // --- NEGATIVE 3: an UNAUTHORIZED principal (valid token, but a role for a DIFFERENT site) ⇒ 503.
        let (utoken, upop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/other"),
            4,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &put_req(&utoken, 4, &upop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("not authorized"),
            "an unauthorized principal (role for a different site) must fail closed (503), got:\n{resp}"
        );

        // --- NEGATIVE 4: a REPLAY of the positive call's (cti, nonce) ⇒ 503 (mechanism (b)). The exact
        //     accepted call, re-sent, is refused by the anti-replay cache.
        let replay = p5_2_roundtrip(handler.clone(), &put_req(&token, 1, &pop)).await;
        assert!(
            replay.starts_with("HTTP/1.1 503") && replay.contains("anti-replay"),
            "a verbatim replay of an accepted mutation must be refused (503), got:\n{replay}"
        );

        // --- NEGATIVE 5: a REVOKED principal (M1) — a token that would OTHERWISE be authorized (the
        //     same `publisher@acme/blog` grant + a valid PoP + a fresh nonce), but whose
        //     `authz/revoked/<cti>` marker is present in the held `backend.kv` ⇒ 503 (revoked). This
        //     proves the revocation gate fires BEFORE the authz allow decision: the role IS authorized,
        //     so a 503 can only come from the revocation check (parity with the monolith's
        //     EVERY-request revocation gate).
        let (rtoken, rpop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            5,
            now,
            (method, path, transport_host),
        )
        .await;
        // Mark the token's authority revocation id (`cti`) revoked — the SAME key-shape the monolith
        // writes (`authz::revoked_key`), into the SAME store the serve path reads.
        let rcti = verify_credential(&rtoken, &root.public_key(), now)
            .expect("the revoked-negative token verifies against the trust root")
            .cti;
        kv.put(&revoked_key(&rcti), Vec::new())
            .await
            .expect("write the revocation marker into the held backend.kv");
        let resp = p5_2_roundtrip(handler.clone(), &put_req(&rtoken, 5, &rpop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("revoked"),
            "a revoked end-principal token (authz/revoked marker present) must fail closed (503), \
             got:\n{resp}"
        );

        // --- NEGATIVE 6: the revocation marker UNREADABLE (M1, shed-on-unreadable / MF-4) — an
        //     otherwise-authorized principal whose revocation marker read ERRORS (a store partition)
        //     must SHED (503), never silently honored. A SECOND handler whose data-plane KV errors on
        //     every `get` (so the FIRST data-plane read — the revocation marker — fails closed before
        //     the policy read / the write is ever reached).
        struct FailingKv;
        #[async_trait::async_trait]
        impl KvStore for FailingKv {
            async fn get(&self, _key: &str) -> Result<Option<Vec<u8>>, KvError> {
                Err(KvError::backend("control-plane KV unreachable (test)"))
            }
            async fn put(&self, _key: &str, _value: Vec<u8>) -> Result<(), KvError> {
                Ok(())
            }
            async fn delete(&self, _key: &str) -> Result<(), KvError> {
                Ok(())
            }
            async fn list_prefix(&self, _prefix: &str) -> Result<Vec<String>, KvError> {
                Ok(Vec::new())
            }
        }
        let unreadable_store = DeployStore::new(
            Arc::new(FsStorage::new(
                std::env::temp_dir().join("boatramp-p5-3-serve-unreadable-blobs"),
            )),
            Arc::new(FailingKv),
        );
        let unreadable_handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Deploy(unreadable_store),
            Some(SelfHostControlPlane::new(ContextVerifier::new(
                root.public_key(),
            ))),
            None,
        );
        let (un_token, un_pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            6,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(unreadable_handler, &put_req(&un_token, 6, &un_pop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("could not be read"),
            "an unreadable revocation marker must SHED (503, fail-closed), never silently honored, \
             got:\n{resp}"
        );
    }

    /// **P5-4: the cross-instance authorize RELAY.** A serving `backend.kv` holder that does NOT hold
    /// `control.admin-api` DRIVES the `rights_for` decision over a control-authorize-serve link to a
    /// SPLIT authorizer (here, the SAME `serve_control_authorize_link` the live gate runs, over a real
    /// `socketpair`). Proves the destination RE-VALIDATES the end-principal context + PoP (never a
    /// relay-forwarded assertion), the reply carries NO key, and the whole chain fails closed on every
    /// negative. (A host test over a socketpair proves the wire protocol + decision logic; the
    /// cross-instance TRUST decision under real Landlock is the lighthouse live gate's job.)
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_4_cross_instance_authorize_relay_serves_and_fail_closes() {
        use std::sync::Arc;

        use boatramp_core::authz::{AuthzPolicy, GrantedRole, revoked_key};
        use boatramp_core::cose::{
            AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg,
            mint_authority_pop, mint_delegatable, verify_credential,
        };
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::kv::{KvError, KvStore, MemoryKv};
        use boatramp_core::time::now_unix;
        use boatramp_server::privsep_authority::{
            CONTROL_MUTATION_POP_OP, ContextVerifier, ReplayCache, control_mutation_pop_bytes,
        };
        use boatramp_server::privsep_link::LinkEndpoint;
        use boatramp_storage::FsStorage;

        use super::instance_serve::{
            ControlAuthorizeClient, ControlAuthorizer, NodeDataPlane, NodeServeHandler,
            NodeServeRouter, serve_control_authorize_link,
        };

        let root = LocalSigner::generate(TokenAlg::Es256);
        let holder = LocalSigner::generate(TokenAlg::Es256);
        let now = now_unix();

        // The SPLIT authorizer (holds control.admin-api, NO backend.kv): it re-validates + decides over
        // its OWN link end, with the PUBLIC trust root + its OWN built-in default (used only when the
        // relayed request conveys `RelayedPolicy::Default`; a stored custom doc arrives per-call from the
        // backend.kv holder — INFO-B). Served by the SAME `serve_control_authorize_link` the live-gate
        // `__root` dispatch runs, over a real socketpair.
        let (server_ep, client_ep) = LinkEndpoint::socketpair().expect("socketpair");
        let authorizer = ControlAuthorizer::new(
            ContextVerifier::new(root.public_key()),
            Arc::new(ReplayCache::with_defaults()),
            Arc::new(AuthzPolicy::default_policy()),
        );
        // The authorizer serve loop runs on a detached thread for the test's lifetime (the process
        // exits at test end; a single blocked `recv` on an idle link is harmless).
        std::thread::spawn(move || {
            serve_control_authorize_link("control", "to-control", &server_ep, &authorizer);
        });

        // The SERVING backend.kv holder: router routes `authorize` (control.admin-api, NOT held) to the
        // control-authorize grammar endpoint `to-control`; `write` (backend.kv, HELD) is Local. The data
        // plane is a real DeployStore over MemoryKv (the write + revocation + the INFO-B policy source).
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(
            Arc::new(FsStorage::new(
                std::env::temp_dir().join("boatramp-p5-4-relay-blobs"),
            )),
            kv.clone(),
        );
        let control_authorize =
            BTreeMap::from([(HostAuthority::ControlAdminApi, "to-control".to_string())]);
        let client = ControlAuthorizeClient::new("to-control".to_string(), client_ep);
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), control_authorize),
            NodeDataPlane::Deploy(store),
            None,         // NO local authorizer — this instance does NOT hold control.admin-api.
            Some(client), // the P5-4 relay client to the split authorizer.
        );

        let method = "PUT";
        let path = "/api/routing/acme/blog/served.example";
        let transport_host = "node-admin";
        let put_req = |token: &str, nonce: u128, pop: &str| -> Vec<u8> {
            format!(
                "PUT {path} HTTP/1.1\r\nHost: {transport_host}\r\nauthorization: Bearer {token}\r\n\
                 boatramp-privsep-nonce: {nonce}\r\nboatramp-privsep-pop: {pop}\r\n\
                 content-length: 0\r\nconnection: close\r\n\r\n"
            )
            .into_bytes()
        };
        async fn mint_cred(
            signer: &LocalSigner,
            holder: &LocalSigner,
            role: GrantedRole,
            nonce: u128,
            now: u64,
            req: (&str, &str, &str),
        ) -> (String, String) {
            let (method, path, host) = req;
            let claims = Claims {
                roles: vec![role],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes(method, path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        }

        // --- POSITIVE: an authorized publisher@acme/blog SERVES cross-instance (200) + the write lands.
        let (token, pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            1,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &put_req(&token, 1, &pop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains("authorized mutation served"),
            "an AUTHORIZED cross-instance mutation must SERVE (200), got:\n{resp}"
        );
        let read = p5_2_roundtrip(
            handler.clone(),
            b"GET / HTTP/1.1\r\nHost: served.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            read.starts_with("HTTP/1.1 200") && read.contains("resolves"),
            "the cross-instance-authorized write must land + be readable (GET resolves), got:\n{read}"
        );

        // --- NEGATIVE 1: a FORGED principal (non-trust-root key) ⇒ the DESTINATION re-validation fails
        //     (no asserted-id trust across the link) ⇒ 503.
        let forger = LocalSigner::generate(TokenAlg::Es256);
        let (ftoken, fpop) = mint_cred(
            &forger,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            2,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &put_req(&ftoken, 2, &fpop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503")
                && resp.contains("end-principal verification failed")
                && resp.contains("cross-instance"),
            "a forged principal must be REFUSED at the destination (503), got:\n{resp}"
        );

        // --- NEGATIVE 2: a MISSING PoP header ⇒ 503 (default-deny, before any relay).
        let (token2, _pop2) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            3,
            now,
            (method, path, transport_host),
        )
        .await;
        let no_pop = format!(
            "PUT {path} HTTP/1.1\r\nHost: {transport_host}\r\nauthorization: Bearer {token2}\r\n\
             boatramp-privsep-nonce: 3\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
        .into_bytes();
        let resp = p5_2_roundtrip(handler.clone(), &no_pop).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("no end-principal credential"),
            "a missing PoP must fail closed (503, default-deny), got:\n{resp}"
        );

        // --- NEGATIVE 3: an UNAUTHORIZED principal (role for a DIFFERENT site) ⇒ the DESTINATION DENIES
        //     ⇒ 503 (default-deny, decided by the cross-instance authorizer).
        let (utoken, upop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/other"),
            4,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &put_req(&utoken, 4, &upop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("not authorized"),
            "an unauthorized principal must be DENIED by the cross-instance authorizer (503), got:\n{resp}"
        );

        // --- NEGATIVE 4: a REPLAY of the positive call's (cti, nonce) ⇒ the DESTINATION's replay cache
        //     refuses ⇒ 503 (the cross-instance authorizer owns the anti-replay).
        let replay = p5_2_roundtrip(handler.clone(), &put_req(&token, 1, &pop)).await;
        assert!(
            replay.starts_with("HTTP/1.1 503") && replay.contains("anti-replay"),
            "a verbatim replay must be refused by the cross-instance authorizer (503), got:\n{replay}"
        );

        // --- NEGATIVE 5: a REVOKED principal — the DESTINATION ALLOWS (role authorized) but the SERVING
        //     backend.kv holder (the revocation-marker authority) refuses on the live marker ⇒ 503.
        let (rtoken, rpop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            5,
            now,
            (method, path, transport_host),
        )
        .await;
        let rcti = verify_credential(&rtoken, &root.public_key(), now)
            .expect("the revoked-negative token verifies")
            .cti;
        kv.put(&revoked_key(&rcti), Vec::new())
            .await
            .expect("write the revocation marker into the held backend.kv");
        let resp = p5_2_roundtrip(handler.clone(), &put_req(&rtoken, 5, &rpop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("revoked"),
            "a revoked token must fail closed at the backend.kv holder even when the authorizer allows \
             (503), got:\n{resp}"
        );

        // =====================================================================================
        // INFO-B (the P5-4 control→backend policy-read orchestrator): the split authorizer now honors
        // the operator's ACTUAL policy (custom-or-default), SOURCED by the backend.kv holder from
        // POLICY_KEY (NEVER the client's request) and conveyed over the relay as a `RelayedPolicy`. The
        // relayed decision uses the SAME `AuthzPolicy::normalize_grants` + `rights_for` evaluator the
        // monolith + the local `authorize_local` run, so it matches the in-process decision for the same
        // stored policy — closing the earlier over-restriction where ANY custom doc 503'd this path.
        // =====================================================================================

        // --- INFO-B 1: a CUSTOM policy MORE PERMISSIVE than default now AUTHORIZES (was 503). The role
        //     `blogadmin` is NOT in the default policy (so `rights_for` yields nothing ⇒ default DENIES),
        //     then a custom doc defining `blogadmin` with publisher's right templates makes the SAME
        //     principal authorize — the operator's custom policy is honored over the relay.
        //     (a) default (no custom doc yet): `blogadmin@acme/blog` is DENIED (503).
        let (blog_denied_token, blog_denied_pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("blogadmin", "acme/blog"),
            10,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &put_req(&blog_denied_token, 10, &blog_denied_pop),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("not authorized"),
            "under the DEFAULT policy an undefined role (blogadmin) must be DENIED by the cross-instance \
             authorizer (503), got:\n{resp}"
        );
        //     (b) store a CUSTOM doc = default + `blogadmin` := publisher's right templates; the SAME
        //         principal now AUTHORIZES (200). (`publisher@acme/blog` served 200 in the POSITIVE case,
        //         so `blogadmin` cloned from it grants the identical routing right on acme/blog.)
        let mut more_permissive = AuthzPolicy::default_policy();
        let publisher_templates = more_permissive
            .roles
            .get("publisher")
            .cloned()
            .expect("the default policy defines a publisher role");
        more_permissive
            .roles
            .insert("blogadmin".to_string(), publisher_templates);
        kv.put(
            boatramp_core::authz::POLICY_KEY,
            serde_json::to_vec(&more_permissive)
                .expect("serialize the more-permissive custom policy"),
        )
        .await
        .expect("store the more-permissive custom policy doc");
        let (blog_allowed_token, blog_allowed_pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("blogadmin", "acme/blog"),
            11,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &put_req(&blog_allowed_token, 11, &blog_allowed_pop),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains("authorized mutation served"),
            "a CUSTOM policy MORE PERMISSIVE than default must now AUTHORIZE the relayed mutation (200, \
             was 503) — the operator's policy is honored over the relay, got:\n{resp}"
        );

        // --- INFO-B 2: a CUSTOM policy that DENIES is honored (parity with the monolith, NOT a fallback
        //     to the looser default). A doc with `publisher` REMOVED denies `publisher@acme/blog` — which
        //     the DEFAULT policy ALLOWS (the POSITIVE case) — so the relay path now returns 503 because
        //     the custom restriction is applied.
        let mut restrictive = AuthzPolicy::default_policy();
        restrictive.roles.remove("publisher");
        kv.put(
            boatramp_core::authz::POLICY_KEY,
            serde_json::to_vec(&restrictive).expect("serialize the restrictive custom policy"),
        )
        .await
        .expect("store the restrictive custom policy doc");
        let (deny_token, deny_pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            12,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &put_req(&deny_token, 12, &deny_pop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("not authorized"),
            "a CUSTOM policy that REMOVES publisher must DENY publisher@acme/blog over the relay (503) — \
             the custom restriction is honored, NOT a fallback to the looser default, got:\n{resp}"
        );

        // --- INFO-B 3: no custom policy (default only) is UNCHANGED. Remove the doc ⇒ ABSENT ⇒ the
        //     authorizer uses its OWN trusted default (no policy crosses the link) ⇒ `publisher@acme/blog`
        //     AUTHORIZES again (200), exactly as before INFO-B.
        kv.delete(boatramp_core::authz::POLICY_KEY)
            .await
            .expect("remove the custom policy doc");
        let (default_token, default_pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            13,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp =
            p5_2_roundtrip(handler.clone(), &put_req(&default_token, 13, &default_pop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains("authorized mutation served"),
            "with NO custom doc the default-policy path must be UNCHANGED (publisher@acme/blog serves \
             200), got:\n{resp}"
        );

        // --- INFO-B 4a: a present-but-MALFORMED policy doc FAILS CLOSED on the relay path (503, never
        //     silently defaulted — a defaulted decision could be more permissive than the operator's
        //     real/unparseable policy). The backend.kv holder's policy SOURCE errors BEFORE relaying.
        kv.put(
            boatramp_core::authz::POLICY_KEY,
            b"{ this is not valid policy json".to_vec(),
        )
        .await
        .expect("store a malformed policy doc");
        let (malformed_token, malformed_pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            14,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &put_req(&malformed_token, 14, &malformed_pop),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("operator authz policy"),
            "a MALFORMED custom policy doc must FAIL CLOSED on the relay path (503, never defaulted), \
             got:\n{resp}"
        );
        kv.delete(boatramp_core::authz::POLICY_KEY)
            .await
            .expect("clean up the malformed doc");

        // --- INFO-B 4b: an UNREADABLE policy store (a backend.kv read error) FAILS CLOSED before any
        //     relay (parity with the M1 shed-on-unreadable discipline). A SECOND holder whose data-plane
        //     KV errors on every `get` (so the policy SOURCE — `load_custom_authz_policy` — fails closed);
        //     its relay client is wired to a throwaway, UNSERVED link that is never reached.
        struct UnreadableKv;
        #[async_trait::async_trait]
        impl KvStore for UnreadableKv {
            async fn get(&self, _key: &str) -> Result<Option<Vec<u8>>, KvError> {
                Err(KvError::backend("control-plane KV unreachable (test)"))
            }
            async fn put(&self, _key: &str, _value: Vec<u8>) -> Result<(), KvError> {
                Ok(())
            }
            async fn delete(&self, _key: &str) -> Result<(), KvError> {
                Ok(())
            }
            async fn list_prefix(&self, _prefix: &str) -> Result<Vec<String>, KvError> {
                Ok(Vec::new())
            }
        }
        let (_dead_server_ep, dead_client_ep) = LinkEndpoint::socketpair().expect("socketpair");
        let unreadable_handler = NodeServeHandler::new(
            NodeServeRouter::new(
                &gate,
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::from([(HostAuthority::ControlAdminApi, "to-dead".to_string())]),
            ),
            NodeDataPlane::Deploy(DeployStore::new(
                Arc::new(FsStorage::new(
                    std::env::temp_dir().join("boatramp-p5-4-unreadable-policy-blobs"),
                )),
                Arc::new(UnreadableKv),
            )),
            None,
            Some(ControlAuthorizeClient::new(
                "to-dead".to_string(),
                dead_client_ep,
            )),
        );
        let (un_token, un_pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            15,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(unreadable_handler, &put_req(&un_token, 15, &un_pop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("operator authz policy"),
            "an UNREADABLE custom-policy store must FAIL CLOSED before any relay (503), got:\n{resp}"
        );
        // `_dead_server_ep` is never served — the policy source fails closed before any relay I/O, so
        // the client link end is never read/written (held to scope end only so it is not EOF'd early).

        // --- NEGATIVE 7: a relay to a NON-GRAMMAR endpoint — control.admin-api reachable ONLY over a
        //     splice (not in the control-authorize map) ⇒ the router REFUSES it (never a bare socket) ⇒
        //     the whole request fails closed 503 (INFO-2). No relay client is driven.
        let splice_handler = NodeServeHandler::new(
            NodeServeRouter::new(
                &gate,
                BTreeMap::from([(HostAuthority::ControlAdminApi, "to-splice".to_string())]),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
            NodeDataPlane::Deploy(DeployStore::new(
                Arc::new(FsStorage::new(
                    std::env::temp_dir().join("boatramp-p5-4-splice-blobs"),
                )),
                Arc::new(MemoryKv::new()),
            )),
            None,
            None,
        );
        let (stoken, spop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            8,
            now,
            (method, path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(splice_handler, &put_req(&stoken, 8, &spop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503")
                && resp.contains("neither held nor reachable over a sound link"),
            "a control.admin-api reachable only over a splice must be REFUSED (no bare-socket relay), \
             got:\n{resp}"
        );
    }

    /// **P5-3-serve crown-mint-relay: the CROWN-JEWEL MINT/SIGN relay (the highest-stakes delta — the
    /// SIGNER).** A control-plane instance holding `control.admin-api` + `backend.kv` (so it authorizes
    /// the end principal LOCALLY) DRIVES a crown-jewel `mint` over the INFO-1-verified `RelayCrownJewel`
    /// grammar endpoint to a SPLIT `token.signer` — here the REAL
    /// [`AuthorityServe`] + [`SignerHandler`] the live gate runs, over a real `socketpair`. Proves:
    /// - **POSITIVE:** `POST /api/tokens` with (a) a valid cnf-bound trust-root-signed `admin` credential
    ///   + a per-call control-mutation PoP (the authorize gate, `Tokens·Admin`), and (b) the ORIGINATING
    ///   client's OWN signed WS-E [`AuthorityCall`] (a `MintToken`, its PoP signed with the client's
    ///   holder key) in the body ⇒ 200 + a MINTED token that verifies against the trust root — and the
    ///   response carries NO key material (the [`AuthorityResponse`] type forecloses it).
    /// - **NEGATIVES (all 503, fail-closed):** no credential (default-deny); a FORGED principal (the
    ///   authorize gate re-validation fails); a REPLAY of a served nonce (anti-replay); a REVOKED
    ///   principal (the revocation gate); a MISSING / unverified crown endpoint (the mint routes
    ///   `Refuse`); and a FRONTEND ASSERTING AUTHORITY IT CANNOT PROVE — a relayed mint call whose
    ///   context is NOT the re-validated bearer (the structural binding refuses the cross-pairing).
    ///
    /// A host test over a socketpair proves the wire protocol + the whole fail-closed chain + the
    /// subset-bound mint; the fork+sandbox dimension (the signer's key unlocked under Landlock, the
    /// crown reached over a real `AuthorityServe`-marked link) is the `#[ignore]` live gate's job
    /// (`PRIVSEP NODE SELF-HOST CROWN-MINT OK`) — [[ignore-gated-tests-not-evidence]].
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_3_serve_crown_mint_relay_serves_and_fail_closes() {
        use std::sync::Arc;

        use boatramp_core::authz::{GrantedRole, revoked_key};
        use boatramp_core::cose::{
            AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg,
            mint_authority_pop, mint_delegatable, verify_credential,
        };
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::kv::{KvStore, MemoryKv};
        use boatramp_core::time::now_unix;
        use boatramp_server::privsep_authority::{
            AuthorityCall, AuthorityContext, AuthorityRegistry, AuthorityServe,
            CONTROL_MUTATION_POP_OP, ContextVerifier, DEFAULT_CONTEXT_MAX_AGE_SECS,
            DEFAULT_LINK_READ_DEADLINE, DEFAULT_MAX_IN_FLIGHT, NoRevocation, ReplayCache,
            SignerHandler, TracingAudit, Unlimited, UnthrottledPreVerify,
            control_mutation_pop_bytes,
        };
        use boatramp_server::privsep_authority::{AuthorityRequest, MAX_MINTED_TOKEN_TTL_SECS};
        use boatramp_server::privsep_link::LinkEndpoint;
        use boatramp_storage::FsStorage;

        use super::instance_serve::{
            CrownMintClient, NodeDataPlane, NodeServeHandler, NodeServeRouter, SelfHostControlPlane,
        };

        // The control-plane auth root is BOTH the token issuer (it signs the end-principal context
        // tokens) AND the crown jewel's signing key (`SignerHandler` mints with it). The holder key is
        // the end principal's own (`cnf`) key — the key a frontend relay never holds (it signs both the
        // control-mutation PoP and the WS-E mint-request PoP). `Arc` because `LocalSigner` is not `Clone`
        // and the signer handler needs an owned `Arc<dyn Signer>`.
        let root = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let holder = LocalSigner::generate(TokenAlg::Es256);
        let now = now_unix();
        let host = "node-admin";
        let path = "/api/tokens";

        // --- The SPLIT `token.signer`: the REAL `AuthorityServe` + `SignerHandler` serve loop (the one
        // the live gate runs), over a real socketpair. It re-validates every relayed WS-E call AT THE
        // SIGNER (context + per-call PoP + anti-replay) and enforces its OWN subset check (minted roles ⊆
        // the verified principal's roles) before minting. Detached for the test's lifetime.
        let (server_ep, client_ep) = LinkEndpoint::socketpair().expect("socketpair");
        let signer_key: Arc<dyn Signer> = root.clone();
        let verifier = ContextVerifier::new(root.public_key());
        std::thread::spawn(move || {
            let mut registry = AuthorityRegistry::new();
            registry
                .register(
                    HostAuthority::TokenSigner,
                    Arc::new(SignerHandler::new(signer_key, DEFAULT_CONTEXT_MAX_AGE_SECS)),
                )
                .expect("register the token.signer handler");
            let replay = ReplayCache::with_defaults();
            let pre_verify = UnthrottledPreVerify;
            let revocation = NoRevocation;
            let limiter = Unlimited;
            let audit = TracingAudit;
            let max_in_flight = tokio::sync::Semaphore::new(DEFAULT_MAX_IN_FLIGHT);
            let serve = AuthorityServe {
                verifier: &verifier,
                pre_verify: &pre_verify,
                replay: &replay,
                revocation: &revocation,
                limiter: &limiter,
                audit: &audit,
                handler: &registry,
                max_in_flight: &max_in_flight,
                read_deadline: DEFAULT_LINK_READ_DEADLINE,
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build the signer serve runtime");
            let _ = rt.block_on(serve.serve("to-signer", &server_ep, now_unix));
        });

        // --- The SERVING control-plane instance: HOLDS control.admin-api + backend.kv (authorize LOCALLY),
        // routes the crown-jewel `token.signer` mint sub-op to `RelayCrownJewel` over `to-signer`, and
        // drives it over the `CrownMintClient` wired to the socketpair's client end. The data plane is a
        // real `DeployStore` over a SHARED `MemoryKv` (so the revocation negative can seed a live marker).
        let gate =
            MaterializationGate::new(&[HostAuthority::ControlAdminApi, HostAuthority::BackendKv]);
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(
            Arc::new(FsStorage::new(
                std::env::temp_dir().join("boatramp-p5-3-crown-mint-blobs"),
            )),
            kv.clone(),
        );
        let authority_serve =
            BTreeMap::from([(HostAuthority::TokenSigner, "to-signer".to_string())]);
        let crown_mint_relays = BTreeMap::from([(
            HostAuthority::TokenSigner,
            CrownMintClient::new("to-signer".to_string(), client_ep),
        )]);
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), authority_serve, BTreeMap::new()),
            NodeDataPlane::Deploy(store),
            Some(SelfHostControlPlane::new(ContextVerifier::new(
                root.public_key(),
            ))),
            None,
        )
        .with_crown_mint_relays(crown_mint_relays);

        // Mint a cnf-bound role token (signed by `signer`) + its per-call control-mutation PoP (the
        // authorize-gate credential, bound to POST /api/tokens + host).
        async fn mint_cred(
            signer: &LocalSigner,
            holder: &LocalSigner,
            role: GrantedRole,
            nonce: u128,
            now: u64,
            host: &str,
            path: &str,
        ) -> (String, String) {
            let claims = Claims {
                roles: vec![role],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes("POST", path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, holder, now)
                .await
                .expect("mint the control-mutation PoP");
            (token, pop)
        }
        // Build the ORIGINATING client's OWN signed WS-E `AuthorityCall` (a `MintToken` for the given
        // roles), its PoP signed with the client's holder key — the cross-repo guest-SDK half, produced
        // here in-repo with the `cose` primitives so the test drives a REAL authenticated mint.
        async fn ws_call(
            context_token: &str,
            roles: Vec<GrantedRole>,
            holder: &LocalSigner,
            now: u64,
        ) -> Vec<u8> {
            let call = AuthorityCall::signed(
                AuthorityContext::from_token(context_token.to_string()),
                AuthorityRequest::MintToken {
                    requested_roles: roles,
                    ttl_secs: MAX_MINTED_TOKEN_TTL_SECS,
                },
                holder,
                now,
            )
            .await
            .expect("sign the WS-E mint call");
            serde_json::to_vec(&call).expect("serialize the WS-E mint call")
        }
        // A raw `POST /api/tokens` with the control-mutation credential headers + the WS-E call body.
        let post = |token: Option<&str>, nonce: u128, pop: Option<&str>, body: &[u8]| -> Vec<u8> {
            let auth = token
                .map(|t| format!("authorization: Bearer {t}\r\n"))
                .unwrap_or_default();
            let n = token
                .map(|_| format!("boatramp-privsep-nonce: {nonce}\r\n"))
                .unwrap_or_default();
            let p = pop
                .map(|p| format!("boatramp-privsep-pop: {p}\r\n"))
                .unwrap_or_default();
            let mut req = format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\n{auth}{n}{p}\
                 content-length: {len}\r\nconnection: close\r\n\r\n",
                len = body.len()
            )
            .into_bytes();
            req.extend_from_slice(body);
            req
        };

        // --- POSITIVE: an authorized `admin` mints a subset of its OWN roles ⇒ 200 + a minted token that
        // VERIFIES against the trust root — a RESULT, never the signing key.
        let (token, pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            1,
            now,
            host,
            path,
        )
        .await;
        let body = ws_call(&token, vec![GrantedRole::global("admin")], &holder, now).await;
        let resp = p5_2_roundtrip(handler.clone(), &post(Some(&token), 1, Some(&pop), &body)).await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains("authorized mint served"),
            "an AUTHORIZED crown-jewel mint must SERVE (200), got:\n{resp}"
        );
        // Extract the minted token (the line after the status/marker body) and prove it is a REAL
        // trust-root-signed credential (a RESULT), NOT key material — and distinct from the input context.
        let minted = resp
            .lines()
            .find(|l| l.starts_with("brt_") || (l.len() > 40 && !l.contains(' ')))
            .map(str::trim)
            .unwrap_or("");
        assert!(
            !minted.is_empty() && minted != token,
            "the response must carry a freshly minted token distinct from the context, got:\n{resp}"
        );
        assert!(
            verify_credential(minted, &root.public_key(), now).is_ok(),
            "the minted token must VERIFY against the trust root (a minted credential — a RESULT, never \
             the signing key; the AuthorityResponse type forecloses key material), got:\n{resp}"
        );

        // --- NEGATIVE 1: no credential (no Authorization header) ⇒ 503 (default-deny).
        let (ntoken, _np) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            2,
            now,
            host,
            path,
        )
        .await;
        let nbody = ws_call(&ntoken, vec![GrantedRole::global("admin")], &holder, now).await;
        let resp = p5_2_roundtrip(handler.clone(), &post(None, 2, None, &nbody)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("no end-principal credential"),
            "a crown mint with NO credential must fail closed (503, default-deny), got:\n{resp}"
        );

        // --- NEGATIVE 2: a FORGED principal (token signed by a non-trust-root key) ⇒ the authorize-gate
        // re-validation fails ⇒ 503 BEFORE any relay (a compromised frontend cannot mint by asserting
        // authority it cannot prove).
        let forger = LocalSigner::generate(TokenAlg::Es256);
        let (ftoken, fpop) = mint_cred(
            &forger,
            &holder,
            GrantedRole::global("admin"),
            3,
            now,
            host,
            path,
        )
        .await;
        let fbody = ws_call(&ftoken, vec![GrantedRole::global("admin")], &holder, now).await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post(Some(&ftoken), 3, Some(&fpop), &fbody),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("end-principal verification failed"),
            "a FORGED principal must be REFUSED at the authorize gate (503), got:\n{resp}"
        );

        // --- NEGATIVE 3: a REPLAY of the POSITIVE call's (cti, nonce) ⇒ the authorize gate's anti-replay
        // refuses ⇒ 503 (the serving instance's one node-wide replay cache, shared across clones).
        let resp = p5_2_roundtrip(handler.clone(), &post(Some(&token), 1, Some(&pop), &body)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("anti-replay"),
            "a verbatim replay must be refused by the authorize gate (503), got:\n{resp}"
        );

        // --- NEGATIVE 4: a REVOKED principal ⇒ the revocation gate fires on the live backend.kv marker
        // ⇒ 503 (even though the role is authorized).
        let (rtoken, rpop) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            4,
            now,
            host,
            path,
        )
        .await;
        let rcti = verify_credential(&rtoken, &root.public_key(), now)
            .expect("the revoked-negative token verifies")
            .cti;
        kv.put(&revoked_key(&rcti), Vec::new())
            .await
            .expect("write the revocation marker into the held backend.kv");
        let rbody = ws_call(&rtoken, vec![GrantedRole::global("admin")], &holder, now).await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post(Some(&rtoken), 4, Some(&rpop), &rbody),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("revoked"),
            "a REVOKED principal must fail closed at the revocation gate (503), got:\n{resp}"
        );

        // --- NEGATIVE 5: a FRONTEND ASSERTING AUTHORITY IT CANNOT PROVE — a relayed mint call whose
        // CONTEXT is NOT the re-validated bearer (a compromised frontend pairs a valid admin credential
        // with a DIFFERENT principal's WS-E mint call). The structural binding refuses the cross-pairing
        // ⇒ 503, BEFORE the crown jewel is reached.
        let (btoken, bpop) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            5,
            now,
            host,
            path,
        )
        .await;
        let (other_token, _op) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            6,
            now,
            host,
            path,
        )
        .await;
        let foreign_body = ws_call(
            &other_token,
            vec![GrantedRole::global("admin")],
            &holder,
            now,
        )
        .await;
        let resp = p5_2_roundtrip(
            handler.clone(),
            &post(Some(&btoken), 5, Some(&bpop), &foreign_body),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("does not match"),
            "a mint call whose context is not the re-validated bearer (cross-pairing) must fail closed \
             (503), got:\n{resp}"
        );

        // --- NEGATIVE 6: a MISSING / unverified crown endpoint. A SEPARATE handler with NO `authority_serve`
        // mapping routes the crown-jewel mint sub-op to `Refuse` (a crown jewel reachable over no verified
        // grammar endpoint — INFO-1) ⇒ the whole mutation fails closed 503 at the INFO-2 routing loop,
        // BEFORE any credential work. (No local mint by a non-signer instance.)
        let no_crown = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Deploy(DeployStore::new(
                Arc::new(FsStorage::new(
                    std::env::temp_dir().join("boatramp-p5-3-crown-mint-nocrown-blobs"),
                )),
                Arc::new(MemoryKv::new()),
            )),
            Some(SelfHostControlPlane::new(ContextVerifier::new(
                root.public_key(),
            ))),
            None,
        );
        let (ctoken, cpop) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            7,
            now,
            host,
            path,
        )
        .await;
        let cbody = ws_call(&ctoken, vec![GrantedRole::global("admin")], &holder, now).await;
        let resp = p5_2_roundtrip(no_crown, &post(Some(&ctoken), 7, Some(&cpop), &cbody)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503")
                && resp.contains("neither held nor reachable over a sound link"),
            "a crown-jewel mint with NO verified grammar endpoint must be REFUSED fail-closed (503), \
             got:\n{resp}"
        );
    }

    /// **P5-4 `/api/*` map — the token-REVOCATION family (LOCAL serve).** The NEXT authority-state
    /// mutation family wired through the SAME P5-3/P5-4 relay: `DELETE /api/tokens/<id>` writes the
    /// durable `authz/revoked/<id>` marker the serve path ALREADY enforces on every read — a pure
    /// `backend.kv` control-plane-store mutation (NO signer key, NO egress, NOT a crown-jewel mint). A
    /// `control.admin-api` + `backend.kv` holder serves it LOCALLY. Proves:
    /// - **POSITIVE:** an authorized NODE-GLOBAL `admin` principal revokes a seeded token ⇒ 200, the
    ///   `authz/revoked/<id>` marker LANDS durably, and the token metadata is dropped.
    /// - **404:** that same admin revoking an UNKNOWN id ⇒ 404 (idempotent-safe, mirrors the monolith —
    ///   authorized + write-path-reached, NOT a fail-closed refuse).
    /// - **NEGATIVES (503):** a FORGED principal (non-trust-root key), a MISSING PoP, a principal with
    ///   only a per-project `publisher@acme/blog` grant (the "cross-tenant" analogue — it lacks the
    ///   node-global `Tokens·Admin`, so it CANNOT revoke another principal's token), and a REVOKED
    ///   principal (the revocation gate fires before the authz allow).
    ///
    /// Same discipline + chain as `p5_3_serve_…` — this exercises the authz LOGIC for a node-global
    /// right; the Landlock mutation-syscall surface (durable put + delete + list) is the SAME one the
    /// `#[ignore]` write-plane / control-mutation live gates already prove, so this adds no new gate.
    #[cfg(all(unix, feature = "fs"))]
    #[tokio::test]
    async fn p5_4_token_revoke_family_serves_and_fail_closes() {
        use std::sync::Arc;

        use boatramp_core::authz::{GrantedRole, TokenMeta, revoked_key, token_meta_key};
        use boatramp_core::cose::{
            AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg,
            mint_authority_pop, mint_delegatable, verify_credential,
        };
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::kv::{KvStore, MemoryKv};
        use boatramp_core::time::now_unix;
        use boatramp_server::privsep_authority::{
            CONTROL_MUTATION_POP_OP, ContextVerifier, control_mutation_pop_bytes,
        };
        use boatramp_storage::FsStorage;

        use super::instance_serve::{
            NodeDataPlane, NodeServeHandler, NodeServeRouter, SelfHostControlPlane,
        };

        let root = LocalSigner::generate(TokenAlg::Es256);
        let holder = LocalSigner::generate(TokenAlg::Es256);
        let now = now_unix();

        // A `control.admin-api` + `backend.kv` holder: serves the revoke LOCALLY (both sub-ops held).
        let gate =
            MaterializationGate::new(&[HostAuthority::BackendKv, HostAuthority::ControlAdminApi]);
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(
            Arc::new(FsStorage::new(
                std::env::temp_dir().join("boatramp-p5-4-revoke-local-blobs"),
            )),
            kv.clone(),
        );
        // Seed an issued-token's metadata so `revoke_token` has a real id to resolve + revoke.
        let revocation_id = "deadbeef01";
        let meta: TokenMeta = serde_json::from_value(serde_json::json!({
            "label": "seeded-for-revoke",
            "roles": [],
            "created_at": now,
            "revocation_id": revocation_id,
        }))
        .expect("build a seeded token meta");
        store
            .put_token_meta(&meta)
            .await
            .expect("seed the token metadata into the held backend.kv");
        let control = SelfHostControlPlane::new(ContextVerifier::new(root.public_key()));
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
            NodeDataPlane::Deploy(store),
            Some(control),
            None,
        );

        let method = "DELETE";
        let transport_host = "node-admin";
        // A revoke carries NO body — the token id rides the PATH (the PoP binds it).
        let del_req = |path: &str, token: &str, nonce: u128, pop: &str| -> Vec<u8> {
            format!(
                "DELETE {path} HTTP/1.1\r\nHost: {transport_host}\r\nauthorization: Bearer {token}\r\n\
                 boatramp-privsep-nonce: {nonce}\r\nboatramp-privsep-pop: {pop}\r\n\
                 content-length: 0\r\nconnection: close\r\n\r\n"
            )
            .into_bytes()
        };
        async fn mint_cred(
            signer: &LocalSigner,
            holder: &LocalSigner,
            role: GrantedRole,
            nonce: u128,
            now: u64,
            req: (&str, &str, &str),
        ) -> (String, String) {
            let (method, path, host) = req;
            let claims = Claims {
                roles: vec![role],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes(method, path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        }

        let path = format!("/api/tokens/{revocation_id}");

        // --- POSITIVE: a NODE-GLOBAL `admin` principal revokes the seeded token (200) + the marker lands.
        let (token, pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            1,
            now,
            (method, &path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &del_req(&path, &token, 1, &pop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains("authorized mutation served"),
            "an AUTHORIZED (Tokens·Admin) revoke must serve (200), got:\n{resp}"
        );
        // The write LANDED: the authz/revoked/<id> marker is present + the token metadata is gone.
        assert!(
            kv.get(&revoked_key(revocation_id))
                .await
                .expect("read the revocation marker")
                .is_some(),
            "the authorized revoke must write the durable authz/revoked marker"
        );
        assert!(
            kv.get(&token_meta_key(revocation_id))
                .await
                .expect("read the token meta key")
                .is_none(),
            "the authorized revoke must drop the token metadata"
        );

        // --- 404: the same admin revoking an UNKNOWN id ⇒ 404 (authorized, but nothing to revoke).
        let unknown_path = "/api/tokens/nosuchtoken";
        let (token_u, pop_u) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            2,
            now,
            (method, unknown_path, transport_host),
        )
        .await;
        let resp =
            p5_2_roundtrip(handler.clone(), &del_req(unknown_path, &token_u, 2, &pop_u)).await;
        assert!(
            resp.starts_with("HTTP/1.1 404") && resp.contains("no issued token matches"),
            "revoking an unknown token id must be 404 (authorized + reached, not a fail-closed refuse), \
             got:\n{resp}"
        );

        // --- NEGATIVE 1: a FORGED principal (token signed by a non-trust-root key) ⇒ 503.
        let forger = LocalSigner::generate(TokenAlg::Es256);
        let (ftoken, fpop) = mint_cred(
            &forger,
            &holder,
            GrantedRole::global("admin"),
            3,
            now,
            (method, &path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &del_req(&path, &ftoken, 3, &fpop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("end-principal verification failed"),
            "a forged principal must fail closed (503), got:\n{resp}"
        );

        // --- NEGATIVE 2: a MISSING PoP header ⇒ 503 (default-deny).
        let (token2, _pop2) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            4,
            now,
            (method, &path, transport_host),
        )
        .await;
        let no_pop = format!(
            "DELETE {path} HTTP/1.1\r\nHost: {transport_host}\r\nauthorization: Bearer {token2}\r\n\
             boatramp-privsep-nonce: 4\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
        .into_bytes();
        let resp = p5_2_roundtrip(handler.clone(), &no_pop).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("no end-principal credential"),
            "a missing PoP must fail closed (503, default-deny), got:\n{resp}"
        );

        // --- NEGATIVE 3: an INSUFFICIENT-PRIVILEGE principal (the "cross-tenant" analogue for a
        //     NODE-GLOBAL op): a valid `publisher@acme/blog` token holds `Site·*` for ONE project but NOT
        //     `Tokens·Admin`, so it CANNOT revoke a token ⇒ 503 (default-deny). A per-tenant principal
        //     must never be able to revoke another principal's token.
        let (ptoken, ppop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            5,
            now,
            (method, &path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &del_req(&path, &ptoken, 5, &ppop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("not authorized"),
            "a per-project principal lacking Tokens·Admin must be DENIED the node-global revoke (503), \
             got:\n{resp}"
        );

        // --- NEGATIVE 4: a REVOKED principal — an admin whose OWN token's cti is marked revoked ⇒ 503
        //     (the revocation gate fires BEFORE the authz allow decision, M1 parity).
        let (rtoken, rpop) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            6,
            now,
            (method, &path, transport_host),
        )
        .await;
        let rcti = verify_credential(&rtoken, &root.public_key(), now)
            .expect("the revoked-negative token verifies")
            .cti;
        kv.put(&revoked_key(&rcti), Vec::new())
            .await
            .expect("write the end-principal's revocation marker into the held backend.kv");
        let resp = p5_2_roundtrip(handler.clone(), &del_req(&path, &rtoken, 6, &rpop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("revoked"),
            "a revoked end-principal must fail closed (503) before the write, got:\n{resp}"
        );
    }

    /// **P5-4 `/api/*` map — the token-REVOCATION family (CROSS-INSTANCE relay).** The same revoke op,
    /// but served by a `backend.kv` holder that does NOT hold `control.admin-api`: the authorize sub-op
    /// RELAYS to a split authorizer over a real `socketpair` (the SAME `serve_control_authorize_link`
    /// the live gate runs), which re-validates the end principal + re-derives the required `Right` from
    /// the PoP-bound method+path (`Tokens·Admin`) and decides under the operator policy. Proves the
    /// NODE-GLOBAL right flows through the P5-4 relay and the revoke write LANDS at the backend.kv holder
    /// after a relayed ALLOW; an insufficient-privilege principal is DENIED at the destination.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p5_4_token_revoke_relays_cross_instance() {
        use std::sync::Arc;

        use boatramp_core::authz::{
            AuthzPolicy, GrantedRole, TokenMeta, revoked_key, token_meta_key,
        };
        use boatramp_core::cose::{
            AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg,
            mint_authority_pop, mint_delegatable,
        };
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::kv::{KvStore, MemoryKv};
        use boatramp_core::time::now_unix;
        use boatramp_server::privsep_authority::{
            CONTROL_MUTATION_POP_OP, ContextVerifier, ReplayCache, control_mutation_pop_bytes,
        };
        use boatramp_server::privsep_link::LinkEndpoint;
        use boatramp_storage::FsStorage;

        use super::instance_serve::{
            ControlAuthorizeClient, ControlAuthorizer, NodeDataPlane, NodeServeHandler,
            NodeServeRouter, serve_control_authorize_link,
        };

        let root = LocalSigner::generate(TokenAlg::Es256);
        let holder = LocalSigner::generate(TokenAlg::Es256);
        let now = now_unix();

        // The SPLIT authorizer (holds control.admin-api, NO backend.kv), served over a real socketpair.
        let (server_ep, client_ep) = LinkEndpoint::socketpair().expect("socketpair");
        let authorizer = ControlAuthorizer::new(
            ContextVerifier::new(root.public_key()),
            Arc::new(ReplayCache::with_defaults()),
            Arc::new(AuthzPolicy::default_policy()),
        );
        std::thread::spawn(move || {
            serve_control_authorize_link("control", "to-control", &server_ep, &authorizer);
        });

        // The SERVING backend.kv holder: `authorize` (control.admin-api, NOT held) routes to the
        // control-authorize grammar endpoint; `write` (backend.kv, HELD) is Local.
        let gate = MaterializationGate::new(&[HostAuthority::BackendKv]);
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(
            Arc::new(FsStorage::new(
                std::env::temp_dir().join("boatramp-p5-4-revoke-relay-blobs"),
            )),
            kv.clone(),
        );
        let revocation_id = "feedface02";
        let meta: TokenMeta = serde_json::from_value(serde_json::json!({
            "label": "seeded-for-revoke-relay",
            "roles": [],
            "created_at": now,
            "revocation_id": revocation_id,
        }))
        .expect("build a seeded token meta");
        store
            .put_token_meta(&meta)
            .await
            .expect("seed the token metadata into the held backend.kv");
        let control_authorize =
            BTreeMap::from([(HostAuthority::ControlAdminApi, "to-control".to_string())]);
        let client = ControlAuthorizeClient::new("to-control".to_string(), client_ep);
        let handler = NodeServeHandler::new(
            NodeServeRouter::new(&gate, BTreeMap::new(), BTreeMap::new(), control_authorize),
            NodeDataPlane::Deploy(store),
            None,
            Some(client),
        );

        let method = "DELETE";
        let transport_host = "node-admin";
        let path = format!("/api/tokens/{revocation_id}");
        let del_req = |path: &str, token: &str, nonce: u128, pop: &str| -> Vec<u8> {
            format!(
                "DELETE {path} HTTP/1.1\r\nHost: {transport_host}\r\nauthorization: Bearer {token}\r\n\
                 boatramp-privsep-nonce: {nonce}\r\nboatramp-privsep-pop: {pop}\r\n\
                 content-length: 0\r\nconnection: close\r\n\r\n"
            )
            .into_bytes()
        };
        async fn mint_cred(
            signer: &LocalSigner,
            holder: &LocalSigner,
            role: GrantedRole,
            nonce: u128,
            now: u64,
            req: (&str, &str, &str),
        ) -> (String, String) {
            let (method, path, host) = req;
            let claims = Claims {
                roles: vec![role],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes(method, path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        }

        // --- POSITIVE: a NODE-GLOBAL admin revokes cross-instance (the relay ALLOWS) ⇒ 200 + marker lands.
        let (token, pop) = mint_cred(
            &root,
            &holder,
            GrantedRole::global("admin"),
            1,
            now,
            (method, &path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &del_req(&path, &token, 1, &pop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains("authorized mutation served"),
            "an AUTHORIZED cross-instance revoke must serve (200), got:\n{resp}"
        );
        assert!(
            kv.get(&revoked_key(revocation_id))
                .await
                .expect("read the revocation marker")
                .is_some()
                && kv
                    .get(&token_meta_key(revocation_id))
                    .await
                    .expect("read the token meta key")
                    .is_none(),
            "the cross-instance-authorized revoke must write the marker + drop the metadata"
        );

        // --- NEGATIVE: an insufficient-privilege principal (publisher@acme/blog lacks Tokens·Admin) is
        //     DENIED by the cross-instance authorizer ⇒ 503 (default-deny, decided at the destination).
        let (ptoken, ppop) = mint_cred(
            &root,
            &holder,
            GrantedRole::scoped("publisher", "acme/blog"),
            2,
            now,
            (method, &path, transport_host),
        )
        .await;
        let resp = p5_2_roundtrip(handler.clone(), &del_req(&path, &ptoken, 2, &ppop)).await;
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("not authorized"),
            "a principal lacking Tokens·Admin must be DENIED the node-global revoke by the cross-instance \
             authorizer (503), got:\n{resp}"
        );
    }

    /// `derive_node_reachability` maps each PEER instance's held authorities to the named link reaching
    /// it, excluding this instance's OWN held authorities (held ⇒ local, never relayed). Pure.
    #[test]
    fn p5_2_derive_node_reachability_maps_peer_authorities_over_links() {
        // A frontend (listen.http-parse) linked to a data-holder (backend.kv + backend.blob).
        let mut instances = BTreeMap::new();
        instances.insert(
            "frontend".to_string(),
            inst(&[HostAuthority::ListenHttpParse], &["l"]),
        );
        instances.insert(
            "data".to_string(),
            inst(
                &[HostAuthority::BackendKv, HostAuthority::BackendBlob],
                &["l"],
            ),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "l".to_string(),
            PrivsepLink {
                from: "frontend".to_string(),
                to: "data".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Unspecified,
            },
        );
        let mut privsep = clean_privsep();
        privsep.instances = instances;
        privsep.links = links;
        let cfg = cfg_with(Some(privsep));

        // From the frontend: the data-holder's backends are reachable over `l`; its own listener is not
        // in the map (nothing peers it with a holder of it).
        let from_frontend = super::derive_node_reachability(&cfg, "frontend");
        assert_eq!(
            from_frontend.get(&HostAuthority::BackendKv),
            Some(&"l".to_string())
        );
        assert_eq!(
            from_frontend.get(&HostAuthority::BackendBlob),
            Some(&"l".to_string())
        );
        assert!(!from_frontend.contains_key(&HostAuthority::ListenHttpParse));

        // From the data-holder: it HOLDS the backends (excluded); the frontend's listener is reachable.
        let from_data = super::derive_node_reachability(&cfg, "data");
        assert!(!from_data.contains_key(&HostAuthority::BackendKv));
        assert_eq!(
            from_data.get(&HostAuthority::ListenHttpParse),
            Some(&"l".to_string())
        );
    }

    /// INFO-1: `derive_node_authority_serve_endpoints` maps a non-held CROWN JEWEL to a link ONLY when
    /// that link provably terminates at the peer's WS-E `serve_authority` grammar endpoint (an
    /// `authority-serve`-designated link) — NEVER a `Relay` splice, and never a non-crown authority.
    #[test]
    fn p5_3_derive_authority_serve_endpoints_requires_a_grammar_link() {
        // `core` (control.admin-api + backend.kv) reaches `signer` (token.signer) over an AUTHORITY-SERVE
        // link and `sealer` (secrets.sealer) over a RELAY splice.
        let mut instances = BTreeMap::new();
        instances.insert(
            "core".to_string(),
            inst(
                &[HostAuthority::ControlAdminApi, HostAuthority::BackendKv],
                &["grammar", "splice"],
            ),
        );
        instances.insert(
            "signer".to_string(),
            inst(&[HostAuthority::TokenSigner], &["grammar"]),
        );
        instances.insert(
            "sealer".to_string(),
            inst(&[HostAuthority::SecretsSealer], &["splice"]),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "grammar".to_string(),
            PrivsepLink {
                from: "core".to_string(),
                to: "signer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::AuthorityServe,
            },
        );
        links.insert(
            "splice".to_string(),
            PrivsepLink {
                from: "core".to_string(),
                to: "sealer".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Relay,
            },
        );
        let mut privsep = clean_privsep();
        privsep.instances = instances;
        privsep.links = links;
        let cfg = cfg_with(Some(privsep));

        let endpoints = super::derive_node_authority_serve_endpoints(&cfg, "core");
        // The crown jewel reachable over the AUTHORITY-SERVE link IS a verified grammar endpoint.
        assert_eq!(
            endpoints.get(&HostAuthority::TokenSigner),
            Some(&"grammar".to_string()),
            "a crown jewel over an authority-serve link is a verified grammar endpoint"
        );
        // The crown jewel reachable ONLY over a RELAY splice is NOT a grammar endpoint (INFO-1).
        assert!(
            !endpoints.contains_key(&HostAuthority::SecretsSealer),
            "a crown jewel reachable only over a Relay splice must NOT be a grammar endpoint (INFO-1)"
        );
        // A non-crown authority (control.admin-api) is never in the authority-serve endpoint map.
        assert!(!endpoints.contains_key(&HostAuthority::ControlAdminApi));
    }

    /// P5-4: `compute_control_authorize_links` + `derive_node_control_authorize_endpoints` map a
    /// non-held `control.admin-api` to a link ONLY when that link is explicitly
    /// `control-authorize-serve`-marked and terminates at the peer's `control.admin-api` holder — NEVER
    /// a splice (a `Relay` / `Unspecified` link), and NEVER a crown jewel or any other authority.
    #[test]
    fn p5_4_derive_control_authorize_endpoints_requires_a_grammar_link() {
        // `core` (backend.kv, NOT control.admin-api) reaches `control` (control.admin-api) over a
        // CONTROL-AUTHORIZE-SERVE link and `other-control` (control.admin-api) over a RELAY splice.
        let mut instances = BTreeMap::new();
        instances.insert(
            "core".to_string(),
            inst(&[HostAuthority::BackendKv], &["grammar", "splice"]),
        );
        instances.insert(
            "control".to_string(),
            inst(&[HostAuthority::ControlAdminApi], &["grammar"]),
        );
        instances.insert(
            "other-control".to_string(),
            inst(&[HostAuthority::AcmeDnsControl], &["splice"]),
        );
        let mut links = BTreeMap::new();
        links.insert(
            "grammar".to_string(),
            PrivsepLink {
                from: "core".to_string(),
                to: "control".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::ControlAuthorizeServe,
            },
        );
        links.insert(
            "splice".to_string(),
            PrivsepLink {
                from: "core".to_string(),
                to: "other-control".to_string(),
                transport: LinkTransport::Local,
                purpose: LinkPurpose::Relay,
            },
        );
        let mut privsep = clean_privsep();
        privsep.instances = instances;
        privsep.links = links;
        let cfg = cfg_with(Some(privsep));

        // `compute_control_authorize_links` keys the control.admin-api HOLDER → its grammar link.
        let serve_links = super::compute_control_authorize_links(&cfg);
        assert_eq!(
            serve_links.get("control").map(|s| s.contains("grammar")),
            Some(true),
            "the control.admin-api holder is designated the control-authorize-serve link"
        );
        assert!(
            !serve_links.contains_key("other-control"),
            "a non-marked (Relay) link is never a control-authorize endpoint"
        );

        // From `core`: control.admin-api is reachable over the VERIFIED control-authorize grammar link.
        let endpoints = super::derive_node_control_authorize_endpoints(&cfg, "core");
        assert_eq!(
            endpoints.get(&HostAuthority::ControlAdminApi),
            Some(&"grammar".to_string()),
            "control.admin-api over a control-authorize-serve link is a verified grammar endpoint"
        );

        // The control.admin-api HOLDER serves locally — its OWN derive map is EMPTY (never relays).
        assert!(
            super::derive_node_control_authorize_endpoints(&cfg, "control").is_empty(),
            "a control.admin-api holder serves the authorize decision locally, never relays it"
        );
    }
}
