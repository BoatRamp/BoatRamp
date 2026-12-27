//! The `compute` subcommand: define/list/remove workloads across the compute
//! substrates (micro-VM / container / docker). The control plane is uniform (runs
//! anywhere); only execution needs a capable node. `set` picks the workload's
//! **root-filesystem source** — exactly one of, matched to the target substrate:
//!   * `--image <ref>` — an **OCI image reference** the runtime pulls (docker /
//!     cloudflare); passed through verbatim.
//!   * `--tar <artifact>` — a **tar rootfs archive** the native `container` runtime
//!     stages + unpacks.
//!   * `--rootfs <artifact>` — a **rootfs filesystem image** (a block device; `ext4`
//!     by default, or any filesystem the guest kernel mounts) the `firecracker`
//!     micro-VM stages + attaches.
//!
//! A `--tar`/`--rootfs` artifact is a blob hash, a local file, or a URL (a file/URL is
//! uploaded like `blob put`). `compute build` builds an `ext4` rootfs *from* an OCI
//! image (needs `mke2fs`).

use std::collections::BTreeMap;

use boatramp_core::compute::{
    BindingKind, ComputeBinding, ComputeSpec, EphemeralMount, IsolationRequirement,
    PlacementConstraints, PullPolicy as SpecPullPolicy, ReadinessProbe, RestartPolicy, RootSource,
};
use clap::Subcommand;
use serde::Serialize;

use crate::client;
use crate::config::ProjectConfig;

/// A failure running a `boatramp compute` subcommand.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Resolving the server target from flags/config failed.
    #[error(transparent)]
    Client(#[from] crate::client::ClientError),
    /// A control-plane HTTP request failed.
    #[error("control-plane request: {0}")]
    Http(#[from] reqwest::Error),
    /// Serializing a workload to JSON failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Reading/writing a local rootfs file failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// An `--env` argument was not `K=V`.
    #[error("--env must be K=V, got {0:?}")]
    BadEnv(String),
    /// The `--image` / `--tar` / `--rootfs` root-filesystem source was not specified
    /// correctly (none, or more than one).
    #[error("{0}")]
    Args(String),
    /// Building the ext4 rootfs from the OCI image failed.
    #[error("rootfs build failed: {0}")]
    RootfsBuild(String),
    /// The control-plane returned an error response.
    #[error("{0}")]
    Server(String),
}

/// `compute` module result; `Err` is [`Error`].
type Result<T> = std::result::Result<T, Error>;

/// Arguments for `boatramp compute`.
#[derive(Debug, clap::Args)]
pub struct ComputeArgs {
    /// boatramp server base URL (overrides [deploy].server).
    #[arg(long, env = "BOATRAMP_SERVER", global = true)]
    server: Option<String>,

    #[command(subcommand)]
    command: ComputeCommand,
}

#[derive(Debug, Subcommand)]
enum ComputeCommand {
    /// List workloads.
    Ls,
    /// Print one workload's desired state as JSON.
    Get {
        /// Workload name.
        name: String,
    },
    /// Create or update a workload from a rootfs + kernel (blob hash, file, or URL).
    Set {
        /// Workload name.
        name: String,
        /// An **OCI image reference** (`repo:tag` or a digest) a runtime pulls, e.g.
        /// `pgvector/pgvector:pg16`. For the docker / cloudflare substrates. Passed
        /// through verbatim (not uploaded). Exactly one of --image / --tar / --rootfs.
        #[arg(long, group = "root")]
        image: Option<String>,
        /// A **tar rootfs archive**: a blob hash, a local file, or a URL (file/URL is
        /// uploaded). For the native `container` substrate (staged + unpacked).
        #[arg(long, group = "root")]
        tar: Option<String>,
        /// A **rootfs filesystem image** (a block device — `ext4` by default, or any
        /// filesystem the guest kernel mounts): a blob hash, a local file, or a URL
        /// (file/URL is uploaded). For the `firecracker` micro-VM (staged + attached).
        #[arg(long, group = "root")]
        rootfs: Option<String>,
        /// vmlinux kernel: a blob hash, a local file, or a URL (file/URL is
        /// uploaded). Omit to use the node's configured default kernel. Applies only
        /// to a `--rootfs` (micro-VM) workload.
        #[arg(long)]
        kernel: Option<String>,
        /// Virtual CPUs.
        #[arg(long, default_value_t = 1)]
        vcpus: u32,
        /// Guest memory (MiB).
        #[arg(long, default_value_t = 256)]
        mem_mib: u32,
        /// In-guest TCP port the app listens on, which the gateway routes to. Use
        /// **`--port 0`** for a workload with **no ingress** — a pure bus consumer / worker
        /// that listens on no port: boatramp publishes no host port and the gateway never
        /// routes to it. (There is no separate `--worker`/`--no-ingress` flag; `0` is the
        /// no-ingress value.) The docker health probe is container-run-state, not a port
        /// check, so a no-port consumer still reports healthy while its process is up.
        #[arg(long)]
        port: u16,
        /// Desired replica count.
        #[arg(long, default_value_t = 1)]
        replicas: u32,
        /// In-guest entrypoint argv (repeatable).
        #[arg(long = "entrypoint")]
        entrypoint: Vec<String>,
        /// Environment variable `K=V` (repeatable).
        #[arg(long = "env")]
        env: Vec<String>,
        /// Restart policy.
        #[arg(long, value_enum, default_value_t = Restart::Always)]
        restart: Restart,
        /// Snapshot + stop when idle; restore on the next request.
        #[arg(long)]
        scale_to_zero: bool,
        /// Seconds a freshly launched replica has to become healthy before the reconcile
        /// loop treats a still-unhealthy replica as a broken launch to stop + relaunch.
        /// Raise it for a slow-initializing image (a stock database's first `initdb`) so
        /// it isn't killed mid-init. Omit for the default (30).
        #[arg(long)]
        startup_grace_secs: Option<u32>,
        #[command(flatten)]
        readiness: ReadinessArgs,
        /// Allow a writable root filesystem (honored only under the single-tenant
        /// posture; the hardened read-only root is the default). Prefer a persistent
        /// volume for app writes.
        #[arg(long)]
        writable_root: bool,
        /// Add back a Linux capability on the shared-kernel backends (docker / native
        /// container), without the `CAP_` prefix, e.g. `CHOWN` (repeatable). Honored
        /// only under the single-tenant posture. For an image whose entrypoint needs a
        /// capability (a stock database that `chown`s its data dir and drops
        /// privileges). Prefer `--user` + a persistent volume where the image allows.
        #[arg(long = "cap-add")]
        cap_add: Vec<String>,
        /// Run the entrypoint as this user (`uid` or `uid:gid`, numeric) instead of the
        /// backend default, so a stock image can run rootless against a pre-owned
        /// volume — no added capabilities. Honored under any posture.
        #[arg(long)]
        user: Option<String>,
        /// Declare an **ephemeral writable mount** (repeatable): `<path>[:<size_mib>]`, e.g.
        /// `--mount /cache` or `--mount /cache:256`. A per-workload, size-capped `tmpfs` at
        /// `<path>`, set up fresh per replica and reclaimed on stop (never persisted — the
        /// cheap scratch/cache counterpart to a persistent volume). This is the multi-tenant-SAFE
        /// way to get a writable path on the hardened read-only root (unlike `--writable-root`,
        /// which is honored only single-tenant). Size defaults to 64 MiB and is capped at 8 GiB;
        /// the path must be absolute, distinct, and not a reserved mount (`/`, `/proc`, `/sys`,
        /// `/dev`, `/tmp`, `/run`). Container backends honor any path; on a micro-VM the mount
        /// point must already exist in the image (best-effort).
        #[arg(long = "mount")]
        mount: Vec<String>,
        /// Isolation the workload requires (`trusted` allows containers;
        /// `untrusted` forces a microVM / managed platform).
        #[arg(long, value_enum, default_value_t = Isolation::Trusted)]
        isolation: Isolation,
        /// Allowed region (repeatable; empty = any).
        #[arg(long = "region")]
        regions: Vec<String>,
        /// Managed binding the workload depends on, `<kind>[:<name>][@<site>][=<ENV_VAR>]`
        /// (repeatable):
        /// `sql` binds the site database, `sql:analytics` a named external DB; `kv` binds
        /// the site key/value store, `kv:cache` one named bucket; `blob` binds the workload's
        /// private blob store, `blob:assets` one named container; `messaging` binds the project
        /// bus — BOTH halves, publish AND consume (claim/ack/nack) — `messaging:deliver` one
        /// topic. The endpoint URL + token are injected into the guest env (`BOATRAMP_SQL_URL` /
        /// `BOATRAMP_KV_URL` / `BOATRAMP_BLOB_URL` / `BOATRAMP_MESSAGING_URL`). NOTE: a bare
        /// `kv`/`blob` (no `:<name>`) is NAMESPACE-WIDE — the workload can read/write EVERY
        /// bucket/container in that namespace; use `kv:<name>` / `blob:<name>` to confine it.
        /// Likewise a bare `messaging` is PROJECT-BUS-WIDE (any topic under `{project}/bus/`, for
        /// both publish and claim); use `messaging:<topic>` to confine it to one topic. `invoke`
        /// (compute→function) is declared only — no shim resolver yet, so it parses but injects no
        /// env (Phase 3). BLOB NAMESPACE: by default a `blob` binding resolves to the workload's
        /// OWN PRIVATE namespace `hblob/{project}/_compute/{workload}/…`, disjoint from every
        /// site's blob tape (a workload named like a site NO LONGER shares that site's blobs — the
        /// pre-v0.73.0 name-match convention is dropped). To deliberately SHARE a site's blob tape,
        /// append `@<site>`: `blob@blog` (whole site tape) or `blob:assets@blog` (one container),
        /// which resolves to `hblob/{project}/blog/…` — the EXACT objects a `wasi:blobstore`
        /// handler for that site sees. The site must exist in THIS workload's project and you must
        /// hold its blob-write right; `@<site>` is valid only on a `blob` binding. ENV NAMES: each
        /// binding injects its endpoint as its kind's default (`BOATRAMP_<KIND>_URL`) unless a
        /// trailing `=<ENV_VAR>` names another (the token arrives as `<ENV_VAR>_AUTH_TOKEN`); two
        /// bindings injecting the same name are REFUSED (only one value could reach the workload),
        /// so give each of several `blob:<container>` binds its own `=<ENV_VAR>`, or bind `blob`
        /// once, namespace-wide.
        #[arg(long = "bind")]
        bind: Vec<String>,
        /// Name of a **sealed registry pull credential** in THIS project's secret store
        /// for a private `--image` pull (set it first with `boatramp compute registry-auth
        /// set <name> --username … --password-stdin`). The host unseals it and
        /// authenticates the image pull at launch; a missing/unauthorized credential fails
        /// the pull CLOSED (never an anonymous fallback). Only meaningful with `--image`.
        /// Omit for a public image (or when an operator node-wide credential covers the
        /// registry host).
        #[arg(long = "pull-secret")]
        pull_secret: Option<String>,
        /// How the backend obtains the `--image` before launch (the opaque-compute analogue
        /// of Kubernetes' `imagePullPolicy`). `always` (the default) RE-PULLS from the
        /// registry every launch — the safe posture, since a node's local image store is
        /// SHARED across tenants, so a mutable `name:tag` there is ambient, poisonable state.
        /// `if-not-present` reuses a locally-present image (a `docker load`'d / `k3d image
        /// import`'d image, or a cached pull) and pulls only when it is absent; `never`
        /// requires it present already (a fully air-gapped node) and fails if absent. Reuse
        /// is SOUND only for a digest-pinned reference (`repo@sha256:…`, an immutable
        /// manifest); with a mutable `name:tag`, `if-not-present`/`never` are accepted but
        /// WARN, because the shared store could hold another tenant's (or a stale) image
        /// under that tag — pin by digest. Ignored for a `--tar`/`--rootfs` source (staged
        /// from the blob store, never pulled).
        #[arg(long = "pull-policy", value_enum, default_value_t = PullPolicy::Always)]
        pull_policy: PullPolicy,
        /// SOFT backend preference (`vmm`/`container`/`docker`/`cloudflare`/`kubernetes`):
        /// among the operator-permitted + isolation-sufficient backends, prefer this one;
        /// if it is not eligible, placement falls back to the next preference tier. Never
        /// widens the operator bounds. Mutually exclusive with `--require-backend`.
        #[arg(long = "prefer-backend", group = "backend_choice")]
        prefer_backend: Option<String>,
        /// HARD backend requirement: the workload must run on exactly this backend. If it is
        /// not in the operator-permitted + isolation-sufficient eligible set, the workload
        /// gets a LEGIBLE no-placement (it is never an escape out of the operator bounds or
        /// the isolation posture). Mutually exclusive with `--prefer-backend`.
        #[arg(long = "require-backend", group = "backend_choice")]
        require_backend: Option<String>,
        /// PRIORITY CLASS (`system`/`standard`/`spot`) — the operator-owned cross-tenant TIER.
        /// Omit for the operator default (`standard`). A project may only request a class at or
        /// below its ceiling (default `standard`, so `system` is operator-reserved); a higher
        /// request is REFUSED, naming the allowed max. Stored on the mutable workload (a cheap
        /// pointer update — NEVER reminted into the content-addressed spec), so re-prioritizing
        /// never stops/relaunches a replica.
        #[arg(long = "priority-class")]
        priority_class: Option<String>,
        /// PRIORITY RANK (signed) — the tenant-owned axis that orders your OWN workloads only
        /// (higher wins). It can NEVER leapfrog another project (the global order is
        /// tier → project → rank), so it is safe for a tenant to set freely. Default 0. Omitting
        /// ALL of `--priority-class`/`--priority-rank`/`--min-available` PRESERVES the workload's
        /// current priority (a spec/replica change never resets it); passing any one sets the
        /// priority (an unset axis among them takes its default).
        #[arg(long = "priority-rank", allow_negative_numbers = true)]
        priority_rank: Option<i32>,
        /// MIN-AVAILABLE floor — the minimum running replicas preemption must leave this
        /// workload (the PodDisruptionBudget-equivalent). Omit for the class default (`spot`→0,
        /// `standard`/`system`→protected at the full replica count). A HARD floor to a same-tier
        /// preemptor; ADVISORY to a strictly-higher operator tier.
        #[arg(long = "min-available")]
        min_available: Option<u32>,
        /// DRY-RUN: preview the preemption BLAST RADIUS of this priority (which replicas it would
        /// evict, and the capacity it would free) WITHOUT applying anything. Your OWN project's
        /// replicas are named; cross-project impact is ALWAYS reported as aggregate counts + freed
        /// capacity, never naming another tenant's workloads (the server redacts it the same way
        /// for every viewer). Combine with the priority flags to preview a bump before committing
        /// it.
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
    /// Build an ext4 rootfs from an OCI image, upload it, and set the workload.
    /// Needs the `e2fsprogs` `mke2fs` tool on this host.
    Build {
        /// Workload name.
        name: String,
        /// OCI image reference, e.g. `nginx:1.27` or `ghcr.io/owner/app:tag`.
        #[arg(long)]
        image: String,
        /// vmlinux kernel: a blob hash, a local file, or a URL (provision once,
        /// shared). Omit to use the node's configured default kernel.
        #[arg(long)]
        kernel: Option<String>,
        /// Size of the ext4 rootfs image (MiB).
        #[arg(long, default_value_t = 1024)]
        size_mib: u64,
        /// In-guest TCP port the app listens on, which the gateway routes to. Use
        /// `--port 0` for a no-ingress worker (a pure bus consumer with no listener): no
        /// host port is published and the gateway never routes to it.
        #[arg(long)]
        port: u16,
        /// Virtual CPUs.
        #[arg(long, default_value_t = 1)]
        vcpus: u32,
        /// Guest memory (MiB).
        #[arg(long, default_value_t = 256)]
        mem_mib: u32,
        /// Desired replica count.
        #[arg(long, default_value_t = 1)]
        replicas: u32,
        /// In-guest entrypoint argv (repeatable).
        #[arg(long = "entrypoint")]
        entrypoint: Vec<String>,
        /// Environment variable `K=V` (repeatable).
        #[arg(long = "env")]
        env: Vec<String>,
        /// Restart policy.
        #[arg(long, value_enum, default_value_t = Restart::Always)]
        restart: Restart,
        /// Snapshot + stop when idle.
        #[arg(long)]
        scale_to_zero: bool,
        /// Seconds a freshly launched replica has to become healthy before it's treated
        /// as a broken launch (see `compute set --startup-grace-secs`). Omit for the
        /// default (30).
        #[arg(long)]
        startup_grace_secs: Option<u32>,
        #[command(flatten)]
        readiness: ReadinessArgs,
        /// Allow a writable root filesystem (single-tenant posture only; the
        /// hardened read-only root is the default). Prefer a persistent volume.
        #[arg(long)]
        writable_root: bool,
        /// Add back a Linux capability on the shared-kernel backends, without the
        /// `CAP_` prefix, e.g. `CHOWN` (repeatable). Single-tenant posture only.
        #[arg(long = "cap-add")]
        cap_add: Vec<String>,
        /// Run the entrypoint as this user (`uid` or `uid:gid`, numeric) instead of the
        /// backend default. Lets a stock image run rootless against a pre-owned volume.
        #[arg(long)]
        user: Option<String>,
        /// Isolation the workload requires (`trusted` allows containers;
        /// `untrusted` forces a microVM / managed platform).
        #[arg(long, value_enum, default_value_t = Isolation::Trusted)]
        isolation: Isolation,
        /// Allowed region (repeatable).
        #[arg(long = "region")]
        regions: Vec<String>,
        /// Managed binding, `<kind>[:<name>][@<site>][=<ENV_VAR>]` (repeatable) — see
        /// `compute set --bind`.
        #[arg(long = "bind")]
        bind: Vec<String>,
    },
    /// Remove a workload (the next reconcile pass stops its replicas).
    Rm {
        /// Workload name.
        name: String,
    },
    /// Run a command inside a running workload replica (docker-exec style) — e.g.
    /// pipe a SQL file into `psql`, or run `pg_dump`. Requires the server's
    /// `allow_compute_exec` posture; container + docker backends only. The command's
    /// stdout/stderr are printed and this process exits with its exit code.
    Exec {
        /// Workload name.
        name: String,
        /// Feed this process's standard input to the command (pipe a file in).
        #[arg(long)]
        stdin: bool,
        /// The command argv — everything after `--`, e.g. `-- psql -U app -d appdb`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        argv: Vec<String>,
    },
    /// Mint a blob-shim credential for a NON-managed local process (dev/CI) and print it
    /// as env — the blob analogue of `DATABASE_URL`. The process then reads/writes the
    /// SAME `--site` blob namespace a managed workload (or a `wasi:blobstore` handler) for
    /// that site sees, so a handler↔native-worker shared-blob round-trip can be exercised
    /// offline. Requires the server's `allow_dev_blob_bind` posture (on by default only in
    /// `dev`); System·Admin. Example:
    /// `eval "$(boatramp compute bind-blob --site mailroom --export)"`.
    BindBlob {
        /// The site (the workload identity) whose blob namespace to bind.
        #[arg(long)]
        site: String,
        /// Confine the credential to one container (`--bind blob:<container>`); omit for a
        /// site-wide credential.
        #[arg(long)]
        container: Option<String>,
        /// The project owning the blob namespace (default `default`).
        #[arg(long)]
        project: Option<String>,
        /// Prefix each line with `export ` so the output is `eval`-able in a shell.
        #[arg(long)]
        export: bool,
    },
    /// Mint a messaging-shim credential for a NON-managed local process (dev/CI) and print it as
    /// env — the messaging analogue of `bind-blob` (#07) / `DATABASE_URL`. The credential covers
    /// BOTH halves of the SAME `{project}/bus/<topic>` project bus a managed `--bind messaging`
    /// workload (or a `wasi:messaging` handler) for that project reaches: the process can publish
    /// AND claim/ack/nack, so either a native-producer → consumer-function, or a function-producer
    /// → native-consumer, bus round-trip can be exercised offline. Requires the server's
    /// `allow_dev_messaging_bind` posture (on by default only in `dev`); System·Admin.
    /// Example: `eval "$(boatramp compute bind-messaging --topic deliver --export)"`.
    BindMessaging {
        /// Confine the credential to one topic (`--bind messaging:<topic>`); omit for a
        /// project-bus-wide credential (any topic under `{project}/bus/`).
        #[arg(long)]
        topic: Option<String>,
        /// The project owning the bus (default `default`).
        #[arg(long)]
        project: Option<String>,
        /// Prefix each line with `export ` so the output is `eval`-able in a shell.
        #[arg(long)]
        export: bool,
    },
    /// Manage persistent volumes: list them (with in-use / orphaned status) and
    /// reclaim a decommissioned workload's volume. The safe flow is `compute rm
    /// <workload>` first (unregister → the reconcile loop stops it), then
    /// `compute volume rm <name>`.
    #[command(subcommand)]
    Volume(VolumeCommand),
    /// Show observed per-replica runtime state — the reconcile plane's X-ray: stored
    /// health, lifecycle phase, assigned IP:port, age vs startup grace, backend. This
    /// is the record the endpoint resolver reads, so `HEALTHY=false` on a `running`,
    /// endpoint-bearing replica is the "reachable but not served" signature.
    /// Project-scoped under `--project` (polls the tenant's OWN workloads; project_admin);
    /// node-global across every tenant without it (System·Admin).
    Status {
        /// Show only this workload's replicas (default: every workload).
        workload: Option<String>,
    },
    /// Show one workload's PREEMPTION events — the durable, attributed eviction timeline (which
    /// replicas were evicted, and by whom). A tenant view aggregates a cross-tenant preemptor's
    /// identity ("a higher-priority workload"); the operator (node-global) view names it.
    Events {
        /// Workload name.
        workload: String,
    },
    /// Force one replica's stored health flag — the escape hatch when a recovered
    /// replica is stuck `healthy=false` and the endpoint resolver therefore won't serve
    /// it (the v0.3.12→v0.3.13 class), without waiting for a binary patch. Targets the
    /// `--project` tenant's workload. Node-global; admin-scoped.
    SetHealth {
        /// Workload name.
        workload: String,
        /// Replica ordinal.
        replica: u32,
        /// The health value to persist (`--healthy true` | `--healthy false`).
        #[arg(long, action = clap::ArgAction::Set)]
        healthy: bool,
    },
    /// Inspect the compute IP plane (`ip ls`): every replica's assigned IP, with
    /// duplicate-IP collisions flagged. Node-global; admin-scoped.
    #[command(subcommand)]
    Ip(IpCommand),
    /// Force the reconcile loop to run a convergence pass now (the "kick it" lever for
    /// a workload stuck mid-reconcile) instead of waiting for the next periodic tick.
    /// Fire-and-forget — follow with `compute status` to see the result. Node-global;
    /// admin-scoped.
    Reconcile,
    /// Restart one replica: stop it and let the reconcile loop relaunch a fresh one
    /// (re-running IP allocation) — the live workaround for a wedged replica or a stale
    /// IP assignment. Targets the `--project` tenant's workload. Node-global;
    /// admin-scoped.
    Restart {
        /// Workload name.
        workload: String,
        /// Replica ordinal.
        replica: u32,
    },
    /// Inspect internal service discovery (`dns ls` / `dns resolve <workload>`): the
    /// name → healthy-replica-IP map a co-located guest resolves. Node-global;
    /// admin-scoped.
    #[command(subcommand)]
    Dns(DnsCommand),
    /// Actively probe a workload's replicas from the node — a TCP reachability check
    /// against each replica's endpoint, alongside its stored state. Answers "can the
    /// node actually reach this replica right now?"; `REACHABLE=yes` + `HEALTHY=no` is
    /// the reachable-but-not-served signature. Targets the `--project` tenant's
    /// workload. Node-global; admin-scoped.
    Netdiag {
        /// Workload name.
        workload: String,
    },
    /// Manage **sealed registry pull credentials** for private `image(...)` workloads.
    /// Project-scoped by default (a credential in THIS project's secret store, referenced
    /// from `compute set --pull-secret <name>`); `--operator` manages the node-wide
    /// `[compute].registry_auth` host-map credentials instead (System·Admin). The password
    /// is sealed server-side and is never echoed back.
    #[command(subcommand)]
    RegistryAuth(RegistryAuthCommand),
    /// Manage the **per-project operator backend policy** (v0.67.0): the allow/forbid/prefer
    /// backend triple composed (operator-first) with the node `[compute.policy]` at
    /// placement. NODE-GLOBAL operator authority (System·Admin) — a tenant cannot set its own
    /// backend policy. The policy only ever NARROWS placement within the node bound; it can
    /// never re-admit a node-forbidden backend nor relax the isolation posture.
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Reap stuck ORPHANED compute replicas — a replica with NO desired workload AND no
    /// live container that the reconcile plane ignores (it converges only against desired
    /// workloads). DESTRUCTIVE + node-global; admin-scoped. **Dry-run by default**: it
    /// reports what it WOULD reap and changes nothing unless `--execute` is passed. Fail-
    /// closed — it never reaps a replica that is live or part of a desired spec, even one
    /// you name explicitly. Name a `<workload>` + `--replica` to target one; omit both to
    /// scan every project.
    Reap {
        /// Reap only this workload's replica (requires `--replica`). Omit to scan all.
        workload: Option<String>,
        /// Replica ordinal (with `<workload>`).
        #[arg(long)]
        replica: Option<u32>,
        /// Actually reap. Without this the command is a dry-run (report only).
        #[arg(long)]
        execute: bool,
        /// Also delete the orphan's persistent volume staging (e.g. a stranded managed-PG
        /// PGDATA). Off by default — the record + container are reaped but data preserved.
        #[arg(long)]
        reclaim_volumes: bool,
        /// Minimum orphan age (seconds) required before acting. Default 0 for an explicit
        /// target (the no-desired-workload + container-gone checks are the real guarantee).
        #[arg(long)]
        grace_secs: Option<u64>,
    },
    /// ACKNOWLEDGE a stored record this version cannot decode (named by a held-record alert, a
    /// refused prune or a refused `project rm --force`), so the blob prune, the volume /
    /// orphan-replica reaper and a project force-delete stop holding it — after you have dealt
    /// with what it stands for (e.g. a record planted by a restore). Node-global System·Admin,
    /// audited. With no key, list the acknowledgements; `--withdraw` takes one back.
    AckUndecodable {
        /// The record's key. Omit to list every acknowledgement.
        key: Option<String>,
        /// Why (kept with the acknowledgement).
        #[arg(long, default_value = "")]
        note: String,
        /// Withdraw the acknowledgement instead.
        #[arg(long)]
        withdraw: bool,
    },
}

/// `boatramp compute policy …` — set / show / clear a project's operator backend policy
/// (System·Admin, node-global). The triple is `allow` (only these backends) / `forbid`
/// (never these) / `prefer` (soft default among eligible); composed with the node policy
/// operator-first (intersect allow, union forbid).
#[derive(Debug, clap::Subcommand)]
enum PolicyCommand {
    /// Set (replace) the project's backend policy. Omitting all of `--allow`/`--forbid`/
    /// `--prefer` stores the empty policy (equivalent to `clear`).
    Set {
        /// Project to set the policy on (default: the resolved `--project`).
        #[arg(long)]
        project: Option<String>,
        /// Allowlist backend id (repeatable): ONLY these backends may run compute in this
        /// project (intersected with the node allowlist). Omit for no project allowlist.
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Forbid backend id (repeatable): these never run in this project (unioned with the
        /// node denylist).
        #[arg(long = "forbid")]
        forbid: Vec<String>,
        /// Soft preferred backend among eligible ones (overrides the node `prefer`).
        #[arg(long = "prefer")]
        prefer: Option<String>,
        /// The PRIORITY-CLASS ceiling this project may request (`system`/`standard`/`spot`) —
        /// the operator cap on `compute set --priority-class`. Omit to leave it at the node
        /// default (`standard`, so `system` is reserved). Raise it (e.g. to `system`) to let a
        /// trusted project request a higher class; a request above the ceiling is refused.
        #[arg(long = "priority-ceiling")]
        priority_ceiling: Option<String>,
    },
    /// Show the project's current backend policy (the empty triple if none is set).
    Get {
        /// Project to read (default: the resolved `--project`).
        #[arg(long)]
        project: Option<String>,
    },
    /// Clear the project's backend policy, reverting to the node bound alone.
    Rm {
        /// Project to clear (default: the resolved `--project`).
        #[arg(long)]
        project: Option<String>,
    },
}

/// `boatramp compute registry-auth …` — set / list / remove a sealed registry pull
/// credential. A credential is `{username, password}`; the password is sealed at rest and
/// never returned.
#[derive(Debug, clap::Subcommand)]
enum RegistryAuthCommand {
    /// Seal (or rotate) a registry credential under `name`. Project-scoped unless
    /// `--operator`. Setting an existing name rotates it.
    Set {
        /// The credential name. Project scope: the `--pull-secret <name>` a workload
        /// references. Operator scope: the ref used as a `[compute].registry_auth` value.
        name: String,
        /// The registry username.
        #[arg(long)]
        username: String,
        /// Read the password/token from standard input (preferred: nothing hits
        /// argv/shell history).
        #[arg(long, group = "pw")]
        password_stdin: bool,
        /// The password/token inline. Convenient, but it lands in your shell history and
        /// the process table — prefer `--password-stdin`.
        #[arg(long, group = "pw")]
        password: Option<String>,
        /// Manage the OPERATOR node-wide credential (System·Admin) instead of this
        /// project's. Matched to a registry host via `[compute].registry_auth`.
        #[arg(long)]
        operator: bool,
    },
    /// List registry credential names + metadata (never a value).
    Ls {
        /// List the OPERATOR node-wide credentials instead of this project's.
        #[arg(long)]
        operator: bool,
    },
    /// Remove a registry credential by name.
    Rm {
        /// The credential name.
        name: String,
        /// Remove an OPERATOR node-wide credential instead of this project's.
        #[arg(long)]
        operator: bool,
    },
}

/// `boatramp compute ip …` — IP-plane diagnostics.
#[derive(Debug, Subcommand)]
enum IpCommand {
    /// List IP assignments (IP / OWNER / HEALTHY), flagging duplicate-IP collisions.
    Ls,
}

/// `boatramp compute dns …` — internal service-discovery diagnostics.
#[derive(Debug, Subcommand)]
enum DnsCommand {
    /// List internal names and the healthy replica IPs each resolves to.
    Ls,
    /// Resolve one workload's internal name (in the `--project` tenant) to its healthy
    /// replica IPs — exactly as a same-project peer's lookup would.
    Resolve {
        /// Workload name.
        workload: String,
    },
}

/// `boatramp compute volume …` — persistent-volume management.
#[derive(Debug, Subcommand)]
enum VolumeCommand {
    /// List persistent volumes (NAME / SIZE / IN-USE).
    Ls,
    /// Remove a persistent volume by name. Refused if a registered workload still
    /// references it, unless `--force`.
    Rm {
        /// Volume name.
        name: String,
        /// Remove even when a registered workload's spec still references it (the
        /// disposable-data override). Prefer `compute rm <workload>` first.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Restart {
    Never,
    OnFailure,
    Always,
}

impl From<Restart> for RestartPolicy {
    fn from(r: Restart) -> Self {
        match r {
            Restart::Never => Self::Never,
            Restart::OnFailure => Self::OnFailure,
            Restart::Always => Self::Always,
        }
    }
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Isolation {
    /// Shared-kernel isolation is acceptable (a container is fine).
    Trusted,
    /// Strong isolation required (microVM / managed platform).
    Untrusted,
}

impl From<Isolation> for IsolationRequirement {
    fn from(i: Isolation) -> Self {
        match i {
            Isolation::Trusted => Self::Trusted,
            Isolation::Untrusted => Self::Untrusted,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, clap::ValueEnum)]
enum PullPolicy {
    /// Re-pull the image from its registry every launch (the safe default; the node's
    /// shared local image store is never trusted as a source of truth).
    #[default]
    Always,
    /// Reuse a locally-present image; pull only when it is absent (Kubernetes' `IfNotPresent`).
    IfNotPresent,
    /// Require the image to be present locally already; fail the launch if it is absent.
    Never,
}

impl From<PullPolicy> for SpecPullPolicy {
    fn from(p: PullPolicy) -> Self {
        match p {
            PullPolicy::Always => Self::Always,
            PullPolicy::IfNotPresent => Self::IfNotPresent,
            PullPolicy::Never => Self::Never,
        }
    }
}

#[derive(Serialize)]
struct PutComputeRequest {
    spec: ComputeSpec,
    replicas: u32,
    placement: PlacementConstraints,
    /// The workload's scheduling priority (class/rank/min-available). `None` ⇒ PRESERVE the
    /// stored workload's priority (omitted from the wire, so an older server never sees the field);
    /// `Some(p)` sets it explicitly.
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<boatramp_core::compute::Priority>,
}

/// The result of a `boatramp compute` subcommand, rendered by [`crate::output`].
///
/// Each variant carries the facts a JSON consumer reads; [`render_human`](crate::output::Rendered::render_human)
/// reproduces the text the command historically printed (including the list/status tables). `compute
/// get` renders its workload as pretty JSON (its historical human view); `--output-format json`
/// renders the typed shape below for every subcommand.
///
/// `compute exec` is a raw stdout/stderr passthrough with exit-code mirroring and does NOT appear
/// here — see the `Exec` arm of [`run`].
#[derive(Debug, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ComputeOutput {
    /// `compute ls` — the workloads (as returned by the control plane).
    Ls { workloads: Vec<serde_json::Value> },
    /// `compute get` — one workload's desired state.
    Get { workload: serde_json::Value },
    /// `compute set` — the workload was created/updated.
    Set { name: String, spec: String },
    /// `compute set --dry-run` — the priority preemption preview (tenant-redacted blast radius).
    PriorityDryRun {
        workload: String,
        preview: serde_json::Value,
    },
    /// `compute build` — the rootfs was built, uploaded, and the workload set.
    Build { name: String, spec: String },
    /// `compute rm` — the workload was removed. `drained_dependents` is non-empty only
    /// when the removed workload backed a managed SQL dependency
    /// (PLAN-managed-dependency-readiness WS5): the server drained those binding(s) first
    /// (flipped unhealthy + a short grace wait) before actually removing the workload.
    Rm {
        name: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        drained_dependents: Vec<String>,
    },
    /// `compute bind-blob` — the injected blob-shim env (as `K=V` pairs).
    BindBlob {
        /// Whether `--export` was requested (prefixes each human line with `export `).
        #[serde(skip)]
        export: bool,
        /// The env pairs to inject.
        env: Vec<(String, String)>,
    },
    /// `compute bind-messaging` — the injected messaging-shim env (as `K=V` pairs).
    BindMessaging {
        /// Whether `--export` was requested (prefixes each human line with `export `).
        #[serde(skip)]
        export: bool,
        /// The env pairs to inject.
        env: Vec<(String, String)>,
    },
    /// `compute volume ls` — the persistent volumes.
    VolumeLs { volumes: Vec<serde_json::Value> },
    /// `compute volume rm` — the volume was removed.
    VolumeRm { name: String },
    /// `compute status` — observed per-replica runtime state. The human view is a table;
    /// `--output-format json` serializes `states` structurally.
    Status {
        /// The replica views (optionally filtered to one workload).
        states: Vec<serde_json::Value>,
    },
    /// `compute events` — one workload's preemption (eviction) timeline.
    Events {
        workload: String,
        events: Vec<serde_json::Value>,
    },
    /// `compute set-health` — a replica's stored health flag was forced.
    SetHealth {
        project: String,
        workload: String,
        replica: u64,
        healthy: bool,
    },
    /// `compute ip ls` — the IP-plane assignments, with duplicate collisions flagged.
    IpLs {
        assignments: Vec<serde_json::Value>,
        duplicates: Vec<String>,
    },
    /// `compute reconcile` — a convergence pass was requested.
    Reconcile,
    /// `compute restart` — a replica was stopped for the reconcile loop to relaunch.
    Restart { workload: String, replica: u32 },
    /// `compute dns ls` — the internal name → healthy-replica-IP map.
    DnsLs { entries: Vec<serde_json::Value> },
    /// `compute dns resolve` — one workload's internal name resolution.
    DnsResolve { name: String, addrs: Vec<String> },
    /// `compute netdiag` — active per-replica TCP reachability probe results.
    Netdiag {
        workload: String,
        replicas: Vec<serde_json::Value>,
    },
    /// `compute registry-auth set` — a registry credential was sealed (metadata only; the
    /// value is never echoed).
    RegistryAuthSet {
        name: String,
        revision: u32,
        /// Whether this was the operator node-wide credential (`--operator`).
        operator: bool,
    },
    /// `compute registry-auth ls` — the sealed registry credentials as value-free metadata.
    RegistryAuthList {
        credentials: Vec<boatramp_core::secret_store::SecretMeta>,
        operator: bool,
    },
    /// `compute registry-auth rm` — a registry credential was removed.
    RegistryAuthRemoved { name: String, operator: bool },
    /// `compute policy set`/`get` — the project's operator backend policy (the stored triple).
    Policy {
        project: String,
        policy: boatramp_core::compute::ProjectBackendPolicy,
    },
    /// `compute policy rm` — the project's backend policy was cleared.
    PolicyCleared { project: String },
    /// `compute ack-undecodable` (no key) — every acknowledgement.
    Acks { acks: Vec<serde_json::Value> },
    /// `compute ack-undecodable <key> [--withdraw]` — done.
    Acked { key: String, withdrawn: bool },
    /// `compute reap` — the orphan-reaper report (dry-run or executed).
    Reap {
        /// Whether this was a dry-run (report-only).
        dry_run: bool,
        /// The per-orphan entries (`orphan`, `disposition`, `volume_reclaimed`).
        entries: Vec<serde_json::Value>,
    },
}

impl crate::output::Rendered for ComputeOutput {
    fn render_human(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        match self {
            Self::Ls { workloads } => write_ls(workloads, w),
            Self::Get { workload } => {
                // A resolved PRIORITY summary line (class + tier) above the raw desired state —
                // the class is on the mutable workload; the tier resolves against the built-in
                // catalog. The project ceiling is an operator per-project setting (see
                // `compute policy get`).
                let priority: boatramp_core::compute::Priority =
                    serde_json::from_value(workload.get("priority").cloned().unwrap_or_default())
                        .unwrap_or_default();
                let catalog = boatramp_core::compute::PriorityClassCatalog::builtin();
                let (class, pclass) = catalog.resolve(&priority);
                writeln!(
                    w,
                    "priority: {class} (tier {}; rank {})",
                    pclass.tier,
                    priority.rank()
                )?;
                writeln!(
                    w,
                    "{}",
                    serde_json::to_string_pretty(workload).map_err(std::io::Error::other)?
                )
            }
            Self::Set { name, spec } => writeln!(w, "workload {name} set (spec {spec})"),
            Self::PriorityDryRun { workload, preview } => {
                write_priority_dry_run(workload, preview, w)
            }
            Self::Build { name, spec } => {
                writeln!(w, "workload {name} built + set (spec {spec})")
            }
            Self::Rm {
                name,
                drained_dependents,
            } => {
                writeln!(w, "removed {name}")?;
                if !drained_dependents.is_empty() {
                    writeln!(
                        w,
                        "  drained managed-SQL dependent(s) first: {}",
                        drained_dependents.join(", ")
                    )?;
                }
                Ok(())
            }
            Self::BindBlob { export, env } | Self::BindMessaging { export, env } => {
                let prefix = if *export { "export " } else { "" };
                for (k, v) in env {
                    writeln!(w, "{prefix}{k}={v}")?;
                }
                Ok(())
            }
            Self::VolumeLs { volumes } => write_volume_ls(volumes, w),
            Self::VolumeRm { name } => writeln!(w, "removed {name}"),
            Self::Status { states } => write_status(states, w),
            Self::Events { workload, events } => write_events(workload, events, w),
            Self::SetHealth {
                project,
                workload,
                replica,
                healthy,
            } => writeln!(
                w,
                "set {project}/{workload} replica {replica} healthy={healthy}"
            ),
            Self::IpLs {
                assignments,
                duplicates,
            } => write_ip_ls(assignments, duplicates, w),
            Self::Reconcile => writeln!(
                w,
                "reconcile pass requested; run `boatramp compute status` for the result"
            ),
            Self::Restart { workload, replica } => {
                writeln!(
                    w,
                    "restarted {workload} replica {replica}; reconcile will relaunch it"
                )
            }
            Self::DnsLs { entries } => write_dns_ls(entries, w),
            Self::DnsResolve { name, addrs } => {
                if addrs.is_empty() {
                    writeln!(w, "{name} resolves to nothing (no healthy replica)")
                } else {
                    writeln!(w, "{name} -> {}", addrs.join(", "))
                }
            }
            Self::Netdiag { workload, replicas } => write_netdiag(workload, replicas, w),
            Self::RegistryAuthSet {
                name,
                revision,
                operator,
            } => {
                let scope = if *operator { "operator " } else { "" };
                writeln!(
                    w,
                    "set {scope}registry credential {name} (revision {revision})"
                )
            }
            Self::RegistryAuthList {
                credentials,
                operator,
            } => {
                let scope = if *operator { "operator " } else { "" };
                if credentials.is_empty() {
                    return writeln!(w, "no {scope}registry credentials");
                }
                writeln!(w, "{:<32}  {:>8}  UPDATED", "NAME", "REVISION")?;
                for c in credentials {
                    writeln!(w, "{:<32}  {:>8}  {}", c.name, c.revision, c.updated_at)?;
                }
                Ok(())
            }
            Self::RegistryAuthRemoved { name, operator } => {
                let scope = if *operator { "operator " } else { "" };
                writeln!(w, "removed {scope}registry credential {name}")
            }
            Self::Policy { project, policy } => {
                writeln!(w, "backend policy for project {project}:")?;
                match &policy.allow {
                    Some(a) if !a.is_empty() => writeln!(w, "  allow:  {}", a.join(", "))?,
                    _ => writeln!(w, "  allow:  (all capable)")?,
                }
                if policy.forbid.is_empty() {
                    writeln!(w, "  forbid: (none)")?;
                } else {
                    writeln!(w, "  forbid: {}", policy.forbid.join(", "))?;
                }
                match &policy.prefer {
                    Some(p) => writeln!(w, "  prefer: {p}"),
                    None => writeln!(w, "  prefer: (none)"),
                }
            }
            Self::PolicyCleared { project } => {
                writeln!(w, "cleared backend policy for project {project}")
            }
            Self::Reap { dry_run, entries } => write_reap(*dry_run, entries, w),
            Self::Acks { acks } => {
                if acks.is_empty() {
                    return writeln!(w, "no acknowledged undecodable records");
                }
                for a in acks {
                    writeln!(
                        w,
                        "{}  (at {}){}",
                        a["key"].as_str().unwrap_or("?"),
                        a["at"].as_u64().unwrap_or_default(),
                        a["note"]
                            .as_str()
                            .map(|n| format!(" — {n}"))
                            .unwrap_or_default()
                    )?;
                }
                Ok(())
            }
            Self::Acked { key, withdrawn } => {
                if *withdrawn {
                    writeln!(w, "acknowledgement withdrawn: {key}")
                } else {
                    writeln!(
                        w,
                        "acknowledged: {key} (prune / reaper / force-delete no longer hold it)"
                    )
                }
            }
        }
    }
}

/// Render the `compute reap` report.
fn write_reap(
    dry_run: bool,
    entries: &[serde_json::Value],
    w: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    if dry_run {
        writeln!(w, "DRY-RUN (nothing was reaped — pass --execute to act)")?;
    }
    if entries.is_empty() {
        return writeln!(w, "no orphaned replicas");
    }
    for e in entries {
        let o = &e["orphan"];
        let owner = format!(
            "{}/{}/{}",
            o["project"].as_str().unwrap_or("?"),
            o["workload"].as_str().unwrap_or("?"),
            o["replica"].as_u64().unwrap_or(0)
        );
        // `disposition` is a snake_case-tagged enum: "would_reap" / "reaped" /
        // { "skipped": { "reason": ... } }.
        let disp = &e["disposition"];
        let (verb, detail) = if disp == "would_reap" {
            ("WOULD REAP".to_string(), String::new())
        } else if disp == "reaped" {
            let vol = if e["volume_reclaimed"].as_bool().unwrap_or(false) {
                " (+ volume reclaimed)"
            } else {
                ""
            };
            ("REAPED".to_string(), vol.to_string())
        } else if let Some(reason) = disp["skipped"]["reason"].as_str() {
            ("skipped".to_string(), format!(": {reason}"))
        } else {
            ("?".to_string(), String::new())
        };
        writeln!(w, "{owner}  {verb}{detail}")?;
    }
    Ok(())
}

/// Render the `compute ls` listing.
fn write_ls(workloads: &[serde_json::Value], w: &mut dyn std::io::Write) -> std::io::Result<()> {
    if workloads.is_empty() {
        return writeln!(w, "no workloads");
    }
    for wl in workloads {
        let name = wl["name"].as_str().unwrap_or("?");
        let replicas = wl["replicas"].as_u64().unwrap_or(0);
        let active = wl["active"].as_str().unwrap_or("");
        let short = &active[..active.len().min(12)];
        writeln!(w, "{name}  replicas={replicas}  active={short}")?;
    }
    Ok(())
}

/// Render the `compute volume ls` table.
fn write_volume_ls(
    volumes: &[serde_json::Value],
    w: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    if volumes.is_empty() {
        return writeln!(w, "no volumes");
    }
    let (name_h, size_h, in_use_h) = ("NAME", "SIZE", "IN-USE");
    writeln!(w, "{name_h:<24}  {size_h:>12}  {in_use_h}")?;
    for v in volumes {
        let name = v["name"].as_str().unwrap_or("?");
        let size = human_size(v["size_bytes"].as_u64().unwrap_or(0));
        let in_use = if v["in_use"].as_bool().unwrap_or(false) {
            "yes"
        } else {
            "no"
        };
        writeln!(w, "{name:<24}  {size:>12}  {in_use}")?;
    }
    Ok(())
}

/// Render the `compute status` table.
fn write_status(states: &[serde_json::Value], w: &mut dyn std::io::Write) -> std::io::Result<()> {
    if states.is_empty() {
        return writeln!(w, "no replicas");
    }
    writeln!(
        w,
        "{:<28}  {:>3}  {:<8}  {:<7}  {:<21}  {:<7}  {:<13}  {:<12}  {:>6}  BACKEND",
        "PROJECT/WORKLOAD",
        "REP",
        "PRI",
        "HEALTHY",
        "ENDPOINT",
        "PHASE",
        "READINESS",
        "REASON",
        "AGE"
    )?;
    for s in states {
        let owner = format!(
            "{}/{}",
            s["project"].as_str().unwrap_or("?"),
            s["workload"].as_str().unwrap_or("?")
        );
        let rep = s["replica"].as_u64().unwrap_or(0);
        // PRI column: the workload's priority class (joined server-side), or `-` if unknown.
        let pri = s["priority_class"].as_str().unwrap_or("-");
        let healthy = if s["healthy"].as_bool().unwrap_or(false) {
            "yes"
        } else {
            "NO"
        };
        let endpoint = format!(
            "{}:{}",
            s["host"].as_str().unwrap_or("?"),
            s["port"].as_u64().unwrap_or(0)
        );
        let phase = s["phase"].as_str().unwrap_or("?");
        // Readiness is the serving/launch state (distinct from the TCP-level `HEALTHY`).
        let readiness = s["readiness"].as_str().unwrap_or("-");
        // REASON column: a distinct machine token for a non-running replica (never a bare
        // "unresolved") — PREEMPTED (evicted by a higher-priority workload), LAUNCHFAIL,
        // PROVFAIL — else `-`. The full detail (preemptor attribution, backend error) is
        // appended inline from the server `reason`.
        let reason_token = match readiness {
            "preempted" => "PREEMPTED",
            "launch_failed" => "LAUNCHFAIL",
            "provision_failed" => "PROVFAIL",
            _ => "-",
        };
        let age = match s["age_secs"].as_u64() {
            Some(a) => format!("{a}s"),
            None => "-".to_string(),
        };
        let backend = s["backend"].as_str().unwrap_or("?");
        let detail = match s["reason"].as_str() {
            Some(r) if !r.is_empty() => format!("  ({r})"),
            _ => String::new(),
        };
        writeln!(
            w,
            "{owner:<28}  {rep:>3}  {pri:<8}  {healthy:<7}  {endpoint:<21}  {phase:<7}  \
             {readiness:<13}  {reason_token:<12}  {age:>6}  {backend}{detail}"
        )?;
    }
    Ok(())
}

/// Render the `compute events` preemption timeline for one workload — each evicted replica with
/// its attribution (`reason`, already tenant-redacted by the server). Durable: sourced from the
/// persisted `preempted` replica markers.
fn write_events(
    workload: &str,
    events: &[serde_json::Value],
    w: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    if events.is_empty() {
        return writeln!(w, "no preemption events for {workload}");
    }
    writeln!(w, "preemption events for {workload}:")?;
    for e in events {
        let rep = e["replica"].as_u64().unwrap_or(0);
        let node = e["node"].as_u64().unwrap_or(0);
        let reason = e["reason"].as_str().unwrap_or("preempted");
        writeln!(w, "  replica {rep} (node {node}) EVICTED — {reason}")?;
    }
    Ok(())
}

/// Render the `compute ip ls` table, flagging duplicate-IP collisions.
fn write_ip_ls(
    assignments: &[serde_json::Value],
    duplicates: &[String],
    w: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    if assignments.is_empty() {
        return writeln!(w, "no IP assignments");
    }
    writeln!(w, "{:<16}  {:<30}  {:<7}  PHASE", "IP", "OWNER", "HEALTHY")?;
    for a in assignments {
        let ip = a["ip"].as_str().unwrap_or("?");
        let owner = format!(
            "{}/{}#{}",
            a["project"].as_str().unwrap_or("?"),
            a["workload"].as_str().unwrap_or("?"),
            a["replica"].as_u64().unwrap_or(0)
        );
        let healthy = if a["healthy"].as_bool().unwrap_or(false) {
            "yes"
        } else {
            "NO"
        };
        let phase = a["phase"].as_str().unwrap_or("?");
        let flag = if duplicates.iter().any(|d| d == ip) {
            "  <-- COLLISION"
        } else {
            ""
        };
        writeln!(w, "{ip:<16}  {owner:<30}  {healthy:<7}  {phase}{flag}")?;
    }
    if !duplicates.is_empty() {
        writeln!(
            w,
            "\n{} duplicate IP(s) detected: {}",
            duplicates.len(),
            duplicates.join(", ")
        )?;
    }
    Ok(())
}

/// Render the `compute dns ls` table.
fn write_dns_ls(entries: &[serde_json::Value], w: &mut dyn std::io::Write) -> std::io::Result<()> {
    if entries.is_empty() {
        return writeln!(w, "no internal names");
    }
    writeln!(w, "{:<32}  {:>4}  HEALTHY ADDRS", "NAME", "REPS")?;
    for e in entries {
        let name = e["name"].as_str().unwrap_or("?");
        let reps = e["replicas"].as_u64().unwrap_or(0);
        let addrs: Vec<&str> = e["addrs"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let shown = if addrs.is_empty() {
            "(none — unresolved)".to_string()
        } else {
            addrs.join(", ")
        };
        writeln!(w, "{name:<32}  {reps:>4}  {shown}")?;
    }
    Ok(())
}

/// Render the `compute netdiag` table.
fn write_netdiag(
    workload: &str,
    replicas: &[serde_json::Value],
    w: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    if replicas.is_empty() {
        return writeln!(w, "no replicas for {workload}");
    }
    writeln!(
        w,
        "{:>3}  {:<21}  {:<9}  {:<7}  {:<7}  BACKEND",
        "REP", "ENDPOINT", "REACHABLE", "HEALTHY", "PHASE"
    )?;
    for r in replicas {
        let rep = r["replica"].as_u64().unwrap_or(0);
        let endpoint = r["endpoint"].as_str().unwrap_or("?");
        let reachable = if r["tcp_reachable"].as_bool().unwrap_or(false) {
            "yes"
        } else {
            "NO"
        };
        let healthy = if r["healthy"].as_bool().unwrap_or(false) {
            "yes"
        } else {
            "NO"
        };
        let phase = r["phase"].as_str().unwrap_or("?");
        let backend = r["backend"].as_str().unwrap_or("?");
        writeln!(
            w,
            "{rep:>3}  {endpoint:<21}  {reachable:<9}  {healthy:<7}  {phase:<7}  {backend}"
        )?;
    }
    Ok(())
}

/// The `compute status` endpoint URL for a resolved collection `seg`. `status` is
/// project-ROUTED like the CRUD subcommands: `seg` is [`client::project_seg`] for the
/// `compute` collection, so with `--project <p>` this polls the project-scoped
/// `/api/projects/<p>/compute/status` (a tenant's read of its OWN workloads' serving
/// health, authorized at `project_admin`) and without it the node-global
/// `/api/compute/status` (`System·Admin`). Factored out so the routing decision is a
/// single tested unit.
fn status_url(server: &str, seg: &str) -> String {
    format!("{server}/api/{seg}/status")
}

/// Entry point for `boatramp compute`.
pub async fn run(args: ComputeArgs, config: &ProjectConfig) -> Result<ComputeOutput> {
    let server = client::resolve_server(args.server, config)?;
    let http = client::http_client(client::token(config).as_deref());
    let cp = client::ControlPlane::new(
        server.clone(),
        http.clone(),
        client::resolve_project(config),
    );
    // Honor `--project`: every workload URL is scoped to the collection segment
    // (`compute` for default, else `projects/<proj>/compute`), so `--project` is no
    // longer silently dropped on the write path.
    let seg = client::project_seg(&client::resolve_project(config), "compute");

    let out = match args.command {
        ComputeCommand::Ls => {
            let workloads: serde_json::Value = http
                .get(format!("{server}/api/{seg}"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let arr = workloads.as_array().cloned().unwrap_or_default();
            ComputeOutput::Ls { workloads: arr }
        }
        ComputeCommand::Get { name } => {
            let workload: serde_json::Value = http
                .get(format!("{server}/api/{seg}/{name}"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            ComputeOutput::Get { workload }
        }
        ComputeCommand::Set {
            name,
            image,
            tar,
            rootfs,
            kernel,
            vcpus,
            mem_mib,
            port,
            replicas,
            entrypoint,
            env,
            restart,
            scale_to_zero,
            startup_grace_secs,
            readiness,
            writable_root,
            cap_add,
            user,
            mount,
            isolation,
            regions,
            bind,
            pull_secret,
            pull_policy,
            prefer_backend,
            require_backend,
            priority_class,
            priority_rank,
            min_available,
            dry_run,
        } => {
            // Exactly one of `--image` (an OCI reference, verbatim), `--tar` (a rootfs
            // archive, uploaded), or `--rootfs` (a rootfs filesystem image, uploaded)
            // picks the root-filesystem source. Clap's `root` group enforces at-most-one.
            let root = match (image, tar, rootfs) {
                (Some(i), None, None) => RootSource::Image(i),
                (None, Some(t), None) => RootSource::Tar(cp.resolve_artifact(&t).await?),
                (None, None, Some(r)) => RootSource::Rootfs(cp.resolve_artifact(&r).await?),
                (None, None, None) => {
                    return Err(Error::Args(
                        "one of --image, --tar, or --rootfs is required".into(),
                    ));
                }
                _ => {
                    return Err(Error::Args(
                        "give only one of --image, --tar, or --rootfs".into(),
                    ));
                }
            };
            // `--kernel` accepts a blob hash, a local file, or a URL.
            let kernel = match kernel {
                Some(k) => cp.resolve_artifact(&k).await?,
                None => String::new(), // empty ⇒ the node substitutes its default
            };
            // `--pull-secret` only authenticates an image pull; reject it on a tar/rootfs
            // source fail-closed so a misplaced flag is never silently ignored.
            if pull_secret.is_some() && !matches!(root, RootSource::Image(_)) {
                return Err(Error::Args(
                    "--pull-secret applies only to an --image workload".into(),
                ));
            }
            let spec = build_spec(
                root,
                kernel,
                vcpus,
                mem_mib,
                port,
                entrypoint,
                env,
                restart,
                scale_to_zero,
                startup_grace_secs,
                readiness.probe()?,
                writable_root,
                cap_add,
                user,
                parse_ephemeral_mounts(&mount)?,
                isolation,
                parse_bindings(&bind)?,
                pull_secret,
                pull_policy.into(),
                prefer_backend,
                require_backend,
            )?;
            // Assemble the workload PRIORITY (on the mutable workload, never the spec). PRESERVE
            // semantics: when NONE of the priority flags are given, send `None` so the server keeps
            // the workload's stored priority (a spec/replica-only `compute set` never demotes it);
            // when ANY is given, send `Some` (an unset axis among them takes its default: rank 0).
            let priority: Option<boatramp_core::compute::Priority> =
                if priority_class.is_some() || priority_rank.is_some() || min_available.is_some() {
                    Some(
                        boatramp_core::compute::Priority::new()
                            .with_class(priority_class)
                            .with_rank(priority_rank.unwrap_or(0))
                            .with_min_available(min_available),
                    )
                } else {
                    None
                };
            if dry_run {
                // Preview the preemption blast radius WITHOUT applying. The server runs the pure
                // engine with the proposed priority and returns a (tenant-redacted) projection.
                let preview =
                    priority_dry_run(&http, &server, &seg, &name, &spec, replicas, &priority)
                        .await?;
                ComputeOutput::PriorityDryRun {
                    workload: name,
                    preview,
                }
            } else {
                let hash = put_workload(
                    &http, &server, &seg, &name, spec, replicas, regions, priority,
                )
                .await?;
                ComputeOutput::Set { name, spec: hash }
            }
        }
        ComputeCommand::Build {
            name,
            image,
            kernel,
            size_mib,
            port,
            vcpus,
            mem_mib,
            replicas,
            entrypoint,
            env,
            restart,
            scale_to_zero,
            startup_grace_secs,
            readiness,
            writable_root,
            cap_add,
            user,
            isolation,
            regions,
            bind,
        } => {
            // Build the ext4 rootfs locally from the OCI image (needs mke2fs).
            // The init that execs the workload is baked in from the entrypoint
            // override (else the image's Entrypoint+Cmd) + the env.
            let env_pairs: Vec<(String, String)> = env
                .iter()
                .map(|pair| {
                    pair.split_once('=')
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .ok_or_else(|| Error::BadEnv(pair.clone()))
                })
                .collect::<Result<_>>()?;
            let out = std::env::temp_dir().join(format!("boatramp-build-{name}.ext4"));
            // Build progress → tracing (diagnostic/stderr); the result is the set-workload line.
            tracing::info!("building rootfs from {image} (requires e2fsprogs `mke2fs`)…");
            boatramp_firecracker::oci::build_rootfs(
                &image,
                &entrypoint,
                &env_pairs,
                &out,
                size_mib,
                // The CLI doesn't expose volumes yet (the spec sets none here); a
                // workload with volumes baked is the API/project-config path.
                &[],
            )
            .await
            .map_err(|e| Error::RootfsBuild(e.to_string()))?;
            // `--kernel` accepts a blob hash, a local file, or a URL.
            let kernel = match kernel {
                Some(k) => cp.resolve_artifact(&k).await?,
                None => String::new(), // empty ⇒ the node substitutes its default
            };
            // Hash + upload the freshly built rootfs as a content-addressed blob.
            let rootfs = cp.put_file_blob(&out).await?;
            let _ = std::fs::remove_file(&out);
            tracing::info!("rootfs blob {rootfs} uploaded");
            let spec = build_spec(
                RootSource::Rootfs(rootfs),
                kernel,
                vcpus,
                mem_mib,
                port,
                entrypoint,
                env,
                restart,
                scale_to_zero,
                startup_grace_secs,
                readiness.probe()?,
                writable_root,
                cap_add,
                user,
                // `compute build` exposes no `--mount`; ephemeral mounts are a `compute set`
                // surface (added to the stored spec there).
                Vec::new(),
                isolation,
                parse_bindings(&bind)?,
                // A `compute build` workload is a locally-built rootfs micro-VM, not a
                // registry pull, so it carries no pull credential and the pull policy is
                // moot (the default `Always` is never consulted for a rootfs source).
                None,
                SpecPullPolicy::Always,
                // `compute build` exposes no backend-selection flags (it always targets the
                // micro-VM substrate it just built a rootfs for).
                None,
                None,
            )?;
            // `compute build` carries no priority flags, so it PRESERVES the workload's stored
            // priority (`None`) — a rebuild changes the rootfs, never the priority; a brand-new
            // workload defaults to `standard`/rank 0 server-side.
            let hash =
                put_workload(&http, &server, &seg, &name, spec, replicas, regions, None).await?;
            ComputeOutput::Build { name, spec: hash }
        }
        ComputeCommand::Rm { name } => {
            let resp = http
                .delete(format!("{server}/api/{seg}/{name}"))
                .send()
                .await?
                .error_for_status()?;
            // `200` (vs the plain `204`) carries the WS5 drain report — best-effort parse;
            // an older server's bare `204` (or any body the shape doesn't match) just means
            // no dependents to report.
            let drained_dependents = if resp.status() == reqwest::StatusCode::OK {
                resp.json::<serde_json::Value>()
                    .await
                    .ok()
                    .and_then(|v| v.get("drained_dependents").cloned())
                    .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            ComputeOutput::Rm {
                name,
                drained_dependents,
            }
        }
        ComputeCommand::Exec { name, stdin, argv } => {
            use base64::Engine;
            use std::io::{Read, Write};
            let b64 = base64::engine::general_purpose::STANDARD;
            let stdin_b64 = if stdin {
                let mut buf = Vec::new();
                std::io::stdin().read_to_end(&mut buf)?;
                Some(b64.encode(&buf))
            } else {
                None
            };
            let body = serde_json::json!({ "argv": argv, "stdin_b64": stdin_b64 });
            let resp = http
                .post(format!("{server}/api/{seg}/{name}/exec"))
                .json(&body)
                .send()
                .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(Error::Server(format!(
                    "compute exec failed: {status}: {}",
                    text.trim()
                )));
            }
            let out: serde_json::Value = resp.json().await?;
            // RAW PASSTHROUGH: the child's stdout/stderr are DATA — write the decoded bytes straight
            // through, never JSON-wrapped/base64'd, and mirror the child exit code. This leaf command
            // exits directly (it does NOT route through `output::emit`), so the raw byte stream is
            // never polluted by a trailing result object in either output mode.
            let mut so = std::io::stdout();
            if let Some(s) = out["stdout_b64"].as_str() {
                so.write_all(&b64.decode(s).unwrap_or_default()).ok();
            }
            let mut se = std::io::stderr();
            if let Some(s) = out["stderr_b64"].as_str() {
                se.write_all(&b64.decode(s).unwrap_or_default()).ok();
            }
            let _ = so.flush();
            let _ = se.flush();
            let code = out["exit_code"].as_i64().unwrap_or(0);
            // Tail expression (no `;`) so the arm's type is `!`, coercing to `ComputeOutput`.
            std::process::exit(code as i32)
        }
        ComputeCommand::BindBlob {
            site,
            container,
            project,
            export,
        } => {
            let body = serde_json::json!({
                "site": site,
                "container": container,
                "project": project,
            });
            // Node-global endpoint (System·Admin); the blob-namespace project is carried in
            // the BODY, not the path.
            let resp = http
                .post(format!("{server}/api/compute/dev-bind-blob"))
                .json(&body)
                .send()
                .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(Error::Server(format!(
                    "compute bind-blob failed: {status}: {}",
                    text.trim()
                )));
            }
            let out: serde_json::Value = resp.json().await?;
            let mut env = Vec::new();
            for pair in out["env"].as_array().into_iter().flatten() {
                if let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) {
                    env.push((k.to_string(), v.to_string()));
                }
            }
            ComputeOutput::BindBlob { export, env }
        }
        ComputeCommand::BindMessaging {
            topic,
            project,
            export,
        } => {
            let body = serde_json::json!({
                "topic": topic,
                "project": project,
            });
            // Node-global endpoint (System·Admin); the bus-namespace project is carried in the
            // BODY, not the path.
            let resp = http
                .post(format!("{server}/api/compute/dev-bind-messaging"))
                .json(&body)
                .send()
                .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(Error::Server(format!(
                    "compute bind-messaging failed: {status}: {}",
                    text.trim()
                )));
            }
            let out: serde_json::Value = resp.json().await?;
            let mut env = Vec::new();
            for pair in out["env"].as_array().into_iter().flatten() {
                if let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) {
                    env.push((k.to_string(), v.to_string()));
                }
            }
            ComputeOutput::BindMessaging { export, env }
        }
        ComputeCommand::Volume(VolumeCommand::Ls) => {
            let vols: serde_json::Value = http
                .get(format!("{server}/api/{seg}/volumes"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let arr = vols.as_array().cloned().unwrap_or_default();
            ComputeOutput::VolumeLs { volumes: arr }
        }
        ComputeCommand::Volume(VolumeCommand::Rm { name, force }) => {
            let mut url = format!("{server}/api/{seg}/volumes/{name}");
            if force {
                url.push_str("?force=true");
            }
            let resp = http.delete(url).send().await?;
            match resp.status() {
                s if s.is_success() => ComputeOutput::VolumeRm { name },
                reqwest::StatusCode::NOT_FOUND => {
                    return Err(Error::Server(format!("no such volume {name:?}")));
                }
                reqwest::StatusCode::CONFLICT => {
                    return Err(Error::Server(format!(
                        "volume {name:?} in use by a registered workload; `compute rm` it \
                         first, or pass --force"
                    )));
                }
                s => {
                    let text = resp.text().await.unwrap_or_default();
                    return Err(Error::Server(format!(
                        "remove volume failed: {s}: {}",
                        text.trim()
                    )));
                }
            }
        }
        // `compute status` is project-ROUTED through the same `seg` as the CRUD
        // subcommands: with `--project <p>` it polls the project-scoped
        // `/api/projects/<p>/compute/status` (a tenant's read of its OWN workloads'
        // serving health, authorized at `project_admin`); without it, the node-global
        // `/api/compute/status` (`System·Admin`). So `--project` no longer silently
        // drops a tenant onto the node-global surface it can't reach.
        ComputeCommand::Status { workload } => {
            let mut states: Vec<serde_json::Value> = http
                .get(status_url(&server, &seg))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if let Some(wl) = &workload {
                states.retain(|s| s["workload"].as_str() == Some(wl.as_str()));
            }
            ComputeOutput::Status { states }
        }
        ComputeCommand::Events { workload } => {
            // The preemption timeline is the set of durably-persisted `preempted` replica
            // markers for this workload (attribution included; the server already tenant-
            // redacts a cross-tenant preemptor). Sourced from the same status surface.
            let states: Vec<serde_json::Value> = http
                .get(status_url(&server, &seg))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let events: Vec<serde_json::Value> = states
                .into_iter()
                .filter(|s| {
                    s["workload"].as_str() == Some(workload.as_str())
                        && s["readiness"].as_str() == Some("preempted")
                })
                .collect();
            ComputeOutput::Events { workload, events }
        }
        // The remaining node-global operator tools hit the direct `/api/compute/…`
        // maintenance surface (admin-scoped, tenant-agnostic) rather than `seg`.
        ComputeCommand::SetHealth {
            workload,
            replica,
            healthy,
        } => {
            let body = serde_json::json!({
                "project": client::resolve_project(config),
                "workload": workload,
                "replica": replica,
                "healthy": healthy,
            });
            let resp = http
                .post(format!("{server}/api/compute/maintenance/set-health"))
                .json(&body)
                .send()
                .await?;
            match resp.status() {
                s if s.is_success() => {
                    let view: serde_json::Value = resp.json().await?;
                    ComputeOutput::SetHealth {
                        project: view["project"].as_str().unwrap_or("?").to_string(),
                        workload: view["workload"].as_str().unwrap_or("?").to_string(),
                        replica: view["replica"].as_u64().unwrap_or(0),
                        healthy: view["healthy"].as_bool().unwrap_or(false),
                    }
                }
                reqwest::StatusCode::NOT_FOUND => {
                    return Err(Error::Server(format!(
                        "no such replica: {workload} #{replica} (in project {:?})",
                        client::resolve_project(config)
                    )));
                }
                s => {
                    let text = resp.text().await.unwrap_or_default();
                    return Err(Error::Server(format!(
                        "set-health failed: {s}: {}",
                        text.trim()
                    )));
                }
            }
        }
        ComputeCommand::Ip(IpCommand::Ls) => {
            let view: serde_json::Value = http
                .get(format!("{server}/api/compute/ipam"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let assignments = view["assignments"].as_array().cloned().unwrap_or_default();
            let dups: Vec<String> = view["duplicates"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            ComputeOutput::IpLs {
                assignments,
                duplicates: dups,
            }
        }
        ComputeCommand::Reconcile => {
            let resp = http
                .post(format!("{server}/api/compute/reconcile"))
                .send()
                .await?;
            let status = resp.status();
            if status.is_success() {
                ComputeOutput::Reconcile
            } else {
                let text = resp.text().await.unwrap_or_default();
                return Err(Error::Server(format!(
                    "reconcile request failed: {status}: {}",
                    text.trim()
                )));
            }
        }
        ComputeCommand::Restart { workload, replica } => {
            let body = serde_json::json!({
                "project": client::resolve_project(config),
                "workload": workload,
                "replica": replica,
            });
            let resp = http
                .post(format!("{server}/api/compute/maintenance/restart"))
                .json(&body)
                .send()
                .await?;
            match resp.status() {
                s if s.is_success() => ComputeOutput::Restart { workload, replica },
                reqwest::StatusCode::NOT_FOUND => {
                    return Err(Error::Server(format!(
                        "no such replica: {workload} #{replica} (in project {:?})",
                        client::resolve_project(config)
                    )));
                }
                s => {
                    let text = resp.text().await.unwrap_or_default();
                    return Err(Error::Server(format!(
                        "restart failed: {s}: {}",
                        text.trim()
                    )));
                }
            }
        }
        ComputeCommand::Dns(DnsCommand::Ls) => {
            let entries: Vec<serde_json::Value> = http
                .get(format!("{server}/api/compute/dns"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            ComputeOutput::DnsLs { entries }
        }
        ComputeCommand::Dns(DnsCommand::Resolve { workload }) => {
            let body = serde_json::json!({
                "project": client::resolve_project(config),
                "workload": workload,
            });
            let e: serde_json::Value = http
                .post(format!("{server}/api/compute/dns/resolve"))
                .json(&body)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let name = e["name"].as_str().unwrap_or("?").to_string();
            let addrs: Vec<String> = e["addrs"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            ComputeOutput::DnsResolve { name, addrs }
        }
        ComputeCommand::Netdiag { workload } => {
            let body = serde_json::json!({
                "project": client::resolve_project(config),
                "workload": workload,
            });
            let replicas: Vec<serde_json::Value> = http
                .post(format!("{server}/api/compute/maintenance/netdiag"))
                .json(&body)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            ComputeOutput::Netdiag { workload, replicas }
        }
        ComputeCommand::RegistryAuth(cmd) => run_registry_auth(cmd, &http, &server, config).await?,
        ComputeCommand::Policy(cmd) => run_policy(cmd, &http, &server, config).await?,
        ComputeCommand::Reap {
            workload,
            replica,
            execute,
            reclaim_volumes,
            grace_secs,
        } => {
            // A targeted reap needs workload + replica (project from --project); omit both
            // to scan every project. A partial target is refused by the server.
            let mut body = serde_json::Map::new();
            body.insert("dry_run".into(), serde_json::json!(!execute));
            body.insert("reclaim_volumes".into(), serde_json::json!(reclaim_volumes));
            if let Some(g) = grace_secs {
                body.insert("grace_secs".into(), serde_json::json!(g));
            }
            if let Some(wl) = &workload {
                let Some(rep) = replica else {
                    return Err(Error::Server(
                        "a targeted reap needs --replica with the workload (or omit both to \
                         scan every project)"
                            .to_string(),
                    ));
                };
                body.insert(
                    "project".into(),
                    serde_json::json!(client::resolve_project(config)),
                );
                body.insert("workload".into(), serde_json::json!(wl));
                body.insert("replica".into(), serde_json::json!(rep));
            }
            let resp = http
                .post(format!("{server}/api/compute/maintenance/reap"))
                .json(&serde_json::Value::Object(body))
                .send()
                .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(Error::Server(format!(
                    "reap failed: {status}: {}",
                    text.trim()
                )));
            }
            let report: serde_json::Value = resp.json().await?;
            ComputeOutput::Reap {
                dry_run: report["dry_run"].as_bool().unwrap_or(true),
                entries: report["entries"].as_array().cloned().unwrap_or_default(),
            }
        }
        ComputeCommand::AckUndecodable {
            key,
            note,
            withdraw,
        } => {
            let base = format!("{server}/api/compute/maintenance/undecodable-acks");
            let Some(key) = key else {
                let resp = http.get(&base).send().await?;
                let status = resp.status();
                if !status.is_success() {
                    let text = resp.text().await.unwrap_or_default();
                    return Err(Error::Server(format!("{status}: {}", text.trim())));
                }
                return Ok(ComputeOutput::Acks {
                    acks: resp.json().await?,
                });
            };
            let url = if withdraw {
                format!("{base}/withdraw")
            } else {
                base
            };
            let resp = http
                .post(url)
                .json(&serde_json::json!({ "key": key, "note": note }))
                .send()
                .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(Error::Server(format!("{status}: {}", text.trim())));
            }
            ComputeOutput::Acked {
                key,
                withdrawn: withdraw,
            }
        }
    };
    Ok(out)
}

/// Drive `compute policy {set,get,rm}` against the node-global per-project backend-policy
/// endpoint (`/api/compute/policy/{project}`, System·Admin). The project defaults to the
/// resolved `--project`. An allowlist given as the empty list means "no project allowlist"
/// (`None`), never "allow nothing" — so `policy set` with no flags stores the empty triple.
async fn run_policy(
    cmd: PolicyCommand,
    http: &client::ApiClient,
    server: &str,
    config: &ProjectConfig,
) -> Result<ComputeOutput> {
    let out = match cmd {
        PolicyCommand::Set {
            project,
            allow,
            forbid,
            prefer,
            priority_ceiling,
        } => {
            let project = project.unwrap_or_else(|| client::resolve_project(config));
            let policy = boatramp_core::compute::ProjectBackendPolicy {
                allow: (!allow.is_empty()).then_some(allow),
                forbid,
                prefer,
                priority_ceiling,
            };
            let resp = http
                .put(format!("{server}/api/compute/policy/{project}"))
                .json(&policy)
                .send()
                .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(Error::Server(format!(
                    "set backend policy failed: {status}: {}",
                    text.trim()
                )));
            }
            let policy: boatramp_core::compute::ProjectBackendPolicy = resp.json().await?;
            ComputeOutput::Policy { project, policy }
        }
        PolicyCommand::Get { project } => {
            let project = project.unwrap_or_else(|| client::resolve_project(config));
            let policy: boatramp_core::compute::ProjectBackendPolicy = http
                .get(format!("{server}/api/compute/policy/{project}"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            ComputeOutput::Policy { project, policy }
        }
        PolicyCommand::Rm { project } => {
            let project = project.unwrap_or_else(|| client::resolve_project(config));
            let resp = http
                .delete(format!("{server}/api/compute/policy/{project}"))
                .send()
                .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(Error::Server(format!(
                    "clear backend policy failed: {status}: {}",
                    text.trim()
                )));
            }
            ComputeOutput::PolicyCleared { project }
        }
    };
    Ok(out)
}

/// The JSON body `POST /api/projects/{proj}/secrets` (project scope) seals: the credential
/// serialized as `{"username":…,"password":…}` becomes the sealed secret's VALUE.
#[derive(serde::Serialize)]
struct RegistryCredentialValue<'a> {
    username: &'a str,
    password: &'a str,
}

/// The JSON body `POST /api/compute/registry-auth` (operator scope) expects.
#[derive(serde::Serialize)]
struct OperatorRegistryAuthBody<'a> {
    name: &'a str,
    username: &'a str,
    password: &'a str,
}

/// Drive `compute registry-auth {set,ls,rm}` for both scopes. The project scope reuses the
/// ordinary `/api/projects/<proj>/secrets` surface (Project·Admin) — the credential is
/// `{username,password}` JSON sealed as a normal project secret; the operator scope uses
/// the dedicated `/api/compute/registry-auth` endpoint (System·Admin). The password is sent
/// once to be sealed and is NEVER printed back.
async fn run_registry_auth(
    cmd: RegistryAuthCommand,
    http: &client::ApiClient,
    server: &str,
    config: &ProjectConfig,
) -> Result<ComputeOutput> {
    // The project secrets collection segment (`secrets` for default, else
    // `projects/<proj>/secrets`), mirroring the `secrets` subcommand's routing.
    let secrets_seg = client::project_seg(&client::resolve_project(config), "secrets");
    match cmd {
        RegistryAuthCommand::Set {
            name,
            username,
            password_stdin,
            password,
            operator,
        } => {
            let password = read_password(password_stdin, password)?;
            let revision = if operator {
                let resp = http
                    .post(format!("{server}/api/compute/registry-auth"))
                    .json(&OperatorRegistryAuthBody {
                        name: &name,
                        username: &username,
                        password: &password,
                    })
                    .send()
                    .await?;
                parse_secret_meta(resp).await?.revision
            } else {
                // Project scope: seal `{username,password}` JSON as a normal project secret.
                let value = serde_json::to_string(&RegistryCredentialValue {
                    username: &username,
                    password: &password,
                })
                .map_err(|e| Error::Args(format!("encoding credential: {e}")))?;
                let resp = http
                    .post(format!("{server}/api/{secrets_seg}"))
                    .json(&serde_json::json!({ "name": name, "value": value }))
                    .send()
                    .await?;
                parse_secret_meta(resp).await?.revision
            };
            Ok(ComputeOutput::RegistryAuthSet {
                name,
                revision,
                operator,
            })
        }
        RegistryAuthCommand::Ls { operator } => {
            let url = if operator {
                format!("{server}/api/compute/registry-auth")
            } else {
                format!("{server}/api/{secrets_seg}")
            };
            let resp = http.get(url).send().await?;
            let credentials = parse_secret_meta_list(resp).await?;
            Ok(ComputeOutput::RegistryAuthList {
                credentials,
                operator,
            })
        }
        RegistryAuthCommand::Rm { name, operator } => {
            let url = if operator {
                format!("{server}/api/compute/registry-auth/{name}")
            } else {
                format!("{server}/api/{secrets_seg}/{name}")
            };
            let resp = http.delete(url).send().await?;
            if !resp.status().is_success() {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                return Err(Error::Args(format!(
                    "server returned HTTP {status}: {}",
                    body.trim()
                )));
            }
            Ok(ComputeOutput::RegistryAuthRemoved { name, operator })
        }
    }
}

/// Read the registry password from stdin (preferred) or the inline `--password`. Clap's
/// group makes the two mutually exclusive; this requires exactly one.
fn read_password(stdin: bool, inline: Option<String>) -> Result<String> {
    use std::io::Read as _;
    if stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| Error::Args(format!("reading password from stdin: {e}")))?;
        Ok(buf.trim_end_matches('\n').to_string())
    } else if let Some(p) = inline {
        Ok(p)
    } else {
        Err(Error::Args(
            "a password is required: pass --password-stdin (preferred) or --password <VALUE>"
                .into(),
        ))
    }
}

/// Parse a `SecretMeta` success body, surfacing a non-2xx status + its (value-free) message.
async fn parse_secret_meta(
    resp: reqwest::Response,
) -> Result<boatramp_core::secret_store::SecretMeta> {
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if !status.is_success() {
        return Err(Error::Args(format!(
            "server returned HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes).trim()
        )));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Args(format!("could not parse response: {e}")))
}

/// Parse a `Vec<SecretMeta>` listing body.
async fn parse_secret_meta_list(
    resp: reqwest::Response,
) -> Result<Vec<boatramp_core::secret_store::SecretMeta>> {
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if !status.is_success() {
        return Err(Error::Args(format!(
            "server returned HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes).trim()
        )));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Args(format!("could not parse response: {e}")))
}

/// Render a byte count as a compact human-readable size for the `volume ls` table.
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

/// The readiness-probe flags shared by `compute set` and `compute build` (see
/// [`ReadinessProbe`]): a replica receives gateway traffic only once its probe passes.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct ReadinessArgs {
    /// Readiness probe: `GET` this path (e.g. `/healthz`) on the workload's port; a `2xx`/`3xx`
    /// answer passes. A replica receives traffic only once it passes, and requests that arrive while
    /// it starts are held, not answered `502`.
    #[arg(
        long = "readiness-http",
        value_name = "PATH",
        conflicts_with = "readiness_tcp"
    )]
    readiness_http: Option<String>,
    /// Readiness probe: a TCP connect to the workload's port (the app must hold the connection
    /// open). See `--readiness-http`.
    #[arg(long = "readiness-tcp")]
    readiness_tcp: bool,
    /// Seconds between probes of a replica that is not ready yet (default 2).
    #[arg(long = "readiness-interval-secs", value_name = "SECS")]
    readiness_interval_secs: Option<u32>,
    /// Seconds one probe may take (default 2, at most 10).
    #[arg(long = "readiness-timeout-secs", value_name = "SECS")]
    readiness_timeout_secs: Option<u32>,
    /// Consecutive passing probes needed before a replica is marked ready (default 1).
    #[arg(long = "readiness-success-threshold", value_name = "N")]
    readiness_success_threshold: Option<u32>,
}

impl ReadinessArgs {
    /// The probe these flags describe, `None` when no probe is requested. A timing flag without
    /// `--readiness-http`/`--readiness-tcp` is refused (it would silently do nothing).
    fn probe(&self) -> Result<Option<ReadinessProbe>> {
        let mut probe = match (&self.readiness_http, self.readiness_tcp) {
            (Some(path), _) => ReadinessProbe::http(path.clone()),
            (None, true) => ReadinessProbe::tcp(),
            (None, false) => {
                if self.readiness_interval_secs.is_some()
                    || self.readiness_timeout_secs.is_some()
                    || self.readiness_success_threshold.is_some()
                {
                    return Err(Error::Args(
                        "a --readiness-* timing flag needs --readiness-http <PATH> or --readiness-tcp"
                            .to_string(),
                    ));
                }
                return Ok(None);
            }
        };
        if let Some(secs) = self.readiness_interval_secs {
            probe = probe.interval_secs(secs);
        }
        if let Some(secs) = self.readiness_timeout_secs {
            probe = probe.timeout_secs(secs);
        }
        if let Some(n) = self.readiness_success_threshold {
            probe = probe.success_threshold(n);
        }
        Ok(Some(probe))
    }
}

/// Assemble a [`ComputeSpec`] from CLI fields (parsing `K=V` env pairs).
#[allow(clippy::too_many_arguments)]
fn build_spec(
    root: RootSource,
    kernel: String,
    vcpus: u32,
    mem_mib: u32,
    port: u16,
    entrypoint: Vec<String>,
    env: Vec<String>,
    restart: Restart,
    scale_to_zero: bool,
    startup_grace_secs: Option<u32>,
    readiness: Option<ReadinessProbe>,
    writable_root: bool,
    cap_add: Vec<String>,
    user: Option<String>,
    ephemeral_mounts: Vec<EphemeralMount>,
    isolation: Isolation,
    bindings: Vec<ComputeBinding>,
    pull_secret: Option<String>,
    pull_policy: SpecPullPolicy,
    prefer_backend: Option<String>,
    require_backend: Option<String>,
) -> Result<ComputeSpec> {
    let mut env_map = BTreeMap::new();
    for pair in env {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| Error::BadEnv(pair.clone()))?;
        env_map.insert(k.to_string(), v.to_string());
    }
    let mut builder = ComputeSpec::builder(root, vcpus, mem_mib, port);
    if let Some(probe) = readiness {
        builder = builder.readiness(probe);
    }
    let spec = builder
        .kernel(kernel)
        .entrypoint(entrypoint)
        .env(env_map)
        .restart(restart.into())
        // Omitted ⇒ the generic spec default (30). An operator raises it for a
        // slow-initializing image.
        .startup_grace_secs(
            startup_grace_secs.unwrap_or_else(boatramp_core::compute::default_startup_grace_secs),
        )
        .scale_to_zero(scale_to_zero)
        .writable_root(writable_root)
        .cap_add(cap_add)
        .user(user)
        .ephemeral_mounts(ephemeral_mounts)
        .isolation(isolation.into())
        .prefer_backend(prefer_backend)
        .require_backend(require_backend)
        .pull_secret(pull_secret)
        .pull_policy(pull_policy)
        .bindings(bindings)
        .build();
    // Fail-fast on a bad ephemeral mount set (bad size/path/duplicate) BEFORE the request
    // leaves the host — the same pure rule the server enforces authoritatively.
    spec.validate_ephemeral_mounts().map_err(Error::Args)?;
    // …on a malformed readiness probe (no port, a bad path, out-of-range timings)…
    spec.validate_readiness().map_err(Error::Args)?;
    // …and on bindings that would inject the same env var (one would be unreachable).
    spec.validate_binding_env().map_err(Error::Args)?;
    Ok(spec)
}

/// Parse `--mount <path>[:<size_mib>]` flags into [`EphemeralMount`]s. The size defaults to
/// [`DEFAULT_EPHEMERAL_MOUNT_MIB`](boatramp_core::compute::DEFAULT_EPHEMERAL_MOUNT_MIB) when
/// omitted, so the stored spec always carries an explicit, bounded size (content-hash honest).
/// Only shape (a well-formed `path[:size]`) is parsed here; the full rule — absolute path, no
/// reserved mount, no duplicate/volume collision, size within the cap — is enforced server-side
/// by `ComputeSpec::validate_ephemeral_mounts` (the single fail-closed choke point).
fn parse_ephemeral_mounts(flags: &[String]) -> Result<Vec<EphemeralMount>> {
    flags
        .iter()
        .map(|raw| {
            // Split on the LAST `:` so an absolute path (which never contains `:`) plus an
            // optional trailing `:<size>` parses unambiguously.
            let (path, size) = match raw.rsplit_once(':') {
                // A trailing numeric segment is the size; the head is the path (an empty head
                // — e.g. `:128` — is caught by the emptiness check below). A non-numeric tail
                // (e.g. a path that contains a `:` but no numeric suffix) is part of the path.
                Some((p, s)) if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) => {
                    let mib: u32 = s.parse().map_err(|_| {
                        Error::Args(format!("invalid ephemeral mount size in {raw:?}"))
                    })?;
                    (p, mib)
                }
                _ => (
                    raw.as_str(),
                    boatramp_core::compute::DEFAULT_EPHEMERAL_MOUNT_MIB,
                ),
            };
            if path.is_empty() {
                return Err(Error::Args(format!(
                    "invalid --mount {raw:?}: expected <path>[:<size_mib>]"
                )));
            }
            Ok(EphemeralMount::new(path, size))
        })
        .collect()
}

/// Parse `--bind <kind>[:<name>][@<site>][=<ENV_VAR>]` flags into [`ComputeBinding`]s. `sql`
/// binds the site default database; `sql:analytics` binds the named external DB; a trailing
/// `=<ENV_VAR>` sets the binding's `url_env` (its token arrives as `<ENV_VAR>_AUTH_TOKEN`), so
/// several bindings of one kind each reach the workload under their own names.
fn parse_bindings(flags: &[String]) -> Result<Vec<ComputeBinding>> {
    flags
        .iter()
        .map(|raw| {
            // `=<ENV_VAR>` (a trailing url_env override): `=` is not a slug character.
            let (raw, url_env) = match raw.split_once('=') {
                Some((_, "")) => {
                    return Err(Error::Args(format!(
                        "`--bind {raw}`: an env var name is needed after `=`"
                    )));
                }
                Some((head, env)) => (head, Some(env.to_string())),
                None => (raw.as_str(), None),
            };
            // Grammar: `<kind>[:<name>][@<site>]`. The optional `@<site>` targets a `blob` binding
            // at that SITE's blob tape (a site in this workload's OWN project) — the deliberate
            // opt-in that replaced the dropped name-match convention. `@` is not a slug character,
            // so splitting on the first `@` is unambiguous.
            let (head, site) = match raw.split_once('@') {
                Some((h, s)) => (h, Some(s)),
                None => (raw, None),
            };
            let (kind, name) = head.split_once(':').unwrap_or((head, ""));
            let kind = match kind {
                "sql" => BindingKind::Sql,
                "kv" => BindingKind::Kv,
                "blob" => BindingKind::Blob,
                "messaging" => BindingKind::Messaging,
                // Declared only (PLAN-compute-bindings Phase 3) — no shim resolver yet, so a
                // workload naming it gets no env injected until that lands.
                "invoke" => BindingKind::Invoke,
                other => return Err(Error::Args(format!("unknown binding kind `{other}`"))),
            };
            // `@<site>` is a blob-only sharing target; reject it elsewhere rather than silently drop.
            if let Some(site) = site {
                if kind != BindingKind::Blob {
                    return Err(Error::Args(format!(
                        "`@<site>` is only valid for a `blob` binding, not `{kind}`",
                        kind = head.split_once(':').map_or(head, |(k, _)| k)
                    )));
                }
                if site.is_empty() {
                    return Err(Error::Args(
                        "a `blob:<container>@<site>` binding needs a site name after `@`".into(),
                    ));
                }
                return Ok(ComputeBinding::new(kind)
                    .with_name(name)
                    .with_site(site)
                    .with_url_env(url_env));
            }
            Ok(ComputeBinding::new(kind)
                .with_name(name)
                .with_url_env(url_env))
        })
        .collect()
}

/// PUT a workload's desired state; returns the stored spec hash.
/// Render the `compute set --dry-run` priority preemption preview — the tenant-redacted blast
/// radius. Same-project replicas are named; cross-project impact is an aggregate (no identities).
fn write_priority_dry_run(
    workload: &str,
    preview: &serde_json::Value,
    w: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    let class = preview["resolved_class"].as_str().unwrap_or("?");
    let tier = preview["resolved_tier"].as_i64().unwrap_or(0);
    let ceiling = preview["ceiling"].as_str().unwrap_or("?");
    writeln!(
        w,
        "DRY-RUN: priority for `{workload}` → class {class} (tier {tier}; project ceiling: {ceiling})"
    )?;
    writeln!(w, "nothing was applied.")?;
    let same = preview["same_project_evicts"].as_array();
    match same {
        Some(v) if !v.is_empty() => {
            writeln!(w, "would EVICT (your project):")?;
            for e in v {
                writeln!(
                    w,
                    "  {} rep {} on node {} ({}vcpu/{}MiB)",
                    e["workload"].as_str().unwrap_or("?"),
                    e["replica"].as_u64().unwrap_or(0),
                    e["node"].as_u64().unwrap_or(0),
                    e["vcpus"].as_u64().unwrap_or(0),
                    e["mem_mib"].as_u64().unwrap_or(0),
                )?;
            }
        }
        _ => writeln!(w, "would EVICT (your project): none")?,
    }
    let cp = &preview["cross_project"];
    let reps = cp["candidate_replicas"].as_u64().unwrap_or(0);
    if reps > 0 {
        writeln!(
            w,
            "could also displace {reps} lower-priority replica(s) across {} other project(s), \
             freeing up to {}vcpu/{}MiB (identities withheld)",
            cp["projects"].as_u64().unwrap_or(0),
            cp["freed_vcpus"].as_u64().unwrap_or(0),
            cp["freed_mem_mib"].as_u64().unwrap_or(0),
        )?;
    }
    if let Some(note) = preview["note"].as_str() {
        writeln!(w, "note: {note}")?;
    }
    Ok(())
}

/// POST a priority DRY-RUN (`?dry_run=true`) and return the preview JSON; stores nothing.
async fn priority_dry_run(
    http: &crate::client::ApiClient,
    server: &str,
    seg: &str,
    name: &str,
    spec: &ComputeSpec,
    replicas: u32,
    priority: &Option<boatramp_core::compute::Priority>,
) -> Result<serde_json::Value> {
    let request = PutComputeRequest {
        spec: spec.clone(),
        replicas,
        placement: PlacementConstraints::default(),
        priority: priority.clone(),
    };
    let preview: serde_json::Value = http
        .put(format!("{server}/api/{seg}/{name}?dry_run=true"))
        .json(&request)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(preview)
}

#[allow(clippy::too_many_arguments)]
async fn put_workload(
    http: &crate::client::ApiClient,
    server: &str,
    seg: &str,
    name: &str,
    spec: ComputeSpec,
    replicas: u32,
    regions: Vec<String>,
    priority: Option<boatramp_core::compute::Priority>,
) -> Result<String> {
    let request = PutComputeRequest {
        spec,
        replicas,
        placement: PlacementConstraints::new().with_regions(regions),
        priority,
    };
    let resp: serde_json::Value = http
        .put(format!("{server}/api/{seg}/{name}"))
        .json(&request)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    // F2: surface any non-fatal set-time advisories the server returned (blob-bind
    // site-mismatch, mutable-tag pull-reuse) on stderr — the `Project·Admin` running the CLI
    // cannot read the node log where they are also recorded. Diagnostic → tracing (stderr),
    // never stdout (which carries the typed result).
    if let Some(warnings) = resp["warnings"].as_array() {
        for w in warnings.iter().filter_map(|w| w.as_str()) {
            tracing::warn!("{w}");
        }
    }
    Ok(resp["spec"].as_str().unwrap_or("").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// A minimal top-level parser mirroring `main`'s `compute` arm, so the
    /// `compute volume …` surface can be arg-parsed in isolation.
    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        cmd: Cmd,
    }
    #[derive(Subcommand)]
    enum Cmd {
        Compute(ComputeArgs),
    }

    fn parse(argv: &[&str]) -> std::result::Result<ComputeCommand, clap::Error> {
        let cli = Cli::try_parse_from(std::iter::once("boatramp").chain(argv.iter().copied()))?;
        let Cmd::Compute(args) = cli.cmd;
        Ok(args.command)
    }

    #[test]
    fn parse_ephemeral_mounts_grammar_and_default_size() {
        // `<path>` ⇒ the default size; `<path>:<size>` ⇒ the explicit cap.
        let got = parse_ephemeral_mounts(&["/cache".to_string(), "/var/scratch:256".to_string()])
            .unwrap();
        assert_eq!(
            got,
            vec![
                EphemeralMount::new(
                    "/cache",
                    boatramp_core::compute::DEFAULT_EPHEMERAL_MOUNT_MIB
                ),
                EphemeralMount::new("/var/scratch", 256),
            ]
        );
        // A non-numeric trailing segment is treated as part of the path, not a size.
        assert_eq!(
            parse_ephemeral_mounts(&["/weird:dir".to_string()]).unwrap(),
            vec![EphemeralMount::new(
                "/weird:dir",
                boatramp_core::compute::DEFAULT_EPHEMERAL_MOUNT_MIB
            )]
        );
        // Empty path is rejected.
        assert!(parse_ephemeral_mounts(&[":128".to_string()]).is_err());
        assert!(parse_ephemeral_mounts(&[String::new()]).is_err());
    }

    #[test]
    fn compute_set_mount_flag_parses_and_threads_through() {
        match parse(&[
            "compute",
            "set",
            "web",
            "--image",
            "img",
            "--port",
            "8080",
            "--mount",
            "/cache:128",
            "--mount",
            "/var/scratch",
        ]) {
            Ok(ComputeCommand::Set { mount, .. }) => {
                assert_eq!(
                    mount,
                    vec!["/cache:128".to_string(), "/var/scratch".to_string()]
                );
                let parsed = parse_ephemeral_mounts(&mount).unwrap();
                assert_eq!(parsed[0], EphemeralMount::new("/cache", 128));
                assert_eq!(
                    parsed[1].size_mib,
                    boatramp_core::compute::DEFAULT_EPHEMERAL_MOUNT_MIB
                );
            }
            other => panic!("expected compute set, got {other:?}"),
        }
    }

    #[test]
    fn compute_volume_ls_and_rm_parse() {
        assert!(matches!(
            parse(&["compute", "volume", "ls"]),
            Ok(ComputeCommand::Volume(VolumeCommand::Ls))
        ));
        // `rm <name>` defaults to no force.
        match parse(&["compute", "volume", "rm", "data"]) {
            Ok(ComputeCommand::Volume(VolumeCommand::Rm { name, force })) => {
                assert_eq!(name, "data");
                assert!(!force);
            }
            other => panic!("expected volume rm, got {other:?}"),
        }
        // `--force` flips the override.
        match parse(&["compute", "volume", "rm", "data", "--force"]) {
            Ok(ComputeCommand::Volume(VolumeCommand::Rm { name, force })) => {
                assert_eq!(name, "data");
                assert!(force);
            }
            other => panic!("expected forced volume rm, got {other:?}"),
        }
        // `rm` requires a name.
        assert!(parse(&["compute", "volume", "rm"]).is_err());
    }

    #[test]
    fn compute_set_pull_secret_parses() {
        match parse(&[
            "compute",
            "set",
            "worker",
            "--image",
            "ghcr.io/acme/app:1",
            "--port",
            "8080",
            "--pull-secret",
            "ghcr-pull",
        ]) {
            Ok(ComputeCommand::Set { pull_secret, .. }) => {
                assert_eq!(pull_secret.as_deref(), Some("ghcr-pull"));
            }
            other => panic!("expected compute set, got {other:?}"),
        }
        // Omitted ⇒ None (public image / operator host match).
        match parse(&[
            "compute", "set", "web", "--image", "nginx:1", "--port", "80",
        ]) {
            Ok(ComputeCommand::Set { pull_secret, .. }) => assert!(pull_secret.is_none()),
            other => panic!("expected compute set, got {other:?}"),
        }
    }

    #[test]
    fn compute_set_backend_choice_parses_and_is_mutually_exclusive() {
        // `--prefer-backend` parses onto the Set command.
        match parse(&[
            "compute",
            "set",
            "w",
            "--image",
            "nginx:1",
            "--port",
            "80",
            "--prefer-backend",
            "docker",
        ]) {
            Ok(ComputeCommand::Set {
                prefer_backend,
                require_backend,
                ..
            }) => {
                assert_eq!(prefer_backend.as_deref(), Some("docker"));
                assert!(require_backend.is_none());
            }
            other => panic!("expected compute set, got {other:?}"),
        }
        // `--require-backend` parses too.
        match parse(&[
            "compute",
            "set",
            "w",
            "--rootfs",
            "abc",
            "--port",
            "80",
            "--require-backend",
            "firecracker",
        ]) {
            Ok(ComputeCommand::Set {
                prefer_backend,
                require_backend,
                ..
            }) => {
                assert!(prefer_backend.is_none());
                assert_eq!(require_backend.as_deref(), Some("firecracker"));
            }
            other => panic!("expected compute set, got {other:?}"),
        }
        // The two are mutually exclusive (clap `backend_choice` group).
        assert!(
            parse(&[
                "compute",
                "set",
                "w",
                "--image",
                "nginx:1",
                "--port",
                "80",
                "--prefer-backend",
                "docker",
                "--require-backend",
                "vmm",
            ])
            .is_err(),
            "--prefer-backend and --require-backend cannot be combined"
        );
    }

    #[test]
    fn compute_policy_subcommand_parses() {
        match parse(&[
            "compute",
            "policy",
            "set",
            "--project",
            "acme",
            "--allow",
            "docker",
            "--forbid",
            "vmm",
            "--prefer",
            "docker",
        ]) {
            Ok(ComputeCommand::Policy(PolicyCommand::Set {
                project,
                allow,
                forbid,
                prefer,
                priority_ceiling: _,
            })) => {
                assert_eq!(project.as_deref(), Some("acme"));
                assert_eq!(allow, vec!["docker".to_string()]);
                assert_eq!(forbid, vec!["vmm".to_string()]);
                assert_eq!(prefer.as_deref(), Some("docker"));
            }
            other => panic!("expected compute policy set, got {other:?}"),
        }
        assert!(matches!(
            parse(&["compute", "policy", "get"]),
            Ok(ComputeCommand::Policy(PolicyCommand::Get { project: None }))
        ));
        assert!(matches!(
            parse(&["compute", "policy", "rm"]),
            Ok(ComputeCommand::Policy(PolicyCommand::Rm { project: None }))
        ));
    }

    #[test]
    fn compute_registry_auth_subcommand_parses() {
        // set: project scope by default, --operator flips it; the two password sources are
        // mutually exclusive and at least one is required.
        match parse(&[
            "compute",
            "registry-auth",
            "set",
            "ghcr-pull",
            "--username",
            "bot",
            "--password-stdin",
        ]) {
            Ok(ComputeCommand::RegistryAuth(RegistryAuthCommand::Set {
                name,
                username,
                password_stdin,
                operator,
                ..
            })) => {
                assert_eq!(name, "ghcr-pull");
                assert_eq!(username, "bot");
                assert!(password_stdin && !operator);
            }
            other => panic!("expected registry-auth set, got {other:?}"),
        }
        // --operator is accepted (operator scope).
        match parse(&[
            "compute",
            "registry-auth",
            "set",
            "fleet",
            "--username",
            "bot",
            "--password",
            "p",
            "--operator",
        ]) {
            Ok(ComputeCommand::RegistryAuth(RegistryAuthCommand::Set { operator, .. })) => {
                assert!(operator);
            }
            other => panic!("expected registry-auth set --operator, got {other:?}"),
        }
        // Two password sources at once is a parse error (mutually exclusive group).
        assert!(
            parse(&[
                "compute",
                "registry-auth",
                "set",
                "x",
                "--username",
                "u",
                "--password-stdin",
                "--password",
                "p",
            ])
            .is_err()
        );
        // ls / rm, with the --operator switch.
        assert!(matches!(
            parse(&["compute", "registry-auth", "ls"]),
            Ok(ComputeCommand::RegistryAuth(RegistryAuthCommand::Ls {
                operator: false
            }))
        ));
        assert!(matches!(
            parse(&["compute", "registry-auth", "ls", "--operator"]),
            Ok(ComputeCommand::RegistryAuth(RegistryAuthCommand::Ls {
                operator: true
            }))
        ));
        assert!(matches!(
            parse(&["compute", "registry-auth", "rm", "ghcr-pull"]),
            Ok(ComputeCommand::RegistryAuth(RegistryAuthCommand::Rm {
                operator: false,
                ..
            }))
        ));
    }

    /// `--readiness-http` / `--readiness-tcp` + the timing flags build the probe; a timing flag alone
    /// is refused; no flag ⇒ no probe.
    #[test]
    fn readiness_flags_build_the_probe() {
        let args = |http: Option<&str>, tcp: bool, interval: Option<u32>| ReadinessArgs {
            readiness_http: http.map(String::from),
            readiness_tcp: tcp,
            readiness_interval_secs: interval,
            ..Default::default()
        };
        assert_eq!(args(None, false, None).probe().unwrap(), None);
        assert_eq!(
            args(Some("/healthz"), false, Some(5)).probe().unwrap(),
            Some(ReadinessProbe::http("/healthz").interval_secs(5))
        );
        assert_eq!(
            args(None, true, None).probe().unwrap(),
            Some(ReadinessProbe::tcp())
        );
        assert!(
            args(None, false, Some(5)).probe().is_err(),
            "a timing flag alone"
        );
        // Parsed from the command line, and conflicting kinds refused.
        let cli = crate::Cli::try_parse_from([
            "boatramp",
            "compute",
            "set",
            "web",
            "--image",
            "nginx",
            "--port",
            "80",
            "--readiness-http",
            "/healthz",
            "--readiness-success-threshold",
            "2",
        ]);
        assert!(cli.is_ok(), "{:?}", cli.err());
        assert!(
            crate::Cli::try_parse_from([
                "boatramp",
                "compute",
                "set",
                "web",
                "--image",
                "nginx",
                "--port",
                "80",
                "--readiness-http",
                "/healthz",
                "--readiness-tcp",
            ])
            .is_err()
        );
    }

    #[test]
    fn compute_set_startup_grace_parses_and_defaults() {
        // `--startup-grace-secs 45` parses into the field and flows into the spec.
        match parse(&[
            "compute",
            "set",
            "db",
            "--image",
            "pgvector/pgvector:pg16",
            "--port",
            "5432",
            "--startup-grace-secs",
            "45",
        ]) {
            Ok(ComputeCommand::Set {
                startup_grace_secs, ..
            }) => assert_eq!(startup_grace_secs, Some(45)),
            other => panic!("expected compute set, got {other:?}"),
        }
        // Omitted ⇒ None ⇒ the generic spec default (30) in `build_spec`.
        match parse(&[
            "compute",
            "set",
            "db",
            "--image",
            "pgvector/pgvector:pg16",
            "--port",
            "5432",
        ]) {
            Ok(ComputeCommand::Set {
                startup_grace_secs, ..
            }) => assert_eq!(startup_grace_secs, None),
            other => panic!("expected compute set, got {other:?}"),
        }

        // The Some(45) value lands in the built spec; None yields the default (30).
        let with = build_spec(
            RootSource::Image("img".into()),
            String::new(),
            1,
            256,
            5432,
            vec![],
            vec![],
            Restart::Always,
            false,
            Some(45),
            None,
            false,
            vec![],
            None,
            vec![],
            Isolation::Trusted,
            vec![],
            None,
            SpecPullPolicy::Always,
            None,
            None,
        )
        .unwrap();
        assert_eq!(with.startup_grace_secs, 45);
        let dflt = build_spec(
            RootSource::Image("img".into()),
            String::new(),
            1,
            256,
            5432,
            vec![],
            vec![],
            Restart::Always,
            false,
            None,
            None,
            false,
            vec![],
            None,
            vec![],
            Isolation::Trusted,
            vec![],
            None,
            SpecPullPolicy::Always,
            None,
            None,
        )
        .unwrap();
        assert_eq!(dflt.startup_grace_secs, 30);
    }

    #[test]
    fn compute_set_priority_flags_signal_preserve_vs_set() {
        // FIND #2 CLI wiring: `--priority-rank` is now `Option<i32>` so OMITTING every priority
        // flag is distinguishable from passing `--priority-rank 0`. No flags ⇒ all `None` ⇒ the
        // `run` arm sends `priority: None` (PRESERVE the stored priority).
        match parse(&["compute", "set", "db", "--image", "img", "--port", "80"]) {
            Ok(ComputeCommand::Set {
                priority_class,
                priority_rank,
                min_available,
                ..
            }) => {
                assert_eq!(priority_class, None);
                assert_eq!(priority_rank, None);
                assert_eq!(min_available, None);
            }
            other => panic!("expected compute set, got {other:?}"),
        }
        // An EXPLICIT `--priority-rank 0` is now a real signal (Some(0)) ⇒ `run` sends `Some` ⇒ the
        // priority is SET (to standard/0), not preserved — the previously-ambiguous case.
        match parse(&[
            "compute",
            "set",
            "db",
            "--image",
            "img",
            "--port",
            "80",
            "--priority-rank",
            "0",
        ]) {
            Ok(ComputeCommand::Set { priority_rank, .. }) => assert_eq!(priority_rank, Some(0)),
            other => panic!("expected compute set, got {other:?}"),
        }
        // Any one priority flag parses (and would make `run` send `Some`).
        match parse(&[
            "compute",
            "set",
            "db",
            "--image",
            "img",
            "--port",
            "80",
            "--priority-class",
            "system",
        ]) {
            Ok(ComputeCommand::Set {
                priority_class,
                priority_rank,
                ..
            }) => {
                assert_eq!(priority_class.as_deref(), Some("system"));
                assert_eq!(
                    priority_rank, None,
                    "an unset rank among set flags defaults to 0 in run"
                );
            }
            other => panic!("expected compute set, got {other:?}"),
        }
        // A negative rank still parses (signed, tenant-owned axis).
        match parse(&[
            "compute",
            "set",
            "db",
            "--image",
            "img",
            "--port",
            "80",
            "--priority-rank",
            "-5",
        ]) {
            Ok(ComputeCommand::Set { priority_rank, .. }) => assert_eq!(priority_rank, Some(-5)),
            other => panic!("expected compute set, got {other:?}"),
        }
    }

    #[test]
    fn compute_set_bind_kv_and_invoke_parse() {
        // `--bind kv` (site-wide) and `--bind kv:cache` (named bucket) both parse through the
        // CLI into the raw `bind` flags, then into typed `ComputeBinding`s — mirroring the
        // already-wired `sql`/`blob`/`messaging` kinds.
        match parse(&[
            "compute",
            "set",
            "worker",
            "--image",
            "ghcr.io/acme/app:1",
            "--port",
            "8080",
            "--bind",
            "kv",
            "--bind",
            "kv:cache",
            "--bind",
            "invoke",
        ]) {
            Ok(ComputeCommand::Set { bind, .. }) => {
                assert_eq!(bind, vec!["kv", "kv:cache", "invoke"]);
                let bindings = parse_bindings(&bind).expect("every flag parses");
                assert_eq!(
                    bindings,
                    vec![
                        ComputeBinding::new(BindingKind::Kv),
                        ComputeBinding::new(BindingKind::Kv).with_name("cache"),
                        // `invoke` parses like every other kind (Phase 3 — no resolver yet).
                        ComputeBinding::new(BindingKind::Invoke),
                    ]
                );
            }
            other => panic!("expected compute set, got {other:?}"),
        }
        // An unknown kind fails closed.
        assert!(parse_bindings(&["nope".to_string()]).is_err());
    }

    #[test]
    fn compute_set_bind_blob_site_share_parses_and_is_blob_only() {
        // `blob@blog` / `blob:assets@blog` parse into an explicit-site `ComputeBinding` — the
        // deliberate opt-in that replaced the dropped name-match convention.
        let bindings = parse_bindings(&["blob@blog".into(), "blob:assets@blog".into()])
            .expect("the blob site-share grammar parses");
        assert_eq!(
            bindings,
            vec![
                ComputeBinding::new(BindingKind::Blob).with_site("blog"),
                ComputeBinding::new(BindingKind::Blob)
                    .with_name("assets")
                    .with_site("blog"),
            ]
        );
        // `@<site>` is blob-only — a `kv`/`sql` site-share fails closed.
        assert!(parse_bindings(&["kv:cache@blog".into()]).is_err());
        assert!(parse_bindings(&["sql@blog".into()]).is_err());
        // An empty site after `@` fails closed.
        assert!(parse_bindings(&["blob:assets@".into()]).is_err());
    }

    /// A trailing `=<ENV_VAR>` sets a binding's `url_env`, so several named binds of one kind each
    /// reach the workload under their own names (they would otherwise collide and be refused).
    #[test]
    fn compute_set_bind_env_var_override_parses() {
        let parsed = parse_bindings(&[
            "blob:a=BLOB_A_URL".into(),
            "blob:b@blog=BLOB_B_URL".into(),
            "sql".into(),
        ])
        .unwrap();
        assert_eq!(parsed[0].url_env(), "BLOB_A_URL");
        assert_eq!(parsed[1].url_env(), "BLOB_B_URL");
        assert_eq!(parsed[1].site.as_deref(), Some("blog"));
        assert_eq!(parsed[2].url_env(), "BOATRAMP_SQL_URL");
        assert!(parse_bindings(&["blob:a=".into()]).is_err());
        let spec = |binds: &[&str]| {
            boatramp_core::compute::ComputeSpec::builder(
                boatramp_core::compute::RootSource::Image("app:1".into()),
                1,
                128,
                8080,
            )
            .bindings(
                parse_bindings(&binds.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap(),
            )
            .build()
        };
        assert!(spec(&["blob:a", "blob:b"]).validate_binding_env().is_err());
        assert!(
            spec(&["blob:a=A_URL", "blob:b=B_URL"])
                .validate_binding_env()
                .is_ok()
        );
    }

    #[test]
    fn human_size_scales_units() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(1024 * 1024), "1.0 MiB");
        assert_eq!(human_size(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn compute_status_url_is_project_routed() {
        use boatramp_core::project::DEFAULT_PROJECT;
        let server = "https://node.example";
        // Default project ⇒ the node-global, byte-identical legacy path (unchanged).
        assert_eq!(
            status_url(server, &client::project_seg(DEFAULT_PROJECT, "compute")),
            "https://node.example/api/compute/status",
        );
        // A named project ⇒ the project-scoped path `project_admin` can reach.
        assert_eq!(
            status_url(server, &client::project_seg("acme", "compute")),
            "https://node.example/api/projects/acme/compute/status",
        );
    }
}
