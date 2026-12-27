//! Compute-backend assembly (moved from the binary — node-library N2).
//!
//! Builds this node's compute [`BackendRegistry`](boatramp_core::compute::BackendRegistry)
//! and scheduler [`Node`](boatramp_core::compute::Node) inventory from the optional
//! `[compute]` config, capability-detecting Docker, native-container, and
//! embedded-VMM backends. Lives here (not in the backend-agnostic
//! `boatramp-server`) because it depends on the concrete backend crates; the
//! binary and future `assemble()` call [`build_compute`].

use std::sync::Arc;

/// The posture-scaled kernel-trust gate wired into the compute backends: it runs
/// [`boatramp_core::kernel_trust::verify_kernel`] on the staged kernel right
/// before boot. The always-on check is the content hash; under the strict
/// (multi-tenant) posture it additionally requires the pinned hash to be on the
/// static allow-list and to carry a signature — sourced from the **live fleet
/// default kernel** — verifying against a static signing key. No daemon, or a hash
/// that isn't the current signed default, has no signature source and so **fails
/// closed** under strict: the kernel does not boot.
// Built only for the embedded VMM backend, which is x86_64 Linux only.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct PostureKernelVerifier {
    strict: bool,
    signing_keys: Vec<String>,
    allowed_hashes: Vec<String>,
    daemon: Option<Arc<boatramp_server::DaemonRuntime>>,
}

// `KernelVerifier` requires `Debug`, but `DaemonRuntime` isn't `Debug` (it holds a
// lock + a `Notify`); summarise instead of recursing into it.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl std::fmt::Debug for PostureKernelVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostureKernelVerifier")
            .field("strict", &self.strict)
            .field("signing_keys", &self.signing_keys.len())
            .field("allowed_hashes", &self.allowed_hashes.len())
            .field("has_daemon", &self.daemon.is_some())
            .finish()
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl boatramp_firecracker::KernelVerifier for PostureKernelVerifier {
    // Fully-qualified: this module aliases `Result<T>` to its own error type.
    fn verify(&self, bytes: &[u8], expected_hash: &str) -> std::result::Result<(), String> {
        // The only signature we trust for this hash is the one on the current
        // fleet default kernel (the operator-vetted kernel); any other hash has no
        // signature source and fails the strict bar.
        let sig = self
            .daemon
            .as_ref()
            .and_then(|d| d.effective().default_kernel.clone())
            .filter(|dk| dk.sha256 == expected_hash)
            .and_then(|dk| dk.sig);
        let kref = boatramp_core::daemon_config::KernelRef {
            source: expected_hash.to_string(),
            sha256: expected_hash.to_string(),
            sig,
        };
        boatramp_core::kernel_trust::verify_kernel(
            bytes,
            &kref,
            self.strict,
            &self.signing_keys,
            &self.allowed_hashes,
        )
        .map_err(|e| e.to_string())
    }
}

/// The macOS-VMM twin of [`PostureKernelVerifier`], implementing
/// [`boatramp_vz::KernelVerifier`] with the identical posture-scaled trust logic
/// so the Virtualization.framework backend enforces the same verify-before-boot
/// bar as the KVM backend (the kernel is ring-0 code on either substrate).
#[cfg(target_os = "macos")]
struct VzPostureKernelVerifier {
    strict: bool,
    signing_keys: Vec<String>,
    allowed_hashes: Vec<String>,
    daemon: Option<Arc<boatramp_server::DaemonRuntime>>,
}

#[cfg(target_os = "macos")]
impl std::fmt::Debug for VzPostureKernelVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VzPostureKernelVerifier")
            .field("strict", &self.strict)
            .field("signing_keys", &self.signing_keys.len())
            .field("allowed_hashes", &self.allowed_hashes.len())
            .field("has_daemon", &self.daemon.is_some())
            .finish()
    }
}

#[cfg(target_os = "macos")]
impl boatramp_vz::KernelVerifier for VzPostureKernelVerifier {
    fn verify(&self, bytes: &[u8], expected_hash: &str) -> std::result::Result<(), String> {
        let sig = self
            .daemon
            .as_ref()
            .and_then(|d| d.effective().default_kernel.clone())
            .filter(|dk| dk.sha256 == expected_hash)
            .and_then(|dk| dk.sig);
        let kref = boatramp_core::daemon_config::KernelRef {
            source: expected_hash.to_string(),
            sha256: expected_hash.to_string(),
            sig,
        };
        boatramp_core::kernel_trust::verify_kernel(
            bytes,
            &kref,
            self.strict,
            &self.signing_keys,
            &self.allowed_hashes,
        )
        .map_err(|e| e.to_string())
    }
}

/// Whether this host can run the macOS VMM backend: **Apple silicon** (arm64) on
/// **macOS 15+** (the Virtualization.framework Linux-container floor). Detected via
/// `sysctl` — `hw.optional.arm64 == 1` and `kern.osproductversion >= 15`. macOS 26
/// is recommended (macOS 15 lacks container-to-container networking over vmnet),
/// but single-node serve works on 15, so 15 is the floor; the operator's macOS
/// version determines multi-replica cross-VM reachability, not the user surface.
#[cfg(target_os = "macos")]
fn macos_supports_vz() -> bool {
    // Apple silicon: the Virtualization.framework Linux path is arm64-only.
    if cfg!(not(target_arch = "aarch64")) {
        return false;
    }
    let major = sysctl_string("kern.osproductversion")
        .and_then(|v| v.split('.').next().and_then(|m| m.parse::<u32>().ok()));
    matches!(major, Some(m) if m >= 15)
}

/// Read a string `sysctl` by name (e.g. `kern.osproductversion`). `None` on any
/// failure — the caller treats an unreadable sysctl as "unsupported" (fail-closed).
#[cfg(target_os = "macos")]
fn sysctl_string(name: &str) -> Option<String> {
    let out = std::process::Command::new("sysctl")
        .args(["-n", name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

// ---------------------------------------------------------------------------
// Node memory-capacity detection (compute inventory `free_mem_mib`)
// ---------------------------------------------------------------------------
//
// The scheduler's fit-check is `node.free_mem_mib >= spec.mem_mib` (see
// `boatramp_core::compute::place_replicas`). That figure is set ONCE here at boot and
// advertised to placement. Historically `[compute].mem_mib == 0` (the default)
// advertised a HARDCODED 1 GiB — so on a 64 GiB box a 2 GiB workload could never place
// on ANY node, while vCPUs were (correctly) host-detected. These helpers advertise the
// node's REAL memory instead: the detected host/cgroup total minus an OS/boatramp
// reserve, still overridable by an explicit `[compute].mem_mib` pin.

/// Advertised schedulable memory (MiB) from the `[compute]` config + a detected total.
/// `cfg_mem_mib > 0` is an explicit pin, used verbatim. Otherwise advertise
/// `detected_total − reserve`, where `reserve` is `cfg_reserve_mib` when non-zero, else
/// the [`default_mem_reserve_mib`] policy. A `None` detected total (detection failed —
/// non-Linux, or `/proc` + cgroup both unreadable) falls back to the conservative
/// legacy 1 GiB, so an UNDETECTABLE host never over-advertises into OOM.
fn advertised_mem_mib(
    cfg_mem_mib: u32,
    cfg_reserve_mib: u32,
    detected_total_mib: Option<u32>,
) -> u32 {
    if cfg_mem_mib > 0 {
        return cfg_mem_mib;
    }
    let Some(total) = detected_total_mib else {
        return 1024;
    };
    let reserve = if cfg_reserve_mib > 0 {
        cfg_reserve_mib
    } else {
        default_mem_reserve_mib(total)
    };
    total.saturating_sub(reserve)
}

/// OS + boatramp memory headroom (MiB) for an auto-detected `total`: the larger of
/// 1 GiB or 1/16 (6.25%) of the total. The 1 GiB floor keeps a small node usable; the
/// fraction scales headroom on a large one (e.g. 4 GiB held back on a 64 GiB host) so
/// the node does not advertise RAM into host OOM.
fn default_mem_reserve_mib(total_mib: u32) -> u32 {
    (total_mib / 16).max(1024)
}

/// The host/cgroup memory total in MiB, cgroup-aware, or `None` when undetectable
/// (e.g. a non-Linux host where `/proc/meminfo` is absent). Takes the SMALLER of the
/// host `/proc/meminfo` `MemTotal` and the process's effective cgroup memory limit, so a
/// containerized node advertises its cgroup ceiling, never the whole host.
fn detect_total_mem_mib() -> Option<u32> {
    let host = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_meminfo_memtotal_bytes(&s));
    let cgroup = detect_cgroup_mem_limit_bytes();
    let bytes = match (host, cgroup) {
        (Some(h), Some(c)) => h.min(c),
        (Some(h), None) => h,
        (None, Some(c)) => c,
        (None, None) => return None,
    };
    Some(bytes_to_mib(bytes))
}

/// The process's effective cgroup memory limit in bytes: cgroup v2 `memory.max` (the
/// unified hierarchy) else cgroup v1 `memory/memory.limit_in_bytes`. In BOTH tiers the
/// process's OWN cgroup is resolved from `/proc/self/cgroup` first, then the mount root
/// is used as a fallback — so a containerized node reads its real per-container ceiling,
/// not the host root cgroup. `None` when neither is present or the limit is "unlimited"
/// (`max` on v2, the near-`u64::MAX` sentinel on v1).
fn detect_cgroup_mem_limit_bytes() -> Option<u64> {
    let proc_self = std::fs::read_to_string("/proc/self/cgroup").ok();
    cgroup_mem_limit_from(proc_self.as_deref(), |p| std::fs::read_to_string(p).ok())
}

/// The cgroup-tier decision logic, factored out of the `/proc` + `/sys` reads so it is
/// unit-testable without a real cgroupfs: `proc_self_cgroup` is the `/proc/self/cgroup`
/// contents (if readable) and `read` reads a `/sys/fs/cgroup/...` file (`None` on miss).
///
/// v2 is the unified hierarchy; v1 the legacy `memory` controller. Each tier reads the
/// process's OWN cgroup (resolved from `/proc/self/cgroup`) first, falling back to the
/// mount root only when that misses or parses to `None`. With a private cgroup namespace
/// (the Docker/containerd default) the process path is `/`, so the resolved read and the
/// mount-root read coincide — but with `--cgroupns=host` (Docker's default on a v1 host)
/// the mount root is the HOST ROOT cgroup = the unlimited sentinel, and reading only the
/// mount root would miss the container's real limit and over-advertise the host RAM.
fn cgroup_mem_limit_from(
    proc_self_cgroup: Option<&str>,
    read: impl Fn(&str) -> Option<String>,
) -> Option<u64> {
    // cgroup v2 (unified): the process's own `memory.max`, then the mount root.
    if let Some(path) = proc_self_cgroup.and_then(cgroup_v2_rel_path_from)
        && let Some(s) = read(&format!("/sys/fs/cgroup{path}/memory.max"))
        && let Some(b) = parse_cgroup_mem_max_v2(&s)
    {
        return Some(b);
    }
    if let Some(s) = read("/sys/fs/cgroup/memory.max")
        && let Some(b) = parse_cgroup_mem_max_v2(&s)
    {
        return Some(b);
    }
    // cgroup v1 (legacy `memory` controller): the process's own
    // `memory.limit_in_bytes`, then the mount root. The resolved read is the fix for
    // host-cgroupns over-advertise (see the doc comment above).
    if let Some(path) = proc_self_cgroup.and_then(cgroup_v1_mem_rel_path_from)
        && let Some(s) = read(&format!(
            "/sys/fs/cgroup/memory{path}/memory.limit_in_bytes"
        ))
        && let Some(b) = parse_cgroup_mem_limit_v1(&s)
    {
        return Some(b);
    }
    read("/sys/fs/cgroup/memory/memory.limit_in_bytes").and_then(|s| parse_cgroup_mem_limit_v1(&s))
}

/// A process's cgroup v2 relative path from the `/proc/self/cgroup` `0::<path>` line,
/// WITHOUT a trailing slash so the caller can build `/sys/fs/cgroup<path>/memory.max`.
/// `/` (the root) maps to the empty string. `None` when there is no v2 (`0::`) line.
fn cgroup_v2_rel_path_from(s: &str) -> Option<String> {
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let p = rest.trim();
            return Some(if p == "/" {
                String::new()
            } else {
                p.to_string()
            });
        }
    }
    None
}

/// A process's cgroup v1 `memory`-controller relative path from `/proc/self/cgroup`,
/// WITHOUT a trailing slash so the caller can build
/// `/sys/fs/cgroup/memory<path>/memory.limit_in_bytes`. Each v1 line is
/// `hierarchy-ID:controller-list:/cgroup-path`, where `controller-list` is a comma-joined
/// set that may bundle `memory` with others (e.g. `4:cpu,cpuacct,memory:/docker/abc`), so
/// the list is split on `,` and matched against `memory` exactly. `/` (the root) maps to
/// the empty string. `None` when no line carries the `memory` controller.
fn cgroup_v1_mem_rel_path_from(s: &str) -> Option<String> {
    for line in s.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(_id), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if controllers.split(',').any(|c| c == "memory") {
            let p = path.trim();
            return Some(if p == "/" {
                String::new()
            } else {
                p.to_string()
            });
        }
    }
    None
}

/// Parse `/proc/meminfo` for the `MemTotal:` line (kB) → bytes.
fn parse_meminfo_memtotal_bytes(s: &str) -> Option<u64> {
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

/// Parse a cgroup v2 `memory.max` value: a byte count, or the literal `max`
/// (unlimited ⇒ `None`).
fn parse_cgroup_mem_max_v2(s: &str) -> Option<u64> {
    let t = s.trim();
    if t == "max" {
        return None;
    }
    t.parse::<u64>().ok()
}

/// Parse a cgroup v1 `memory.limit_in_bytes` value. The v1 "unlimited" sentinel is a
/// near-`u64::MAX` number (`PAGE_COUNTER_MAX`, page-rounded), so anything at or above
/// 2^60 bytes (1 EiB) is treated as unlimited (`None`).
fn parse_cgroup_mem_limit_v1(s: &str) -> Option<u64> {
    let v: u64 = s.trim().parse().ok()?;
    if v >= (1u64 << 60) { None } else { Some(v) }
}

/// Bytes → MiB, saturating into `u32`.
fn bytes_to_mib(bytes: u64) -> u32 {
    u32::try_from(bytes / (1024 * 1024)).unwrap_or(u32::MAX)
}

/// Build this node's compute [`BackendRegistry`] + scheduler [`Node`] inventory
/// from the optional `[compute]` config. Backends
/// are **capability-detected**: a reachable Docker daemon ⇒ `docker`; Linux ⇒ the
/// native `container` backend; Linux + `/dev/kvm` ⇒ the in-process
/// `vmm-embedded` microVM backend (strongest isolation). Absent config ⇒ an empty
/// registry + a node advertising nothing, so the reconcile loop stays a no-op.
#[allow(clippy::too_many_arguments)]
pub async fn build_compute(
    cfg: Option<&crate::config::ComputeConfig>,
    storage: std::sync::Arc<dyn boatramp_core::Storage>,
    data_dir: &std::path::Path,
    node_id: u64,
    strict: bool,
    daemon: Option<Arc<boatramp_server::DaemonRuntime>>,
    // The binary the re-exec'd container/microVM workers run as; `None` ⇒ this
    // process's own executable (`current_exe`). An embedding harness points it at a
    // built `boatramp` binary so the workers find the `__sandbox`/`__vmm-run`/
    // `__vz-run` subcommands. See [`crate::node::NodeInput::worker_exe`].
    worker_exe: Option<&std::path::Path>,
    // The ONE `(project, workload)` authorized to adopt the pre-v0.46 shared legacy `data`
    // volume on this node (decided from the `databases` config — the sole managed DB, or the
    // operator-designated binding; `None` when there is none or ownership is ambiguous). Wired
    // into the native container backend so a reused deployment's data is migrated into the
    // per-workload scoped layout safely, and a contender fails closed rather than fresh-init
    // over an unclaimed neighbor's cluster. See [`crate::managed_sql::legacy_data_volume_claimant`].
    legacy_data_claimant: Option<(String, String)>,
    // The TCP ports of this node's public edge (the serve listeners) — together with the
    // configured binding-shim ports, the only host ports a compute guest may reach on the
    // host's own addresses (the per-project isolation's host guard).
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    edge_ports: std::collections::BTreeSet<u16>,
) -> (
    boatramp_core::compute::BackendRegistry,
    boatramp_core::compute::Node,
) {
    use boatramp_core::compute::{BackendKind, BackendRegistry, Node};
    // The native container backend (Linux-only, below) is the sole consumer of the legacy-data
    // claimant; reference it on non-Linux so the parameter isn't flagged unused there.
    #[cfg(not(target_os = "linux"))]
    let _ = &legacy_data_claimant;
    let mut backends: BackendRegistry = std::collections::BTreeMap::new();
    let empty_node = |id| Node {
        id,
        region: None,
        labels: std::collections::BTreeMap::new(),
        free_vcpus: 0,
        free_mem_mib: 0,
        backends: Vec::new(),
    };
    let Some(cfg) = cfg else {
        return (backends, empty_node(node_id));
    };

    // Install the operator's private-registry SSRF allow-list (U25) into the shared OCI pull
    // screen BEFORE any backend can pull. Unset ⇒ the screen stays fully block-by-default
    // (fail-closed). A malformed CIDR leaves the global at its block-all default and logs —
    // the private registry just won't resolve until the config is fixed (fail closed), rather
    // than silently installing a partial list.
    if let Err(e) =
        boatramp_firecracker::oci::install_private_registry_allowlist(&cfg.allow_private_registries)
    {
        tracing::error!(
            "invalid [compute].allow_private_registries ({e}); keeping the registry SSRF \
             screen fully block-by-default until the config is corrected"
        );
    }

    // Install the operator's registry-pull timeouts (U30) so a dead/stalling registry fails the
    // pull in bounded time instead of hanging every launch behind it. Unset ⇒ the built-in
    // defaults (10s connect / 30s idle / 120s overall on the small control-plane requests /
    // 600s overall wall-clock deadline on the whole pull — the last bounds a slow-drip registry
    // that would otherwise freeze the serial reconcile loop, a cross-tenant DoS).
    boatramp_firecracker::oci::install_registry_pull_timeouts(cfg.registry_pull_timeouts);

    // Install the operator's registry-pull byte ceilings (Security HIGH follow-up) so a
    // malicious registry cannot exhaust node memory/disk by streaming an oversize body — each
    // blob is aborted mid-download past its cap. Unset ⇒ the built-in defaults (10 GiB per blob /
    // 20 GiB per image), generous enough that no real image is refused.
    boatramp_firecracker::oci::install_registry_pull_limits(cfg.registry_pull_limits);

    // Compute-backend selection (mailroom #26): the `kubernetes` backend is used when it
    // is explicitly pinned (`[compute].backend = "kubernetes"`) OR auto-detected
    // in-cluster (`KUBERNETES_SERVICE_HOST` + a mounted ServiceAccount token, and no other
    // backend explicitly pinned). When it is used, it is the node's sole compute backend:
    // the capability-detected docker / native-container / VMM backends are suppressed (they
    // don't fit boatramp running inside a pod — see the request). Only ever true in a build
    // with the `k8s-backend` feature; otherwise the field is inspected only to warn on an
    // unbuilt selection.
    let explicit_backend = cfg.backend.as_deref().filter(|s| !s.is_empty());
    #[cfg(feature = "k8s-backend")]
    let use_k8s = match explicit_backend {
        // An explicit `[compute].backend = "kubernetes"` pin is accepted ONLY when we are
        // actually in-cluster (KUBERNETES_SERVICE_HOST + a mounted ServiceAccount token) OR
        // the operator explicitly opts in to an out-of-cluster client
        // (`[compute].k8s_allow_out_of_cluster`). Otherwise the pin is REFUSED (F6 — a pin
        // alone must not make boatramp talk to whatever cluster a stray local kubeconfig
        // happens to point at); we fall back to capability-detected backends and warn.
        Some("kubernetes") => {
            if boatramp_k8s::in_cluster() || cfg.k8s_allow_out_of_cluster {
                true
            } else {
                tracing::warn!(
                    "[compute].backend = \"kubernetes\" is pinned but this process is not \
                     running in-cluster (no KUBERNETES_SERVICE_HOST + mounted ServiceAccount \
                     token) and [compute].k8s_allow_out_of_cluster is false; REFUSING the pin \
                     (fail closed) and falling back to capability-detected backends — set \
                     k8s_allow_out_of_cluster to use an out-of-cluster kubeconfig deliberately"
                );
                false
            }
        }
        Some(_) => false, // another id ⇒ capability-detected, not pinned here
        None => boatramp_k8s::in_cluster(),
    };
    #[cfg(not(feature = "k8s-backend"))]
    let use_k8s = {
        if explicit_backend == Some("kubernetes") {
            tracing::warn!(
                "[compute].backend = \"kubernetes\" selected but this build lacks the \
                 `k8s-backend` feature; falling back to capability-detected backends"
            );
        }
        false
    };

    // Register the Kubernetes backend (its own in-cluster client) when selected/detected.
    #[cfg(feature = "k8s-backend")]
    if use_k8s {
        match boatramp_k8s::KubernetesBackend::connect(
            cfg.k8s_storage_class.clone(),
            cfg.k8s_retain_pvc,
            cfg.k8s_image_pull_secret.clone(),
            cfg.k8s_volume_snapshot_class.clone(),
            // Isolation posture (F1): multi-tenant (`strict`) drops a tenant `cap_add` and
            // forces a read-only root, mirroring the docker/container backends'
            // `with_cap_add_allowed(!strict)` / `with_writable_root_allowed(!strict)`.
            strict,
        )
        .await
        {
            Ok(k8s) => {
                backends.insert(
                    boatramp_k8s::BACKEND_ID.to_string(),
                    std::sync::Arc::new(k8s),
                );
            }
            Err(e) => tracing::warn!(%e, "kubernetes backend unavailable (selected/detected)"),
        }
    }

    // Remote docker: register only if a daemon actually answers (suppressed under k8s).
    if !use_k8s {
        match boatramp_docker::DockerBackend::connect() {
            Ok(docker) => {
                // `writable_root`, `cap_add`, and local-image reuse (`pull_policy`
                // if-not-present/never) are honored only under the single-tenant posture
                // (`!strict`); the multi-tenant guard keeps the hardened read-only root,
                // every capability dropped, and refuses local-image reuse on the shared
                // image store (F1).
                let docker = docker
                    .with_endpoint(cfg.docker_endpoint)
                    .with_volume_mode(cfg.docker_volume_mode)
                    .with_data_dir(data_dir)
                    .with_writable_root_allowed(!strict)
                    .with_cap_add_allowed(!strict)
                    .with_local_image_reuse_allowed(!strict)
                    // Multi-tenant: refuse a launch while the inter-network guard (projects'
                    // networks kept apart even after a firewall reload) cannot be installed.
                    .with_network_guard_required(strict)
                    .with_network_guard_mode(cfg.docker_network_guard)
                    .with_reap_unclaimed_legacy({
                        if cfg.reap_unclaimed_legacy {
                            tracing::warn!(
                                "compute.reap_unclaimed_legacy is ON: the backstop sweep removes \
                                 ANY docker container on this daemon named exactly like a \
                                 boatramp replica (`boatramp-<project>-<workload>-<n>`) on a \
                                 boatramp project network, or carrying boatramp's labels without \
                                 an owner, that no record here claims — including one you \
                                 created yourself, or another installation's on a shared daemon"
                            );
                        }
                        cfg.reap_unclaimed_legacy
                    })
                    .with_internal_dns_domain(&cfg.dns_domain)
                    // Node-global guest-log secret redaction (System·Admin opt-out; on by
                    // default). Never a tenant knob. The admission gate (tier 2) decides whether
                    // a per-project opt-out is honored — default off.
                    .with_guest_log_redaction(cfg.redact_guest_log_secrets)
                    .with_per_project_redaction_override(cfg.allow_per_project_redaction_override)
                    .with_ephemeral_timeout(std::time::Duration::from_secs(
                        cfg.docker_ephemeral_timeout_secs,
                    ));
                if docker.reachable().await {
                    backends.insert("docker".to_string(), std::sync::Arc::new(docker));
                } else {
                    tracing::debug!("no reachable docker daemon; skipping docker backend");
                }
            }
            Err(e) => tracing::debug!(%e, "docker backend unavailable"),
        }
    } // end `if !use_k8s` (docker suppressed under the kubernetes backend)

    // Ensure the shared compute bridge exists before the backends that enslave a
    // veth/tap to it. boatramp creates it itself over netlink (needs `CAP_NET_ADMIN`)
    // rather than requiring the operator to pre-create it — so a stock image on a fresh
    // host is turnkey. If it can't be created, the container + embedded-VMM backends are
    // skipped rather than advertised and then failing at launch on the missing bridge.
    // The SINGLE shared IP authority for the compute bridge/subnet (A5): every backend
    // that places a guest on `cfg.bridge` (the native container backend's veths + the
    // embedded-VMM backend's taps) draws from and releases to this ONE pool, so two
    // backends on the same L2 can never be handed the same address. Built once here and
    // injected (a clone) into each. `None` if the subnet is malformed (both backends are
    // then skipped, same as before).
    #[cfg(target_os = "linux")]
    let shared_ip_authority: Option<boatramp_core::ipam::IpAuthority> =
        match boatramp_core::ipam::IpAuthority::new(&cfg.subnet) {
            // Release quarantine (U17): hold a just-released guest IP out of the fresh
            // allocation scan for a cooldown, so a reissued IP — and its deterministic
            // MAC = f(IP) — can't instantly route a new tenant into a prior tenant's
            // stale-peer traffic. The stable-relaunch path (a replica reclaiming its own
            // free address) bypasses it, so a container's endpoint stays stable across a
            // stop+relaunch. Shared by both co-located backends on this bridge/subnet.
            Ok(a) => Some(a.with_release_cooldown(std::time::Duration::from_secs(30))),
            Err(e) => {
                tracing::warn!(%e, subnet = %cfg.subnet, "bad compute subnet; container + embedded-VMM backends disabled");
                None
            }
        };
    // The ONE per-project isolation table for the compute bridge, shared by every backend whose
    // guests sit on it (container veths + embedded-VMM taps): each contributes its slice, the
    // table is rendered from the union (see `boatramp_firecracker::isolation`).
    #[cfg(target_os = "linux")]
    let isolation_fabric: Option<boatramp_firecracker::isolation::IsolationFabric> =
        shared_ip_authority.as_ref().map(|a| {
            boatramp_firecracker::isolation::IsolationFabric::new(&cfg.subnet, a.gateway())
                .with_host_services(&cfg.bridge, guest_host_ports(cfg, &edge_ports))
                .with_bridge_conntrack(bridge_conntrack_available())
        });
    // Under the kubernetes backend, skip the bridge entirely — the native container +
    // embedded-VMM backends are suppressed, and creating a host bridge inside a pod is
    // neither possible (no CAP_NET_ADMIN) nor wanted.
    #[cfg(target_os = "linux")]
    let bridge_ready = if use_k8s {
        false
    } else {
        match &shared_ip_authority {
            Some(authority) => {
                match boatramp_container::ensure_bridge(
                    &cfg.bridge,
                    authority.gateway(),
                    authority.prefix_len(),
                )
                .await
                {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::warn!(%e, bridge = %cfg.bridge, "could not create the compute bridge (need CAP_NET_ADMIN); container + embedded-VMM backends disabled");
                        false
                    }
                }
            }
            None => false,
        }
    };

    // Native container backend (Linux only).
    #[cfg(target_os = "linux")]
    if bridge_ready {
        // Per-port L2/L3 anti-spoof posture-gate: the container veths share the node bridge
        // with the (anti-spoofed) VMM taps + every sibling (incl. managed Postgres), so each
        // veth needs a per-port nftables filter or a malicious container can ARP/source-IP
        // spoof a neighbor. Probe whether nft is usable ONCE here, then fail-closed on a
        // multi-tenant host that can't install it (refuse launches) and warn-and-proceed on a
        // single-tenant (operator-trusted) one. This is what makes retrofitting the filter
        // onto the production backend safe on nft-less hosts.
        let antispoof = match boatramp_container::probe_nft_bridge() {
            Ok(()) => boatramp_container::AntiSpoof::Enforced,
            Err(e) if strict => {
                tracing::error!(
                    reason = %e,
                    "multi-tenant node: nftables bridge anti-spoof is UNAVAILABLE; the native \
                     container backend will REFUSE every launch (a container veth cannot be \
                     given per-port L2 isolation from its neighbors on the shared bridge, nor \
                     per-project L3 isolation from other projects' containers). \
                     Install nftables and grant this node CAP_NET_ADMIN, or run it single-tenant."
                );
                boatramp_container::AntiSpoof::RefuseMultiTenant
            }
            Err(e) => {
                tracing::warn!(
                    reason = %e,
                    "single-tenant node: nftables bridge anti-spoof is unavailable; container \
                     veths will have NO per-port L2/L3 anti-spoof and NO per-project L3 \
                     isolation (operator-trusted posture: one tenant owns every project). \
                     A MULTI-TENANT host REQUIRES nftables + CAP_NET_ADMIN for this backend."
                );
                boatramp_container::AntiSpoof::DisabledSingleTenant
            }
        };
        match worker_exe.map_or_else(std::env::current_exe, |p| Ok(p.to_path_buf())) {
            Ok(self_exe) => match boatramp_container::ContainerBackend::new(
                storage.clone(),
                data_dir.to_path_buf(),
                cfg.bridge.clone(),
                &cfg.subnet,
                self_exe,
            ) {
                Ok(c) => {
                    // The per-veth anti-spoof posture decided above (fail-closed on a
                    // multi-tenant nft-less host).
                    let c = c.with_antispoof(antispoof);
                    // Single-tenant posture (`!strict`) may honor `cap_add`; multi-tenant
                    // keeps every capability dropped.
                    let c = c.with_cap_add_allowed(!strict);
                    // Node-global guest-log secret redaction (System·Admin opt-out; on by
                    // default). Never a tenant knob. The admission gate (tier 2) decides whether
                    // a per-project opt-out is honored — default off.
                    let c = c
                        .with_guest_log_redaction(cfg.redact_guest_log_secrets)
                        .with_per_project_redaction_override(
                            cfg.allow_per_project_redaction_override,
                        );
                    // Point each container's resolv.conf at the internal DNS on the
                    // bridge gateway when the resolver is enabled (default on). The
                    // node starts the resolver task (see `spawn_internal_dns`); the
                    // two must agree on the domain, so both read `compute.dns_domain`.
                    let c = c.with_internal_dns(cfg.internal_dns.then(|| cfg.dns_domain.clone()));
                    // Share the ONE bridge/subnet IP authority (A5) so a co-located
                    // embedded-VMM guest and a container can never get the same address.
                    let c = match &shared_ip_authority {
                        Some(a) => c.with_ip_authority(a.clone()),
                        None => c,
                    };
                    // ONE per-project isolation table with the co-located embedded VMM.
                    let c = match &isolation_fabric {
                        Some(f) => c.with_isolation_fabric(f.clone()),
                        None => c,
                    };
                    // Air-gap override for project export/import's `run_ephemeral`: map
                    // specific client images to a PRELOADED rootfs (no registry pull).
                    // Empty (default) keeps the on-demand OCI pull+build path.
                    let c = c.with_client_image_rootfs(cfg.client_image_rootfs.clone());
                    // Multi-tenant posture: refuse an unauthenticated on-demand pull of a mutable
                    // client-image tag for `run_ephemeral` — require a preloaded (air-gap) image or
                    // an `@sha256:`-pinned ref, so a registry/MITM cannot substitute an image that
                    // would run with the managed-DB credential + egress (M1).
                    let c = c.with_require_pinned_client_image(strict);
                    // Authorize the ONE workload (if any) that may adopt the pre-v0.46 shared
                    // legacy `data` volume, so a reused deployment's managed-DB data is migrated
                    // into the per-(project, workload) scoped layout safely and a non-owner fails
                    // closed instead of fresh-initializing over an unclaimed neighbor's cluster.
                    let c = c.with_legacy_data_claimant(legacy_data_claimant.clone());
                    // Reclaim one-shot cgroups orphaned by a hard crash mid-export/import (L2).
                    c.sweep_orphaned_ephemeral_cgroups();
                    backends.insert("container".to_string(), std::sync::Arc::new(c));
                }
                Err(e) => tracing::warn!(%e, "container backend unavailable"),
            },
            Err(e) => tracing::warn!(%e, "current_exe for container backend"),
        }
    }
    // Embedded VMM backend (Linux + x86_64 + `/dev/kvm`): in-process microVMs, no
    // external `firecracker` binary — the strongest isolation when KVM is available.
    // Like the container backend it enslaves each tap to `cfg.bridge` (ensured above,
    // hence the `bridge_ready` gate). The embedded VMM is KVM-x86-specific, so this is
    // x86_64-only; boatramp
    // still serves on linux/aarch64 (with the container backend, no embedded VMM).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if bridge_ready && std::path::Path::new("/dev/kvm").exists() {
        match (
            worker_exe.map_or_else(std::env::current_exe, |p| Ok(p.to_path_buf())),
            boatramp_core::ipam::IpPool::new(&cfg.subnet),
        ) {
            (Ok(self_exe), Ok(pool)) => {
                let gateway = pool.gateway().to_string();
                // Verify-before-boot gate for every kernel this backend stages.
                let verifier: Arc<dyn boatramp_firecracker::KernelVerifier> =
                    Arc::new(PostureKernelVerifier {
                        strict,
                        signing_keys: cfg.kernel_signing_pubkeys.clone(),
                        allowed_hashes: cfg.kernel_allowed_hashes.clone(),
                        daemon: daemon.clone(),
                    });
                match boatramp_firecracker::EmbeddedVmmBackend::new(
                    storage.clone(),
                    self_exe, // re-exec'd as `__vmm-run` per VM (jailed subprocess)
                    data_dir.to_path_buf(),
                    cfg.bridge.clone(),
                    gateway,
                    &cfg.subnet,
                    verifier,
                ) {
                    Ok(vmm) => {
                        // Share the ONE bridge/subnet IP authority with the co-located
                        // container backend (A5): both draw from and release to one pool,
                        // so a tap and a veth on the same L2 never collide on an address.
                        let vmm = match &shared_ip_authority {
                            Some(a) => vmm.with_ip_authority(a.clone()),
                            None => vmm,
                        };
                        let vmm = match &isolation_fabric {
                            Some(f) => vmm.with_isolation_fabric(f.clone()),
                            None => vmm,
                        };
                        // Boot sweep (U17): SIGKILL prior-incarnation `__vmm-run` workers
                        // (orphaned microVMs still holding taps after a node crash) and
                        // delete their stale `tap-*` devices + anti-spoof tables BEFORE
                        // the reconcile loop allocates — the in-memory registry doesn't
                        // survive a restart. Best-effort; mirrors the container backend's
                        // startup cgroup sweep.
                        vmm.sweep_orphans();
                        backends.insert("vmm-embedded".to_string(), std::sync::Arc::new(vmm));
                    }
                    Err(e) => tracing::warn!(%e, "embedded VMM backend unavailable"),
                }
            }
            (Err(e), _) => tracing::warn!(%e, "current_exe for VMM backend"),
            (_, Err(e)) => tracing::warn!(%e, "bad compute subnet for VMM backend"),
        }
    } else {
        tracing::debug!("no /dev/kvm; skipping embedded VMM backend");
    }

    // macOS-native VMM backend (Apple silicon + macOS): each replica is a Linux
    // microVM under Virtualization.framework, run by a re-exec'd `__vz-run`
    // worker. Strong isolation (VmKvm), matching the KVM backend's user surface.
    // Capability-detected + log-skipped on Intel / older macOS, exactly like the
    // `/dev/kvm` check gates the Linux VMM.
    #[cfg(target_os = "macos")]
    if macos_supports_vz() && !use_k8s {
        match (
            worker_exe.map_or_else(std::env::current_exe, |p| Ok(p.to_path_buf())),
            boatramp_core::ipam::IpPool::new(&cfg.subnet),
        ) {
            (Ok(self_exe), Ok(_pool)) => {
                let verifier: Arc<dyn boatramp_vz::KernelVerifier> =
                    Arc::new(VzPostureKernelVerifier {
                        strict,
                        signing_keys: cfg.kernel_signing_pubkeys.clone(),
                        allowed_hashes: cfg.kernel_allowed_hashes.clone(),
                        daemon: daemon.clone(),
                    });
                match boatramp_vz::VzBackend::new(
                    storage.clone(),
                    self_exe, // re-exec'd as `__vz-run` per VM
                    data_dir.to_path_buf(),
                    &cfg.subnet, // the vmnet range (e.g. 192.168.64.0/24); `.1` = gateway
                    verifier,
                ) {
                    // `writable_root` honored only under the single-tenant posture.
                    Ok(vz) => {
                        // The vz backend keeps its own private IP authority (A5): on macOS
                        // it is the sole compute backend on the vmnet segment (no native
                        // container / KVM backend to share with), so there is nothing to
                        // collide with. It still accepts a shared authority via
                        // `with_ip_authority` for a uniform surface.
                        let vz = vz.with_writable_root_allowed(!strict);
                        backends.insert("vmm-vz".to_string(), std::sync::Arc::new(vz));
                    }
                    Err(e) => tracing::warn!(%e, "macOS VMM backend unavailable"),
                }
            }
            (Err(e), _) => tracing::warn!(%e, "current_exe for macOS VMM backend"),
            (_, Err(e)) => tracing::warn!(%e, "bad compute subnet for macOS VMM backend"),
        }
    } else {
        tracing::debug!("not Apple silicon + macOS 15+; skipping macOS VMM backend");
    }

    let _ = (&storage, data_dir); // used only on Linux/macOS (container / VMM backends)
    // The kernel-trust verifier is wired for the embedded VMM (x86_64 Linux) and
    // the macOS VMM; silence `strict`/`daemon` on the platforms that wire neither
    // (linux/aarch64, and any non-Linux non-macOS host).
    #[cfg(not(any(all(target_os = "linux", target_arch = "x86_64"), target_os = "macos")))]
    let _ = (strict, &daemon);

    let free_vcpus = if cfg.vcpus > 0 {
        cfg.vcpus
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1)
    };
    // Advertise the node's REAL schedulable memory: `cfg.mem_mib == 0` (the default)
    // auto-detects the host/cgroup total minus a reserve (see `advertised_mem_mib`); a
    // non-zero value is an explicit pin. Before this, `0` advertised a hardcoded 1 GiB
    // regardless of host RAM, so any workload needing > 1 GiB failed the scheduler's
    // `free_mem >= need_mem` fit-check on EVERY node — even a 64 GiB box.
    let detected_total_mib = detect_total_mem_mib();
    let free_mem_mib = advertised_mem_mib(cfg.mem_mib, cfg.mem_reserve_mib, detected_total_mib);
    if free_mem_mib == 0 {
        tracing::warn!(
            ?detected_total_mib,
            reserve_mib = cfg.mem_reserve_mib,
            "advertised schedulable compute memory is 0 MiB — the detected host/cgroup \
             total minus the reserve headroom leaves nothing; pin [compute].mem_mib or \
             lower [compute].mem_reserve_mib"
        );
    }
    let advertised: Vec<BackendKind> = backends
        .iter()
        .map(|(id, b)| {
            let caps = b.capabilities();
            // Source + credential support comes from the backend itself so the
            // scheduler's placement gate can never drift from the backend's real
            // `materialize` contract (which `RootSource` kinds it runs, whether it
            // applies a per-project registry pull credential).
            let support = b.source_support();
            BackendKind::new(id.clone(), caps.isolation)
                .with_persistent_volumes(caps.persistent_volumes)
                .with_scale_to_zero(caps.scale_to_zero)
                .with_accepted_sources(support.accepted_sources)
                .with_private_registry_credential(support.private_registry_credential)
                .with_primary_source(support.primary_source)
        })
        .collect();
    tracing::info!(backends = ?advertised, free_vcpus, free_mem_mib, "compute node inventory");
    let node = Node {
        id: node_id,
        region: cfg.region.clone(),
        labels: std::collections::BTreeMap::new(),
        free_vcpus,
        free_mem_mib,
        backends: advertised,
    };
    (backends, node)
}

/// Adopt the IPs of already-running replicas into each compute backend's
/// fresh-on-boot IP pool, so the backend reserves live addresses before the
/// reconcile loop allocates any new one. Reads every persisted replica across all
/// projects, parses each endpoint's IPv4 address (from the routable endpoint host,
/// falling back to the `<ip>:<port>` `backend_ref`), groups them by backend, and
/// hands each backend the `(workload, replica, ip)` tuples for its own replicas.
///
/// Only backends with a per-node IP pool act on it (the native `container` backend);
/// the rest default to a no-op, and any endpoint outside a backend's own subnet is
/// skipped by the pool. This is the startup half of the container-IP collision fix:
/// without it, a fresh pool would re-hand a live `10.0.0.x` to a different workload,
/// and a relaunch would move a replica's endpoint. A read failure is logged and
/// adoption is skipped (the reconcile still runs — it just can't guarantee stability
/// this boot), so a transient KV hiccup never blocks serving.
pub async fn adopt_running_replica_ips(
    deploy: &boatramp_core::deploy::DeployStore,
    backends: &boatramp_core::compute::BackendRegistry,
) {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    let states = match deploy.list_all_replica_states().await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(%e, "could not read replica states for IP adoption; \
                             the reconcile loop starts without adopting in-use IPs");
            return;
        }
    };
    // (project, workload, replica, ip) grouped by the backend that owns the replica.
    // The project is the first dimension of the IPAM key, so two projects' same-named
    // workloads never share a slot; `list_all_replica_states` already backfilled it
    // onto the handle from the KV key. Both a Running and a parked (Zero) replica hold
    // their endpoint address — a Zero replica's IP is reserved for its wake — so adopt
    // them alike.
    let mut by_backend: BTreeMap<String, Vec<(String, String, u32, Ipv4Addr)>> = BTreeMap::new();
    for st in &states {
        let ip = st.endpoint.host.parse::<Ipv4Addr>().ok().or_else(|| {
            st.handle
                .backend_ref
                .split(':')
                .next()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
        });
        if let Some(ip) = ip {
            by_backend.entry(st.backend.clone()).or_default().push((
                st.handle.project.clone(),
                st.handle.workload.clone(),
                st.handle.replica,
                ip,
            ));
        }
    }
    for (backend_id, replicas) in by_backend {
        if let Some(backend) = backends.get(&backend_id) {
            backend.reserve_in_use(&replicas).await;
            tracing::info!(
                backend = %backend_id,
                count = replicas.len(),
                "adopted in-use compute IPs into the backend pool"
            );
        }
    }
}

/// Start the per-project **internal DNS** resolver task when it is enabled and the
/// container backend + bridge are active. Binds UDP `gateway:53` (the bridge
/// gateway the container backend assigns), forwarding non-internal queries to
/// `compute.dns_upstream`. Returns the detached task handle, or `None` when the
/// resolver is off, the container backend isn't present (nothing to serve names
/// for), or the subnet/upstream is malformed. Linux-only: it binds a socket and is
/// meaningful only where the container/bridge code runs; a non-Linux node returns
/// `None` (the seam is compiled out).
#[cfg(target_os = "linux")]
pub fn spawn_internal_dns(
    cfg: Option<&crate::config::ComputeConfig>,
    backends: &boatramp_core::compute::BackendRegistry,
    deploy: &boatramp_core::deploy::DeployStore,
) -> Option<tokio::task::JoinHandle<()>> {
    let cfg = cfg?;
    // Off by config, or no container backend on this node (the resolver only serves
    // names for co-located containers).
    if !cfg.internal_dns || !backends.contains_key("container") {
        return None;
    }
    let gateway = match boatramp_core::ipam::IpPool::new(&cfg.subnet) {
        Ok(pool) => pool.gateway(),
        Err(e) => {
            tracing::warn!(%e, subnet = %cfg.subnet, "internal DNS: bad compute subnet; resolver not started");
            return None;
        }
    };
    let upstream: std::net::SocketAddr = match cfg.dns_upstream.parse() {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(%e, upstream = %cfg.dns_upstream, "internal DNS: bad dns_upstream (want host:port); resolver not started");
            return None;
        }
    };
    let source: std::sync::Arc<dyn boatramp_container::dns_server::InternalDnsSource> =
        std::sync::Arc::new(DeployDnsSource::new(deploy.clone()));
    let domain = cfg.dns_domain.clone();
    // Shared managed-database names resolve to the relay on the gateway when the node runs it.
    let db_relay = cfg.db_relay;
    Some(tokio::spawn(async move {
        if let Err(e) =
            boatramp_container::dns_server::serve(gateway, upstream, domain, source, db_relay).await
        {
            tracing::warn!(%e, "internal DNS resolver exited (bind/setup error); \
                                guests keep their static resolv.conf peers");
        }
    }))
}

/// Non-Linux stub: no internal DNS resolver (the container/bridge seam is Linux-only).
#[cfg(not(target_os = "linux"))]
pub fn spawn_internal_dns(
    _cfg: Option<&crate::config::ComputeConfig>,
    _backends: &boatramp_core::compute::BackendRegistry,
    _deploy: &boatramp_core::deploy::DeployStore,
) -> Option<tokio::task::JoinHandle<()>> {
    None
}

/// The internal-DNS control-plane source (Linux): snapshots the co-located fleet
/// from the [`DeployStore`](boatramp_core::deploy::DeployStore) replica state into
/// the two maps the resolver needs — IP → `(project, workload)` (the source-IP
/// reverse map, from **every** replica so an unknown source is recognised as such)
/// and `(project, workload)` → healthy replica IPs (the name → IP forward map,
/// mirroring [`DeployEndpointResolver`](crate::managed_sql::DeployEndpointResolver)'s
/// healthy-running filter). A workload resolves ONLY to its own project's healthy
/// replicas; the isolation scoping itself lives in the pure resolver, which keys
/// its answer by the source IP's project.
#[cfg(target_os = "linux")]
pub struct DeployDnsSource {
    deploy: boatramp_core::deploy::DeployStore,
}

#[cfg(target_os = "linux")]
impl DeployDnsSource {
    /// Build over the control-plane store.
    pub fn new(deploy: boatramp_core::deploy::DeployStore) -> Self {
        Self { deploy }
    }
}

#[cfg(target_os = "linux")]
#[async_trait::async_trait]
impl boatramp_container::dns_server::InternalDnsSource for DeployDnsSource {
    async fn snapshot(&self) -> boatramp_container::dns_server::DnsFleet {
        use boatramp_container::dns::ResolvedAddrs;
        use boatramp_container::dns_server::DnsFleet;
        use boatramp_core::compute::ReplicaPhase;
        use std::net::Ipv4Addr;

        let mut fleet = DnsFleet::default();
        let states = match self.deploy.list_all_replica_states().await {
            Ok(s) => s,
            Err(e) => {
                // A transient KV hiccup ⇒ an empty snapshot: every query is then
                // forward-only (no internal answer, no cross-tenant leak) — fail safe.
                tracing::warn!(%e, "internal DNS: could not read replica states; \
                                    answering forward-only this query");
                return fleet;
            }
        };
        for st in &states {
            // Parse the replica's bridge IP from its endpoint host (fall back to the
            // `<ip>:<port>` backend_ref, like the IP-adoption path).
            let v4 = st.endpoint.host.parse::<Ipv4Addr>().ok().or_else(|| {
                st.handle
                    .backend_ref
                    .split(':')
                    .next()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
            });
            let Some(ip) = v4 else { continue };
            let key = (st.handle.project.clone(), st.handle.workload.clone());
            // Reverse map: EVERY replica (running or parked) owns its IP, so a source
            // that is a real container is always recognised (never treated as unknown
            // and answered internal names it shouldn't be — the isolation depends on
            // this being complete). Keyed by the real workload (source identity / project
            // scoping); the FORWARD map below keys by the DNS alias instead.
            fleet.owners.insert(ip, key);
            // Forward map: only a healthy, running replica is a valid answer target
            // (matches DeployEndpointResolver — a parked/unhealthy replica is not a
            // live endpoint). Ordered by replica index (primary-first) via the KV
            // list order that `list_all_replica_states` preserves per workload. The
            // compute bridge is IPv4 today, so every endpoint is an `A` record; a
            // future v6 bridge would populate `ResolvedAddrs::v6` here.
            // Answerability gate (v0.45.0): only a `Provisioned` replica is a valid
            // answer target — a workload whose post-launch actions have not completed (a
            // managed DB still provisioning, or one in `ProvisionFailed`, or a generic
            // workload whose `post_launch` Exec has not finished) is NOT answered, so the
            // fabric never routes to a not-yet-ready upstream. This is the strict default
            // across ALL workloads; a generic healthy workload reaches `Provisioned`
            // immediately, so it is unchanged. (Per-DB relaxation of answerability to
            // `service_ready` needs the node-global DNS source to become config-aware —
            // a follow-up; routing + migration are already per-DB-configurable.)
            if st.phase == ReplicaPhase::Running && st.healthy && st.readiness.is_provisioned() {
                // Forward map KEY is the workload's DNS ALIAS ([`managed_db_alias`]) — the SAME
                // short, RFC-1035-valid label a consumer's injected DSN host carries (and the docker
                // backend publishes). Identity for a name ≤ 63 octets (every short / non-managed-DB
                // workload is byte-unchanged), so this only affects a `Single` managed-DB workload
                // whose name exceeds 63 octets — which cannot be a DNS label on ANY backend (the
                // 63-octet cap is RFC 1035, enforced in the DNS wire format itself), so resolving it
                // by its alias is the only form that works here too.
                let dns_key = (
                    st.handle.project.clone(),
                    boatramp_core::compute::managed_db_alias(&st.handle.workload),
                );
                fleet
                    .addrs
                    .entry(dns_key)
                    .or_insert_with(ResolvedAddrs::default)
                    .v4
                    .push(ip);
            }
        }
        fleet
    }
}

/// Whether bridge connection tracking works here (the one-shots' reply rules need it), probed
/// once at startup; an alert when it does not (those grants are then off).
#[cfg(target_os = "linux")]
fn bridge_conntrack_available() -> bool {
    match boatramp_firecracker::isolation::probe_bridge_conntrack() {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(
                %e,
                "compute isolation: bridge connection tracking is unavailable — project \
                 export/import one-shots cannot reach their database until `nf_conntrack_bridge` \
                 is loaded (fail closed)"
            );
            false
        }
    }
}

/// The TCP ports a compute guest may reach on the host's own addresses: the configured
/// binding shims' ports and the public edge's (the internal DNS on the gateway is always allowed).
#[cfg(target_os = "linux")]
fn guest_host_ports(
    cfg: &crate::config::ComputeConfig,
    edge_ports: &std::collections::BTreeSet<u16>,
) -> std::collections::BTreeSet<u16> {
    let mut ports = edge_ports.clone();
    for url in [
        &cfg.sql_shim_url,
        &cfg.blob_shim_url,
        &cfg.kv_shim_url,
        &cfg.messaging_shim_url,
    ]
    .into_iter()
    .flatten()
    {
        if let Some(port) = url_port(url) {
            ports.insert(port);
        }
    }
    // The database relay listens on the gateway, one port per shared server.
    if cfg.db_relay
        && let Some(range) = crate::config::parse_db_relay_ports(&cfg.db_relay_ports)
    {
        ports.extend(range);
    }
    ports
}

/// The port of an `http(s)://host[:port][/…]` URL (the scheme default when absent).
#[cfg(target_os = "linux")]
fn url_port(url: &str) -> Option<u16> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let explicit = if let Some(v6) = hostport.strip_prefix('[') {
        v6.split_once("]:").map(|(_, p)| p)
    } else {
        hostport.rsplit_once(':').map(|(_, p)| p)
    };
    match explicit {
        Some(p) => p.parse().ok(),
        None => match scheme {
            "http" => Some(80),
            "https" => Some(443),
            _ => None,
        },
    }
}

/// The node's [`ComputeExec`](boatramp_core::compute::ComputeExec): resolve a
/// workload's running replica from the control-plane state, pick its backend, and
/// run the command inside it. Backs `POST /api/compute/{name}/exec`; the API gates
/// it behind the `allow_compute_exec` posture. Only the shared-kernel backends
/// (native `container`, remote `docker`) actually implement
/// [`ComputeBackend::exec`](boatramp_core::compute::ComputeBackend::exec); the rest
/// surface as [`ExecError::Unsupported`](boatramp_core::compute::ExecError).
pub struct NodeComputeExec {
    backends: boatramp_core::compute::BackendRegistry,
    deploy: boatramp_core::deploy::DeployStore,
}

impl NodeComputeExec {
    /// Build over this node's compute backends + the control-plane store. The
    /// registry is a cheap `BTreeMap` of `Arc` backends (clone it before the
    /// reconcile loop consumes the original).
    pub fn new(
        backends: boatramp_core::compute::BackendRegistry,
        deploy: boatramp_core::deploy::DeployStore,
    ) -> Self {
        Self { backends, deploy }
    }
}

#[async_trait::async_trait]
impl boatramp_core::compute::ComputeExec for NodeComputeExec {
    async fn exec(
        &self,
        project: &str,
        workload: &str,
        argv: &[String],
        stdin: Option<&[u8]>,
    ) -> Result<boatramp_core::compute::ExecOutput, boatramp_core::compute::ExecError> {
        use boatramp_core::compute::{BackendError, ExecError, Readiness, ReplicaPhase};
        use boatramp_core::project::ProjectRef;
        let states = self
            .deploy
            .list_replica_states(ProjectRef::new(project), workload)
            .await
            .map_err(|e| ExecError::Other(e.to_string()))?;
        // A running replica — prefer a healthy one, else any running (a just-launched
        // DB may not be health-marked yet but can still accept an exec). A `LaunchFailed`
        // marker is `phase=Running` but has NO live container (empty `backend_ref`), so it
        // must be excluded from the fallback too — otherwise an exec against a workload whose
        // only replica is a launch-failure marker would try to exec into a nonexistent
        // container instead of returning the clean `NoReplica`. (Mirrors how the DNS/endpoint
        // selectors already gate it out via `readiness`.)
        let running = |s: &&boatramp_core::compute::ObservedInstance| {
            s.phase == ReplicaPhase::Running
                && !matches!(s.readiness, Readiness::LaunchFailed { .. })
        };
        let target = states
            .iter()
            .find(|s| running(s) && s.healthy)
            .or_else(|| states.iter().find(running))
            .ok_or_else(|| ExecError::NoReplica(workload.to_string()))?;
        let backend = self
            .backends
            .get(&target.backend)
            .ok_or_else(|| ExecError::Unsupported(target.backend.clone()))?;
        match backend.exec(&target.handle, argv, stdin).await {
            Ok(out) => Ok(out),
            Err(BackendError::Unsupported) => Err(ExecError::Unsupported(target.backend.clone())),
            Err(e) => Err(ExecError::Other(e.to_string())),
        }
    }
}

/// The node's [`ComputeControl`](boatramp_core::compute::ComputeControl): restart a
/// replica (stop it + drop its observed state so the reconcile loop relaunches it).
/// Backs `POST /api/compute/maintenance/restart` (admin-scoped). Resolves the target
/// replica's backend from its persisted state and calls
/// [`ComputeBackend::stop`](boatramp_core::compute::ComputeBackend::stop); the server
/// nudges the reconcile loop afterwards so relaunch is prompt.
pub struct NodeComputeControl {
    backends: boatramp_core::compute::BackendRegistry,
    deploy: boatramp_core::deploy::DeployStore,
}

impl NodeComputeControl {
    /// Build over this node's compute backends + the control-plane store. Clone the
    /// registry before the reconcile loop consumes the original.
    pub fn new(
        backends: boatramp_core::compute::BackendRegistry,
        deploy: boatramp_core::deploy::DeployStore,
    ) -> Self {
        Self { backends, deploy }
    }
}

#[async_trait::async_trait]
impl boatramp_core::compute::ComputeControl for NodeComputeControl {
    async fn restart(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
    ) -> Result<bool, boatramp_core::compute::ControlError> {
        use boatramp_core::compute::{BackendError, ControlError};
        use boatramp_core::project::ProjectRef;
        let pref = ProjectRef::new(project);
        let states = self
            .deploy
            .list_replica_states(pref, workload)
            .await
            .map_err(|e| ControlError::Other(e.to_string()))?;
        let Some(target) = states.iter().find(|s| s.handle.replica == replica) else {
            return Ok(false);
        };
        let backend = self
            .backends
            .get(&target.backend)
            .ok_or_else(|| ControlError::Unsupported(target.backend.clone()))?;
        // Stop the replica, then drop its observed state so the reconcile loop sees
        // desired > observed and launches a fresh one (re-running IPAM). `stop` is
        // idempotent, so a half-gone replica still converges.
        match backend.stop(&target.handle).await {
            Ok(()) => {}
            Err(BackendError::Unsupported) => {
                return Err(ControlError::Unsupported(target.backend.clone()));
            }
            Err(e) => return Err(ControlError::Other(e.to_string())),
        }
        self.deploy
            .delete_replica_state(pref, workload, replica)
            .await
            .map_err(|e| ControlError::Other(e.to_string()))?;
        Ok(true)
    }
}

/// The node's [`ComputeVolumes`](boatramp_core::compute::ComputeVolumes): list +
/// reclaim persistent volumes. Backs `GET /api/compute/volumes` +
/// `DELETE /api/compute/volumes/{name}` (admin-scoped). Lists every
/// volume-capable backend's on-node volumes, flags which are still referenced by a
/// registered workload's active spec (in use vs orphaned), and refuses to remove
/// an in-use volume unless forced — so `compute rm <workload>` (which unregisters
/// it, then the reconcile loop stops the replica) is the safe precondition for
/// reclaiming its volume.
pub struct NodeComputeVolumes {
    backends: boatramp_core::compute::BackendRegistry,
    deploy: boatramp_core::deploy::DeployStore,
}

impl NodeComputeVolumes {
    /// Build over this node's compute backends + the control-plane store.
    pub fn new(
        backends: boatramp_core::compute::BackendRegistry,
        deploy: boatramp_core::deploy::DeployStore,
    ) -> Self {
        Self { backends, deploy }
    }

    /// The set of volume names still referenced by **any** registered workload's
    /// active spec, across every project (the `_all` fan-out). A name in this set
    /// is "in use": a running or relaunching replica mounts it, so removing its
    /// backing would corrupt live data. Resolves each workload's content-addressed
    /// spec to read its `volumes[].name`; a workload whose spec can't be resolved
    /// is skipped (it can't be actively mounting a volume the backend still backs).
    ///
    /// A HELD workload (its record cannot be decoded by this build — e.g. a newer version wrote
    /// it) still owns its volumes: they are resolved from the active spec id read off the raw
    /// record. When even that is unreadable, [`Referenced::unknown`] is set and EVERY volume is
    /// treated as in use (never reaped) — the listing never fails fleet-wide because of one record.
    async fn referenced_volume_names(
        &self,
    ) -> Result<Referenced, boatramp_core::compute::VolumeError> {
        use boatramp_core::compute::VolumeError;
        let mut out = Referenced::default();
        let listing = self
            .deploy
            .list_compute_workloads_all()
            .await
            .map_err(|e| VolumeError::Other(e.to_string()))?;
        let mut actives: Vec<String> = listing.rows.into_iter().map(|(_, w)| w.active).collect();
        let mut held_keys = Vec::new();
        for h in listing.held {
            if h.acknowledged {
                // The operator acknowledged this record: nothing is held for it any more.
                continue;
            }
            held_keys.push(h.key.clone());
            tracing::warn!(
                project = %h.project,
                workload = %h.name,
                key = %h.key,
                "compute volumes: a workload record cannot be decoded (newer version?) — its \
                 volumes are held (never reaped)"
            );
            if let Some(active) = h.active {
                actives.push(active);
                continue;
            }
            // No `active` field: every spec id the raw record could name (each 64-hex string it
            // holds) whose spec exists is kept. If none resolves, the record's volumes cannot be
            // named — hold every volume that may be its PROJECT's (see `Referenced`).
            let mut named = false;
            for candidate in h.references.iter().flatten().filter(|r| is_spec_id(r)) {
                if let Some(spec) = self
                    .deploy
                    .get_compute_spec(candidate)
                    .await
                    .map_err(|e| VolumeError::Other(e.to_string()))?
                {
                    out.names.extend(spec.volumes.into_iter().map(|v| v.name));
                    named = true;
                }
            }
            if !named {
                out.unknown_projects.insert(h.project);
            }
        }
        boatramp_core::health_alert::held_records::report("volume-reaper", held_keys);
        for active in actives {
            let spec = self
                .deploy
                .get_compute_spec(&active)
                .await
                .map_err(|e| VolumeError::Other(e.to_string()))?;
            if let Some(spec) = spec {
                for vol in spec.volumes {
                    out.names.insert(vol.name);
                }
            }
        }
        Ok(out)
    }
}

/// Whether `s` looks like a content-addressed compute spec id (64 lowercase hex).
fn is_spec_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The project a volume NAME belongs to, when the name says so: a SCOPED volume directory is
/// `@<project>@<workload>` (or `@<workload>` for the reserved `default` project — see
/// [`compute_volume_scope`](boatramp_core::compute::compute_volume_scope)); project and workload
/// names are slugs that cannot contain `@`, so the split is unambiguous. A flat name (the legacy
/// layout, a docker named volume) carries no project — `None`.
fn volume_project(name: &str) -> Option<&str> {
    let scope = name.strip_prefix('@')?;
    Some(match scope.split_once('@') {
        Some((project, _workload)) => project,
        None => boatramp_core::project::DEFAULT_PROJECT,
    })
}

/// The volume names referenced by the registered workloads (see
/// [`NodeComputeVolumes::referenced_volume_names`]).
#[derive(Default)]
struct Referenced {
    names: std::collections::BTreeSet<String>,
    /// Projects holding a workload record whose volumes cannot be named. Every volume that MAY be
    /// one of theirs is treated as in use: their own scoped volumes, and every flat volume (a flat
    /// name carries no project, so it could be theirs). Another project's SCOPED volumes are
    /// attributable to it and stay reapable — one project's unreadable record never stops the
    /// reaper for the others' volumes.
    unknown_projects: std::collections::BTreeSet<String>,
}

impl Referenced {
    fn in_use(&self, name: &str) -> bool {
        if self.names.contains(name) {
            return true;
        }
        if self.unknown_projects.is_empty() {
            return false;
        }
        match volume_project(name) {
            Some(project) => self.unknown_projects.contains(project),
            None => true,
        }
    }
}

#[async_trait::async_trait]
impl boatramp_core::compute::ComputeVolumes for NodeComputeVolumes {
    async fn list(
        &self,
    ) -> Result<Vec<boatramp_core::compute::VolumeStatus>, boatramp_core::compute::VolumeError>
    {
        use boatramp_core::compute::{VolumeError, VolumeStatus};
        let referenced = self.referenced_volume_names().await?;
        if !referenced.unknown_projects.is_empty() {
            tracing::warn!(
                projects = ?referenced.unknown_projects,
                "compute volumes: a held workload's volumes are unknown — reporting every volume \
                 those projects may own (their scoped volumes, and every flat one) as in use"
            );
        }
        // Union the volumes every backend reports (dedup by name — a name is unique
        // per node's volumes dir). A backend that doesn't back volumes returns the
        // empty default, so this naturally reduces to the volume-capable backend(s).
        let mut by_name: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        for backend in self.backends.values() {
            let vols = backend
                .list_volumes()
                .await
                .map_err(|e| VolumeError::Other(e.to_string()))?;
            for v in vols {
                // Keep the largest reported size if two backends somehow name-collide.
                let slot = by_name.entry(v.name).or_insert(0);
                *slot = (*slot).max(v.size_bytes);
            }
        }
        Ok(by_name
            .into_iter()
            .map(|(name, size_bytes)| VolumeStatus {
                in_use: referenced.in_use(&name),
                info: boatramp_core::compute::VolumeInfo { name, size_bytes },
            })
            .collect())
    }

    async fn remove(
        &self,
        name: &str,
        force: bool,
    ) -> Result<bool, boatramp_core::compute::VolumeError> {
        use boatramp_core::compute::{BackendError, VolumeError};
        // Safety guard: refuse to pull a volume out from under a registered
        // workload unless the operator forces it. `compute rm <workload>` first is
        // the safe flow; `--force` is the disposable-data override.
        if !force {
            let referenced = self.referenced_volume_names().await?;
            // A held workload whose volumes cannot be named may own this volume: refuse.
            if referenced.in_use(name) {
                return Err(VolumeError::InUse(name.to_string()));
            }
        }
        // Remove from whichever backend owns it. `true` from any backend ⇒ existed.
        // Every backend reports `Unsupported` ⇒ no volume-capable backend here.
        let mut existed = false;
        let mut any_supported = false;
        for backend in self.backends.values() {
            match backend.remove_volume(name).await {
                Ok(removed) => {
                    any_supported = true;
                    existed |= removed;
                }
                Err(BackendError::Unsupported) => {}
                Err(e) => return Err(VolumeError::Other(e.to_string())),
            }
        }
        if !any_supported {
            return Err(VolumeError::Unsupported);
        }
        Ok(existed)
    }
}

/// Whether the reaper LIVENESS-gate mutation is armed — the fail-closed "container must
/// be affirmatively gone" check is then skipped (a live / unknown replica is treated as
/// reapable), so the "won't reap a live replica" gate goes RED. Compiled IN only under
/// `cfg(test)` (this crate's gate tests) or the `reaper-liveness-gate-mutation` feature,
/// and ARMED only when `BOATRAMP_REAPER_MUTATION=ignore_liveness`; ALWAYS `false` in a
/// shipped build. Mirrors `boatramp_core::crownjewel::cas_mutation_active`.
fn reaper_liveness_gate_active() -> bool {
    #[cfg(any(test, feature = "reaper-liveness-gate-mutation"))]
    {
        std::env::var("BOATRAMP_REAPER_MUTATION").as_deref() == Ok("ignore_liveness")
    }
    #[cfg(not(any(test, feature = "reaper-liveness-gate-mutation")))]
    {
        false
    }
}

/// The node's [`ComputeReaper`](boatramp_core::compute::ComputeReaper): the DESTRUCTIVE
/// orphaned-replica reaper (node-health-alerting Stage 2). Backs both the leader-gated
/// alerting loop's opt-in auto-reap and `POST /api/compute/maintenance/reap`
/// (System·Admin). Holds the SAME two handles every compute capability does — the
/// backend registry + the control-plane store.
///
/// SAFETY MODEL (fail-closed; a wrong reap destroys a running workload). A replica is an
/// orphan — and only then may it be reaped — iff ALL hold, evaluated AT THE MOMENT of the
/// reap (never from a stale scan):
/// 1. `phase == Running` — a parked `Zero` replica is NEVER reaped (its container is
///    *expected* to be absent, so "container gone" is meaningless for it);
/// 2. its DESIRED workload is absent — `get_compute_workload(project, workload) == None`
///    (a replica that is part of a current desired spec is never reaped, even if its
///    container is momentarily gone — the reconcile loop owns relaunching it);
/// 3. its container is AFFIRMATIVELY gone — [`ComputeBackend::replica_alive`] returns
///    `Some(false)`; `Some(true)` (live) and `None` (can't determine / un-probeable host /
///    unknown backend) both SKIP; and
/// 4. it is past the grace window — a record WITH `started_at` must be at least
///    `grace_secs` old; a record WITHOUT `started_at` predates started-at tracking
///    (v0.3.12), so it provably cannot be a just-launched replica and passes the age gate.
///
/// Every reap emits a `tracing::warn!` AUDIT record. The default call path is DRY-RUN
/// (report-only). `scan` is the non-destructive observer the orphan ALERT signal reads.
pub struct NodeComputeReaper {
    backends: boatramp_core::compute::BackendRegistry,
    deploy: boatramp_core::deploy::DeployStore,
    /// This node's scheduler id. The container-liveness probe is NODE-LOCAL (it reads the
    /// local cgroup fs), so it can only authoritatively prove "gone" for a replica THIS
    /// node hosts. `classify` therefore skips, fail-closed, any replica state whose
    /// `node != self_node` — closing a post-failover window where a new leader could reap
    /// the RECORD of a container still lingering on the OLD node (Security LOW). Single-node
    /// is `0`, and every local replica's `node` is `0`, so this is inert there.
    self_node: u64,
    /// The managed-DB resolver, present only on a node with a managed SQL binding + a secrets
    /// envelope, used ONLY for its [`sweep_orphan_dynamic_db_creds`](boatramp_core::compute::ManagedDbEnvResolver::sweep_orphan_dynamic_db_creds)
    /// step: the `All`-target reap also drops per-replica dynamic DB credentials whose owning
    /// replica is gone (PLAN-compute-managed-db phase 2, Security HIGH-1). `None` ⇒ the sweep
    /// is simply skipped (a node with no managed DB mints no dynamic creds). Cluster-wide KV +
    /// an idempotent revoke make it safe to run from the (leader-gated) reap pass.
    dynamic_cred_sweeper: Option<std::sync::Arc<dyn boatramp_core::compute::ManagedDbEnvResolver>>,
}

impl NodeComputeReaper {
    /// Build over this node's compute backends + the control-plane store, tagged with this
    /// node's scheduler id (`self_node`). Clone the registry before the reconcile loop
    /// consumes the original.
    #[must_use]
    pub fn new(
        backends: boatramp_core::compute::BackendRegistry,
        deploy: boatramp_core::deploy::DeployStore,
        self_node: u64,
    ) -> Self {
        Self {
            backends,
            deploy,
            self_node,
            dynamic_cred_sweeper: None,
        }
    }

    /// Attach the managed-DB resolver so an `All`-target reap also sweeps orphaned per-replica
    /// dynamic DB credentials (PLAN-compute-managed-db phase 2, Security HIGH-1). Builder-style
    /// so single-node / lean nodes (and every test) keep [`new`](Self::new) unchanged; the node
    /// passes a clone of the managed_db resolver here when one is wired.
    #[must_use]
    pub fn with_dynamic_cred_sweeper(
        mut self,
        sweeper: Option<std::sync::Arc<dyn boatramp_core::compute::ManagedDbEnvResolver>>,
    ) -> Self {
        self.dynamic_cred_sweeper = sweeper;
        self
    }

    /// Drop every orphaned per-replica dynamic DB credential — one whose owning replica has
    /// no persisted record left — by delegating to the managed-DB resolver's idempotent sweep.
    /// Runs only on an `All`-target pass (a periodic / full orphan reap), never a surgically
    /// operator-targeted single replica. The live set is the `compute_instance_id` of every
    /// CURRENTLY persisted replica (re-listed fresh, so a replica reaped earlier in THIS pass
    /// is already absent and its cred becomes an orphan here). Best-effort + audited: a sweep
    /// error is logged, never failing the replica reap it rides alongside.
    async fn sweep_dynamic_creds(&self, dry_run: bool) {
        let Some(sweeper) = self.dynamic_cred_sweeper.as_ref() else {
            return;
        };
        let states = match self.deploy.list_all_replica_states().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "dynamic-cred sweep: could not list replica states; skipped");
                return;
            }
        };
        // `(consumer_project, instance_id)` PAIRS, not bare instance_ids: `compute_instance_id`'s
        // hyphen-join aliases across project/workload splits, so the raw project must ride
        // alongside to keep the sweep's keep/drop decision injective (see the sweep's doc).
        let live: std::collections::HashSet<(String, String)> = states
            .iter()
            .map(|s| {
                (
                    s.handle.project.clone(),
                    boatramp_core::compute::compute_instance_id(
                        &s.handle.project,
                        &s.handle.workload,
                        s.handle.replica,
                    ),
                )
            })
            .collect();
        match sweeper.sweep_orphan_dynamic_db_creds(&live, dry_run).await {
            Ok(swept) if !swept.is_empty() => {
                tracing::warn!(
                    count = swept.len(),
                    dry_run,
                    "dynamic-cred sweep: {} orphaned dynamic DB credential(s) {}",
                    swept.len(),
                    if dry_run { "identified" } else { "revoked" }
                );
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "dynamic-cred sweep: failed (replica reap unaffected)");
            }
        }
    }

    /// Classify one observed replica against the orphan definition at `now` with `grace`.
    /// `Ok(Ok(orphan))` — a genuine orphan safe to reap; `Ok(Err(reason))` — NOT an orphan
    /// (fail-closed, with the human reason); `Err` — a store failure that should abort the
    /// pass. The container-liveness probe is the load-bearing fail-closed check.
    async fn classify(
        &self,
        o: &boatramp_core::compute::ObservedInstance,
        now: u64,
        grace_secs: u64,
    ) -> Result<
        Result<boatramp_core::compute::OrphanReplica, String>,
        boatramp_core::compute::ReaperError,
    > {
        use boatramp_core::compute::{ReaperError, ReplicaPhase};
        use boatramp_core::project::ProjectRef;

        let project = o.handle.project.clone();
        let workload = o.handle.workload.clone();
        let replica = o.handle.replica;

        // (1) Only a Running replica is a reap candidate — a parked Zero replica's
        // container is intentionally absent, so it must never be reaped.
        if o.phase != ReplicaPhase::Running {
            return Ok(Err(
                "replica is parked (phase=zero), not an orphan".to_string()
            ));
        }

        // (2) The DESIRED workload must be absent. A replica that is part of a current
        // desired spec is NEVER an orphan — the reconcile loop owns it.
        let desired = match self
            .deploy
            .get_compute_workload(ProjectRef::new(&project), &workload)
            .await
        {
            Ok(d) => d,
            // A desired record this build cannot decode (a newer version wrote it) is HELD: the
            // workload exists, so its replica is never an orphan — and one such record never
            // aborts the reap of every other replica.
            Err(boatramp_core::error::DeployError::UndecodableRecords { keys, .. }) => {
                // An operator who ACKNOWLEDGED the record lets the reaper treat it as absent.
                let mut acked = !keys.is_empty();
                for k in &keys {
                    acked &= self
                        .deploy
                        .undecodable_acknowledged(k)
                        .await
                        .map_err(|e| ReaperError::Store(e.to_string()))?;
                }
                if !acked {
                    return Ok(Err(
                        "the desired workload's record cannot be decoded by this build \
                         (newer version?) — HELD, never reaped (acknowledge it with \
                         `boatramp compute ack-undecodable <key>` to let the reaper proceed)"
                            .to_string(),
                    ));
                }
                None
            }
            Err(e) => return Err(ReaperError::Store(e.to_string())),
        };
        if desired.is_some() {
            return Ok(Err(
                "a desired workload still exists for this replica — the reconcile plane \
                 owns it; never reaped"
                    .to_string(),
            ));
        }

        // (3a) The liveness probe is NODE-LOCAL, so it is only authoritative for a replica
        // THIS node hosts. A replica recorded against ANOTHER node is skipped fail-closed —
        // this node cannot prove its (remote) container is gone, and reaping its record
        // during a post-failover window could orphan a container still live on the old node
        // (Security LOW). Inert on a single node (`self_node == o.node == 0`).
        if o.node != self.self_node {
            return Ok(Err(format!(
                "replica is hosted on node {} (this node is {}) — a node-local liveness \
                 probe cannot prove a remote container is gone; skipped fail-closed",
                o.node, self.self_node
            )));
        }

        // (3b) The container must be AFFIRMATIVELY gone. Unknown backend / un-probeable
        // host / live container all fail closed (skip) — only `Some(false)` admits.
        let Some(backend) = self.backends.get(&o.backend) else {
            return Ok(Err(format!(
                "backend {:?} is not present on this node — cannot prove the container is \
                 gone; skipped",
                o.backend
            )));
        };
        let alive = backend.replica_alive(&o.handle).await;
        // The GATE SEAM: when the liveness mutation is armed, this fail-closed liveness
        // gate is SKIPPED (a live / unknown replica would be reaped), so the
        // "won't reap a live replica" gate goes RED — proving the liveness check is
        // load-bearing. Dormant everywhere else (compiled out of a shipped build).
        if !reaper_liveness_gate_active() {
            match alive {
                Some(false) => {} // affirmatively gone — the only admitting case
                Some(true) => {
                    return Ok(Err("the container is still LIVE — never reaped".to_string()));
                }
                None => {
                    return Ok(Err(
                        "cannot determine container liveness (un-probeable host / backend) — \
                         skipped fail-closed"
                            .to_string(),
                    ));
                }
            }
        }

        // (4) Age gate. A record with `started_at` must be at least `grace_secs` old; a
        // record WITHOUT `started_at` predates started-at tracking and so is provably not
        // a recent launch (passes).
        let age_secs = o.started_at.map(|s| now.saturating_sub(s));
        if let Some(age) = age_secs
            && age < grace_secs
        {
            return Ok(Err(format!(
                "replica is {age}s old, under the {grace_secs}s grace — not yet reapable"
            )));
        }

        Ok(Ok(boatramp_core::compute::OrphanReplica {
            project: project.clone(),
            workload: workload.clone(),
            replica,
            backend: o.backend.clone(),
            age_secs,
            volume_scope: Some(boatramp_core::compute::compute_volume_scope(
                &project, &workload,
            )),
        }))
    }

    /// Execute the destroy for a classified orphan: stop the (already-gone) container
    /// best-effort, drop the replica record, and — only when `reclaim_volumes` — free the
    /// scoped volume staging. Audited. Returns whether the volume was reclaimed.
    async fn execute_reap(
        &self,
        o: &boatramp_core::compute::ObservedInstance,
        orphan: &boatramp_core::compute::OrphanReplica,
        reclaim_volumes: bool,
    ) -> Result<bool, boatramp_core::compute::ReaperError> {
        use boatramp_core::compute::{BackendError, ReaperError};
        use boatramp_core::project::ProjectRef;

        let pref = ProjectRef::new(&orphan.project);
        // Tear down any residual runtime + release the IP. `stop` is idempotent, so a
        // container that is already gone converges cleanly; `Unsupported` (an edge backend
        // with no explicit stop) is fine — there is nothing local to tear down.
        if let Some(backend) = self.backends.get(&o.backend) {
            match backend.stop(&o.handle).await {
                Ok(()) | Err(BackendError::Unsupported) => {}
                Err(e) => return Err(ReaperError::Backend(e.to_string())),
            }
        }
        // Drop the stranded observed-state record — the thing that persisted
        // PHASE=running for weeks. With no desired workload, the reconcile loop will NOT
        // recreate it.
        self.deploy
            .delete_replica_state(pref, &orphan.workload, orphan.replica)
            .await
            .map_err(|e| ReaperError::Store(e.to_string()))?;

        // Opt-in: free the scoped volume staging (e.g. a stranded managed-PG PGDATA).
        let mut volume_reclaimed = false;
        if reclaim_volumes
            && let Some(scope) = orphan.volume_scope.as_deref()
            && let Some(backend) = self.backends.get(&o.backend)
        {
            match backend.remove_scoped_volume(scope).await {
                Ok(removed) => volume_reclaimed = removed,
                // A backend without local volume staging can't free it — not a failure.
                Err(BackendError::Unsupported) => {}
                Err(e) => {
                    // Best-effort: the record+container are already reaped; a volume-free
                    // failure is logged but does not fail the reap.
                    tracing::warn!(
                        project = %orphan.project,
                        workload = %orphan.workload,
                        replica = orphan.replica,
                        scope = %scope,
                        error = %e,
                        "orphan reaper: scoped volume reclamation failed (record already reaped)"
                    );
                }
            }
        }
        tracing::warn!(
            project = %orphan.project,
            workload = %orphan.workload,
            replica = orphan.replica,
            backend = %o.backend,
            age_secs = orphan.age_secs.unwrap_or_default(),
            volume_reclaimed,
            "orphan reaper: REAPED an orphaned replica (no desired workload, container gone)"
        );
        Ok(volume_reclaimed)
    }
}

#[async_trait::async_trait]
impl boatramp_core::compute::ComputeReaper for NodeComputeReaper {
    async fn scan(
        &self,
        grace_secs: u64,
    ) -> Result<Vec<boatramp_core::compute::OrphanReplica>, boatramp_core::compute::ReaperError>
    {
        use boatramp_core::compute::ReaperError;
        let now = boatramp_core::time::now_unix();
        let states = self
            .deploy
            .list_all_replica_states()
            .await
            .map_err(|e| ReaperError::Store(e.to_string()))?;
        let mut out = Vec::new();
        for o in &states {
            if let Ok(orphan) = self.classify(o, now, grace_secs).await? {
                out.push(orphan);
            }
        }
        Ok(out)
    }

    async fn reap(
        &self,
        opts: boatramp_core::compute::ReapOptions,
    ) -> Result<boatramp_core::compute::ReapReport, boatramp_core::compute::ReaperError> {
        use boatramp_core::compute::{
            OrphanReplica, ReapDisposition, ReapEntry, ReapReport, ReapTarget, ReaperError,
        };
        use boatramp_core::project::ProjectRef;
        let now = boatramp_core::time::now_unix();

        // Gather the candidate observed states for the target.
        let (candidates, specific): (Vec<boatramp_core::compute::ObservedInstance>, _) =
            match &opts.target {
                ReapTarget::All => (
                    self.deploy
                        .list_all_replica_states()
                        .await
                        .map_err(|e| ReaperError::Store(e.to_string()))?,
                    None,
                ),
                ReapTarget::One {
                    project,
                    workload,
                    replica,
                } => {
                    let states = self
                        .deploy
                        .list_replica_states(ProjectRef::new(project), workload)
                        .await
                        .map_err(|e| ReaperError::Store(e.to_string()))?
                        .into_iter()
                        .filter(|s| s.handle.replica == *replica)
                        .collect();
                    (states, Some((project.clone(), workload.clone(), *replica)))
                }
            };

        let mut report = ReapReport {
            dry_run: opts.dry_run,
            entries: Vec::new(),
        };

        // An operator-named replica that has no persisted state at all: report a clear
        // skip so the `compute reap` lever answers "nothing to reap", never a silent no-op.
        if let Some((project, workload, replica)) = &specific
            && candidates.is_empty()
        {
            report.entries.push(ReapEntry {
                orphan: OrphanReplica {
                    project: project.clone(),
                    workload: workload.clone(),
                    replica: *replica,
                    backend: String::new(),
                    age_secs: None,
                    volume_scope: None,
                },
                disposition: ReapDisposition::Skipped {
                    reason: "no such replica is persisted".to_string(),
                },
                volume_reclaimed: false,
            });
            return Ok(report);
        }

        for o in &candidates {
            match self.classify(o, now, opts.grace_secs).await? {
                Ok(orphan) => {
                    if opts.dry_run {
                        report.entries.push(ReapEntry {
                            orphan,
                            disposition: ReapDisposition::WouldReap,
                            volume_reclaimed: false,
                        });
                    } else {
                        let volume_reclaimed =
                            self.execute_reap(o, &orphan, opts.reclaim_volumes).await?;
                        report.entries.push(ReapEntry {
                            orphan,
                            disposition: ReapDisposition::Reaped,
                            volume_reclaimed,
                        });
                    }
                }
                Err(reason) => {
                    // For an operator-named target, report WHY it was refused (the lever
                    // must never silently ignore a replica it was asked about). For a
                    // full scan, a non-orphan is simply not in the report.
                    if specific.is_some() {
                        report.entries.push(ReapEntry {
                            orphan: OrphanReplica {
                                project: o.handle.project.clone(),
                                workload: o.handle.workload.clone(),
                                replica: o.handle.replica,
                                backend: o.backend.clone(),
                                age_secs: o.started_at.map(|s| now.saturating_sub(s)),
                                volume_scope: None,
                            },
                            disposition: ReapDisposition::Skipped { reason },
                            volume_reclaimed: false,
                        });
                    }
                }
            }
        }
        // Orphan-cred sweep (PLAN-compute-managed-db phase 2, Security HIGH-1): a FULL
        // (`All`-target) pass also drops per-replica dynamic DB credentials whose owning
        // replica is gone — including any just reaped above (the sweep re-lists the live set).
        // A surgically operator-targeted single replica (`specific`) is NOT a global sweep
        // trigger. Dormant (no-op) on a node without a managed DB.
        if specific.is_none() {
            self.sweep_dynamic_creds(opts.dry_run).await;
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {

    /// MEDIUM-1 (round 3): a held workload whose volumes cannot be named holds only the volumes
    /// that MAY be its project's — that project's scoped volumes and every flat (unattributable)
    /// one; another project's scoped volumes stay reapable.
    #[test]
    fn an_unknown_held_workload_holds_only_its_projects_possible_volumes() {
        assert_eq!(super::volume_project("@acme@pg"), Some("acme"));
        assert_eq!(super::volume_project("@pg"), Some("default"));
        assert_eq!(super::volume_project("data"), None);
        let mut r = super::Referenced::default();
        r.names.insert("named".into());
        assert!(r.in_use("named"));
        assert!(
            !r.in_use("@acme@pg"),
            "nothing unknown: only named volumes are in use"
        );
        r.unknown_projects.insert("acme".into());
        assert!(r.in_use("@acme@pg"), "the held project's own scoped volume");
        assert!(r.in_use("legacy-flat"), "a flat volume could be acme's");
        assert!(
            !r.in_use("@globex@pg"),
            "another project's scoped volume stays reapable"
        );
        assert!(!r.in_use("@pg"), "the default project's scoped volume too");
    }
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn guest_host_ports_are_the_shims_and_the_edge() {
        assert_eq!(url_port("http://10.0.0.1:8082"), Some(8082));
        assert_eq!(url_port("http://10.0.0.1:8083/x?y"), Some(8083));
        assert_eq!(url_port("https://shim.internal"), Some(443));
        assert_eq!(url_port("http://[fd00::1]:9000/"), Some(9000));
        assert_eq!(url_port("http://u:p@10.0.0.1:81"), Some(81));
        assert_eq!(url_port("not a url"), None);
        let mut cfg = crate::config::ComputeConfig {
            sql_shim_url: Some("http://10.0.0.1:8082".into()),
            kv_shim_url: Some("http://10.0.0.1:8084".into()),
            db_relay: false,
            ..Default::default()
        };
        assert_eq!(
            guest_host_ports(&cfg, &std::collections::BTreeSet::from([443])),
            std::collections::BTreeSet::from([443, 8082, 8084])
        );
        // With the database relay, its port range too.
        cfg.db_relay = true;
        cfg.db_relay_ports = "15432-15434".into();
        assert_eq!(
            guest_host_ports(&cfg, &std::collections::BTreeSet::from([443])),
            std::collections::BTreeSet::from([443, 8082, 8084, 15432, 15433, 15434])
        );
    }
    use async_trait::async_trait;
    use boatramp_core::compute::{
        Artifact, BackendError, Capabilities, ComputeBackend, ComputeSpec, ComputeVolumes,
        ComputeWorkload, Health, Instance, InstanceHandle, IsolationClass, LaunchRequest,
        RootSource, VolumeError, VolumeInfo, VolumeRef,
    };
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::project::ProjectRef;
    use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    // --- node memory-capacity detection ------------------------------------

    #[test]
    fn meminfo_memtotal_parses_to_bytes() {
        // A real `/proc/meminfo` head (lighthouse: ~64 GiB).
        let s = "MemTotal:       65621340 kB\nMemFree:        1234 kB\n";
        assert_eq!(parse_meminfo_memtotal_bytes(s), Some(65_621_340u64 * 1024));
        assert_eq!(parse_meminfo_memtotal_bytes("Bogus: 1 kB\n"), None);
    }

    #[test]
    fn cgroup_v2_memory_max_parses_number_and_unlimited() {
        assert_eq!(parse_cgroup_mem_max_v2("2147483648\n"), Some(2_147_483_648));
        assert_eq!(parse_cgroup_mem_max_v2("max\n"), None); // unlimited
        assert_eq!(parse_cgroup_mem_max_v2("not-a-number"), None);
    }

    #[test]
    fn cgroup_v1_limit_treats_the_huge_sentinel_as_unlimited() {
        assert_eq!(parse_cgroup_mem_limit_v1("536870912\n"), Some(536_870_912));
        // v1 "unlimited" sentinel (near u64::MAX) ⇒ None, so we fall back to the host.
        assert_eq!(parse_cgroup_mem_limit_v1("9223372036854771712"), None);
    }

    #[test]
    fn cgroup_v2_rel_path_parses_the_unified_line() {
        assert_eq!(
            cgroup_v2_rel_path_from("0::/docker/abc\n").as_deref(),
            Some("/docker/abc")
        );
        // The root maps to the empty string (the resolved read is then the mount root).
        assert_eq!(cgroup_v2_rel_path_from("0::/\n").as_deref(), Some(""));
        // A pure-v1 proc file has no `0::` line.
        assert_eq!(cgroup_v2_rel_path_from("4:memory:/x\n"), None);
    }

    #[test]
    fn cgroup_v1_mem_rel_path_picks_the_memory_controller() {
        // The `memory` controller bundled in a comma-joined list with others.
        assert_eq!(
            cgroup_v1_mem_rel_path_from("4:cpu,cpuacct,memory:/docker/abc\n").as_deref(),
            Some("/docker/abc")
        );
        // The specific case called out in the finding.
        assert_eq!(
            cgroup_v1_mem_rel_path_from("4:cpu,memory:/x\n").as_deref(),
            Some("/x")
        );
        // `memory` at the root ⇒ empty string (resolved read == the mount root).
        assert_eq!(
            cgroup_v1_mem_rel_path_from("3:memory:/\n").as_deref(),
            Some("")
        );
        // Exact match only — a controller merely CONTAINING "memory" must NOT match.
        assert_eq!(cgroup_v1_mem_rel_path_from("2:memoryfoo:/y\n"), None);
        // No `memory` controller anywhere (incl. the empty-controller v2 line).
        assert_eq!(
            cgroup_v1_mem_rel_path_from("1:cpu,cpuacct:/z\n0::/u\n"),
            None
        );
        // A realistic multi-line proc file: the `memory` line is picked among the rest.
        let proc = "6:cpuset:/a\n5:cpu,cpuacct:/a\n4:memory:/docker/deadbeef\n3:devices:/a\n0::/\n";
        assert_eq!(
            cgroup_v1_mem_rel_path_from(proc).as_deref(),
            Some("/docker/deadbeef")
        );
    }

    #[test]
    fn cgroup_v2_resolves_the_process_subpath() {
        // The refactor must preserve v2: resolve the process's own cgroup, read its
        // `memory.max`.
        let proc = "0::/docker/abc\n";
        let read = |p: &str| -> Option<String> {
            match p {
                "/sys/fs/cgroup/docker/abc/memory.max" => Some("2147483648\n".into()),
                _ => None,
            }
        };
        assert_eq!(cgroup_mem_limit_from(Some(proc), read), Some(2_147_483_648));
    }

    #[test]
    fn cgroup_v1_resolves_the_process_subpath_not_the_host_root() {
        // THE FINDING: a v1 host with Docker's default `--cgroupns=host`. The mount-root
        // `memory.limit_in_bytes` is the HOST ROOT cgroup = the near-u64::MAX unlimited
        // sentinel, but THIS process's own `memory` sub-cgroup carries the real 2 GiB
        // container cap. Detection must return the sub-cgroup limit, NOT fall through to
        // the mount root (which would parse to None → whole host RAM → OOM over-advertise).
        let proc = "5:cpu,cpuacct:/docker/abc\n4:memory:/docker/abc\n3:cpuset:/docker/abc\n";
        let read = |p: &str| -> Option<String> {
            match p {
                // No unified (v2) hierarchy on a pure-v1 host.
                "/sys/fs/cgroup/memory.max" => None,
                // The process's own memory sub-cgroup: the real 2 GiB cap.
                "/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes" => {
                    Some("2147483648\n".into())
                }
                // The mount root == the host root cgroup == unlimited sentinel.
                "/sys/fs/cgroup/memory/memory.limit_in_bytes" => {
                    Some("9223372036854771712\n".into())
                }
                _ => None,
            }
        };
        assert_eq!(cgroup_mem_limit_from(Some(proc), read), Some(2_147_483_648));
    }

    #[test]
    fn cgroup_v1_unlimited_subpath_still_falls_through_to_the_mount_root() {
        // A sub-cgroup that is ITSELF unlimited (sentinel) must not short-circuit to
        // None — it falls back to the mount-root read, preserving the sentinel handling.
        let proc = "4:memory:/docker/abc\n";
        let read = |p: &str| -> Option<String> {
            match p {
                "/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes" => {
                    Some("9223372036854771712\n".into())
                }
                "/sys/fs/cgroup/memory/memory.limit_in_bytes" => Some("1073741824\n".into()),
                _ => None,
            }
        };
        assert_eq!(cgroup_mem_limit_from(Some(proc), read), Some(1_073_741_824));
    }

    #[test]
    fn cgroup_limit_is_none_when_everything_is_unlimited_or_absent() {
        // No proc file and nothing readable ⇒ None (detection then falls to /proc/meminfo).
        assert_eq!(cgroup_mem_limit_from(None, |_| None), None);
        // v1 sub-path + mount root both unlimited (no v2 `memory.max`) ⇒ None.
        let proc = "4:memory:/docker/abc\n";
        let read = |p: &str| -> Option<String> {
            // Only the v1 `memory.limit_in_bytes` files exist, and both are the sentinel.
            if p.ends_with("memory.limit_in_bytes") {
                Some("9223372036854771712\n".into())
            } else {
                None
            }
        };
        assert_eq!(cgroup_mem_limit_from(Some(proc), read), None);
    }

    #[test]
    fn reserve_policy_floors_at_1gib_and_scales_above() {
        assert_eq!(default_mem_reserve_mib(2048), 1024); // 1 GiB floor on a small node
        assert_eq!(default_mem_reserve_mib(4096), 1024); // still the floor (4096/16=256)
        assert_eq!(default_mem_reserve_mib(65536), 4096); // 6.25% on a 64 GiB host
    }

    #[test]
    fn advertised_mem_pins_an_explicit_value() {
        // A non-zero `[compute].mem_mib` is used verbatim — no detection, no reserve.
        assert_eq!(advertised_mem_mib(8192, 0, Some(65536)), 8192);
        assert_eq!(advertised_mem_mib(8192, 0, None), 8192);
    }

    #[test]
    fn advertised_mem_autodetects_total_minus_reserve() {
        // 64 GiB host, default reserve (4 GiB) ⇒ advertise ~60 GiB.
        assert_eq!(advertised_mem_mib(0, 0, Some(65536)), 65536 - 4096);
        // An explicit reserve override is honored.
        assert_eq!(advertised_mem_mib(0, 2048, Some(65536)), 65536 - 2048);
    }

    #[test]
    fn advertised_mem_falls_back_to_1gib_when_undetectable() {
        // Detection failed (non-Linux / unreadable) ⇒ the conservative legacy 1 GiB,
        // so an undetectable host never over-advertises into OOM.
        assert_eq!(advertised_mem_mib(0, 0, None), 1024);
    }

    #[test]
    fn a_2gib_workload_now_fits_a_64gib_node() {
        // THE BUG: the old code advertised a hardcoded 1024 MiB on any auto-detect node,
        // and the scheduler's fit-check is `node.free_mem_mib >= spec.mem_mib`
        // (`boatramp_core::compute::place_replicas`). 2048 > 1024 ⇒ a 2 GiB docker
        // workload could never place on a 64 GiB box. With real detection it fits.
        let advertised = advertised_mem_mib(0, 0, Some(65536));
        assert!(advertised > 1024, "must exceed the old 1 GiB hardcode");
        assert!(
            advertised >= 2048,
            "a 2 GiB (mem_mib=2048) workload must now fit"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn live_detection_exceeds_the_legacy_1gib_default() {
        // On a real Linux host (CI) detection must read a total well above the old
        // 1 GiB hardcode, and the advertised figure must fit a 2 GiB workload. This gate
        // would FAIL against the pre-fix code, which never consulted the host at all.
        let total = detect_total_mem_mib().expect("Linux host/cgroup memory detectable");
        assert!(
            total > 1024,
            "detected total {total} MiB should exceed 1 GiB"
        );
        assert!(
            advertised_mem_mib(0, 0, Some(total)) >= 2048,
            "advertised memory must fit a 2 GiB workload on a real host",
        );
    }

    /// A `Storage` the `DeployStore` never actually reads on the volume paths (the
    /// spec/workload records live in the KV) — every method is a stub.
    struct NullStorage;
    #[async_trait]
    impl Storage for NullStorage {
        async fn get(&self, _: &str) -> Result<GetObject, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn get_range(
            &self,
            _: &str,
            _: u64,
            _: Option<u64>,
        ) -> Result<GetObject, StorageError> {
            Err(StorageError::unsupported("range"))
        }
        async fn put(
            &self,
            _: &str,
            _: ByteStream,
            _: PutMeta,
        ) -> Result<ObjectMeta, StorageError> {
            Err(StorageError::unsupported("put"))
        }
        async fn head(&self, _: &str) -> Result<ObjectMeta, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn delete(&self, _: &str) -> Result<(), StorageError> {
            Ok(())
        }
        async fn list(&self, _: &str) -> Result<Vec<ObjectMeta>, StorageError> {
            Ok(Vec::new())
        }
    }

    /// A fake volume-capable backend over an in-memory set of `(name, size)`
    /// volumes — enough to drive `NodeComputeVolumes` without a real container node.
    struct FakeVolumeBackend {
        vols: Mutex<BTreeMap<String, u64>>,
    }
    impl FakeVolumeBackend {
        fn with(names: &[(&str, u64)]) -> Self {
            Self {
                vols: Mutex::new(names.iter().map(|(n, s)| (n.to_string(), *s)).collect()),
            }
        }
    }
    #[async_trait]
    impl ComputeBackend for FakeVolumeBackend {
        fn id(&self) -> &'static str {
            "container"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::new(IsolationClass::Namespace)
                .with_persistent_volumes(true)
                .with_preemptible(true)
        }
        async fn materialize(
            &self,
            _: &str,
            _: &str,
            _: &ComputeSpec,
            _: Option<&boatramp_core::registry_auth::RegistryAuth>,
        ) -> Result<Artifact, BackendError> {
            Err(BackendError::Unsupported)
        }
        async fn launch(&self, _: &LaunchRequest) -> Result<Instance, BackendError> {
            Err(BackendError::Unsupported)
        }
        async fn stop(&self, _: &InstanceHandle) -> Result<(), BackendError> {
            Ok(())
        }
        async fn health(&self, _: &InstanceHandle) -> Result<Health, BackendError> {
            Ok(Health::Unknown)
        }
        async fn list_volumes(&self) -> Result<Vec<VolumeInfo>, BackendError> {
            Ok(self
                .vols
                .lock()
                .unwrap()
                .iter()
                .map(|(name, size)| VolumeInfo {
                    name: name.clone(),
                    size_bytes: *size,
                })
                .collect())
        }
        async fn remove_volume(&self, name: &str) -> Result<bool, BackendError> {
            Ok(self.vols.lock().unwrap().remove(name).is_some())
        }
    }

    fn spec_with_volume(vol: Option<&str>) -> ComputeSpec {
        ComputeSpec::builder(RootSource::Image("img".into()), 1, 64, 8080)
            .volumes(
                vol.map(|n| vec![VolumeRef::new("/data", n, 128)])
                    .unwrap_or_default(),
            )
            .build()
    }

    /// Build a store with one workload named `wl` whose spec references volume
    /// `referenced` (or none), plus a `NodeComputeVolumes` over a fake backend that
    /// backs `backend_vols`.
    async fn setup(referenced: Option<&str>, backend_vols: &[(&str, u64)]) -> NodeComputeVolumes {
        let store = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        let spec = spec_with_volume(referenced);
        let hash = store.put_compute_spec(&spec).await.expect("put spec");
        let workload = ComputeWorkload {
            version: 1,
            name: "wl".into(),
            active: hash,
            replicas: 1,
            placement: Default::default(),
            priority: Default::default(),
        };
        store
            .set_compute_workload(ProjectRef::DEFAULT, &workload)
            .await
            .expect("set workload");
        let mut backends: boatramp_core::compute::BackendRegistry = BTreeMap::new();
        backends.insert(
            "container".into(),
            Arc::new(FakeVolumeBackend::with(backend_vols)) as Arc<dyn ComputeBackend>,
        );
        NodeComputeVolumes::new(backends, store)
    }

    #[tokio::test]
    async fn list_flags_referenced_volume_in_use_and_orphan_free() {
        // "data" is referenced by the workload spec; "old" is an orphan.
        let vols = setup(Some("data"), &[("data", 100), ("old", 50)]).await;
        let listed = vols.list().await.expect("list");
        assert_eq!(listed.len(), 2);
        let data = listed.iter().find(|v| v.info.name == "data").unwrap();
        let old = listed.iter().find(|v| v.info.name == "old").unwrap();
        assert!(data.in_use, "spec-referenced volume is in use");
        assert_eq!(data.info.size_bytes, 100);
        assert!(!old.in_use, "unreferenced volume is orphaned");
        assert_eq!(old.info.size_bytes, 50);
    }

    #[tokio::test]
    async fn remove_refuses_in_use_without_force_and_allows_with_force() {
        let vols = setup(Some("data"), &[("data", 100)]).await;
        // Without force: refused (in use by the registered workload).
        assert!(matches!(
            vols.remove("data", false).await,
            Err(VolumeError::InUse(n)) if n == "data"
        ));
        // The volume is still there (refusal didn't remove it).
        assert!(
            vols.list()
                .await
                .unwrap()
                .iter()
                .any(|v| v.info.name == "data")
        );
        // With force: removed.
        assert!(vols.remove("data", true).await.expect("forced remove"));
        assert!(vols.list().await.unwrap().is_empty());
    }

    /// A held workload (record undecodable by this build) keeps its volumes: resolved from the
    /// active spec id on the raw record when readable; when even that is unknown, EVERY volume is
    /// reported in use and a non-forced remove is refused. The listing never fails.
    #[tokio::test]
    async fn a_held_workloads_volumes_are_never_reaped() {
        let vols = setup(Some("data"), &[("data", 100), ("old", 50)]).await;
        let key = boatramp_core::compute::workload_key("default", "wl");
        let raw: serde_json::Value =
            serde_json::from_slice(&vols.deploy.kv().get(&key).await.unwrap().unwrap()).unwrap();
        // Undecodable, but its active spec id is still readable → "data" stays in use.
        let mut bad = raw.clone();
        bad["replicas"] = serde_json::json!("many");
        vols.deploy
            .kv()
            .put(&key, serde_json::to_vec(&bad).unwrap())
            .await
            .unwrap();
        let listed = vols
            .list()
            .await
            .expect("list never fails on a held record");
        assert!(
            listed
                .iter()
                .find(|v| v.info.name == "data")
                .unwrap()
                .in_use
        );
        assert!(!listed.iter().find(|v| v.info.name == "old").unwrap().in_use);
        assert!(matches!(
            vols.remove("data", false).await,
            Err(VolumeError::InUse(_))
        ));
        // Not even the active spec id is readable → every volume is in use.
        vols.deploy
            .kv()
            .put(&key, b"\xff not json".to_vec())
            .await
            .unwrap();
        let listed = vols.list().await.expect("list");
        assert!(listed.iter().all(|v| v.in_use), "{listed:?}");
        assert!(matches!(
            vols.remove("old", false).await,
            Err(VolumeError::InUse(_))
        ));
    }

    #[tokio::test]
    async fn remove_orphan_succeeds_and_absent_reports_false() {
        // No workload references "old"; it removes without force.
        let vols = setup(None, &[("old", 50)]).await;
        assert!(vols.remove("old", false).await.expect("remove orphan"));
        // Removing an absent volume reports "did not exist".
        assert!(!vols.remove("gone", false).await.expect("remove absent"));
    }

    // -----------------------------------------------------------------------
    // Startup IP adoption (container-IP collision fix): the node reads every
    // persisted replica and hands each backend the `(workload, replica, ip)` it
    // owns, so a fresh-on-boot pool reserves live addresses before allocating.
    // -----------------------------------------------------------------------

    /// A backend that records the `reserve_in_use` tuples it was handed (a spy for
    /// the startup adoption wiring).
    struct AdoptSpyBackend {
        adopted: Mutex<Vec<(String, String, u32, std::net::Ipv4Addr)>>,
    }
    #[async_trait]
    impl ComputeBackend for AdoptSpyBackend {
        fn id(&self) -> &'static str {
            "container"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::new(IsolationClass::Namespace)
                .with_persistent_volumes(true)
                .with_preemptible(true)
        }
        async fn materialize(
            &self,
            _: &str,
            _: &str,
            _: &ComputeSpec,
            _: Option<&boatramp_core::registry_auth::RegistryAuth>,
        ) -> Result<Artifact, BackendError> {
            Err(BackendError::Unsupported)
        }
        async fn reserve_in_use(&self, replicas: &[(String, String, u32, std::net::Ipv4Addr)]) {
            self.adopted.lock().unwrap().extend_from_slice(replicas);
        }
        async fn launch(&self, _: &LaunchRequest) -> Result<Instance, BackendError> {
            Err(BackendError::Unsupported)
        }
        async fn stop(&self, _: &InstanceHandle) -> Result<(), BackendError> {
            Ok(())
        }
        async fn health(&self, _: &InstanceHandle) -> Result<Health, BackendError> {
            Ok(Health::Unknown)
        }
    }

    #[tokio::test]
    async fn adopt_running_replica_ips_feeds_each_backends_in_use_addresses() {
        use boatramp_core::compute::{Endpoint, ObservedInstance, ReplicaPhase, Scheme};
        use std::net::Ipv4Addr;

        let store = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        // Container replicas on distinct IPs (one in `default`, one in a non-default
        // project — the adoption must carry the OWNING project into the tuple), a
        // parked container replica, plus one on a different backend (must not be
        // handed to the container backend's adoption).
        let mk = |proj: &str, wl: &str, rep: u32, backend: &str, ip: &str, phase: ReplicaPhase| {
            (
                proj.to_string(),
                ObservedInstance {
                    handle: InstanceHandle::new(proj.into(), wl.into(), rep, format!("{ip}:5432")),
                    node: 1,
                    backend: backend.into(),
                    endpoint: Endpoint::new(Scheme::Http, ip.into(), 5432),
                    region: None,
                    healthy: true,
                    started_at: None,
                    phase,
                    readiness: boatramp_core::compute::Readiness::Provisioned,
                    data_dir: None,
                    snapshot: None,
                    active_spec: None,
                    binding_key_fp: None,
                },
            )
        };
        for (proj, st) in [
            mk(
                "default",
                "pg-a",
                0,
                "container",
                "10.0.0.2",
                ReplicaPhase::Running,
            ),
            // A non-default project's SAME-shaped workload — its project must survive
            // into the adoption tuple (not collapse to `default`).
            mk(
                "acme",
                "web",
                0,
                "container",
                "10.0.0.3",
                ReplicaPhase::Zero,
            ), // parked — still holds its IP
            mk(
                "default",
                "vm",
                0,
                "vmm-embedded",
                "10.0.0.9",
                ReplicaPhase::Running,
            ),
        ] {
            store
                .set_replica_state(ProjectRef::new(&proj), &st)
                .await
                .expect("persist replica state");
        }

        let container = Arc::new(AdoptSpyBackend {
            adopted: Mutex::new(Vec::new()),
        });
        let mut backends: boatramp_core::compute::BackendRegistry = BTreeMap::new();
        backends.insert(
            "container".into(),
            container.clone() as Arc<dyn ComputeBackend>,
        );

        adopt_running_replica_ips(&store, &backends).await;

        let got = container.adopted.lock().unwrap().clone();
        // Only the two container replicas' addresses were handed to the container
        // backend, each carrying its OWNING project — the VMM replica's IP went to
        // no container adoption.
        assert!(got.contains(&(
            "default".into(),
            "pg-a".into(),
            0,
            Ipv4Addr::new(10, 0, 0, 2)
        )));
        assert!(got.contains(&("acme".into(), "web".into(), 0, Ipv4Addr::new(10, 0, 0, 3))));
        assert!(
            !got.iter()
                .any(|(_, _, _, ip)| *ip == Ipv4Addr::new(10, 0, 0, 9)),
            "another backend's replica IP must not be adopted by the container backend"
        );
        assert_eq!(got.len(), 2);
    }

    #[tokio::test]
    async fn exec_on_a_launch_failed_only_workload_returns_no_replica() {
        use boatramp_core::compute::{
            ComputeExec, Endpoint, ExecError, ObservedInstance, Readiness, ReplicaPhase, Scheme,
        };
        let store = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        // The workload's ONLY replica is a durable launch-FAILURE marker: `phase=Running`
        // (so the status plane surfaces it) but NO live container (empty `backend_ref`).
        // `exec` must treat it as "nothing runnable" and return the clean `NoReplica`, NOT
        // select it and try to exec into a nonexistent container. Regression guard: before
        // the `LaunchFailed` exclusion, the `.or_else(find Running)` fallback picked this
        // marker.
        let marker = ObservedInstance {
            handle: InstanceHandle::new("default".into(), "pg".into(), 0, String::new()),
            node: 1,
            backend: "docker".into(),
            endpoint: Endpoint::new(Scheme::Http, String::new(), 0),
            region: None,
            healthy: false,
            started_at: None,
            phase: ReplicaPhase::Running,
            readiness: Readiness::LaunchFailed {
                reason: "launch: image pull denied".into(),
            },
            data_dir: None,
            snapshot: None,
            active_spec: None,
            binding_key_fp: None,
        };
        store
            .set_replica_state(ProjectRef::new("default"), &marker)
            .await
            .expect("persist replica state");

        let exec = NodeComputeExec::new(BTreeMap::new(), store);
        let err = exec
            .exec("default", "pg", &["true".to_string()], None)
            .await
            .expect_err("a LaunchFailed-only workload has no runnable replica");
        assert!(
            matches!(err, ExecError::NoReplica(ref wl) if wl == "pg"),
            "expected NoReplica, got {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Orphaned-replica reaper (node-health-alerting Stage 2): the fail-closed
    // safety model — never reap a live/desired replica; dry-run by default.
    // -----------------------------------------------------------------------

    use boatramp_core::compute::{
        ComputeReaper, Endpoint, ObservedInstance, Readiness, ReapDisposition, ReapOptions,
        ReapTarget, ReplicaPhase, Scheme,
    };

    /// A backend with a configurable liveness verdict + spies for `stop` and scoped-volume
    /// removal — enough to drive the reaper without a real container node.
    struct FakeReapBackend {
        alive: Option<bool>,
        stopped: Mutex<Vec<u32>>,
        scoped_removed: Mutex<Vec<String>>,
    }
    impl FakeReapBackend {
        fn new(alive: Option<bool>) -> Arc<Self> {
            Arc::new(Self {
                alive,
                stopped: Mutex::new(Vec::new()),
                scoped_removed: Mutex::new(Vec::new()),
            })
        }
    }
    #[async_trait]
    impl ComputeBackend for FakeReapBackend {
        fn id(&self) -> &'static str {
            "container"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::new(IsolationClass::Namespace)
                .with_persistent_volumes(true)
                .with_preemptible(true)
        }
        async fn materialize(
            &self,
            _: &str,
            _: &str,
            _: &ComputeSpec,
            _: Option<&boatramp_core::registry_auth::RegistryAuth>,
        ) -> Result<Artifact, BackendError> {
            Err(BackendError::Unsupported)
        }
        async fn launch(&self, _: &LaunchRequest) -> Result<Instance, BackendError> {
            Err(BackendError::Unsupported)
        }
        async fn stop(&self, handle: &InstanceHandle) -> Result<(), BackendError> {
            self.stopped.lock().unwrap().push(handle.replica);
            Ok(())
        }
        async fn health(&self, _: &InstanceHandle) -> Result<Health, BackendError> {
            Ok(Health::Unknown)
        }
        async fn replica_alive(&self, _: &InstanceHandle) -> Option<bool> {
            self.alive
        }
        async fn remove_scoped_volume(&self, scope: &str) -> Result<bool, BackendError> {
            self.scoped_removed.lock().unwrap().push(scope.to_string());
            Ok(true)
        }
    }

    fn observed_at(
        project: &str,
        workload: &str,
        replica: u32,
        phase: ReplicaPhase,
        started_at: Option<u64>,
    ) -> ObservedInstance {
        ObservedInstance {
            handle: InstanceHandle::new(
                project.into(),
                workload.into(),
                replica,
                "10.0.0.2:80".into(),
            ),
            node: 0,
            backend: "container".into(),
            endpoint: Endpoint::new(Scheme::Http, "10.0.0.2".into(), 80),
            region: None,
            healthy: false,
            started_at,
            phase,
            readiness: Readiness::Starting,
            data_dir: None,
            snapshot: None,
            active_spec: None,
            binding_key_fp: None,
        }
    }

    /// Build a reaper over one `FakeReapBackend` + a `DeployStore`; persist `states` and
    /// register `desired` workloads. Returns (reaper, store, backend).
    async fn reaper_with(
        alive: Option<bool>,
        states: &[ObservedInstance],
        desired: &[(&str, &str)],
    ) -> (NodeComputeReaper, DeployStore, Arc<FakeReapBackend>) {
        let store = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        for o in states {
            store
                .set_replica_state(ProjectRef::new(&o.handle.project), o)
                .await
                .expect("persist replica");
        }
        for (project, name) in desired {
            let spec = spec_with_volume(None);
            let hash = store.put_compute_spec(&spec).await.expect("put spec");
            let workload = ComputeWorkload {
                version: 1,
                name: (*name).into(),
                active: hash,
                replicas: 1,
                placement: Default::default(),
                priority: Default::default(),
            };
            store
                .set_compute_workload(ProjectRef::new(project), &workload)
                .await
                .expect("set workload");
        }
        let backend = FakeReapBackend::new(alive);
        let mut backends: boatramp_core::compute::BackendRegistry = BTreeMap::new();
        backends.insert(
            "container".into(),
            backend.clone() as Arc<dyn ComputeBackend>,
        );
        (
            // self_node = 0: the single-node id, matching `observed_at`'s `node: 0` so the
            // node-local guard is inert for the default fixtures. The cross-node test builds
            // a record with a non-zero `node` to exercise the guard.
            NodeComputeReaper::new(backends, store.clone(), 0),
            store,
            backend,
        )
    }

    fn reap_one(project: &str, workload: &str, replica: u32, dry_run: bool) -> ReapOptions {
        ReapOptions {
            target: ReapTarget::One {
                project: project.into(),
                workload: workload.into(),
                replica,
            },
            grace_secs: 0,
            dry_run,
            reclaim_volumes: false,
        }
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_will_not_reap_a_live_replica() {
        // No desired workload, but the container is affirmatively LIVE ⇒ never reaped,
        // even on an explicit (dry_run=false) targeted reap.
        let states = [observed_at("default", "pg", 0, ReplicaPhase::Running, None)];
        let (reaper, store, backend) = reaper_with(Some(true), &states, &[]).await;
        let report = reaper
            .reap(reap_one("default", "pg", 0, false))
            .await
            .unwrap();
        assert!(matches!(
            report.entries[0].disposition,
            ReapDisposition::Skipped { .. }
        ));
        if let ReapDisposition::Skipped { reason } = &report.entries[0].disposition {
            assert!(reason.contains("LIVE"), "{reason}");
        }
        assert!(
            backend.stopped.lock().unwrap().is_empty(),
            "nothing stopped"
        );
        // The record is UNTOUCHED.
        assert_eq!(
            store
                .list_replica_states(ProjectRef::DEFAULT, "pg")
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_will_not_reap_a_replica_with_a_desired_workload() {
        // The container is gone, but a DESIRED workload still exists ⇒ the reconcile
        // plane owns it; never reaped.
        let states = [observed_at("default", "pg", 0, ReplicaPhase::Running, None)];
        let (reaper, store, _b) = reaper_with(Some(false), &states, &[("default", "pg")]).await;
        let report = reaper
            .reap(reap_one("default", "pg", 0, false))
            .await
            .unwrap();
        if let ReapDisposition::Skipped { reason } = &report.entries[0].disposition {
            assert!(reason.contains("desired workload"), "{reason}");
        } else {
            panic!(
                "a desired replica must be skipped, got {:?}",
                report.entries[0]
            );
        }
        assert_eq!(
            store
                .list_replica_states(ProjectRef::DEFAULT, "pg")
                .await
                .unwrap()
                .len(),
            1
        );
    }

    /// A replica whose DESIRED workload record cannot be decoded by this build (a newer version
    /// wrote it) is HELD, never reaped — and that one record does not abort the reap / scan of
    /// every other replica (it used to propagate the decode error fleet-wide).
    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_holds_a_replica_whose_workload_record_is_undecodable() {
        let states = [
            observed_at("acme", "pg", 0, ReplicaPhase::Running, None),
            observed_at("default", "gone", 0, ReplicaPhase::Running, None),
        ];
        let (reaper, store, backend) = reaper_with(Some(false), &states, &[("acme", "pg")]).await;
        store
            .kv()
            .put(
                &boatramp_core::compute::workload_key("acme", "pg"),
                b"{\"name\":\"pg\",\"replicas\":\"many\"}".to_vec(),
            )
            .await
            .unwrap();
        let orphans = reaper
            .scan(0)
            .await
            .expect("scan never fails on one record");
        assert_eq!(
            orphans
                .iter()
                .map(|o| o.workload.as_str())
                .collect::<Vec<_>>(),
            vec!["gone"],
            "only the genuine orphan"
        );
        let report = reaper.reap(reap_one("acme", "pg", 0, false)).await.unwrap();
        match &report.entries[0].disposition {
            ReapDisposition::Skipped { reason } => assert!(reason.contains("HELD"), "{reason}"),
            other => panic!("held replica must be skipped, got {other:?}"),
        }
        assert!(backend.stopped.lock().unwrap().is_empty());
        assert_eq!(
            store
                .list_replica_states(ProjectRef::new("acme"), "pg")
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_will_not_reap_when_liveness_is_unknown() {
        // Liveness cannot be determined (`None`) ⇒ fail-closed, never reaped.
        let states = [observed_at("default", "pg", 0, ReplicaPhase::Running, None)];
        let (reaper, store, _b) = reaper_with(None, &states, &[]).await;
        let report = reaper
            .reap(reap_one("default", "pg", 0, false))
            .await
            .unwrap();
        assert!(matches!(
            report.entries[0].disposition,
            ReapDisposition::Skipped { .. }
        ));
        assert_eq!(
            store
                .list_replica_states(ProjectRef::DEFAULT, "pg")
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_will_not_reap_a_replica_hosted_on_another_node() {
        // Security LOW: a replica-state record recorded against ANOTHER node (its container
        // lives elsewhere, reported alive there) must be skipped fail-closed — this node's
        // node-local cgroup probe cannot prove a remote container is gone. Even with
        // `alive = Some(true)` (live elsewhere) and no desired workload, it is never reaped.
        let mut o = observed_at("default", "pg", 0, ReplicaPhase::Running, None);
        o.node = 7; // a different node than the reaper's self_node (0)
        let states = [o];
        // `alive = Some(true)` would normally just skip on liveness; the point is the
        // node guard fires FIRST, so the backend probe is never even consulted.
        let (reaper, store, backend) = reaper_with(Some(false), &states, &[]).await;
        let report = reaper
            .reap(reap_one("default", "pg", 0, false))
            .await
            .unwrap();
        if let ReapDisposition::Skipped { reason } = &report.entries[0].disposition {
            assert!(
                reason.contains("hosted on node 7"),
                "expected a node-locality skip, got: {reason}"
            );
        } else {
            panic!(
                "a remote-node replica must be skipped, got {:?}",
                report.entries[0]
            );
        }
        assert!(
            backend.stopped.lock().unwrap().is_empty(),
            "a remote-node replica's container must never be stopped locally"
        );
        assert_eq!(
            store
                .list_replica_states(ProjectRef::DEFAULT, "pg")
                .await
                .unwrap()
                .len(),
            1,
            "the remote-node record must survive"
        );
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_skips_a_parked_zero_replica() {
        // A parked (Zero) replica's container is intentionally absent — never reaped.
        let states = [observed_at("default", "pg", 0, ReplicaPhase::Zero, None)];
        let (reaper, _store, _b) = reaper_with(Some(false), &states, &[]).await;
        let report = reaper
            .reap(reap_one("default", "pg", 0, false))
            .await
            .unwrap();
        if let ReapDisposition::Skipped { reason } = &report.entries[0].disposition {
            assert!(reason.contains("parked"), "{reason}");
        } else {
            panic!("a parked replica must be skipped");
        }
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_dry_run_reports_but_destroys_nothing() {
        // A genuine orphan (no desired workload + container gone) in DRY-RUN: reported as
        // would-reap, but the record stays and nothing is stopped.
        let states = [observed_at("default", "pg", 0, ReplicaPhase::Running, None)];
        let (reaper, store, backend) = reaper_with(Some(false), &states, &[]).await;
        let report = reaper
            .reap(ReapOptions {
                target: ReapTarget::All,
                grace_secs: 0,
                dry_run: true,
                reclaim_volumes: true, // even with reclaim on, dry-run frees nothing
            })
            .await
            .unwrap();
        assert!(report.dry_run);
        assert_eq!(report.admitted().count(), 1);
        assert!(matches!(
            report.entries[0].disposition,
            ReapDisposition::WouldReap
        ));
        assert!(backend.stopped.lock().unwrap().is_empty());
        assert!(backend.scoped_removed.lock().unwrap().is_empty());
        assert_eq!(
            store
                .list_replica_states(ProjectRef::DEFAULT, "pg")
                .await
                .unwrap()
                .len(),
            1,
            "dry-run must not delete the record"
        );
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_reaps_a_genuine_orphan_and_volume_reclaim_is_opt_in() {
        // The orphan is reaped: record dropped + container stopped. With reclaim OFF the
        // scoped volume is preserved; the default therefore never deletes PGDATA.
        let states = [observed_at("default", "pg", 0, ReplicaPhase::Running, None)];
        let (reaper, store, backend) = reaper_with(Some(false), &states, &[]).await;
        let report = reaper
            .reap(ReapOptions {
                target: ReapTarget::All,
                grace_secs: 0,
                dry_run: false,
                reclaim_volumes: false,
            })
            .await
            .unwrap();
        assert!(!report.dry_run);
        assert!(matches!(
            report.entries[0].disposition,
            ReapDisposition::Reaped
        ));
        assert_eq!(backend.stopped.lock().unwrap().as_slice(), &[0]);
        assert!(
            backend.scoped_removed.lock().unwrap().is_empty(),
            "volume reclaim is opt-in: PGDATA is preserved by default"
        );
        assert!(
            store
                .list_replica_states(ProjectRef::DEFAULT, "pg")
                .await
                .unwrap()
                .is_empty(),
            "the stranded record must be gone"
        );
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_reclaims_the_scoped_volume_when_opted_in() {
        let states = [observed_at("acme", "pg", 0, ReplicaPhase::Running, None)];
        let (reaper, _store, backend) = reaper_with(Some(false), &states, &[]).await;
        let report = reaper
            .reap(ReapOptions {
                target: ReapTarget::All,
                grace_secs: 0,
                dry_run: false,
                reclaim_volumes: true,
            })
            .await
            .unwrap();
        assert!(matches!(
            report.entries[0].disposition,
            ReapDisposition::Reaped
        ));
        assert!(report.entries[0].volume_reclaimed);
        // The scope for a non-default project is `<project>@<workload>`.
        assert_eq!(
            backend.scoped_removed.lock().unwrap().as_slice(),
            &["acme@pg".to_string()]
        );
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_respects_the_grace_window() {
        // A just-launched orphan (age 0) with a 1h grace is NOT yet reapable (the race
        // guard), so it is skipped — even though it is otherwise a genuine orphan.
        let now = boatramp_core::time::now_unix();
        let states = [observed_at(
            "default",
            "pg",
            0,
            ReplicaPhase::Running,
            Some(now),
        )];
        let (reaper, store, _b) = reaper_with(Some(false), &states, &[]).await;
        let report = reaper
            .reap(ReapOptions {
                target: ReapTarget::One {
                    project: "default".into(),
                    workload: "pg".into(),
                    replica: 0,
                },
                grace_secs: 3600,
                dry_run: false,
                reclaim_volumes: false,
            })
            .await
            .unwrap();
        if let ReapDisposition::Skipped { reason } = &report.entries[0].disposition {
            assert!(reason.contains("grace"), "{reason}");
        } else {
            panic!(
                "a within-grace orphan must be skipped, got {:?}",
                report.entries[0]
            );
        }
        assert_eq!(
            store
                .list_replica_states(ProjectRef::DEFAULT, "pg")
                .await
                .unwrap()
                .len(),
            1,
            "the within-grace record must survive"
        );
    }

    #[tokio::test]
    #[serial_test::serial(reaper_mutation)]
    async fn reaper_liveness_gate_mutation_proves_the_check_is_load_bearing() {
        // Arming the liveness mutation makes the reaper reap a LIVE replica — i.e.
        // `reaper_will_not_reap_a_live_replica` would FAIL — proving the fail-closed
        // liveness gate is load-bearing. Env-var activated; serialized.
        // SAFETY: test-only env toggle, immediately cleared; serialized on this key.
        unsafe { std::env::set_var("BOATRAMP_REAPER_MUTATION", "ignore_liveness") };
        let states = [observed_at("default", "pg", 0, ReplicaPhase::Running, None)];
        let (reaper, _store, _b) = reaper_with(Some(true), &states, &[]).await;
        let report = reaper
            .reap(reap_one("default", "pg", 0, false))
            .await
            .unwrap();
        let reaped = matches!(report.entries[0].disposition, ReapDisposition::Reaped);
        unsafe { std::env::remove_var("BOATRAMP_REAPER_MUTATION") };
        assert!(reaped, "the armed mutation reaps a live replica (gate RED)");
    }
}
