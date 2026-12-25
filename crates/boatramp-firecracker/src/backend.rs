//! The VMM [`ComputeBackend`].
//!
//! Wraps the Firecracker [`Executor`] behind `boatramp_core::compute`'s
//! backend trait: [`materialize`](VmmBackend::materialize) stages the rootfs +
//! kernel blobs from [`Storage`] to host files; [`launch`](VmmBackend::launch)
//! allocates a guest IP, builds the machine + tap, and drives the (blocking)
//! executor on a blocking thread; [`stop`](VmmBackend::stop) reconstructs the VM
//! from its handle; [`health`](VmmBackend::health) TCP-probes the app port. The
//! orchestration is pure-testable; the boot itself is the KVM-host seam.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use boatramp_core::Storage;
use boatramp_core::compute::{
    Artifact, BackendError, Capabilities, ComputeBackend, ComputeSpec, ContentStageLocks, Endpoint,
    Health, Instance, InstanceHandle, IsolationClass, LaunchRequest, RootSource, RootSourceKind,
    Scheme, Snapshot, SourceSupport, compute_instance_id,
};
use boatramp_core::registry_auth::RegistryAuth;
use futures::StreamExt;
use tokio::io::AsyncWriteExt;

use boatramp_core::ipam::IpPool;

use crate::config::{FcMachine, MachineResources};
use crate::executor::{Executor, Pid, RunningVm, SystemHost};
use crate::net::TapNetwork;

/// Size of each VM's ephemeral scratch drive (MiB).
const SCRATCH_MIB: u64 = 256;

/// The content-addressed Storage key for a blob hash (`<2hex>/<hash>`), matching
/// `boatramp_core::deploy`.
fn blob_key(hash: &str) -> String {
    let prefix = &hash[..2.min(hash.len())];
    format!("{prefix}/{hash}")
}

/// VM id for a workload replica; also the tap-name + API-socket stem.
///
/// Project-qualified (`<project>-<workload>-<replica>`) for a non-`default`
/// project, but bare `<workload>-<replica>` for the `default` (or empty)
/// project — byte-identical to pre-v0.3.12 ids. Delegates to the host-tested
/// [`compute_instance_id`].
fn vm_id(project: &str, workload: &str, replica: u32) -> String {
    firecracker_safe_id(&compute_instance_id(project, workload, replica))
}

/// Firecracker's (and the jailer's) `--id` accepts at most [`FC_ID_MAX`] characters, ASCII
/// alphanumeric or `-` only. A per-tenant `Single` id embeds the project twice and carries the
/// sanitized tenant ident (with `_`), so it can be both too long and outside that charset. An id
/// that already conforms is returned verbatim (every VM that launched before keeps its id); any
/// other is mapped `_`→`-` and bounded with a digest of the ORIGINAL id
/// ([`boatramp_types::compute::clamp_identifier`]), so distinct ids stay distinct.
fn firecracker_safe_id(id: &str) -> String {
    let conforms =
        id.len() <= FC_ID_MAX && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if conforms {
        return id.to_string();
    }
    let mapped: String = id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let head_len = FC_ID_MAX - 1 - boatramp_types::compute::IDENTIFIER_DIGEST_LEN;
    let head = &mapped[..head_len.min(mapped.len())];
    format!(
        "{head}-{}",
        boatramp_types::compute::stable_b36_digest(
            id,
            boatramp_types::compute::IDENTIFIER_DIGEST_LEN
        )
    )
}

/// The firecracker / jailer `--id` length limit.
const FC_ID_MAX: usize = 64;

/// Encode a launched VM's recovery info into the handle's `backend_ref`
/// (`<pid>@<ip>:<port>`) so `stop`/`health` work without in-memory state.
fn encode_ref(pid: u32, ip: &str, port: u16) -> String {
    format!("{pid}@{ip}:{port}")
}

/// Decode `<pid>@<ip>:<port>` back into `(pid, ip, port)`.
fn decode_ref(s: &str) -> Option<(u32, String, u16)> {
    let (pid, rest) = s.split_once('@')?;
    let (ip, port) = rest.rsplit_once(':')?;
    Some((pid.parse().ok()?, ip.to_string(), port.parse().ok()?))
}

/// The VMM compute backend: a Firecracker executor + blob staging + per-node IPAM.
pub struct VmmBackend {
    executor: Arc<Executor<SystemHost>>,
    storage: Arc<dyn Storage>,
    /// Root for staged blobs + scratch images (`<data_dir>/compute/…`).
    data_dir: PathBuf,
    /// Bridge each VM tap is enslaved to.
    bridge: String,
    /// Per-node guest-IP pool.
    ipam: Mutex<IpPool>,
    /// Per-content staging locks: with the decoupled pull the reconcile loop stages blobs
    /// concurrently, so every microVM racing to stage the one shared kernel (or a shared rootfs)
    /// would otherwise stream into the same `.tmp` at once. These serialize same-content stagers
    /// so exactly one streams and the rest reuse the published blob (see [`ContentStageLocks`]).
    stage_locks: ContentStageLocks,
}

impl VmmBackend {
    /// Build a VMM backend over `executor`, staging blobs from `storage` under
    /// `data_dir`, attaching taps to `bridge`, and handing out guest IPs from
    /// `subnet` (e.g. `10.0.0.0/24`).
    pub fn new(
        executor: Executor<SystemHost>,
        storage: Arc<dyn Storage>,
        data_dir: PathBuf,
        bridge: String,
        subnet: &str,
    ) -> Result<Self, BackendError> {
        let ipam = IpPool::new(subnet).map_err(|e| BackendError::Other(e.to_string()))?;
        Ok(Self {
            executor: Arc::new(executor),
            storage,
            data_dir,
            bridge,
            ipam: Mutex::new(ipam),
            stage_locks: ContentStageLocks::new(),
        })
    }

    /// Fetch blob `hash` to `<data_dir>/compute/<subdir>/<hash><ext>` (streamed;
    /// skipped if already present), returning the host path.
    async fn stage_blob(
        &self,
        hash: &str,
        subdir: &str,
        ext: &str,
    ) -> Result<String, BackendError> {
        let dir = self.data_dir.join("compute").join(subdir);
        let dest = dir.join(format!("{hash}{ext}"));
        // Fast path: an already-staged blob is reused with no lock.
        if tokio::fs::try_exists(&dest).await.unwrap_or(false) {
            return Ok(dest.display().to_string());
        }
        // Serialize same-content stagers (the decoupled pull stages concurrently): without this,
        // N microVMs sharing a kernel/rootfs each `File::create` the same `.tmp` and interleave
        // writes → a corrupt published blob. The winner streams + renames; the rest reuse it.
        let lock = self
            .stage_locks
            .lock_for(&format!("blob:{subdir}:{hash}{ext}"));
        let _guard = lock.lock().await;
        // Double-check under the lock: a peer may have published while we waited.
        if tokio::fs::try_exists(&dest).await.unwrap_or(false) {
            return Ok(dest.display().to_string());
        }
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| BackendError::Materialize(format!("create {}: {e}", dir.display())))?;

        let obj = self
            .storage
            .get(&blob_key(hash))
            .await
            .map_err(|e| BackendError::Materialize(format!("fetch blob {hash}: {e}")))?;

        // Stream to a temp file, then atomically rename into place.
        let tmp = dir.join(format!(".{hash}{ext}.tmp"));
        let mut file = tokio::fs::File::create(&tmp)
            .await
            .map_err(|e| BackendError::Materialize(format!("create {}: {e}", tmp.display())))?;
        let mut body = obj.body;
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| BackendError::Materialize(e.to_string()))?;
            file.write_all(&chunk)
                .await
                .map_err(|e| BackendError::Materialize(format!("write {hash}: {e}")))?;
        }
        file.flush()
            .await
            .map_err(|e| BackendError::Materialize(e.to_string()))?;
        drop(file);
        tokio::fs::rename(&tmp, &dest)
            .await
            .map_err(|e| BackendError::Materialize(format!("rename {hash}: {e}")))?;
        Ok(dest.display().to_string())
    }
}

#[async_trait]
impl ComputeBackend for VmmBackend {
    fn id(&self) -> &'static str {
        "vmm"
    }

    fn capabilities(&self) -> Capabilities {
        // Firecracker full-snapshot/restore (pause→create / load→resume) backs
        // scale-to-zero; persistent volumes are not yet supported (default `false`).
        // Directly scheduled against the node ledger — a preemption participant.
        Capabilities::new(IsolationClass::VmKvm)
            .with_scale_to_zero(true)
            .with_preemptible(true)
    }

    fn source_support(&self) -> SourceSupport {
        // A firecracker micro-VM boots a prebuilt **rootfs** block image
        // (`RootSource::Rootfs`); `materialize` rejects an image/tar source and never
        // pulls from a registry. Rootfs-only, not credential-capable.
        SourceSupport::new(vec![RootSourceKind::Rootfs])
            .with_private_registry_credential(false)
            .with_primary_source(Some(RootSourceKind::Rootfs))
    }

    async fn materialize(
        &self,
        _project: &str,
        _workload: &str,
        spec: &ComputeSpec,
        _pull_auth: Option<&RegistryAuth>,
    ) -> Result<Artifact, BackendError> {
        // The microVM boots an `ext4` rootfs; an OCI image reference must be built into
        // one first (`compute build`), so it is not runnable here directly. It never pulls
        // from a registry, so `_pull_auth` does not apply.
        let rootfs_hash = match &spec.root {
            RootSource::Rootfs(hash) => hash,
            RootSource::Image(_) | RootSource::Tar(_) => {
                return Err(BackendError::Materialize(
                    "firecracker microVM requires a rootfs image (RootSource::Rootfs)".into(),
                ));
            }
        };
        let rootfs_path = self.stage_blob(rootfs_hash, "rootfs", ".ext4").await?;
        let kernel_path = self.stage_blob(&spec.kernel, "kernels", "").await?;
        Ok(Artifact::VmImages {
            rootfs_path,
            kernel_path,
        })
    }

    async fn launch(&self, req: &LaunchRequest) -> Result<Instance, BackendError> {
        // A microVM cannot share the host's Unix sockets: a `transport: unix` binding is for
        // container backends only.
        if boatramp_core::compute::wants_db_sockets(&req.spec) {
            return Err(BackendError::Launch(
                "a sql binding with `transport: unix` is not available to microVMs (the relay's \
                 sockets are host files); use the default tcp transport"
                    .into(),
            ));
        }
        let (rootfs_path, kernel_path) = match &req.artifact {
            Artifact::VmImages {
                rootfs_path,
                kernel_path,
            } => (rootfs_path.clone(), kernel_path.clone()),
            _ => {
                return Err(BackendError::Launch(
                    "VMM backend requires a VmImages artifact".into(),
                ));
            }
        };

        let id = vm_id(&req.project, &req.workload, req.replica);
        let ip = {
            let mut pool = self.ipam.lock().expect("ipam mutex");
            pool.allocate()
                .map_err(|e| BackendError::Launch(e.to_string()))?
        };
        let mac = IpPool::mac_for(ip);
        let scratch = self
            .data_dir
            .join("compute")
            .join("scratch")
            .join(format!("{id}.ext4"));
        let tap = TapNetwork::for_vm(&id, &self.bridge);
        let resources = MachineResources {
            kernel_path,
            rootfs_path,
            scratch_path: scratch.display().to_string(),
            tap_name: tap.tap_name.clone(),
            guest_mac: mac,
            guest_ip: ip.to_string(),
        };
        let machine = FcMachine::from_spec(&req.spec, &resources);

        // The executor is blocking (process spawn + socket waits): run it off the
        // async runtime. Create the scratch image in the same blocking task.
        let executor = self.executor.clone();
        let id_for_task = id.clone();
        let joined = tokio::task::spawn_blocking(move || -> Result<RunningVm, String> {
            make_scratch(&scratch, SCRATCH_MIB)?;
            executor
                .launch(&id_for_task, &machine, &tap)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| BackendError::Launch(format!("join: {e}")))?;

        let running = match joined {
            Ok(running) => running,
            Err(err) => {
                // Launch failed (the executor already tore down its own tap);
                // return the guest IP to the pool.
                self.ipam.lock().expect("ipam mutex").release(ip);
                return Err(BackendError::Launch(err));
            }
        };

        let port = req.spec.port;
        Ok(Instance::new(
            InstanceHandle::new(
                req.project.clone(),
                req.workload.clone(),
                req.replica,
                encode_ref(running.pid.0, &ip.to_string(), port),
            ),
            Endpoint::new(Scheme::Http, ip.to_string(), port),
        ))
    }

    async fn stop(&self, handle: &InstanceHandle) -> Result<(), BackendError> {
        let (pid, ip, _port) = decode_ref(&handle.backend_ref).ok_or_else(|| {
            BackendError::Stop(format!("bad handle ref {:?}", handle.backend_ref))
        })?;
        let id = vm_id(&handle.project, &handle.workload, handle.replica);
        let tap = TapNetwork::for_vm(&id, &self.bridge);
        let running = RunningVm {
            id: id.clone(),
            pid: Pid(pid),
            api_socket: self.executor.config().api_socket(&id),
            net_teardown: tap.teardown_commands(),
        };
        let executor = self.executor.clone();
        tokio::task::spawn_blocking(move || executor.stop(&running))
            .await
            .map_err(|e| BackendError::Stop(format!("join: {e}")))?
            .map_err(|e| BackendError::Stop(e.to_string()))?;
        // Return the guest IP to the pool.
        if let Ok(addr) = ip.parse() {
            self.ipam.lock().expect("ipam mutex").release(addr);
        }
        Ok(())
    }

    async fn health(&self, handle: &InstanceHandle) -> Result<Health, BackendError> {
        let (_pid, ip, port) = decode_ref(&handle.backend_ref).ok_or_else(|| {
            BackendError::Other(format!("bad handle ref {:?}", handle.backend_ref))
        })?;
        // A TCP connect to the app port is the liveness probe (the gateway does
        // its own richer health-checking on the upstream pool).
        let connect = tokio::net::TcpStream::connect((ip.as_str(), port));
        match tokio::time::timeout(Duration::from_secs(2), connect).await {
            Ok(Ok(_stream)) => Ok(Health::Healthy),
            Ok(Err(_)) => Ok(Health::Unhealthy),
            Err(_) => Ok(Health::Unknown), // timed out — indeterminate
        }
    }

    async fn snapshot(&self, handle: &InstanceHandle) -> Result<Option<Snapshot>, BackendError> {
        let (pid, ip, port) = decode_ref(&handle.backend_ref).ok_or_else(|| {
            BackendError::Other(format!("bad handle ref {:?}", handle.backend_ref))
        })?;
        let id = vm_id(&handle.project, &handle.workload, handle.replica);
        let dir = self.data_dir.join("compute").join("snapshots");
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| BackendError::Other(format!("create snapshots dir: {e}")))?;
        let snap_path = dir.join(format!("{id}.snap")).display().to_string();
        let mem_path = dir.join(format!("{id}.mem")).display().to_string();

        let tap = TapNetwork::for_vm(&id, &self.bridge);
        let running = RunningVm {
            id: id.clone(),
            pid: Pid(pid),
            api_socket: self.executor.config().api_socket(&id),
            net_teardown: tap.teardown_commands(),
        };
        let executor = self.executor.clone();
        let (sp, mp) = (snap_path.clone(), mem_path.clone());
        // The executor is blocking (API socket round-trips): run it off-runtime.
        tokio::task::spawn_blocking(move || executor.snapshot(&running, &sp, &mp))
            .await
            .map_err(|e| BackendError::Other(format!("join: {e}")))?
            .map_err(|e| BackendError::Other(e.to_string()))?;

        // Same-node only on the external-firecracker backend (no cross-node artifact
        // descriptor wired here yet): `exported` stays at its `false` default — the
        // reconcile never flips it for this backend (U14).
        Ok(Some(Snapshot::new(
            handle.project.clone(),
            handle.workload.clone(),
            handle.replica,
            encode_snap(&snap_path, &mem_path, &ip, port),
        )))
    }

    async fn restore(&self, snapshot: &Snapshot) -> Result<Instance, BackendError> {
        let (snap_path, mem_path, ip, port) = decode_snap(&snapshot.data_ref).ok_or_else(|| {
            BackendError::Other(format!("bad snapshot ref {:?}", snapshot.data_ref))
        })?;
        let id = vm_id(&snapshot.project, &snapshot.workload, snapshot.replica);
        // Re-reserve the guest IP so the pool won't hand it to another VM while
        // this replica is (was) scaled to zero.
        if let Ok(addr) = ip.parse() {
            self.ipam.lock().expect("ipam mutex").reserve(addr);
        }
        let tap = TapNetwork::for_vm(&id, &self.bridge);
        let executor = self.executor.clone();
        let (id_task, sp, mp) = (id.clone(), snap_path.clone(), mem_path.clone());
        let joined = tokio::task::spawn_blocking(move || {
            executor
                .restore(&id_task, &tap, &sp, &mp)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| BackendError::Other(format!("join: {e}")))?;

        let running = match joined {
            Ok(running) => running,
            Err(err) => {
                // Restore failed (the executor tore down its own tap); release the
                // IP we reserved.
                if let Ok(addr) = ip.parse() {
                    self.ipam.lock().expect("ipam mutex").release(addr);
                }
                return Err(BackendError::Launch(err));
            }
        };

        Ok(Instance::new(
            InstanceHandle::new(
                snapshot.project.clone(),
                snapshot.workload.clone(),
                snapshot.replica,
                encode_ref(running.pid.0, &ip, port),
            ),
            Endpoint::new(Scheme::Http, ip, port),
        ))
    }
}

/// Encode a snapshot's recovery info (`<snap>|<mem>|<ip>|<port>`) into the
/// [`Snapshot::data_ref`] so `restore` is self-contained (the snapshot + memory
/// files to load, and the guest IP\:port to re-advertise).
fn encode_snap(snap_path: &str, mem_path: &str, ip: &str, port: u16) -> String {
    format!("{snap_path}|{mem_path}|{ip}|{port}")
}

/// Decode `<snap>|<mem>|<ip>|<port>`.
fn decode_snap(s: &str) -> Option<(String, String, String, u16)> {
    let mut it = s.split('|');
    let snap = it.next()?.to_string();
    let mem = it.next()?.to_string();
    let ip = it.next()?.to_string();
    let port = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((snap, mem, ip, port))
}

/// Create a sparse `size_mib` ext4 scratch image with `mke2fs` (e2fsprogs).
fn make_scratch(path: &Path, size_mib: u64) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("scratch dir: {e}"))?;
    }
    let blocks = (size_mib * 1024).to_string(); // 1 KiB blocks
    let status = std::process::Command::new("mke2fs")
        .args(["-F", "-q", "-t", "ext4"])
        .arg(path)
        .arg(&blocks)
        .status()
        .map_err(|e| format!("spawning mke2fs: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("mke2fs exited with {status}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_id_is_workload_dash_replica() {
        // `default` (byte-identical to pre-v0.3.12): bare `<workload>-<replica>`.
        assert_eq!(vm_id("default", "web", 0), "web-0");
        assert_eq!(vm_id("default", "api-v2", 3), "api-v2-3");
        // A non-`default` project qualifies the id, and differs per project.
        assert_eq!(vm_id("acme", "web", 0), "acme-web-0");
        assert_ne!(vm_id("acme", "web", 0), vm_id("beta", "web", 0));
    }

    #[test]
    fn vm_id_is_a_valid_firecracker_id_at_any_length() {
        let ok = |id: &str| {
            id.len() <= FC_ID_MAX && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        // A conforming id is untouched (63 / 64 bytes included).
        let w63 = "w".repeat(61); // "<w>-0" = 63
        assert_eq!(vm_id("default", &w63, 0), format!("{w63}-0"));
        let w64 = "w".repeat(62);
        assert_eq!(vm_id("default", &w64, 0), format!("{w64}-0"));
        // 65 bytes: bounded, digest-suffixed.
        let w65 = "w".repeat(63);
        let id = vm_id("default", &w65, 0);
        assert!(ok(&id) && id.len() == FC_ID_MAX, "{id}");
        // A per-tenant Single id for a long project: `_` mapped, bounded, distinct per tenant.
        let a = vm_id(
            "construens-preview",
            "pg-construens_preview_0123456789abcdefghijklmno",
            0,
        );
        let b = vm_id(
            "construens-preview",
            "pg-construens_preview_0123456789abcdefghijklmnp",
            0,
        );
        assert!(ok(&a) && ok(&b), "{a} / {b}");
        assert_ne!(a, b, "distinct ids must stay distinct");
        // Short ids with `_` are mapped too (firecracker refuses `_`), and stay distinct.
        assert!(ok(&vm_id("acme", "pg-acme_x", 0)));
        assert_ne!(vm_id("acme", "pg-acme_x", 0), vm_id("acme", "pg-acme-x", 0));
    }

    #[test]
    fn backend_ref_round_trips() {
        let r = encode_ref(4242, "10.0.0.5", 8080);
        assert_eq!(r, "4242@10.0.0.5:8080");
        assert_eq!(decode_ref(&r), Some((4242, "10.0.0.5".to_string(), 8080)));
        assert_eq!(decode_ref("garbage"), None);
        assert_eq!(decode_ref("4242@10.0.0.5"), None, "missing port");
    }

    #[test]
    fn blob_key_is_two_char_sharded() {
        assert_eq!(blob_key("abcdef"), "ab/abcdef");
        assert_eq!(&blob_key(&"d".repeat(64))[..3], "dd/");
    }

    #[test]
    fn snapshot_ref_round_trips() {
        let r = encode_snap(
            "/d/snapshots/web-0.snap",
            "/d/snapshots/web-0.mem",
            "10.0.0.5",
            8080,
        );
        assert_eq!(
            decode_snap(&r),
            Some((
                "/d/snapshots/web-0.snap".to_string(),
                "/d/snapshots/web-0.mem".to_string(),
                "10.0.0.5".to_string(),
                8080
            ))
        );
        assert_eq!(decode_snap("too|few|parts"), None, "missing port");
        assert_eq!(decode_snap("a|b|c|1|extra"), None, "too many parts");
    }
}
