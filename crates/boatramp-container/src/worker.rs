//! The self-jailing sandbox **worker**, Linux-only.
//!
//! Applies a [`SandboxPlan`](crate::sandbox::SandboxPlan) in the current process:
//! set up the cgroup, unshare namespaces, fork the container init (PID 1 of the
//! new PID namespace), build the jail (private mounts → `pivot_root` into the
//! rootfs → standard mounts → hostname), apply cgroup limits, drop capabilities,
//! drop to the unprivileged uid/gid, and `execve` the entrypoint. This is the
//! security boundary boatramp owns (no external runc/jailer).
//!
//! Order matters and follows the standard OCI-runtime sequence. The seccomp
//! filter (the final hardening step, just before `execve`) is installed by
//! [`seccomp`](crate::seccomp) once compiled — wired in the next slice; the hook
//! is marked below. Network setup (moving a veth peer into the worker's netns)
//! is the launcher's job (it has the worker PID) and lands with the
//! `ComputeBackend` launch path; here we bring up loopback only.
//!
//! **Running** this is the live seam (the `container_live` test on real Linux);
//! the code is compiled + linted on the Linux builder.

use crate::sandbox::{Mount, SandboxPlan, VolumeMount};
use nix::mount::{MntFlags, MsFlags};
use nix::sched::{CloneFlags, unshare};
use nix::sys::stat::{Mode, SFlag, mknod};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{
    ForkResult, Gid, Uid, chdir, close, dup2, execve, fork, pivot_root, setgroups, sethostname,
    setresgid, setresuid,
};
use std::convert::Infallible;
use std::ffi::CString;
use std::fmt;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// A failure applying a [`SandboxPlan`].
#[derive(Debug)]
pub enum WorkerError {
    /// A syscall failed (with the step that failed).
    Syscall(&'static str, nix::errno::Errno),
    /// A `mount(2)` failed, with the specific source/target/fstype (the generic
    /// [`Syscall`](Self::Syscall) label hides which mount tripped — critical when a
    /// userns can mount some fs types but not others).
    Mount {
        source: String,
        target: String,
        fstype: String,
        errno: nix::errno::Errno,
    },
    /// A filesystem op failed (cgroup write, dir create, …).
    Io(&'static str, std::io::Error),
    /// The plan was malformed (e.g. an empty argv, or a non-UTF8 path/arg).
    Plan(String),
    /// Compiling or installing the seccomp filter failed.
    Seccomp(crate::seccomp::InstallError),
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorkerError::Syscall(step, e) => write!(f, "sandbox syscall {step} failed: {e}"),
            WorkerError::Mount {
                source,
                target,
                fstype,
                errno,
            } => write!(
                f,
                "sandbox mount {fstype} {source} -> {target} failed: {errno}"
            ),
            WorkerError::Io(step, e) => write!(f, "sandbox {step} failed: {e}"),
            WorkerError::Plan(m) => write!(f, "invalid sandbox plan: {m}"),
            WorkerError::Seccomp(e) => write!(f, "sandbox seccomp: {e}"),
        }
    }
}

impl std::error::Error for WorkerError {}

/// The re-exec subcommand the native container launcher invokes for each
/// workload: `<self_exe> __sandbox`. The host binary (and any embedder of
/// [`ContainerBackend`](crate::backend::ContainerBackend)) routes this argv[1]
/// to [`run_sandbox_worker`], which runs the self-jail worker in that process.
///
/// Mirrors the embedded VMM backend's `VMM_RUN_SUBCOMMAND`: the launcher and the
/// dispatcher share this one constant instead of hardcoding the string in two
/// places, so embedding the container backend's re-exec target is a one-liner.
pub const SANDBOX_SUBCOMMAND: &str = "__sandbox";

/// A failure in the [`run_sandbox_worker`] re-exec handshake (reading/parsing the
/// plan, the `ready`/`go` exchange, or applying the plan). Distinct from
/// [`WorkerError`] (which covers only the plan-application syscalls): this wraps
/// the whole stdin-plan → `ready` → `go` → [`jail_and_run`] sequence the launcher
/// drives, so an embedder's dispatcher can surface it verbatim. Each variant's
/// `Display` + `source()` mirror the message the host binary emitted when this
/// sequence lived in `main`, so the rendered error is unchanged.
#[derive(Debug)]
pub enum RunSandboxError {
    /// Reading the `SandboxPlan` JSON line from stdin.
    PlanRead(std::io::Error),
    /// The stdin line did not parse as a `SandboxPlan`.
    PlanParse(serde_json::Error),
    /// Setting up the cgroup + namespaces ([`prepare`]) failed.
    Prepare(WorkerError),
    /// Writing the `ready` handshake line to stdout failed.
    Ready(std::io::Error),
    /// Reading the launcher's `go` handshake line failed.
    Go(std::io::Error),
    /// The launcher sent something other than `go`.
    Handshake { got: String },
    /// Forking/jailing the container init and exec'ing ([`jail_and_run`]) failed.
    Worker(WorkerError),
}

impl fmt::Display for RunSandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunSandboxError::PlanRead(e) => write!(f, "reading sandbox plan: {e}"),
            RunSandboxError::PlanParse(e) => write!(f, "invalid sandbox plan: {e}"),
            RunSandboxError::Prepare(e) => write!(f, "sandbox prepare: {e}"),
            RunSandboxError::Ready(e) => write!(f, "sandbox ready signal: {e}"),
            RunSandboxError::Go(e) => write!(f, "sandbox go signal: {e}"),
            RunSandboxError::Handshake { got } => {
                write!(f, "sandbox handshake aborted (expected 'go', got {got:?})")
            }
            RunSandboxError::Worker(e) => write!(f, "sandbox worker: {e}"),
        }
    }
}

impl std::error::Error for RunSandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RunSandboxError::PlanRead(e) | RunSandboxError::Ready(e) | RunSandboxError::Go(e) => {
                Some(e)
            }
            RunSandboxError::PlanParse(e) => Some(e),
            RunSandboxError::Prepare(e) | RunSandboxError::Worker(e) => Some(e),
            RunSandboxError::Handshake { .. } => None,
        }
    }
}

/// Set up the cgroup and `unshare` the namespaces, but do **not** fork yet.
///
/// Split from [`jail_and_run`] so the caller (the `boatramp __sandbox`
/// subcommand) can run the **network handshake** in between: after this returns,
/// the process is in its new netns (`/proc/self/ns/net`), so the launcher can
/// move the veth peer in + configure `eth0` before the entrypoint starts.
pub fn prepare(plan: &SandboxPlan) -> Result<(), WorkerError> {
    if plan.argv.is_empty() {
        return Err(WorkerError::Plan("empty entrypoint argv".into()));
    }
    // The cgroup is created + populated here (pre-fork) so the child is born
    // already constrained (limits inherited through the cgroup hierarchy).
    setup_cgroup(plan)?;
    unshare(clone_flags(&plan.namespaces)).map_err(|e| WorkerError::Syscall("unshare", e))?;
    // A user namespace is inert until its uid/gid maps are written — but we do NOT
    // write them here. A process that has just unshared `CLONE_NEWUSER` no longer
    // holds `CAP_SETUID`/`CAP_SETGID` in the *parent* namespace, so a self-write of a
    // multi-id range map fails with `EPERM`. The privileged launcher (still root in
    // the parent ns) writes `/proc/<pid>/{uid,gid}_map` after we signal ready — the
    // same pid-based handshake it uses to move the veth peer into our netns. See
    // [`userns_map_line`] + the `__sandbox` subcommand's launcher.
    Ok(())
}

/// The default unprivileged host id the container's id range maps onto: container
/// uid/gid `0` → host `100000`, so in-container `root` is unprivileged on the host
/// (the **rootless** default). A `single-tenant` posture may opt into a `0` base
/// (`0 → host 0`, in-container root = host root — see [`ContainerBackend::with_host_root`]).
/// 65536 ids cover a full container uid/gid range. The launcher uses the active base to
/// pre-own a volume dir at `base + guest_uid` and to shift the rootfs so the guest owns it.
///
/// [`ContainerBackend::with_host_root`]: crate::backend::ContainerBackend::with_host_root
pub(crate) const USERNS_HOST_BASE: u32 = 100_000;
/// The number of ids mapped from the container into the host range.
pub(crate) const USERNS_COUNT: u32 = 65_536;

/// The `/proc/<pid>/{uid,gid}_map` line mapping container id `0` onto host `base` for
/// [`USERNS_COUNT`] ids. Written by the **launcher** (which holds `CAP_SETUID`/
/// `CAP_SETGID` in the parent namespace, so it can write an arbitrary range and needs no
/// `setgroups=deny` dance) against the worker's pid after it unshares.
pub fn userns_map_line(base: u32) -> String {
    format!("0 {base} {USERNS_COUNT}\n")
}

/// Fork the container init and run the jail. In the parent, returns the init's
/// exit code once it exits; the forked child never returns to the caller (it
/// `execve`s the entrypoint, or the process exits non-zero on failure).
///
/// Call [`prepare`] first. Must run as root (or with the needed capabilities);
/// the entrypoint itself runs unprivileged after the drop.
pub fn jail_and_run(plan: &SandboxPlan) -> Result<i32, WorkerError> {
    // unshare(CLONE_NEWPID) does not move the caller into the new PID namespace —
    // only its children. Fork so the child becomes PID 1 there; the parent stays
    // as the monitor and reaps it.
    match unsafe { fork() }.map_err(|e| WorkerError::Syscall("fork", e))? {
        ForkResult::Parent { child } => {
            let status = waitpid(child, None).map_err(|e| WorkerError::Syscall("waitpid", e))?;
            Ok(exit_code(status))
        }
        ForkResult::Child => match jail_and_exec(plan) {
            // `execve` does not return on success, so `Ok` is unreachable; the
            // never type makes that explicit.
            Ok(never) => match never {},
            Err(e) => {
                eprintln!("boatramp __sandbox: {e}");
                std::process::exit(127);
            }
        },
    }
}

/// Convenience: [`prepare`] then [`jail_and_run`] with no network handshake (for
/// a sandbox that needs no veth set up by a launcher).
pub fn run(plan: &SandboxPlan) -> Result<i32, WorkerError> {
    prepare(plan)?;
    jail_and_run(plan)
}

/// The container self-jail worker's re-exec entrypoint (the `__sandbox` /
/// [`SANDBOX_SUBCOMMAND`] subcommand): read a [`SandboxPlan`](crate::sandbox::SandboxPlan)
/// as JSON on stdin, run the launcher handshake, apply the plan, and `execve` the
/// entrypoint. On success this **never returns** — the forked container init
/// `execve`s and the parent [`process::exit`](std::process::exit)s with its code;
/// it returns only on a handshake/setup failure.
///
/// The sequence (byte-for-byte what the launcher in
/// [`backend`](crate::backend) drives from the host side):
/// 1. read the `SandboxPlan` JSON (line 1 of stdin),
/// 2. [`prepare`] the cgroup + namespaces (we are now in our own netns),
/// 3. write `ready\n` to stdout — tells the launcher to move the veth peer into
///    our netns + write the uid/gid maps,
/// 4. block for the launcher's `go\n`,
/// 5. [`jail_and_run`] — fork the init, build the jail, `execve` the entrypoint,
///    then exit with the init's status.
///
/// The host binary dispatches `argv[1] == SANDBOX_SUBCOMMAND` straight here; an
/// embedder of [`ContainerBackend`](crate::backend::ContainerBackend) does the
/// same, so the backend's re-exec target needs no reimplementation. Mirrors the
/// embedded VMM backend's `run_jailed_worker` counterpart (boatramp-firecracker).
///
/// Must be called while the process is still **single-threaded** (before any
/// async runtime is built): step 5 `fork`s, which is unsafe once sibling threads
/// exist. The host binary guards this by dispatching the subcommand before it
/// builds its Tokio runtime.
pub fn run_sandbox_worker() -> Result<(), RunSandboxError> {
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let mut reader = std::io::BufReader::new(stdin.lock());

    // Line 1: the SandboxPlan as JSON.
    let mut plan_line = String::new();
    reader
        .read_line(&mut plan_line)
        .map_err(RunSandboxError::PlanRead)?;
    let plan: SandboxPlan =
        serde_json::from_str(plan_line.trim()).map_err(RunSandboxError::PlanParse)?;

    // Set up the cgroup + namespaces (we're now in our own netns).
    prepare(&plan).map_err(RunSandboxError::Prepare)?;

    // Network handshake: tell the launcher we've unshared (so it can move the
    // veth peer into our netns + configure eth0), then block for its "go".
    {
        let mut out = std::io::stdout().lock();
        out.write_all(b"ready\n")
            .and_then(|()| out.flush())
            .map_err(RunSandboxError::Ready)?;
    }
    let mut go = String::new();
    reader.read_line(&mut go).map_err(RunSandboxError::Go)?;
    if go.trim() != "go" {
        return Err(RunSandboxError::Handshake { got: go });
    }

    // Fork the container init, jail it, and exec the entrypoint.
    let code = jail_and_run(&plan).map_err(RunSandboxError::Worker)?;
    std::process::exit(code);
}

/// The cgroup v2 root the worker creates per-instance cgroups under.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Create `boatramp/<hostname>` under the cgroup v2 root, write the plan's
/// limits, and move the current process (and thus its forked child) into it.
fn setup_cgroup(plan: &SandboxPlan) -> Result<(), WorkerError> {
    let dir = format!("{CGROUP_ROOT}/boatramp/{}", plan.hostname);
    fs::create_dir_all(&dir).map_err(|e| WorkerError::Io("create cgroup", e))?;
    let limits = &plan.cgroup;
    if let Some(cpu_max) = &limits.cpu_max {
        write_cgroup(&dir, "cpu.max", cpu_max)?;
    }
    if let Some(mem) = limits.memory_max_bytes {
        write_cgroup(&dir, "memory.max", &mem.to_string())?;
    }
    if let Some(pids) = limits.pids_max {
        write_cgroup(&dir, "pids.max", &pids.to_string())?;
    }
    // Joining the cgroup must come last: once populated, some controller files
    // become unwritable for the membership-changing process.
    write_cgroup(&dir, "cgroup.procs", &std::process::id().to_string())
}

fn write_cgroup(dir: &str, file: &str, value: &str) -> Result<(), WorkerError> {
    fs::write(format!("{dir}/{file}"), value).map_err(|e| WorkerError::Io("write cgroup", e))
}

/// Map the plan's [`Namespaces`](crate::sandbox::Namespaces) to clone flags.
fn clone_flags(ns: &crate::sandbox::Namespaces) -> CloneFlags {
    let mut f = CloneFlags::empty();
    if ns.mount {
        f |= CloneFlags::CLONE_NEWNS;
    }
    if ns.pid {
        f |= CloneFlags::CLONE_NEWPID;
    }
    if ns.net {
        f |= CloneFlags::CLONE_NEWNET;
    }
    if ns.uts {
        f |= CloneFlags::CLONE_NEWUTS;
    }
    if ns.ipc {
        f |= CloneFlags::CLONE_NEWIPC;
    }
    if ns.user {
        f |= CloneFlags::CLONE_NEWUSER;
    }
    f
}

/// In the forked child: build the jail and `execve`. Never returns on success.
fn jail_and_exec(plan: &SandboxPlan) -> Result<Infallible, WorkerError> {
    // Adopt the *mapped* namespace-root identity (uid/gid 0 → host `USERNS_HOST_BASE`).
    // The launcher's host uid/gid (0) is unmapped in this user namespace — the mapped
    // range starts at `USERNS_HOST_BASE` — so our fsuid/fsgid are the overflow id, and
    // creating any new inode (e.g. a `/dev` node) fails with EOVERFLOW because the kernel
    // can't assign it a valid owner. Setting uid/gid 0 (mapped) fixes that; as the userns
    // creator we keep our capabilities, so the mounts + device setup below still work.
    setgroups(&[Gid::from_raw(0)]).map_err(|e| WorkerError::Syscall("setgroups ns-root", e))?;
    setresgid(Gid::from_raw(0), Gid::from_raw(0), Gid::from_raw(0))
        .map_err(|e| WorkerError::Syscall("setresgid ns-root", e))?;
    setresuid(Uid::from_raw(0), Uid::from_raw(0), Uid::from_raw(0))
        .map_err(|e| WorkerError::Syscall("setresuid ns-root", e))?;

    // Become a session + process-group leader in the new pid namespace, detaching
    // from the launcher's session (which lives in the host pidns). Standard
    // container-init behavior — and required for checkpoint: CRIU refuses to dump a
    // task whose session leader is outside its pid namespace.
    nix::unistd::setsid().map_err(|e| WorkerError::Syscall("setsid", e))?;
    // A volume under one of the standard mounts (`/run`, `/tmp`, …) would be hidden by that
    // mount: bind it after them, from the host tree still reachable at `/.put_old`.
    let (late, early): (Vec<VolumeMount>, Vec<VolumeMount>) = plan
        .volumes
        .iter()
        .cloned()
        .partition(|v| under_standard_mount(&v.mount, &plan.mounts));
    pivot_into_root(&plan.root, &early)?;
    // Mount `/proc`, `/sys`, … *before* detaching the old root. In a user
    // namespace the kernel's `mount_too_revealing` guard permits a fresh procfs/
    // sysfs mount only when a fully-visible reference of that fstype already exists
    // in the mount namespace; the still-attached old root (at `/.put_old`) provides
    // it (its `/.put_old/proc` etc.). Detaching it first (the old order) left no
    // reference → `mount proc -> /proc` failed with EPERM.
    apply_mounts(&plan.mounts)?;
    let late: Vec<VolumeMount> = late
        .into_iter()
        .map(|v| VolumeMount {
            source: Path::new("/.put_old")
                .join(v.source.trim_start_matches('/'))
                .display()
                .to_string(),
            ..v
        })
        .collect();
    bind_volumes(Path::new("/"), &late)?;
    // Populate the fresh `/dev` tmpfs with the standard device nodes a stock image needs,
    // while the host `/dev` is still reachable at `/.put_old`.
    populate_dev()?;
    detach_old_root()?;

    sethostname(&plan.hostname).map_err(|e| WorkerError::Syscall("sethostname", e))?;

    // Point the guest at boatramp's internal DNS resolver on the bridge gateway by
    // writing `/etc/resolv.conf` into the (now-pivoted) container rootfs. Done here,
    // per-container while we are still namespace-root (so `/etc` is writable), rather
    // than into the shared staged rootfs — several projects' containers reuse the same
    // staged image, and each needs its OWN project's `search` domain. `None` ⇒ leave
    // whatever the image shipped (the internal-DNS feature is disabled).
    if let Some(body) = &plan.resolv_conf {
        fs::create_dir_all("/etc").map_err(|e| WorkerError::Io("create /etc", e))?;
        fs::write("/etc/resolv.conf", body).map_err(|e| WorkerError::Io("write resolv.conf", e))?;
    }

    // Persistent volumes are already mapped into the guest's view by the launcher: for a REUSED
    // volume it DERIVES the container's user-namespace base from the data's existing owner so the
    // data maps onto the DB's runtime uid and is read as-is (no chown); a FRESH volume (or an
    // as-root in-place remap of host-owned data) is chowned to `mapping.base + <target uid>` (see
    // `ContainerBackend::resolve_volume_mapping` / `stage_volumes`). Chowning here in the user
    // namespace can't work — a backing dir owned outside the map range is `nobody` in the
    // namespace, which namespace-root cannot chown (EPERM) — so ownership is the launcher's job.

    // One-shot ephemeral mode: remount the pivoted root **read-only** now — after the
    // resolv.conf write (which needs `/etc` writable) and the standard sub-mounts
    // (`/proc`·`/sys`·`/tmp`·`/run`·`/dev` are separate mounts, so they stay as
    // configured: `/tmp`+`/run` remain writable), but BEFORE dropping privileges (the
    // remount needs the userns `CAP_SYS_ADMIN` we still hold). A no-op for a normal
    // launch. See [`SandboxPlan::readonly_root`](crate::sandbox::SandboxPlan).
    if plan.readonly_root {
        // Inside a user namespace the kernel refuses (EPERM) a remount that would clear a
        // LOCKED flag the root's backing mount carries (`nosuid`/`nodev`/`noexec`/atime — e.g.
        // a data dir on a tmpfs or a `nosuid` partition), so carry them over.
        let locked = nix::sys::statvfs::statvfs("/")
            .map(|st| locked_mount_flags(st.flags()))
            .unwrap_or_else(|_| MsFlags::empty());
        nix::mount::mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_RDONLY | locked,
            None::<&str>,
        )
        .map_err(|e| WorkerError::Syscall("remount root ro", e))?;
    }

    // Drop privileges first (sets `no_new_privs`), then install seccomp — so the
    // filter can be applied without CAP_SYS_ADMIN and only the entrypoint (and
    // the `execve` to reach it) runs under it. `cap_add` (single-tenant, posture-gated
    // by the backend) retains the listed capabilities; empty ⇒ drop them all.
    apply_privileges(plan.uid, plan.gid, &plan.cap_add)?;
    // One-shot ephemeral mode: redirect the guest's standard input to the dedicated,
    // launcher-provided pipe the worker inherited, instead of the (EOF'd) handshake
    // stdin. Done here — after the privilege drop, before seccomp — so `dup2`/`close`
    // run unconstrained (both touch only this process's own fd table, so no privilege is
    // needed). `None` for a normal launch leaves the guest's fd 0 untouched, exactly as
    // before. See [`SandboxPlan::exec_stdin_fd`](crate::sandbox::SandboxPlan).
    if let Some(fd) = plan.exec_stdin_fd {
        dup2(fd, 0).map_err(|e| WorkerError::Syscall("dup2 ephemeral stdin", e))?;
        // Close the now-duplicated original so the guest holds exactly one copy (and the
        // pipe's EOF semantics are not blurred by a stray fd). Never 0/1/2.
        if fd > 2 {
            let _ = close(fd);
        }
    }
    // Honor the image's `WorkingDir` (best-effort): a one-shot client should start where
    // the image expects. A missing/inaccessible dir must NOT fail the run (the pg/mysql
    // clients don't depend on the cwd), so a failed chdir leaves the cwd at the pivoted
    // root `/`. Empty ⇒ the normal launch, cwd unchanged. `chdir` is in the seccomp
    // allow-list, so ordering vs. the filter install below is immaterial.
    if !plan.workdir.is_empty() {
        let _ = chdir(plan.workdir.as_str());
    }

    // Resolve a bare entrypoint against the CONTAINER's `PATH` (U23) — BEFORE installing
    // seccomp, so the executability probe (`stat`) needs no syscall allowance. glibc
    // `execvpe` would search the WORKER's (host) `PATH` via `getenv`, IGNORING the `PATH` in
    // `envp`; on a host (e.g. NixOS) whose `PATH` lacks `/bin`, a bare `sh`/`pg_dump` then
    // fails with ENOENT. We search the container `PATH` ourselves (the image/spec `PATH`,
    // seeded onto `plan.env` by `apply_image_config` on BOTH the launch and ephemeral paths;
    // else the OCI default) and `execve` the resolved absolute path (no glibc `PATH` search).
    // An `argv[0]` containing a `/` is used verbatim, so an absolute-path launch is unchanged.
    let argv0 = plan
        .argv
        .first()
        .ok_or_else(|| WorkerError::Plan("empty argv".into()))?;
    let container_path = plan
        .env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let resolved = crate::sandbox::resolve_entrypoint(
        argv0,
        container_path,
        crate::sandbox::is_executable_file,
    )
    .ok_or_else(|| {
        let searched = if container_path.is_empty() {
            crate::sandbox::DEFAULT_OCI_PATH
        } else {
            container_path
        };
        WorkerError::Plan(format!(
            "entrypoint {argv0:?} not found on the container PATH (searched {searched})"
        ))
    })?;

    if let Some(allow) = &plan.seccomp_allow {
        crate::seccomp::install(allow).map_err(WorkerError::Seccomp)?;
    }

    let path = CString::new(resolved.as_os_str().as_bytes())
        .map_err(|_| WorkerError::Plan("resolved entrypoint path has an interior NUL".into()))?;
    let argv = cstrings(&plan.argv)?;
    let env: Vec<String> = plan.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let envp = cstrings(&env)?;
    // `execve` the RESOLVED path (no glibc PATH search): a bare `argv[0]` was resolved against
    // the container PATH above; `argv[0]` keeps the ORIGINAL (conventional) name for the guest.
    // It returns only on failure: its success type is uninhabited.
    let Err(e) = execve(&path, &argv, &envp);
    Err(WorkerError::Syscall("execve", e))
}

/// The per-mount flags a read-only bind remount must keep: the ones a user namespace cannot
/// clear on a mount it inherited (`nosuid`, `nodev`, `noexec`, `noatime`/`nodiratime`; relatime is the kernel default).
fn locked_mount_flags(st: nix::sys::statvfs::FsFlags) -> MsFlags {
    use nix::sys::statvfs::FsFlags;
    let mut out = MsFlags::empty();
    for (fs, ms) in [
        (FsFlags::ST_NOSUID, MsFlags::MS_NOSUID),
        (FsFlags::ST_NODEV, MsFlags::MS_NODEV),
        (FsFlags::ST_NOEXEC, MsFlags::MS_NOEXEC),
        (FsFlags::ST_NOATIME, MsFlags::MS_NOATIME),
        (FsFlags::ST_NODIRATIME, MsFlags::MS_NODIRATIME),
    ] {
        if st.contains(fs) {
            out |= ms;
        }
    }
    out
}

/// Make the mount tree private, then `pivot_root` into `root`, detaching the old
/// root. After this the process's `/` is the container rootfs. Persistent
/// `volumes` are bind-mounted **into `root`** first (while the host tree is still
/// reachable), so after the pivot each appears at its in-guest mount point.
fn pivot_into_root(root: &str, volumes: &[VolumeMount]) -> Result<(), WorkerError> {
    let root = Path::new(root);
    // Don't propagate our mounts back to the host (and vice versa).
    nix::mount::mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|e| WorkerError::Syscall("make-rprivate", e))?;
    // `pivot_root` needs the new root to be a mount point: bind it onto itself.
    nix::mount::mount(
        Some(root),
        root,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(|e| WorkerError::Syscall("bind-root", e))?;
    bind_volumes(root, volumes)?;
    let put_old = root.join(".put_old");
    fs::create_dir_all(&put_old).map_err(|e| WorkerError::Io("create put_old", e))?;
    pivot_root(root, &put_old).map_err(|e| WorkerError::Syscall("pivot_root", e))?;
    chdir("/").map_err(|e| WorkerError::Syscall("chdir", e))?;
    // NOTE: the old root stays mounted at `/.put_old` until [`detach_old_root`], so
    // it can serve as the `mount_too_revealing` reference for the `/proc`/`/sys`
    // mounts in [`apply_mounts`]. It is detached immediately after.
    Ok(())
}

/// The standard character devices Docker exposes under `/dev` (all `crw-rw-rw-`, except
/// `tty`). A user namespace can't `mknod` a real character device, so each is bound from
/// the host instead.
const STANDARD_DEVICES: &[&str] = &["null", "zero", "full", "random", "urandom", "tty"];

/// The `/dev` symlinks Docker creates (`link -> target`). `fd`/`stdin`/`stdout`/`stderr`
/// point into the process's own fd table; `ptmx` into the private devpts instance.
const DEV_SYMLINKS: &[(&str, &str)] = &[
    ("/dev/fd", "/proc/self/fd"),
    ("/dev/stdin", "/proc/self/fd/0"),
    ("/dev/stdout", "/proc/self/fd/1"),
    ("/dev/stderr", "/proc/self/fd/2"),
    ("/dev/ptmx", "pts/ptmx"),
    ("/dev/core", "/proc/kcore"),
];

/// Populate the container's fresh `/dev` tmpfs to match a standard (non-privileged)
/// Docker container: the six standard character devices, `/dev/shm`, `/dev/mqueue`, a
/// private `newinstance` `/dev/pts`, and the `fd`/`std*`/`ptmx`/`core` symlinks.
///
/// A user namespace can't `mknod` real character devices, so each is **bind-mounted from
/// the host** (still reachable at `/.put_old/dev/*` after `pivot_root`, before
/// [`detach_old_root`]); the bound node keeps the host device's type + permissions
/// (`/dev/null` is world-writable, so the guest can use it). Must run after
/// [`apply_mounts`] (which mounts `/dev`) and before the old root is detached.
///
/// `/dev/console` is intentionally omitted: it needs a controlling terminal that a
/// daemonized, rootless container does not have, and no standard workload requires it.
fn populate_dev() -> Result<(), WorkerError> {
    // Bind the standard character devices from the host onto empty-file targets, created
    // with `mknod(S_IFREG)` (a plain empty file; the real device type + permissions come
    // from the bound host node).
    for dev in STANDARD_DEVICES {
        let target = format!("/dev/{dev}");
        if !Path::new(&target).exists() {
            mknod(
                target.as_str(),
                SFlag::S_IFREG,
                Mode::from_bits_truncate(0o644),
                0,
            )
            .map_err(|e| WorkerError::Syscall("create /dev node", e))?;
        }
        nix::mount::mount(
            Some(format!("/.put_old/dev/{dev}").as_str()),
            target.as_str(),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|e| WorkerError::Syscall("bind-dev", e))?;
    }
    // /dev/shm — POSIX shared memory (sticky + world-writable, like /tmp).
    dev_mount(
        "shm",
        "tmpfs",
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some("mode=1777"),
    )?;
    // /dev/mqueue — POSIX message queues (per-IPC-namespace).
    dev_mount(
        "mqueue",
        "mqueue",
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None,
    )?;
    // /dev/pts — a private pseudo-terminal instance; `gid=5` is the `tty` group (mapped in
    // the userns), `ptmxmode=0666` makes `/dev/ptmx` (the symlink below) usable.
    dev_mount(
        "pts",
        "devpts",
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620,gid=5"),
    )?;
    // Docker's /dev symlinks.
    for (link, target) in DEV_SYMLINKS {
        std::os::unix::fs::symlink(target, link)
            .map_err(|e| WorkerError::Io("symlink /dev entry", e))?;
    }
    Ok(())
}

/// Create `/dev/<name>` and mount `fstype` (with `flags`/`data`) onto it — the shared
/// shape of the `shm`/`mqueue`/`pts` mounts in [`populate_dev`].
fn dev_mount(
    name: &str,
    fstype: &str,
    flags: MsFlags,
    data: Option<&str>,
) -> Result<(), WorkerError> {
    let target = format!("/dev/{name}");
    fs::create_dir_all(&target).map_err(|e| WorkerError::Io("create /dev subdir", e))?;
    nix::mount::mount(Some(fstype), target.as_str(), Some(fstype), flags, data)
        .map_err(|e| WorkerError::Syscall("mount /dev subfs", e))?;
    Ok(())
}

/// Detach + remove the old root parked at `/.put_old` by [`pivot_into_root`]. Called
/// **after** [`apply_mounts`] so the container's fresh `/proc`/`/sys` mounts had a
/// fully-visible reference of their fstype while being set up (the userns
/// `mount_too_revealing` guard). After this the container can no longer see the host
/// root.
fn detach_old_root() -> Result<(), WorkerError> {
    nix::mount::umount2("/.put_old", MntFlags::MNT_DETACH)
        .map_err(|e| WorkerError::Syscall("umount put_old", e))?;
    fs::remove_dir("/.put_old").map_err(|e| WorkerError::Io("remove put_old", e))?;
    Ok(())
}

/// Bind each persistent volume's host `source` onto `<root>/<mount>` (recursive
/// bind), creating the in-rootfs target if missing. Runs **before** `pivot_root`
/// while the host source paths are still reachable; after the pivot the volume
/// is visible at its in-guest `mount`.
/// Whether `mount` lies under the target of one of `mounts` (so it must be bound after them).
fn under_standard_mount(mount: &str, mounts: &[Mount]) -> bool {
    let m = Path::new(mount);
    mounts
        .iter()
        .any(|s| s.target != "/" && m.starts_with(&s.target) && m != Path::new(&s.target))
}

fn bind_volumes(root: &Path, volumes: &[VolumeMount]) -> Result<(), WorkerError> {
    for v in volumes {
        // Join the (absolute) in-guest mount onto the new root.
        let rel = Path::new(&v.mount)
            .strip_prefix("/")
            .unwrap_or(Path::new(&v.mount));
        let target = root.join(rel);
        fs::create_dir_all(&target).map_err(|e| WorkerError::Io("create volume target", e))?;
        nix::mount::mount(
            Some(v.source.as_str()),
            &target,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .map_err(|e| WorkerError::Syscall("bind-volume", e))?;
        if v.read_only {
            // Keep the source mount's locked flags (a user namespace refuses to clear them).
            let locked = nix::sys::statvfs::statvfs(&target)
                .map(|st| locked_mount_flags(st.flags()))
                .unwrap_or_else(|_| MsFlags::empty());
            nix::mount::mount(
                None::<&str>,
                &target,
                None::<&str>,
                MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_RDONLY | locked,
                None::<&str>,
            )
            .map_err(|e| WorkerError::Syscall("remount volume ro", e))?;
        }
    }
    Ok(())
}

/// Set up the container's standard mounts (`/proc`, `/sys`, `/dev`, `/tmp`).
fn apply_mounts(mounts: &[Mount]) -> Result<(), WorkerError> {
    for m in mounts {
        let (flags, data) = mount_flags(&m.flags);
        fs::create_dir_all(&m.target).map_err(|e| WorkerError::Io("create mount target", e))?;
        let fstype = if m.fstype == "bind" {
            None
        } else {
            Some(m.fstype.as_str())
        };
        let mut flags = flags;
        if m.fstype == "bind" {
            flags |= MsFlags::MS_BIND;
        }
        nix::mount::mount(
            Some(m.source.as_str()),
            m.target.as_str(),
            fstype,
            flags,
            data.as_deref(),
        )
        .map_err(|e| WorkerError::Mount {
            source: m.source.clone(),
            target: m.target.clone(),
            fstype: m.fstype.clone(),
            errno: e,
        })?;
    }
    Ok(())
}

/// Translate the plan's textual mount flags into [`MsFlags`] + an optional data
/// string (e.g. `mode=0755` for tmpfs).
fn mount_flags(flags: &[String]) -> (MsFlags, Option<String>) {
    let mut ms = MsFlags::empty();
    let mut data: Vec<&str> = Vec::new();
    for f in flags {
        match f.as_str() {
            "ro" => ms |= MsFlags::MS_RDONLY,
            "nosuid" => ms |= MsFlags::MS_NOSUID,
            "nodev" => ms |= MsFlags::MS_NODEV,
            "noexec" => ms |= MsFlags::MS_NOEXEC,
            "relatime" => ms |= MsFlags::MS_RELATIME,
            other => data.push(other), // mount(2) data option, e.g. `mode=0755`
        }
    }
    let data = if data.is_empty() {
        None
    } else {
        Some(data.join(","))
    };
    (ms, data)
}

/// Reduce the entrypoint's Linux capabilities and switch to the unprivileged
/// `uid`/`gid`. gids first (a uid-first switch would lose the privilege needed to set
/// gids), supplementary groups cleared, and `no_new_privs` set so a later `execve` of a
/// setuid binary can't regain privilege.
///
/// `cap_add` (short names, no `CAP_` prefix) are capabilities to **retain** on top of
/// the drop-everything default — for an image whose entrypoint needs one (a stock
/// database that `chown`s its data dir then drops privileges). Because the worker runs
/// in a user namespace, a retained capability is bounded by that namespace. Empty ⇒
/// every capability is dropped, exactly as before. Retaining is only meaningful while
/// the entrypoint stays namespace-root (`uid == 0`); the rootless path uses `user`
/// instead and keeps `cap_add` empty.
fn apply_privileges(uid: u32, gid: u32, cap_add: &[String]) -> Result<(), WorkerError> {
    nix::sys::prctl::set_no_new_privs().map_err(|e| WorkerError::Syscall("no_new_privs", e))?;

    if cap_add.is_empty() {
        // Clear every capability set so the entrypoint starts with none.
        for set in [
            caps::CapSet::Ambient,
            caps::CapSet::Bounding,
            caps::CapSet::Inheritable,
        ] {
            caps::clear(None, set).map_err(|e| WorkerError::Io("clear caps", to_io(e)))?;
        }
        setgroups(&[]).map_err(|e| WorkerError::Syscall("setgroups", e))?;
        let gid = Gid::from_raw(gid);
        setresgid(gid, gid, gid).map_err(|e| WorkerError::Syscall("setresgid", e))?;
        let uid = Uid::from_raw(uid);
        setresuid(uid, uid, uid).map_err(|e| WorkerError::Syscall("setresuid", e))?;
        // Effective/Permitted are emptied as a side effect of the uid switch with an
        // empty permitted set; clear explicitly to be unambiguous.
        caps::clear(None, caps::CapSet::Effective)
            .map_err(|e| WorkerError::Io("clear caps", to_io(e)))?;
        caps::clear(None, caps::CapSet::Permitted)
            .map_err(|e| WorkerError::Io("clear caps", to_io(e)))?;
        return Ok(());
    }

    // Retain exactly the allowlisted capabilities. Parse the short names into the
    // `CAP_`-prefixed form the `caps` crate expects (accepting either `CHOWN` or
    // `CAP_CHOWN`); an unknown name is a hard error, never a silent drop.
    let keep: caps::CapsHashSet = cap_add
        .iter()
        .map(|name| {
            let up = name.trim().to_uppercase();
            let bare = up.strip_prefix("CAP_").unwrap_or(&up);
            format!("CAP_{bare}")
                .parse::<caps::Capability>()
                .map_err(|_| {
                    WorkerError::Io(
                        "unknown capability",
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, name.clone()),
                    )
                })
        })
        .collect::<Result<_, _>>()?;

    // Narrow the bounding set first so nothing outside the allowlist can be regained.
    caps::set(None, caps::CapSet::Bounding, &keep)
        .map_err(|e| WorkerError::Io("set bounding caps", to_io(e)))?;
    setgroups(&[]).map_err(|e| WorkerError::Syscall("setgroups", e))?;
    let gid = Gid::from_raw(gid);
    setresgid(gid, gid, gid).map_err(|e| WorkerError::Syscall("setresgid", e))?;
    let uid = Uid::from_raw(uid);
    setresuid(uid, uid, uid).map_err(|e| WorkerError::Syscall("setresuid", e))?;
    // Reduce the remaining sets to the allowlist. Permitted + Inheritable before
    // Ambient (whose raise requires a cap be in both); Effective so the caps are live
    // for the entrypoint without an explicit `capset`.
    for set in [
        caps::CapSet::Permitted,
        caps::CapSet::Inheritable,
        caps::CapSet::Effective,
        caps::CapSet::Ambient,
    ] {
        caps::set(None, set, &keep).map_err(|e| WorkerError::Io("set caps", to_io(e)))?;
    }
    Ok(())
}

fn to_io(e: caps::errors::CapsError) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

fn cstrings(items: &[String]) -> Result<Vec<CString>, WorkerError> {
    items
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(|_| WorkerError::Plan("interior NUL".into())))
        .collect()
}

/// The exit code to surface from a reaped child.
fn exit_code(status: WaitStatus) -> i32 {
    match status {
        WaitStatus::Exited(_, code) => code,
        WaitStatus::Signaled(_, sig, _) => 128 + sig as i32,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_volume_under_a_standard_mount_is_bound_after_it() {
        let mounts = vec![
            Mount {
                source: "tmpfs".into(),
                target: "/run".into(),
                fstype: "tmpfs".into(),
                flags: vec![],
            },
            Mount {
                source: "proc".into(),
                target: "/proc".into(),
                fstype: "proc".into(),
                flags: vec![],
            },
        ];
        assert!(super::under_standard_mount("/run/boatramp/db", &mounts));
        assert!(!super::under_standard_mount("/data", &mounts));
        assert!(!super::under_standard_mount("/running", &mounts));
    }

    #[test]
    fn a_read_only_remount_keeps_the_locked_flags() {
        use nix::sys::statvfs::FsFlags;
        let f = super::locked_mount_flags(
            FsFlags::ST_NOSUID | FsFlags::ST_NODEV | FsFlags::ST_NOATIME | FsFlags::ST_RDONLY,
        );
        assert!(f.contains(MsFlags::MS_NOSUID));
        assert!(f.contains(MsFlags::MS_NODEV));
        assert!(f.contains(MsFlags::MS_NOATIME));
        assert!(!f.contains(MsFlags::MS_NOEXEC));
        assert!(super::locked_mount_flags(FsFlags::empty()).is_empty());
    }
    use super::*;

    #[test]
    fn clone_flags_match_default_namespaces() {
        let f = clone_flags(&crate::sandbox::Namespaces::default());
        assert!(f.contains(CloneFlags::CLONE_NEWNS));
        assert!(f.contains(CloneFlags::CLONE_NEWPID));
        assert!(f.contains(CloneFlags::CLONE_NEWNET));
        assert!(f.contains(CloneFlags::CLONE_NEWUTS));
        assert!(f.contains(CloneFlags::CLONE_NEWIPC));
        // The user namespace is on by default.
        assert!(f.contains(CloneFlags::CLONE_NEWUSER));
    }

    #[test]
    fn userns_maps_container_root_onto_an_unprivileged_host_id() {
        // The rootless default maps container id 0 to the unprivileged host base over a
        // full range — so even in-container `root` has no host privilege.
        assert_eq!(userns_map_line(USERNS_HOST_BASE), "0 100000 65536\n");
        assert_ne!(
            USERNS_HOST_BASE, 0,
            "the rootless host base must not be host root"
        );
        // The host-root opt-in maps 0 → host 0 (identity).
        assert_eq!(userns_map_line(0), "0 0 65536\n");
    }

    #[test]
    fn mount_flags_parse_options_and_data() {
        let (ms, data) = mount_flags(&[
            "nosuid".into(),
            "nodev".into(),
            "noexec".into(),
            "ro".into(),
        ]);
        assert!(ms.contains(MsFlags::MS_NOSUID));
        assert!(ms.contains(MsFlags::MS_NODEV));
        assert!(ms.contains(MsFlags::MS_NOEXEC));
        assert!(ms.contains(MsFlags::MS_RDONLY));
        assert_eq!(data, None);

        let (ms, data) = mount_flags(&["nosuid".into(), "mode=0755".into()]);
        assert!(ms.contains(MsFlags::MS_NOSUID));
        assert_eq!(data.as_deref(), Some("mode=0755"));
    }

    #[test]
    fn exit_code_maps_exit_and_signal() {
        use nix::unistd::Pid;
        assert_eq!(exit_code(WaitStatus::Exited(Pid::from_raw(1), 0)), 0);
        assert_eq!(exit_code(WaitStatus::Exited(Pid::from_raw(1), 42)), 42);
        assert_eq!(
            exit_code(WaitStatus::Signaled(
                Pid::from_raw(1),
                nix::sys::signal::Signal::SIGKILL,
                false
            )),
            128 + 9
        );
    }

    #[test]
    fn sandbox_subcommand_and_worker_are_exported() {
        // The launcher (`backend`) and the host/embedder dispatcher share this exact
        // string via the constant instead of hardcoding it in two places.
        assert_eq!(SANDBOX_SUBCOMMAND, "__sandbox");
        // The re-exec worker entrypoint is a public item an embedder can route its
        // `__sandbox` subcommand straight to. Type-level only — never invoked here
        // (it reads stdin, forks, and `execve`s).
        let _worker: fn() -> Result<(), RunSandboxError> = run_sandbox_worker;
    }

    #[test]
    fn run_sandbox_error_messages_match_the_lifted_originals() {
        // These Display strings are the host binary's rendered errors from before the
        // handshake was lifted out of `main`; keep them byte-identical so an embedder
        // (and the shipped CLI) surface the same message.
        let io = || std::io::Error::new(std::io::ErrorKind::BrokenPipe, "x");
        assert_eq!(
            RunSandboxError::PlanRead(io()).to_string(),
            "reading sandbox plan: x"
        );
        assert_eq!(
            RunSandboxError::Ready(io()).to_string(),
            "sandbox ready signal: x"
        );
        assert_eq!(
            RunSandboxError::Go(io()).to_string(),
            "sandbox go signal: x"
        );
        assert_eq!(
            RunSandboxError::Handshake {
                got: "nope\n".into()
            }
            .to_string(),
            "sandbox handshake aborted (expected 'go', got \"nope\\n\")"
        );
        // The wrapping variants' `source()` is the underlying error, so the host's
        // `caused by:` chain is unchanged.
        use std::error::Error as _;
        assert!(RunSandboxError::PlanRead(io()).source().is_some());
        assert!(
            RunSandboxError::Handshake { got: String::new() }
                .source()
                .is_none()
        );
    }
}
