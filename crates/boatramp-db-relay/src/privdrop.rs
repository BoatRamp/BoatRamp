//! Running the relay with the least privilege it needs (outside an init system that already does
//! it, like the NixOS unit): a uid of its own, and only `CAP_NET_RAW` (interface-bound listeners)
//! and `CAP_NET_BIND_SERVICE` (a relay range below 1024).
//!
//! The drop happens in the forked child before `exec` ([`drop_in_child`]), where the process is
//! single-threaded: the relay then starts already unprivileged, with the two capabilities in its
//! ambient set.
//!
//! **The relay's uid is dedicated** ([`relay_ids`]): the `boatramp-relay` system user when it
//! exists, else a uid allocated once (one no account or group uses) and recorded by the node —
//! never a shared uid like `nobody`, whose other processes would then own the relay's files.
//!
//! **The relay owns only what it writes**: its control-socket directory ([`CONTROL_DIR_FD`]) and
//! each project's socket directory under the projects' socket root ([`own_socket_dir`]). The
//! node's state directory (its `current` record and the relay's log, which the node opens and
//! passes as stderr) and the socket root itself stay the node's, so a compromised relay can never
//! plant a symlink the root node then follows. The relay reaches its directories through
//! descriptors the child opens while still root ([`CONTROL_DIR_FD`], [`SOCKET_ROOT_FD`]).

use std::path::Path;

/// The descriptor of the relay's control-socket directory in a dropped relay.
pub const CONTROL_DIR_FD: i32 = 3;
/// The descriptor of the projects' socket root in a dropped relay.
pub const SOCKET_ROOT_FD: i32 = 4;
/// The system user the relay runs as when it exists.
pub const RELAY_USER: &str = "boatramp-relay";
/// The range a relay uid is allocated from when there is no [`RELAY_USER`]: below the ranges
/// systemd reserves (60001 and up), near the top of the default `useradd` range (1000–60000),
/// which allocates upwards from its bottom. Because an account created later could still be given
/// a uid here, the recorded uid is checked again at every relay start ([`relay_ids`]) and refused
/// once an account or group has it. Creating the [`RELAY_USER`] system account avoids the
/// allocation altogether (the NixOS module does).
pub const ALLOCATED_UIDS: std::ops::RangeInclusive<u32> = 59200..=59999;
/// The shared `nobody` uid, which the relay never runs as.
pub const NOBODY: u32 = 65534;

/// `path` reached through the directory descriptor `fd` (a procfs magic link: no permission on
/// the directories above it is needed).
#[must_use]
pub fn via_fd(fd: i32, name: &Path) -> std::path::PathBuf {
    Path::new(&format!("/proc/self/fd/{fd}")).join(name)
}

/// Whether this process runs as root (the only case the node drops the relay's privileges).
#[must_use]
pub fn is_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// The relay's dedicated uid and gid: the [`RELAY_USER`] account's, else the ones recorded in
/// `record` (a file in a directory only the node writes), else a pair allocated now from
/// [`ALLOCATED_UIDS`] — the first uid with no account and gid with no group — and recorded.
/// Never root, never [`NOBODY`].
#[cfg(target_os = "linux")]
pub fn relay_ids(record: &Path) -> std::io::Result<(u32, u32)> {
    let ids = match account(RELAY_USER) {
        Some(ids) => ids,
        None => match read_nofollow(record) {
            Ok(text) => {
                let ids = parse_ids(&text).ok_or_else(|| {
                    std::io::Error::other(format!("{}: not a uid:gid record", record.display()))
                })?;
                // Allocated, not reserved: an account or group created since may own it now, and
                // a relay running as it would share that account's files and processes.
                if uid_taken(ids.0) || gid_taken(ids.1) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "the database relay's recorded uid:gid {}:{} ({}) now belongs to an \
                             account or group; create the `{RELAY_USER}` system account (or remove \
                             the record to allocate another uid)",
                            ids.0,
                            ids.1,
                            record.display()
                        ),
                    ));
                }
                ids
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let uid = ALLOCATED_UIDS
                    .clone()
                    .find(|id| !uid_taken(*id) && !gid_taken(*id))
                    .ok_or_else(|| std::io::Error::other("no free uid for the database relay"))?;
                write_nofollow(record, format!("{uid}:{uid}\n").as_bytes(), 0o600)?;
                (uid, uid)
            }
            Err(e) => return Err(e),
        },
    };
    if ids.0 == 0 || ids.0 == NOBODY || ids.1 == 0 || ids.1 == NOBODY {
        return Err(std::io::Error::other(format!(
            "the database relay's uid:gid {}:{} is not a dedicated one",
            ids.0, ids.1
        )));
    }
    Ok(ids)
}

#[cfg(any(target_os = "linux", test))]
fn parse_ids(text: &str) -> Option<(u32, u32)> {
    let (u, g) = text.trim().split_once(':')?;
    Some((u.parse().ok()?, g.parse().ok()?))
}

#[cfg(target_os = "linux")]
fn account(name: &str) -> Option<(u32, u32)> {
    let name = std::ffi::CString::new(name).ok()?;
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every buffer outlives the call; `out` points into `pw` on success.
    let r = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &mut out,
        )
    };
    (r == 0 && !out.is_null()).then_some((pw.pw_uid, pw.pw_gid))
}

#[cfg(target_os = "linux")]
fn uid_taken(uid: u32) -> bool {
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: as in `account`.
    let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    r != 0 || !out.is_null()
}

#[cfg(target_os = "linux")]
fn gid_taken(gid: u32) -> bool {
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 64 * 1024];
    let mut out: *mut libc::group = std::ptr::null_mut();
    // SAFETY: as in `account`.
    let r = unsafe { libc::getgrgid_r(gid, &mut gr, buf.as_mut_ptr(), buf.len(), &mut out) };
    r != 0 || !out.is_null()
}

/// Read `path`, refusing a symlink as its last component.
pub fn read_nofollow(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut text = String::new();
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?
        .read_to_string(&mut text)?;
    Ok(text)
}

/// Replace `path`'s contents (created `mode`), refusing a symlink as its last component.
pub fn write_nofollow(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(data)
}

/// Open `path` for appending (created `mode`), refusing a symlink as its last component.
pub fn append_nofollow(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Remove whatever is at `path` unless it is a plain file of this process's user with one link: a
/// symlink, a directory, a socket or a file someone else owns or hard-linked in (left by an
/// earlier build that gave the directory to the relay) is unlinked — never followed, never
/// written through — so the node recreates its own file there.
pub fn clear_foreign(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let ours = meta.file_type().is_file() && meta.uid() == node_ids().0 && meta.nlink() == 1;
    if ours {
        return Ok(());
    }
    if meta.file_type().is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Make `path` a directory of `owner` with `mode`: whatever non-directory is there (a symlink
/// left behind) is removed first, then [`own_dir`].
pub fn reclaim_dir(path: &Path, owner: (u32, u32), mode: u32) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.file_type().is_dir()
    {
        std::fs::remove_file(path)?;
    }
    own_dir(path, owner, mode)
}

/// Whether every uid of process `pid` (real, effective, saved, filesystem — `/proc/<pid>/status`)
/// is `uid`. Linux only (`false` elsewhere).
#[must_use]
pub fn process_runs_as(pid: u32, uid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|status| {
        status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .is_some_and(|ids| {
                let ids: Vec<&str> = ids.split_whitespace().collect();
                ids.len() == 4 && ids.iter().all(|u| u.parse::<u32>().ok() == Some(uid))
            })
    })
}

/// A handle on a process that stays bound to it even if its pid is reused (Linux: a pidfd), for
/// ending a relay that overran its drain deadline: open it, confirm (over the control socket)
/// that it is still that relay, then [`kill`](Self::kill).
#[derive(Debug)]
pub struct ProcessHandle {
    pid: u32,
    #[cfg(target_os = "linux")]
    fd: std::os::fd::OwnedFd,
}

impl ProcessHandle {
    /// A handle on process `pid`.
    pub fn open(pid: u32) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::FromRawFd;
            // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor or -1.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `fd` was just returned by pidfd_open and is owned here.
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
            Ok(Self { pid, fd })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self { pid })
        }
    }

    /// The pid.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Send it SIGKILL (through the pidfd on Linux: never a process that reused the pid).
    pub fn kill(&self) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        let r = {
            use std::os::fd::AsRawFd;
            // SAFETY: pidfd_send_signal with a valid pidfd, no siginfo, no flags.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            }
        };
        #[cfg(not(target_os = "linux"))]
        // SAFETY: kill(2) with a pid and a signal number.
        let r = i64::from(unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGKILL) });
        if r == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

/// Open the directory `path` (refusing a symlink as its last component).
fn open_dir(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

/// Create (if missing) the directory `path` and give it to `owner` with `mode` — through a
/// descriptor opened without following a symlink, so a planted link is refused, never chowned
/// through.
pub fn own_dir(path: &Path, owner: (u32, u32), mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::create_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let dir = open_dir(path)?;
    std::os::unix::fs::fchown(&dir, Some(owner.0), Some(owner.1))?;
    dir.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// Give the relay (`owner`) the socket directory of one project under the projects' socket root
/// `root` (the node's, 0711): `root/<project>`, 0755 (its containers' processes read the socket).
/// `project` is a single path component; the directory is reached without following a symlink.
pub fn own_socket_dir(root: &Path, project: &str, owner: (u32, u32)) -> std::io::Result<()> {
    if project.is_empty() || project.contains('/') || project == "." || project == ".." {
        return Err(std::io::Error::other(format!(
            "not a project directory name: {project:?}"
        )));
    }
    own_dir(root, node_ids(), 0o711)?;
    own_dir(&root.join(project), owner, 0o755)
}

/// This process's uid and gid.
#[must_use]
pub fn node_ids() -> (u32, u32) {
    // SAFETY: geteuid/getegid have no preconditions.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

#[cfg(target_os = "linux")]
mod linux {
    const CAP_NET_BIND_SERVICE: u32 = 10;
    const CAP_NET_RAW: u32 = 13;
    const KEPT: [u32; 2] = [CAP_NET_BIND_SERVICE, CAP_NET_RAW];
    const CAPABILITY_V3: u32 = 0x2008_0522;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    fn check(r: libc::c_int) -> std::io::Result<()> {
        if r == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// Open `dir` as a directory descriptor at exactly `at` (inherited across exec).
    ///
    /// # Safety
    /// Only in a forked child before exec (async-signal-safe calls only).
    unsafe fn open_dir_at(dir: &std::ffi::CStr, at: libc::c_int) -> std::io::Result<()> {
        // SAFETY: the caller is a single-threaded forked child; open/dup2/close are
        // async-signal-safe.
        unsafe {
            let fd = libc::open(
                dir.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            );
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if fd != at {
                if libc::dup2(fd, at) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(fd);
            }
        }
        Ok(())
    }

    /// In the forked child: open the relay's directories at their fixed descriptors, then become
    /// `uid`/`gid` (see [`relay_ids`](super::relay_ids)) keeping only `CAP_NET_RAW` and
    /// `CAP_NET_BIND_SERVICE` (bounding set reduced, ambient raised so they survive `exec`,
    /// `no_new_privs` set).
    ///
    /// # Safety
    /// Only in a forked child before exec (async-signal-safe calls only).
    pub unsafe fn drop_in_child(
        control_dir: &std::ffi::CStr,
        socket_root: &std::ffi::CStr,
        uid: u32,
        gid: u32,
    ) -> std::io::Result<()> {
        // SAFETY: see the function contract; every call is a plain syscall wrapper.
        unsafe {
            open_dir_at(control_dir, super::CONTROL_DIR_FD)?;
            open_dir_at(socket_root, super::SOCKET_ROOT_FD)?;
            // No other descriptor of the node reaches the relay: everything from fd 5 up is
            // close-on-exec (not closed outright, so the exec-error pipe the spawner relies on
            // keeps working; it is close-on-exec already).
            if libc::syscall(libc::SYS_close_range, 5u32, u32::MAX, CLOSE_RANGE_CLOEXEC) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for cap in 0..64u32 {
                if !KEPT.contains(&cap)
                    && libc::prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(cap), 0, 0, 0) != 0
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            check(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0))?;
            check(libc::setgroups(0, std::ptr::null()))?;
            check(libc::setresgid(gid, gid, gid))?;
            check(libc::setresuid(uid, uid, uid))?;
            let mask = KEPT.iter().fold(0u32, |m, c| m | (1 << c));
            let header = Header {
                version: CAPABILITY_V3,
                pid: 0,
            };
            let data = [
                Data {
                    effective: mask,
                    permitted: mask,
                    inheritable: mask,
                },
                Data {
                    effective: 0,
                    permitted: 0,
                    inheritable: 0,
                },
            ];
            if libc::syscall(libc::SYS_capset, &header, data.as_ptr()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for cap in KEPT {
                check(libc::prctl(
                    PR_CAP_AMBIENT,
                    PR_CAP_AMBIENT_RAISE,
                    libc::c_ulong::from(cap),
                    0,
                    0,
                ))?;
            }
            check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux::drop_in_child;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_planted_symlink_is_never_owned_through() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&target, root.join("acme")).unwrap();
        let me = node_ids();
        assert!(
            own_socket_dir(&root, "acme", me).is_err(),
            "a symlinked project dir is refused"
        );
        assert!(own_socket_dir(&root, "../x", me).is_err());
        assert!(own_socket_dir(&root, "beta", me).is_ok());
        let link = tmp.path().join("current");
        std::os::unix::fs::symlink(target.join("f"), &link).unwrap();
        assert!(
            write_nofollow(&link, b"x", 0o600).is_err(),
            "never written through a symlink"
        );
        assert!(!target.join("f").exists());
        assert!(read_nofollow(&link).is_err());
        assert!(append_nofollow(&link, 0o600).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_relay_uid_is_dedicated_and_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let record = tmp.path().join("relay-ids");
        let ids = relay_ids(&record).unwrap();
        assert!(
            ids.0 != 0 && ids.0 != NOBODY && ids.1 != 0 && ids.1 != NOBODY,
            "{ids:?}"
        );
        if account(RELAY_USER).is_none() {
            assert!(ALLOCATED_UIDS.contains(&ids.0));
            assert!(!uid_taken(ids.0), "no account uses it");
            assert_eq!(
                relay_ids(&record).unwrap(),
                ids,
                "recorded: the same next time"
            );
        }
        // A recorded uid an account owns now (here `bin`/`daemon`-style uid 1, present in every
        // base system's passwd) is refused at the next start, never reused.
        let taken = tmp.path().join("taken");
        std::fs::write(&taken, "1:1").unwrap();
        if account(RELAY_USER).is_none() && uid_taken(1) {
            let err = relay_ids(&taken).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
        }
        let shared = tmp.path().join("shared");
        std::fs::write(&shared, "65534:65534").unwrap();
        if account(RELAY_USER).is_none() {
            assert!(relay_ids(&shared).is_err(), "nobody is refused");
        }
    }

    #[test]
    fn leftovers_are_cleared_and_the_node_s_own_files_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("elsewhere");
        std::fs::write(&target, "keep").unwrap();
        let link = tmp.path().join("current");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        clear_foreign(&link).unwrap();
        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "the symlink is gone"
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "keep",
            "its target untouched"
        );
        let hard = tmp.path().join("relay.log");
        std::fs::hard_link(&target, &hard).unwrap();
        clear_foreign(&hard).unwrap();
        assert!(!hard.exists(), "a hard link in is removed");
        let dir = tmp.path().join("relay-ids");
        std::fs::create_dir(&dir).unwrap();
        clear_foreign(&dir).unwrap();
        assert!(!dir.exists());
        let own = tmp.path().join("own");
        std::fs::write(&own, "x").unwrap();
        clear_foreign(&own).unwrap();
        assert!(own.exists(), "the node's own file is kept");
        clear_foreign(&tmp.path().join("absent")).unwrap();
        // A symlinked state directory is replaced by a real one.
        let state = tmp.path().join("db-relay");
        std::os::unix::fs::symlink(&target, &state).unwrap();
        reclaim_dir(&state, node_ids(), 0o700).unwrap();
        assert!(std::fs::symlink_metadata(&state).unwrap().is_dir());
    }

    #[test]
    fn an_ids_record_parses() {
        assert_eq!(parse_ids("59200:59200\n"), Some((59200, 59200)));
        assert_eq!(parse_ids("x"), None);
        assert!(!ALLOCATED_UIDS.contains(&NOBODY) && !ALLOCATED_UIDS.contains(&0));
    }
}
