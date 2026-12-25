//! Running the relay with the least privilege it needs (outside an init system that already does
//! it, like the NixOS unit): an unprivileged uid, and only `CAP_NET_RAW` (interface-bound
//! listeners) and `CAP_NET_BIND_SERVICE` (a relay range below 1024).
//!
//! The drop happens in the forked child before `exec` ([`drop_in_child`]), where the process is
//! single-threaded: the relay then starts already unprivileged, with the two capabilities in its
//! ambient set. The directories it writes (its control-socket directory and the projects' socket
//! root) are owned by the relay uid and reached through directory descriptors the child opens
//! while still root ([`CONTROL_DIR_FD`], [`SOCKET_ROOT_FD`]), so the data directory above them
//! needs no permission change.

/// The uid/gid the relay drops to (`nobody` / `nogroup`).
pub const RELAY_UID: u32 = 65534;
/// See [`RELAY_UID`].
pub const RELAY_GID: u32 = 65534;
/// The descriptor of the relay's control-socket directory in a dropped relay.
pub const CONTROL_DIR_FD: i32 = 3;
/// The descriptor of the projects' socket root in a dropped relay.
pub const SOCKET_ROOT_FD: i32 = 4;

/// `path` reached through the directory descriptor `fd` (a procfs magic link: no permission on
/// the directories above it is needed).
#[must_use]
pub fn via_fd(fd: i32, name: &std::path::Path) -> std::path::PathBuf {
    std::path::Path::new(&format!("/proc/self/fd/{fd}")).join(name)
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

/// Chown `path` to the relay uid/gid (`chmod` it to `mode`), and — `children` — every directory
/// directly in it. For the node (as root) preparing the relay's directories.
pub fn hand_over(path: &std::path::Path, mode: u32, children: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path)?;
    std::os::unix::fs::chown(path, Some(RELAY_UID), Some(RELAY_GID))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    if children {
        for e in std::fs::read_dir(path)?.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                std::os::unix::fs::chown(e.path(), Some(RELAY_UID), Some(RELAY_GID))?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    const CAP_NET_BIND_SERVICE: u32 = 10;
    const CAP_NET_RAW: u32 = 13;
    const KEPT: [u32; 2] = [CAP_NET_BIND_SERVICE, CAP_NET_RAW];
    const CAPABILITY_V3: u32 = 0x2008_0522;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;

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
            let fd = libc::open(dir.as_ptr(), libc::O_PATH | libc::O_DIRECTORY);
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
    /// [`RELAY_UID`](super::RELAY_UID) keeping only `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`
    /// (bounding set reduced, ambient raised so they survive `exec`, `no_new_privs` set).
    ///
    /// # Safety
    /// Only in a forked child before exec (async-signal-safe calls only).
    pub unsafe fn drop_in_child(
        control_dir: &std::ffi::CStr,
        socket_root: &std::ffi::CStr,
    ) -> std::io::Result<()> {
        // SAFETY: see the function contract; every call is a plain syscall wrapper.
        unsafe {
            open_dir_at(control_dir, super::CONTROL_DIR_FD)?;
            open_dir_at(socket_root, super::SOCKET_ROOT_FD)?;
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
            check(libc::setresgid(
                super::RELAY_GID,
                super::RELAY_GID,
                super::RELAY_GID,
            ))?;
            check(libc::setresuid(
                super::RELAY_UID,
                super::RELAY_UID,
                super::RELAY_UID,
            ))?;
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
