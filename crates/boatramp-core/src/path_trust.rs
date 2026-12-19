//! THE path-trust predicate: whether nobody but this process's user (or root) can have replaced any
//! component of a path. One definition for every gate that must answer it — the control-socket
//! directory chain (`boatramp-server`, `[serve.control_listen]` unix sockets) and the JS build's
//! located `wizer` binary (`boatramp function build`) — so the user-namespace and sticky-bit rules
//! can never drift between them.
//!
//! The rule ([`chain_verdict`]), over a path's components ordered TOP-DOWN (`/` first, the leaf last):
//!
//! 1. no component may be group/other-writable unless it is a STICKY DIRECTORY (like `/tmp`: others
//!    can add entries but never replace ours) — whatever its owner;
//! 2. a component owned by root or the effective uid is trusted;
//! 3. a component owned by the kernel overflow uid is trusted ONLY inside a user namespace whose uid
//!    map is incomplete and does not map the overflow uid itself ([`UserNsView`]), and only as part of
//!    a CONTIGUOUS PREFIX starting at `/` — once a root/euid-owned component has been seen, every
//!    component below it must be root/euid-owned too;
//! 4. the leaf must be root/euid-owned (the unmapped prefix must end before the path does).
//!
//! Why rule 3: inside a user namespace (a rootless container, the nix build sandbox, our privsep
//! namespaces) a file owned by a host uid NOT mapped into the namespace reports the overflow uid —
//! e.g. `/` owned by the real host root. Such an owner may be host root, outside the namespace's
//! threat boundary, but it may just as well be a PEER (another tenant's uid range, an ordinary host
//! user) who can chmod or swap its own directory from outside regardless of the mode bits. Limiting
//! unmapped owners to the rootfs prefix above the first component the process (or namespace root)
//! owns means a peer-owned directory deeper in the path is refused, and rule 4 means the leaf always
//! sits in something the process controls.

#![cfg(unix)]

use std::path::Path;

/// How this process's user namespace maps uids — the input to the owner rule of [`chain_verdict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserNsView {
    /// `true` ONLY when `/proc` is a real procfs, the uid map is incomplete, AND the overflow uid is
    /// not itself mapped into the namespace — so an `overflow_uid` owner can only be an UNMAPPED host
    /// principal, never a user that exists inside the namespace.
    pub trust_overflow_owner: bool,
    /// The kernel overflow uid unmapped owners appear as.
    pub overflow_uid: u32,
}

impl UserNsView {
    /// The kernel default overflow uid (used if `/proc/sys/kernel/overflowuid` can't be read).
    pub const DEFAULT_OVERFLOW_UID: u32 = 65534;

    /// The strict view: no overflow owner is trusted (the initial user namespace, a non-Linux
    /// platform, a `/proc` that isn't procfs, or an undeterminable mapping).
    pub const STRICT: Self = Self {
        trust_overflow_owner: false,
        overflow_uid: Self::DEFAULT_OVERFLOW_UID,
    };

    /// The current process's view, from `/proc/self/uid_map` + `/proc/sys/kernel/overflowuid` —
    /// trusted only if `/proc` really is procfs (a bind-mounted or forged `/proc` could fake a
    /// partial map).
    #[must_use]
    pub fn current() -> Self {
        let procfs = proc_is_procfs();
        let uid_map = std::fs::read_to_string("/proc/self/uid_map").ok();
        let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowuid").ok();
        Self::from_proc(procfs, uid_map.as_deref(), overflow.as_deref())
    }

    /// Build the view from whether `/proc` is procfs plus the raw `/proc/self/uid_map`
    /// (`inside outside count` per line) and `/proc/sys/kernel/overflowuid` contents. Fail-CLOSED:
    /// a non-procfs `/proc`, an absent or unparseable map, a map whose ranges cover the full 32-bit
    /// uid space (the initial namespace's `0 0 4294967295`), or a map in which the overflow uid is
    /// itself mapped (an overflow-owned file may then belong to a real in-namespace user) are all
    /// strict.
    #[must_use]
    pub fn from_proc(
        proc_is_procfs: bool,
        uid_map: Option<&str>,
        overflowuid: Option<&str>,
    ) -> Self {
        if !proc_is_procfs {
            return Self::STRICT;
        }
        let overflow_uid = overflowuid
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(Self::DEFAULT_OVERFLOW_UID);
        let Some(map) = uid_map else {
            return Self::STRICT;
        };
        let mut ranges: Vec<(u64, u64)> = Vec::new(); // (inside start, count)
        for line in map.lines().filter(|l| !l.trim().is_empty()) {
            let fields: Vec<u64> = match line
                .split_whitespace()
                .map(str::parse::<u64>)
                .collect::<Result<Vec<u64>, _>>()
            {
                Ok(f) if f.len() == 3 => f,
                _ => return Self::STRICT,
            };
            ranges.push((fields[0], fields[2]));
        }
        if ranges.is_empty() {
            return Self::STRICT;
        }
        let covered: u64 = ranges.iter().map(|(_, count)| count).sum();
        let complete = covered >= u64::from(u32::MAX);
        let overflow_mapped = ranges.iter().any(|(start, count)| {
            let uid = u64::from(overflow_uid);
            uid >= *start && uid < start + count
        });
        Self {
            trust_overflow_owner: !complete && !overflow_mapped,
            overflow_uid,
        }
    }
}

/// Whether `/proc` is a real procfs mount (`statfs` magic `PROC_SUPER_MAGIC`), so its uid map can
/// be trusted. Anything else (including a failed `statfs`) is `false`, which keeps the gate strict.
#[cfg(target_os = "linux")]
fn proc_is_procfs() -> bool {
    const PROC_SUPER_MAGIC: i64 = 0x9fa0;
    // SAFETY: a zeroed `statfs` is a valid out-buffer; the path is a NUL-terminated literal.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c"/proc".as_ptr(), &mut st) } != 0 {
        return false;
    }
    // `f_type`'s integer type differs between libcs (signed long on glibc, unsigned on musl).
    #[allow(clippy::unnecessary_cast)]
    let magic = st.f_type as i64;
    magic == PROC_SUPER_MAGIC
}

/// Not Linux: there is no user-namespace uid map to consult — always strict.
#[cfg(not(target_os = "linux"))]
fn proc_is_procfs() -> bool {
    false
}

/// One path component for [`chain_verdict`].
#[derive(Clone, Copy, Debug)]
pub struct PathEntry<'a> {
    /// The component's path.
    pub path: &'a Path,
    /// Its owner uid.
    pub owner: u32,
    /// Its mode bits (incl. the sticky bit).
    pub mode: u32,
    /// Whether it is a directory (the sticky exemption only applies to directories).
    pub is_dir: bool,
}

/// How a refusal names what was being checked.
#[derive(Clone, Copy, Debug)]
pub struct Subject<'a> {
    /// The whole path, e.g. `"control socket directory chain"`.
    pub chain: &'a str,
    /// What the leaf must live in / be, for the rule-4 message, e.g. `"the socket must live in a
    /// directory the node controls"`.
    pub leaf_rule: &'a str,
}

/// The verdict for a path's components ordered TOP-DOWN (see the [module docs](self) for the rule).
///
/// # Errors
/// `PermissionDenied` naming the first component that breaks the rule.
pub fn chain_verdict(
    chain: &[PathEntry<'_>],
    euid: u32,
    userns: &UserNsView,
    subject: Subject<'_>,
) -> std::io::Result<()> {
    let denied = |msg: String| std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg);
    let mut in_unmapped_prefix = true;
    for e in chain {
        let sticky_dir = e.is_dir && e.mode & 0o1000 != 0;
        if e.mode & 0o022 != 0 && !sticky_dir {
            return Err(denied(format!(
                "{}: {} is group/other-writable without the sticky bit (mode {:#o}) — whoever \
                 else can write it could replace a path component; no component may be \
                 group/other-writable (unless a sticky directory), whatever its owner (root, this \
                 process's uid, or an owner unmapped in this user namespace)",
                subject.chain,
                e.path.display(),
                e.mode & 0o7777
            )));
        }
        if e.owner == 0 || e.owner == euid {
            in_unmapped_prefix = false;
            continue;
        }
        let unmapped = userns.trust_overflow_owner && e.owner == userns.overflow_uid;
        if unmapped && in_unmapped_prefix {
            continue;
        }
        let hint = if unmapped {
            " — an owner unmapped in this user namespace is only trusted for the top-level prefix \
             of the path, never BELOW a component owned by root or this process's uid (it could be \
             another workload's host uid)"
        } else if e.owner == userns.overflow_uid {
            " — this is the kernel overflow uid (an owner not mapped into this user namespace); it \
             is only trusted inside a user namespace whose uid map is incomplete and does not map \
             the overflow uid itself"
        } else {
            ""
        };
        return Err(denied(format!(
            "{}: {} is owned by uid {} (not root or this process's uid {euid}){hint}",
            subject.chain,
            e.path.display(),
            e.owner
        )));
    }
    if in_unmapped_prefix {
        let leaf = chain
            .last()
            .map(|e| e.path.display().to_string())
            .unwrap_or_default();
        return Err(denied(format!(
            "{}: {leaf} is not owned by root or this process's uid {euid} — {} (owners unmapped in \
             this user namespace are only trusted for the path's top-level prefix)",
            subject.chain, subject.leaf_rule
        )));
    }
    Ok(())
}

/// Collect `path`'s components top-down (`/` first) from `symlink_metadata` and apply
/// [`chain_verdict`] with this process's euid and [`UserNsView::current`]. `path` should already be
/// canonical (symlink-free).
///
/// # Errors
/// An unreadable component, or the verdict's refusal.
pub fn check_path(path: &Path, subject: Subject<'_>) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mut metas = Vec::new();
    for p in path.ancestors() {
        metas.push((p, std::fs::symlink_metadata(p)?));
    }
    metas.reverse();
    let chain: Vec<PathEntry<'_>> = metas
        .iter()
        .map(|(p, m)| PathEntry {
            path: p,
            owner: m.uid(),
            mode: m.mode(),
            is_dir: m.is_dir(),
        })
        .collect();
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    chain_verdict(&chain, euid, &UserNsView::current(), subject)
}
