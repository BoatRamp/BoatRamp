//! The relay's control socket: the node pushes the policy, asks for status, or hands over.
//! Newline-delimited JSON over a Unix socket only the node's user can open.

#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

use crate::policy::Policy;
#[cfg(unix)]
use crate::relay::Relay;
use crate::report::{AuditEvent, TenantStats};

/// The control protocol version; a node only adopts a relay speaking the same one.
pub const PROTOCOL: u32 = 1;

/// A request from the node.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Request {
    /// Replace the policy.
    Push {
        /// The new policy.
        policy: Box<Policy>,
        /// The listeners (see [`listen_key`](crate::policy::listen_key)) whose sockets the node
        /// already holds: the answer attaches the sockets of the others.
        #[serde(default)]
        held: Vec<String>,
    },
    /// Report status (no change).
    Status,
    /// Stop accepting (a newer relay took over); exit once the last session ends.
    Drain,
    /// Listening sockets the node holds, attached in this order: the relay listens on these
    /// instead of binding anew (so a port is never free while a relay restarts or hands over).
    Give {
        /// Their listener keys.
        keys: Vec<String>,
    },
}

/// The relay's answer.
#[non_exhaustive]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Response {
    /// [`PROTOCOL`].
    pub protocol: u32,
    /// The relay binary's version.
    pub version: String,
    /// The relay's process id.
    pub pid: u32,
    /// The generation of the policy in force.
    pub generation: u64,
    /// Open sessions.
    pub sessions: usize,
    /// Whether it is draining.
    pub draining: bool,
    /// How long it has been draining (the node ends a relay past its drain deadline).
    #[serde(default)]
    pub draining_secs: Option<u64>,
    /// Listeners in force (`device|addr:port`).
    pub listening: Vec<String>,
    /// Servers' ports the relay does not listen on at every listener address (the node routes no
    /// consumer to them).
    #[serde(default)]
    pub unbound: Vec<u16>,
    /// Cumulative counters.
    pub stats: Vec<TenantStats>,
    /// Audit events since the last answer.
    pub audit: Vec<AuditEvent>,
    /// Audit events dropped for space since the last answer.
    pub audit_dropped: u64,
    /// Why the request (partly) failed.
    pub error: Option<String>,
    /// The listener keys of the sockets attached to this answer (in order).
    #[serde(default)]
    pub fds: Vec<String>,
}

/// Serve the control socket at `path` (mode 0600: only the relay's own user) until the relay has
/// drained and has no session left.
#[cfg(unix)]
pub async fn serve(relay: Relay, path: &Path, version: &str) -> std::io::Result<()> {
    serve_with_mode(relay, path, version, 0o600).await
}

/// [`serve`], with the socket file at `mode` (0660: the relay's group may connect too — a node
/// in that group, the relay running as its own user under an init system).
#[cfg(unix)]
pub async fn serve_with_mode(
    relay: Relay,
    path: &Path,
    version: &str,
    mode: u32,
) -> std::io::Result<()> {
    if path.exists() {
        // A stale socket of a dead relay (the node picks a fresh path per relay instance).
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    let generation = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let relay = relay.clone();
                let version = version.to_string();
                let generation = generation.clone();
                tokio::spawn(async move {
                    let _ = handle(stream, relay, &version, &generation).await;
                });
            }
            () = tokio::time::sleep(Duration::from_secs(1)) => {
                if relay.is_draining() && relay.sessions() == 0 {
                    let _ = std::fs::remove_file(path);
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(unix)]
async fn handle(
    stream: UnixStream,
    relay: Relay,
    version: &str,
    generation: &std::sync::atomic::AtomicU64,
) -> std::io::Result<()> {
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let version = version.to_string();
    let gen_now = generation.load(std::sync::atomic::Ordering::Relaxed);
    let (next_gen, result) =
        tokio::task::spawn_blocking(move || -> std::io::Result<Option<u64>> {
            let (line, fds) = crate::fdpass::recv(&stream)?;
            let mut error = None;
            let mut new_gen = None;
            let mut held: Option<std::collections::BTreeSet<String>> = None;
            match serde_json::from_slice::<Request>(&line) {
                Ok(Request::Push { policy, held: h }) => {
                    new_gen = Some(policy.generation);
                    held = Some(h.into_iter().collect());
                    if let Err(e) = relay.apply(*policy) {
                        error = Some(e);
                    }
                }
                Ok(Request::Status) => {}
                Ok(Request::Drain) => relay.drain(),
                Ok(Request::Give { keys }) => {
                    if keys.len() == fds.len() {
                        use std::os::fd::AsFd;
                        for (key, fd) in keys.into_iter().zip(fds) {
                            // Only the listening socket the key names is listened on.
                            if crate::fdpass::listens_for(fd.as_fd(), &key) {
                                relay.give(key, fd);
                            }
                        }
                    } else {
                        error = Some("give: keys and descriptors differ in number".into());
                    }
                }
                Err(e) => error = Some(format!("bad request: {e}")),
            }
            // The sockets of listeners the node does not hold yet (after a push).
            let (keys, raw): (Vec<String>, Vec<std::os::fd::RawFd>) = match &held {
                Some(held) => relay.listener_fds(held).into_iter().unzip(),
                None => (Vec::new(), Vec::new()),
            };
            let (audit, audit_dropped) = relay.take_audit();
            let response = Response {
                protocol: PROTOCOL,
                version,
                pid: std::process::id(),
                generation: new_gen.unwrap_or(gen_now),
                sessions: relay.sessions(),
                draining: relay.is_draining(),
                draining_secs: relay.draining_for().map(|d| d.as_secs()),
                listening: relay
                    .listening()
                    .into_iter()
                    .map(|(d, a, p)| format!("{}|{a}:{p}", d.unwrap_or_default()))
                    .chain(
                        relay
                            .listening_sockets()
                            .into_iter()
                            .map(|p| format!("unix|{}", p.display())),
                    )
                    .collect(),
                unbound: relay.unbound_ports(),
                stats: relay.stats(),
                audit,
                audit_dropped,
                error,
                fds: keys,
            };
            let out = serde_json::to_vec(&response).map_err(std::io::Error::other)?;
            crate::fdpass::send(&stream, &out, &raw)?;
            Ok(new_gen)
        })
        .await
        .map(|r| (r.as_ref().ok().copied().flatten(), r))
        .map_err(std::io::Error::other)?;
    if let Some(g) = next_gen {
        generation.store(g, std::sync::atomic::Ordering::Relaxed);
    }
    result.map(|_| ())
}

/// Connect to the Unix socket at `path`, refusing a symlink as its last component: a privileged
/// node never follows a link a (compromised) relay planted in its control directory. On Linux the
/// socket file is opened `O_PATH | O_NOFOLLOW`, checked to be a socket, and connected to through
/// its descriptor.
#[cfg(unix)]
fn connect_nofollow(path: &Path) -> std::io::Result<std::os::unix::net::UnixStream> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;
        let c =
            std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
        // SAFETY: a plain open of a NUL-terminated path.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and is owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let file = std::fs::File::from(fd);
        if !file.metadata()?.file_type().is_socket() {
            return Err(std::io::Error::other(format!(
                "{} is not a socket (a symlink is never followed)",
                path.display()
            )));
        }
        std::os::unix::net::UnixStream::connect(format!("/proc/self/fd/{}", file.as_raw_fd()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::unix::fs::FileTypeExt;
        if !std::fs::symlink_metadata(path)?.file_type().is_socket() {
            return Err(std::io::Error::other(format!(
                "{} is not a socket (a symlink is never followed)",
                path.display()
            )));
        }
        std::os::unix::net::UnixStream::connect(path)
    }
}

/// The kernel's record of who serves the control socket at `path` (`SO_PEERCRED`: the pid and uid
/// of the process that listens on it) — never what the relay says about itself. Linux only.
#[cfg(unix)]
pub fn peer_credentials(path: &Path) -> std::io::Result<(u32, u32)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let stream = connect_nofollow(path)?;
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: getsockopt writes at most `len` bytes into `cred`.
        let r = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let pid = u32::try_from(cred.pid).map_err(std::io::Error::other)?;
        Ok((pid, cred.uid))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "peer credentials are read on Linux only",
        ))
    }
}

/// Send `request` to the relay at `path` and read its answer.
#[cfg(unix)]
pub async fn request(path: &Path, request: &Request) -> std::io::Result<Response> {
    exchange(path, request, Vec::new()).await.map(|(r, _)| r)
}

/// Send `request` with `give` attached (see [`Request::Give`]) and read the answer with the
/// sockets attached to it (named by [`Response::fds`]).
#[cfg(unix)]
pub async fn exchange(
    path: &Path,
    request: &Request,
    give: Vec<std::os::fd::OwnedFd>,
) -> std::io::Result<(Response, Vec<std::os::fd::OwnedFd>)> {
    use std::os::fd::AsRawFd;
    let path = path.to_path_buf();
    let line = serde_json::to_vec(request).map_err(std::io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        let stream = connect_nofollow(&path)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let raw: Vec<_> = give.iter().map(AsRawFd::as_raw_fd).collect();
        crate::fdpass::send(&stream, &line, &raw)?;
        drop(give);
        let (answer, fds) = crate::fdpass::recv(&stream)?;
        let response: Response = serde_json::from_slice(&answer).map_err(std::io::Error::other)?;
        if response.fds.len() != fds.len() {
            return Err(std::io::Error::other(
                "the relay's answer names a different number of sockets",
            ));
        }
        Ok((response, fds))
    })
    .await
    .map_err(std::io::Error::other)?
}
