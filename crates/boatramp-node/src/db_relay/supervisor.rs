//! The relay supervisor (Unix): keeps one `boatramp __db-relay` process running, pushes it the
//! policy, holds its listening sockets, and ends a drained one past its deadline.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use boatramp_db_relay::control::{self, Request, Response};
use boatramp_db_relay::policy::Policy;
use boatramp_db_relay::privdrop;

use super::DRAIN_DEADLINE;

/// Keeps one relay process running and pushes it the policy.
pub struct RelaySupervisor {
    dir: PathBuf,
    exe: PathBuf,
    version: String,
    current: tokio::sync::Mutex<Option<PathBuf>>,
    /// Relays handed over and draining: they still get every policy (a revocation must reset
    /// their open sessions too) until they exit.
    draining: tokio::sync::Mutex<Vec<PathBuf>>,
    /// An externally supervised relay's control socket: pushed to, never started or replaced.
    external: Option<PathBuf>,
    /// The projects' socket root (`transport: unix`), handed to a privilege-dropped relay.
    socket_root: Option<PathBuf>,
    /// The relay's listening sockets, held by the node too: while a relay crashes, restarts or
    /// hands over, its ports stay bound (connections queue) and no other process can take them.
    held: tokio::sync::Mutex<Held>,
    /// The dropped relay's dedicated uid/gid (set once a relay was started unprivileged): each
    /// project's socket directory is given to it before a policy naming it is pushed.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    relay_ids: std::sync::Mutex<Option<(u32, u32)>>,
    /// How long a handed-over relay may drain before it is ended (its remaining sessions with it).
    drain_deadline: Duration,
    /// The relays this node may end, by control socket: a pidfd pinned when this process
    /// spawned it (before it could be reaped), or — for one a previous process of this node
    /// spawned — from the kernel's record of who listens on its socket (`SO_PEERCRED`), checked
    /// to run as the relay's uid. Never from anything a relay reports. An external relay has none.
    pinned: std::sync::Mutex<BTreeMap<PathBuf, std::sync::Arc<privdrop::ProcessHandle>>>,
    /// When this node told each draining relay to drain (its own clock, never the relay's).
    drain_started: std::sync::Mutex<BTreeMap<PathBuf, std::time::Instant>>,
}

/// The listening sockets the node holds for the relay (see [`RelaySupervisor`]).
#[derive(Default)]
struct Held {
    /// By listener key (`boatramp_db_relay::policy::listen_key`).
    fds: BTreeMap<String, std::os::fd::OwnedFd>,
    /// The relay (control socket, pid) last handed these sockets.
    given_to: Option<(PathBuf, u32)>,
}

/// `keys` and `fds` in messages of at most `fdpass::MAX_FDS` descriptors.
fn chunks(
    keys: Vec<String>,
    fds: Vec<std::os::fd::OwnedFd>,
) -> Vec<(Vec<String>, Vec<std::os::fd::OwnedFd>)> {
    let mut out = Vec::new();
    let mut keys = keys.into_iter();
    let mut fds = fds.into_iter();
    loop {
        let k: Vec<_> = keys
            .by_ref()
            .take(boatramp_db_relay::fdpass::MAX_FDS)
            .collect();
        if k.is_empty() {
            return out;
        }
        let f: Vec<_> = fds.by_ref().take(k.len()).collect();
        out.push((k, f));
    }
}

impl RelaySupervisor {
    /// A supervisor keeping its relay's sockets and log under `dir` (created 0700), starting
    /// relays from `exe` (`<exe> __db-relay --control <socket>`).
    pub fn new(dir: PathBuf, exe: PathBuf) -> Self {
        Self {
            dir,
            exe,
            version: env!("CARGO_PKG_VERSION").to_string(),
            current: tokio::sync::Mutex::new(None),
            draining: tokio::sync::Mutex::new(Vec::new()),
            external: None,
            socket_root: None,
            held: tokio::sync::Mutex::new(Held::default()),
            relay_ids: std::sync::Mutex::new(None),
            drain_deadline: DRAIN_DEADLINE,
            pinned: std::sync::Mutex::new(BTreeMap::new()),
            drain_started: std::sync::Mutex::new(BTreeMap::new()),
        }
    }

    fn pins(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<PathBuf, std::sync::Arc<privdrop::ProcessHandle>>> {
        self.pinned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The uid a relay this supervisor starts runs as: its dedicated uid when dropped, else this
    /// process's. `None`: unknown (it is then never ended).
    fn relay_uid(&self) -> Option<u32> {
        match self.dropped_ids() {
            Ok(Some((uid, _))) => Some(uid),
            Ok(None) => Some(privdrop::node_ids().0),
            Err(_) => None,
        }
    }

    /// Pin the relay listening on `socket` — one a previous process of this node started, found
    /// in this node's own control directory — from the kernel's record of who listens there
    /// (`SO_PEERCRED`), only if that process runs as the relay's uid (and is not this process).
    /// An external relay is never pinned.
    fn pin_listener(&self, socket: &Path) {
        if self.external.is_some() || self.pins().contains_key(socket) {
            return;
        }
        let Some(uid) = self.relay_uid() else { return };
        let Ok((pid, peer_uid)) = control::peer_credentials(socket) else {
            return;
        };
        if peer_uid != uid || pid == std::process::id() || pid <= 1 {
            return;
        }
        let Ok(handle) = privdrop::ProcessHandle::open(pid) else {
            return;
        };
        // Pinned first, then checked: the pidfd names one process for good, so the checks below
        // are about the process it names (a pid reused meanwhile fails them, or the signal later).
        if privdrop::process_runs_as(pid, uid)
            && control::peer_credentials(socket).is_ok_and(|(p, u)| p == pid && u == uid)
        {
            self.pins()
                .insert(socket.to_path_buf(), std::sync::Arc::new(handle));
        }
    }

    /// End handed-over relays after `deadline` of draining instead of [`DRAIN_DEADLINE`].
    #[must_use]
    pub fn with_drain_deadline(mut self, deadline: Duration) -> Self {
        self.drain_deadline = deadline;
        self
    }

    /// The projects' socket root the relay serves `transport: unix` sockets under.
    #[must_use]
    pub fn with_socket_root(mut self, root: PathBuf) -> Self {
        self.socket_root = Some(root);
        self
    }

    /// A supervisor for a relay someone else runs (an init-system unit) at `socket`: the node only
    /// pushes it the policy; a relay of another protocol is refused (the init system upgrades it).
    pub fn external(socket: PathBuf) -> Self {
        let mut s = Self::new(PathBuf::new(), PathBuf::new());
        s.external = Some(socket);
        s
    }

    /// The relay version this supervisor requires (default: this binary's); a running relay of
    /// another version is handed over from.
    #[must_use]
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    /// The node's record of the relay in use (in the node-owned state directory).
    fn current_file(&self) -> PathBuf {
        self.dir.join("current")
    }

    /// The uid/gid the relays this supervisor starts drop to (`None`: they are not dropped — the
    /// node is not root, there is no socket root, or the relay is someone else's).
    fn dropped_ids(&self) -> Result<Option<(u32, u32)>, String> {
        if self.external.is_some() || self.socket_root.is_none() || !privdrop::is_root() {
            return Ok(None);
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
        #[cfg(target_os = "linux")]
        {
            let cached = *self
                .relay_ids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match cached {
                Some(ids) => Ok(Some(ids)),
                None => self.check_relay_ids().map(Some),
            }
        }
    }

    /// The relay's dedicated uid/gid, looked up (and re-checked against the accounts) now: at
    /// every relay start. One no longer dedicated raises the critical `db_relay_uid` alert and
    /// the relay is not started.
    #[cfg(target_os = "linux")]
    fn check_relay_ids(&self) -> Result<(u32, u32), String> {
        let source = boatramp_core::health_alert::DB_RELAY_UID_SOURCE;
        match privdrop::relay_ids(&self.dir.join("relay-ids")) {
            Ok(ids) => {
                boatramp_core::health_alert::held_records::report(source, []);
                *self
                    .relay_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ids);
                Ok(ids)
            }
            Err(e) => {
                let why = format!("the database relay's uid: {e}");
                tracing::error!(%why, "db relay: not started");
                boatramp_core::health_alert::held_records::report(source, [why.clone()]);
                *self
                    .relay_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                Err(why)
            }
        }
    }

    /// The relays' control sockets: the only directory a dropped relay owns here.
    fn control_dir(&self) -> PathBuf {
        self.dir.join("ctl")
    }

    async fn status(path: &Path) -> Option<Response> {
        control::request(path, &Request::Status).await.ok()
    }

    /// The control socket of a running relay of our protocol and version: the one in use, the one
    /// a previous node process left running (adopted, sessions untouched), or a new one (taking
    /// over from an older relay, which is told to drain once the new one holds the ports).
    async fn ensure(&self, policy: &Policy) -> Result<PathBuf, String> {
        if let Some(socket) = &self.external {
            return match Self::status(socket).await {
                Some(s) if s.protocol == control::PROTOCOL => Ok(socket.clone()),
                Some(s) => Err(format!(
                    "the database relay at {} speaks protocol {} (this node: {})",
                    socket.display(),
                    s.protocol,
                    control::PROTOCOL
                )),
                None => Err(format!(
                    "the database relay at {} does not answer (is its unit running?)",
                    socket.display()
                )),
            };
        }
        let mut current = self.current.lock().await;
        if let Some(path) = current.as_ref()
            && Self::status(path).await.is_some()
        {
            return Ok(path.clone());
        }
        // The state directory is the node's (0700) — reclaimed if an earlier release gave it to
        // the relay — and so are the record and the log in it.
        if let Some(parent) = self.dir.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        privdrop::reclaim_dir(&self.dir, privdrop::node_ids(), 0o700)
            .map_err(|e| format!("prepare {}: {e}", self.dir.display()))?;
        // Leftovers an earlier build's relay could plant here (a symlink, a hard link) are
        // removed, never followed: the node then writes its own files.
        for name in ["current", "relay.log", "relay-ids"] {
            privdrop::clear_foreign(&self.dir.join(name))
                .map_err(|e| format!("clear {name}: {e}"))?;
        }
        let previous = privdrop::read_nofollow(&self.current_file())
            .ok()
            .map(|p| PathBuf::from(p.trim()));
        // Relays a previous node process handed over from may still be draining: keep pushing
        // them the policy (revocations) until they exit. Only sockets count — a symlink is never
        // followed (and `control` connects without following one).
        let mut found = Vec::new();
        for dir in [self.control_dir(), self.dir.clone()] {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                found.extend(entries.flatten().map(|e| e.path()));
            }
        }
        {
            use std::os::unix::fs::FileTypeExt;
            let mut draining = self.draining.lock().await;
            for path in found {
                let is_relay = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("relay-") && n.ends_with(".sock"))
                    && std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket());
                if is_relay
                    && Some(&path) != previous.as_ref()
                    && !draining.contains(&path)
                    && Self::status(&path).await.is_some_and(|s| s.draining)
                {
                    // Its drain deadline runs from now (this process did not see it start).
                    self.pin_listener(&path);
                    self.drain_started
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .entry(path.clone())
                        .or_insert_with(std::time::Instant::now);
                    draining.push(path);
                }
            }
        }
        let mut old = None;
        if let Some(prev) = previous {
            match Self::status(&prev).await {
                Some(s)
                    if s.protocol == control::PROTOCOL
                        && s.version == self.version
                        && !s.draining =>
                {
                    tracing::info!(
                        pid = s.pid,
                        sessions = s.sessions,
                        "db relay: adopted the running relay"
                    );
                    *current = Some(prev.clone());
                    return Ok(prev);
                }
                Some(s) => old = Some((prev, s)),
                None => {}
            }
        }
        let socket = self.control_dir().join(format!(
            "relay-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis())
        ));
        self.spawn(&socket)?;
        let mut ready = false;
        for _ in 0..100 {
            if Self::status(&socket).await.is_some() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !ready {
            return Err("the database relay did not come up".into());
        }
        // Hand over: the new relay holds the ports first (the node's sockets, else bound anew),
        // then the old one drains.
        let answer = self
            .push_to(&socket, policy)
            .await
            .map_err(|e| format!("push to the new relay: {e}"))?;
        if let Some(e) = answer.error {
            tracing::warn!(%e, "db relay: the new relay could not bind every listener");
        }
        if let Some((path, status)) = old {
            tracing::info!(
                old_version = %status.version,
                old_pid = status.pid,
                sessions = status.sessions,
                "db relay: handing over to a newer relay; the old one drains"
            );
            self.pin_listener(&path);
            let _ = control::request(&path, &Request::Drain).await;
            self.drain_started
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(path.clone(), std::time::Instant::now());
            self.draining.lock().await.push(path);
        }
        privdrop::write_nofollow(
            &self.current_file(),
            socket.to_string_lossy().as_bytes(),
            0o600,
        )
        .map_err(|e| format!("record the relay socket: {e}"))?;
        *current = Some(socket.clone());
        Ok(socket)
    }

    fn spawn(&self, socket: &Path) -> Result<(), String> {
        // The log is the node's: opened here (never through a symlink) and passed as stderr.
        let log = privdrop::append_nofollow(&self.dir.join("relay.log"), 0o600)
            .map_err(|e| format!("open the relay log: {e}"))?;
        let mut cmd = std::process::Command::new(&self.exe);
        cmd.arg(boatramp_db_relay::SUBCOMMAND)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(log);
        // A node running as root starts the relay unprivileged: its own dedicated uid with only
        // CAP_NET_RAW (interface-bound listeners) and CAP_NET_BIND_SERVICE, owning only its
        // control directory and the projects' socket directories, reached through descriptors
        // opened before the drop.
        #[cfg(target_os = "linux")]
        let dropped = match (&self.socket_root, privdrop::is_root()) {
            (Some(root), true) => {
                use std::os::unix::process::CommandExt;
                let ids = self.check_relay_ids()?;
                privdrop::own_dir(&self.control_dir(), ids, 0o700)
                    .map_err(|e| format!("give the relay its control directory: {e}"))?;
                if let Some(parent) = root.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("create {}: {e}", parent.display()))?;
                }
                privdrop::own_dir(root, privdrop::node_ids(), 0o711)
                    .map_err(|e| format!("prepare the socket root: {e}"))?;
                if let Ok(entries) = std::fs::read_dir(root) {
                    for name in entries
                        .flatten()
                        .filter_map(|e| e.file_name().into_string().ok())
                    {
                        if let Err(e) = privdrop::own_socket_dir(root, &name, ids) {
                            tracing::warn!(%e, project = %name, "db relay: socket directory not given");
                        }
                    }
                }
                let dir = std::ffi::CString::new(self.control_dir().as_os_str().as_encoded_bytes())
                    .map_err(|e| e.to_string())?;
                let root_c = std::ffi::CString::new(root.as_os_str().as_encoded_bytes())
                    .map_err(|e| e.to_string())?;
                let name = socket.file_name().ok_or("relay socket name")?;
                cmd.arg("--control")
                    .arg(privdrop::via_fd(privdrop::CONTROL_DIR_FD, Path::new(name)))
                    .arg("--socket-root")
                    .arg(root);
                // SAFETY: `drop_in_child` makes only async-signal-safe syscalls, in the forked
                // child before exec.
                unsafe {
                    cmd.pre_exec(move || privdrop::drop_in_child(&dir, &root_c, ids.0, ids.1));
                }
                true
            }
            _ => false,
        };
        #[cfg(not(target_os = "linux"))]
        let dropped = false;
        if !dropped {
            std::fs::create_dir_all(self.control_dir())
                .map_err(|e| format!("create the relay control directory: {e}"))?;
            cmd.arg("--control").arg(socket);
        }
        // Its own session: a node restart (or its process group being signalled) leaves it, and
        // the sessions it carries, running.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("start the database relay ({}): {e}", self.exe.display()))?;
        // Pinned now, before the reaper can reap it: the only way this node ever signals it.
        match privdrop::ProcessHandle::open(child.id()) {
            Ok(handle) => {
                self.pins()
                    .insert(socket.to_path_buf(), std::sync::Arc::new(handle));
            }
            Err(e) => {
                tracing::warn!(error = %e, "db relay: cannot pin the relay (it is never ended)");
            }
        }
        // Reaped when it exits (a drained relay, one ended past its drain deadline, a crash), so
        // no exited relay lingers as a zombie of the node.
        std::thread::Builder::new()
            .name("db-relay-reaper".into())
            .spawn(move || {
                let _ = child.wait();
            })
            .map(|_| ())
            .map_err(|e| format!("watch the database relay: {e}"))
    }

    /// Push `policy` to the relay at `socket`, handing it the listening sockets the node holds
    /// first if it has not had them (a relay started since), and holding the sockets of its new
    /// listeners from its answer. Sockets of listeners the policy no longer has are let go.
    async fn push_to(&self, socket: &Path, policy: &Policy) -> std::io::Result<Response> {
        // A dropped relay creates each project's socket in that project's directory: give it
        // the directories first (the root stays the node's).
        let ids = self.dropped_ids().map_err(std::io::Error::other)?;
        if let (Some(ids), Some(root)) = (ids, &self.socket_root) {
            for dir in &policy.sockets {
                if dir.dir.parent() == Some(root.as_path())
                    && let Some(name) = dir.dir.file_name().and_then(|n| n.to_str())
                    && let Err(e) = privdrop::own_socket_dir(root, name, ids)
                {
                    tracing::warn!(%e, project = %dir.project, "db relay: socket directory not given");
                }
            }
        }
        let mut held = self.held.lock().await;
        let wanted = policy.listen_keys();
        held.fds.retain(|k, _| wanted.contains(k));
        let pid = control::request(socket, &Request::Status).await?.pid;
        let target = Some((socket.to_path_buf(), pid));
        if held.given_to != target && !held.fds.is_empty() {
            let mut keys = Vec::new();
            let mut fds = Vec::new();
            for (key, fd) in &held.fds {
                use std::os::fd::AsFd;
                // Only a listening socket bound as its key says is ever handed on.
                if !boatramp_db_relay::fdpass::listens_for(fd.as_fd(), key) {
                    continue;
                }
                if let Ok(copy) = fd.try_clone() {
                    keys.push(key.clone());
                    fds.push(copy);
                }
            }
            for (keys, fds) in chunks(keys, fds) {
                let answer = control::exchange(socket, &Request::Give { keys }, fds).await?;
                if let Some(e) = answer.0.error {
                    tracing::warn!(%e, "db relay: the relay refused the held sockets");
                }
            }
        }
        held.given_to = target;
        let (answer, fds) = control::exchange(
            socket,
            &Request::Push {
                policy: Box::new(policy.clone()),
                held: held.fds.keys().cloned().collect(),
            },
            Vec::new(),
        )
        .await?;
        for (key, fd) in answer.fds.iter().cloned().zip(fds) {
            use std::os::fd::AsFd;
            // Held only if it is the listening socket its key names (a relay is not trusted to
            // hand the node anything else).
            if wanted.contains(&key) && boatramp_db_relay::fdpass::listens_for(fd.as_fd(), &key) {
                held.fds.insert(key, fd);
            }
        }
        Ok(answer)
    }

    /// End the draining relay at `socket` that overran its drain deadline — only through the
    /// pidfd this node pinned for it ([`Self::pinned`]), and only while the kernel says that very
    /// process listens on the socket (`SO_PEERCRED`) and it runs as the relay's uid. Nothing the
    /// relay reports (its pid, its draining state) is used. Whether it was ended. Linux only.
    fn end_drained(&self, socket: &Path) -> bool {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = socket;
            false
        }
        #[cfg(target_os = "linux")]
        {
            let Some(handle) = self.pins().get(socket).cloned() else {
                return false;
            };
            let Some(uid) = self.relay_uid() else {
                return false;
            };
            let pid = handle.pid();
            let serving =
                control::peer_credentials(socket).is_ok_and(|(p, u)| p == pid && u == uid);
            if !serving || !privdrop::process_runs_as(pid, uid) || pid == std::process::id() {
                tracing::warn!(
                    pid,
                    "db relay: a drained relay overran its deadline but is not provably the relay \
                     this node started; not ending it"
                );
                return false;
            }
            match handle.kill() {
                Ok(()) => {
                    tracing::warn!(
                        pid,
                        "db relay: a handed-over relay overran its drain deadline; ended it"
                    );
                    let _ = std::fs::remove_file(socket);
                    self.pins().remove(socket);
                    true
                }
                Err(e) => {
                    tracing::warn!(pid, error = %e, "db relay: cannot end a drained relay");
                    false
                }
            }
        }
    }

    /// Push `policy` to every draining relay (revocations reach the sessions they carry), forget
    /// the ones that have exited, and end the ones past their drain deadline.
    async fn push_draining(&self, policy: &Policy) {
        let mut draining = self.draining.lock().await;
        let mut alive = Vec::new();
        for path in draining.drain(..) {
            let Ok(_answer) = control::request(
                &path,
                &Request::Push {
                    policy: Box::new(policy.clone()),
                    held: Vec::new(),
                },
            )
            .await
            else {
                self.forget(&path);
                continue;
            };
            let overdue = self
                .drain_started
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&path)
                .is_some_and(|at| at.elapsed() >= self.drain_deadline);
            if overdue && self.end_drained(&path) {
                self.forget(&path);
                continue;
            }
            alive.push(path);
        }
        *draining = alive;
    }

    fn forget(&self, socket: &Path) {
        self.pins().remove(socket);
        self.drain_started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(socket);
    }

    /// Push `policy` (starting or adopting the relay as needed); the relay's answer.
    pub async fn push(&self, policy: &Policy) -> Result<Response, String> {
        let socket = self.ensure(policy).await?;
        // Draining relays still apply revocations to the sessions they carry; one that has exited
        // (its last session ended) is forgotten.
        self.push_draining(policy).await;
        match self.push_to(&socket, policy).await {
            Ok(answer) => Ok(answer),
            Err(e) => {
                // Gone: start (or adopt) one again next time.
                *self.current.lock().await = None;
                Err(format!("push to the database relay: {e}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_db_relay::policy::Listener;

    /// A relay that answers every push with `give` attached (keys and descriptors), as a
    /// compromised relay could: the node holds only the listening sockets the keys name.
    fn fake_relay(
        path: &Path,
        give: Vec<(String, std::os::fd::OwnedFd)>,
    ) -> std::thread::JoinHandle<()> {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            use std::os::fd::AsRawFd;
            for stream in listener.incoming().take(4) {
                let Ok(stream) = stream else { return };
                let Ok((line, _)) = boatramp_db_relay::fdpass::recv(&stream) else {
                    continue;
                };
                let push = serde_json::from_slice::<Request>(&line)
                    .is_ok_and(|r| matches!(r, Request::Push { .. }));
                let (keys, fds): (Vec<String>, Vec<i32>) = if push {
                    give.iter().map(|(k, f)| (k.clone(), f.as_raw_fd())).unzip()
                } else {
                    (Vec::new(), Vec::new())
                };
                let answer = serde_json::json!({
                    "protocol": control::PROTOCOL, "version": "fake", "pid": 4242,
                    "generation": 0, "sessions": 0, "draining": false, "listening": [],
                    "unbound": [], "stats": [], "audit": [], "audit_dropped": 0,
                    "error": null, "fds": keys,
                });
                let _ = boatramp_db_relay::fdpass::send(
                    &stream,
                    &serde_json::to_vec(&answer).unwrap(),
                    &fds,
                );
            }
        })
    }

    /// A fake relay that reports being `pid`, draining for ages (as a compromised relay could).
    #[cfg(target_os = "linux")]
    fn lying_relay(path: &Path, pid: u32) -> std::thread::JoinHandle<()> {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(8) {
                let Ok(stream) = stream else { return };
                if boatramp_db_relay::fdpass::recv(&stream).is_err() {
                    continue;
                }
                let answer = serde_json::json!({
                    "protocol": control::PROTOCOL, "version": "fake", "pid": pid,
                    "generation": 0, "sessions": 1, "draining": true, "draining_secs": 999_999,
                    "listening": [], "unbound": [], "stats": [], "audit": [], "audit_dropped": 0,
                    "error": null, "fds": [],
                });
                let _ = boatramp_db_relay::fdpass::send(
                    &stream,
                    &serde_json::to_vec(&answer).unwrap(),
                    &[],
                );
            }
        })
    }

    /// R3-M1 — the node never signals a pid a relay reports. A draining relay past its deadline
    /// that names another process (here a `sleep` the test owns: in production sshd, a database,
    /// the node) is not ended, whether this node pinned nothing for it or pinned a process other
    /// than the one the kernel says listens on its socket.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_relay_reporting_a_foreign_pid_is_never_signalled() {
        let mut victim = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("relay-lying.sock");
        let _fake = lying_relay(&sock, victim.id());
        let supervisor =
            RelaySupervisor::new(dir.path().join("state"), PathBuf::from("/nonexistent"))
                .with_drain_deadline(Duration::ZERO);
        let alive = |v: &mut std::process::Child| v.try_wait().ok().flatten().is_none();
        // 1. Not pinned by this node: never ended, whatever it reports.
        supervisor.draining.lock().await.push(sock.clone());
        supervisor.drain_started.lock().unwrap().insert(
            sock.clone(),
            std::time::Instant::now() - Duration::from_secs(5),
        );
        supervisor.push_draining(&Policy::default()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(alive(&mut victim), "a reported pid is never signalled");
        // 2. Pinned to a process that is not the one listening on the socket (the kernel says
        //    the test process listens there): not ended either.
        supervisor.pins().insert(
            sock.clone(),
            std::sync::Arc::new(privdrop::ProcessHandle::open(victim.id()).unwrap()),
        );
        supervisor.push_draining(&Policy::default()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            alive(&mut victim),
            "a pinned process that does not listen there is not ended"
        );
        // 3. Rediscovery never pins the listener when it is this very process.
        supervisor.pins().clear();
        supervisor.pin_listener(&sock);
        assert!(supervisor.pins().is_empty(), "this process is never pinned");
        let _ = victim.kill();
        let _ = victim.wait();
    }

    #[tokio::test]
    async fn the_node_holds_only_listening_sockets_the_relay_names() {
        use std::os::fd::OwnedFd;
        let good = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let good_port = good.local_addr().unwrap().port();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bait = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(bait.local_addr().unwrap()).unwrap();
        let stream_port = stream.local_addr().unwrap().port();
        let key =
            |p: u16| boatramp_db_relay::policy::listen_key(None, "127.0.0.1".parse().unwrap(), p);
        let third = 1 + good_port
            .max(other.local_addr().unwrap().port())
            .max(stream_port);
        let give: Vec<(String, OwnedFd)> = vec![
            (key(good_port), OwnedFd::from(good)),
            // A listening socket, but on another port than its key says.
            (key(third), OwnedFd::from(other)),
            // A connected stream under the key of its own local port.
            (key(stream_port), OwnedFd::from(stream)),
        ];
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("relay.sock");
        let _fake = fake_relay(&sock, give);
        let supervisor = RelaySupervisor::external(sock);
        let policy = Policy {
            listeners: vec![Listener {
                device: None,
                addr: "127.0.0.1".parse().unwrap(),
            }],
            reserve_ports: vec![good_port, third, stream_port],
            ..Policy::default()
        };
        supervisor.push(&policy).await.expect("push");
        let held: Vec<String> = supervisor.held.lock().await.fds.keys().cloned().collect();
        assert_eq!(
            held,
            vec![key(good_port)],
            "only the named listening socket is held"
        );
    }
}
