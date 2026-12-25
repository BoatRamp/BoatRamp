//! The relay's control socket: the node pushes the policy, asks for status, or hands over.
//! Newline-delimited JSON over a Unix socket only the node's user can open.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::policy::Policy;
use crate::relay::{AuditEvent, Relay, TenantStats};

/// The control protocol version; a node only adopts a relay speaking the same one.
pub const PROTOCOL: u32 = 1;

/// A request from the node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Request {
    /// Replace the policy.
    Push {
        /// The new policy.
        policy: Box<Policy>,
    },
    /// Report status (no change).
    Status,
    /// Stop accepting (a newer relay took over); exit once the last session ends.
    Drain,
}

/// The relay's answer.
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
}

/// Serve the control socket at `path` until the relay has drained and has no session left.
pub async fn serve(relay: Relay, path: &Path, version: &str) -> std::io::Result<()> {
    if path.exists() {
        // A stale socket of a dead relay (the node picks a fresh path per relay instance).
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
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

async fn handle(
    stream: UnixStream,
    relay: Relay,
    version: &str,
    generation: &std::sync::atomic::AtomicU64,
) -> std::io::Result<()> {
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();
    while let Some(line) = lines.next_line().await? {
        let mut error = None;
        match serde_json::from_str::<Request>(&line) {
            Ok(Request::Push { policy }) => {
                generation.store(policy.generation, std::sync::atomic::Ordering::Relaxed);
                if let Err(e) = relay.apply(*policy) {
                    error = Some(e);
                }
            }
            Ok(Request::Status) => {}
            Ok(Request::Drain) => relay.drain(),
            Err(e) => error = Some(format!("bad request: {e}")),
        }
        let (audit, audit_dropped) = relay.take_audit();
        let response = Response {
            protocol: PROTOCOL,
            version: version.to_string(),
            pid: std::process::id(),
            generation: generation.load(std::sync::atomic::Ordering::Relaxed),
            sessions: relay.sessions(),
            draining: relay.is_draining(),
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
        };
        let mut out = serde_json::to_vec(&response).map_err(std::io::Error::other)?;
        out.push(b'\n');
        w.write_all(&out).await?;
    }
    Ok(())
}

/// Send `request` to the relay at `path` and read its answer.
pub async fn request(path: &Path, request: &Request) -> std::io::Result<Response> {
    let go = async {
        let stream = UnixStream::connect(path).await?;
        let (r, mut w) = stream.into_split();
        let mut line = serde_json::to_vec(request).map_err(std::io::Error::other)?;
        line.push(b'\n');
        w.write_all(&line).await?;
        let mut lines = BufReader::new(r).lines();
        let answer = lines
            .next_line()
            .await?
            .ok_or_else(|| std::io::Error::other("the relay closed the control socket"))?;
        serde_json::from_str(&answer).map_err(std::io::Error::other)
    };
    tokio::time::timeout(Duration::from_secs(10), go)
        .await
        .map_err(|_| std::io::Error::other("the relay did not answer in time"))?
}
