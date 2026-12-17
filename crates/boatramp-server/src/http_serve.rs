//! The unified serving front door: every accepted connection — plaintext or TLS,
//! HTTP/1.1 or HTTP/2 — is driven by [`boatramp_http::serve_connection`], boatramp's
//! own hand-rolled h1+h2 stack. This is what replaced hyper/`axum_server` on the
//! serving path (hyper stays only as the reverse-proxy *client*).
//!
//! The pieces:
//! - [`RouterHandler`] bridges the dispatcher to the axum [`Router`] (a tower
//!   `Service`): it swaps body types and attaches the peer, nothing else. It is
//!   **protocol-agnostic** — it never strips hop-by-hop headers, because each codec
//!   owns its own framing rules (the h1 loop reframes and preserves a `101`
//!   upgrade's `Connection`/`Upgrade` verbatim; the h2 codec drops the
//!   connection-specific headers HTTP/2 forbids). One bridge feeds both.
//! - [`serve_tls`] terminates TLS ourselves (rustls) and serves the negotiated
//!   protocol; it also transparently completes ACME `acme-tls/1` challenge
//!   handshakes. [`ReloadableTls`] lets the ACME renewal loop hot-swap the served
//!   certificate live, the way `axum_server`'s `RustlsConfig::reload` did.
//! - [`serve_plaintext`] is the same accept→`serve_connection` loop without TLS
//!   (the `:80` HTTP→HTTPS redirect listener).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arc_swap::ArcSwap;
use axum::Router;
use boatramp_http::{
    Body as HttpBody, BodyError, Handler, Request as HttpRequest, Response as HttpResponse,
};
use futures::StreamExt as _;
use http_body_util::BodyStream;
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// The ALPN identifier for the ACME TLS-ALPN-01 challenge (RFC 8737). A challenge
/// connection negotiates only this; a completed challenge handshake carries no
/// request, so [`serve_tls`] drops it rather than handing it to the h1/h2 driver.
const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// The ALPN protocols our HTTPS listeners advertise, in server-preference order:
/// HTTP/2 first, then HTTP/1.1. (`serve_connection` also sniffs the h2 preface, so
/// a client that negotiates neither still gets the right codec — ALPN is the fast
/// path, the sniff is the backstop.)
pub fn alpn_h1_h2() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

/// A [`Router`] plus the optional hot-path handle, flowed through the serve loops as
/// one unit. A bare `Router` converts in with **no** fast path (`From<Router>`), so
/// auxiliary listeners (the `:80` HTTP→HTTPS redirect, ACME challenge) are unchanged;
/// the main site listeners pass `(router, fast)` (via `From<(Router, FastServe)>`) to
/// enable the bypass. Cheap to clone (an `Arc`-y `Router` clone + an `Option`).
#[derive(Clone)]
pub struct ServeInput {
    router: Router,
    fast: Option<crate::FastServe>,
}

impl From<Router> for ServeInput {
    fn from(router: Router) -> Self {
        Self { router, fast: None }
    }
}

impl From<(Router, crate::FastServe)> for ServeInput {
    fn from((router, fast): (Router, crate::FastServe)) -> Self {
        Self {
            router,
            fast: Some(fast),
        }
    }
}

/// Bridges [`boatramp_http`]'s serving surface to the axum [`Router`] (a tower
/// `Service`). Both codecs produce a native `http::Request`, so the bridge only
/// swaps the body type and attaches the peer address; method / URI / headers pass
/// through untouched. Constructed once per connection. Carries the optional
/// [`FastServe`](crate::FastServe) hot-path handle: an eligible plain site GET/HEAD is
/// dispatched straight to `serve_by_host`, skipping the axum router + middleware
/// composition; everything else falls through to the router unchanged.
pub struct RouterHandler {
    serve: ServeInput,
    peer: SocketAddr,
    /// The raw public key (RFC 7250 SPKI DER) the client presented as its TLS client
    /// cert on this connection, if any — surfaced as a [`crate::auth::ChannelPeerKey`]
    /// request extension for the Stage-5 channel binding of holder-bound tokens.
    /// `None` on plaintext, a server-auth-only RPK handshake, and every non-RPK
    /// listener. Per-connection (the TLS identity), so it is the same for every
    /// request on the connection.
    client_rpk: Option<Vec<u8>>,
}

impl RouterHandler {
    pub fn new(serve: impl Into<ServeInput>, peer: SocketAddr) -> Self {
        Self {
            serve: serve.into(),
            peer,
            client_rpk: None,
        }
    }

    /// Like [`new`](Self::new) but carrying the client's presented raw public key
    /// (the TLS client cert SPKI DER) for channel binding.
    fn with_client_rpk(
        serve: impl Into<ServeInput>,
        peer: SocketAddr,
        client_rpk: Option<Vec<u8>>,
    ) -> Self {
        Self {
            serve: serve.into(),
            peer,
            client_rpk,
        }
    }
}

impl Handler for RouterHandler {
    async fn handle(&self, req: HttpRequest) -> HttpResponse {
        // Wrap the streaming request body as an axum body (cheap; `ReqBody` is an
        // `http_body::Body`) and attach the peer as `ConnectInfo` (IP rules / rate
        // limiting / access logs read it). Nothing else is rebuilt.
        let mut request = req.map(axum::body::Body::new);
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(self.peer));
        // Carry the client's presented raw public key (TLS client cert, RFC 7250) so
        // the auth middleware can channel-bind a holder-bound token to it (Stage 5).
        // Server-derived from the completed handshake — a client cannot set it at the
        // HTTP layer. Absent for plaintext / server-auth-only / non-RPK connections.
        if let Some(key) = &self.client_rpk {
            request
                .extensions_mut()
                .insert(crate::auth::ChannelPeerKey(key.clone()));
        }

        // Hot path: an eligible plain site GET/HEAD skips the axum router + middleware
        // future-composition (~15–20% of per-core CPU, profiled) and dispatches straight
        // to `serve_by_host`. `FastServe::dispatch` still applies the request-id +
        // access-log/metrics guarantees, and rate-limit / visitor-auth / host-routing /
        // preview-auth / DV all run inside `serve_by_host_inner` — so the bypass can never
        // skip a security check. Everything else (and every build without a fast handle)
        // falls through to the router, byte-identical to before.
        let resp = match &self.serve.fast {
            Some(fast) if fast.eligible(&request) => fast.dispatch(request, self.peer).await,
            _ => {
                // Call the router as a tower Service (axum's Router is always ready).
                use tower_service::Service as _;
                let mut router = self.serve.router.clone();
                match router.call(request).await {
                    Ok(r) => r,
                    Err(_) => return boatramp_http::response(502, b"bad gateway".to_vec()),
                }
            }
        };
        let (mut parts, body) = resp.into_parts();
        // Zero-copy static: `serve_entry` attached the open file as an extension for a
        // large plaintext static blob. Hand the codec a `Body::File` — it moves the
        // bytes with `sendfile` over a plaintext socket (no userspace copy) and reads +
        // writes them otherwise. Only reachable for plaintext large static, so the h1
        // codec's write half is a bare TCP socket and `sendfile` applies.
        if let Some(src) = parts
            .extensions
            .remove::<crate::serve_pipeline::SendfileSource>()
        {
            return axum::http::Response::from_parts(
                parts,
                HttpBody::file(src.file, src.offset, src.len),
            );
        }
        // Hand the router's body to the codec as a pull `Stream` it polls itself —
        // no producer task, no channel, no buffering (unbounded bodies stream too).
        // Data frames pass through; a mid-stream body error (an upstream that dropped)
        // becomes a `BodyError` so the codec aborts the response instead of framing a
        // truncated body as complete; trailer/empty frames are dropped. We do NOT
        // strip hop-by-hop headers here: the h1 loop reframes them (and preserves a
        // `101` upgrade's verbatim), and the h2 codec drops the ones it forbids.
        let chunks = BodyStream::new(body).filter_map(|frame| {
            std::future::ready(match frame {
                Ok(f) => f.into_data().ok().filter(|b| !b.is_empty()).map(Ok),
                Err(_) => Some(Err(BodyError)),
            })
        });
        // Preserve a KNOWN body length: when the response carries a `Content-Length`, frame
        // the streamed body with it (h1: Content-Length, not chunked; h2: a `content-length`
        // header) so a proxied known-length download keeps progress + range instead of being
        // forced to chunked. This is the LAST step before the codec, so the header reflects
        // the final body — any body-transforming layer (e.g. on-the-fly compression) has
        // already dropped `Content-Length` — and the h1 writer is defensive if a handler ever
        // declares a length its body doesn't match (it force-closes rather than desyncs).
        let content_length = parts
            .headers
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        match content_length {
            Some(len) => {
                axum::http::Response::from_parts(parts, HttpBody::try_stream_sized(len, chunks))
            }
            None => axum::http::Response::from_parts(parts, HttpBody::try_stream(chunks)),
        }
    }
}

/// Serve one accepted connection (plaintext or already-TLS-terminated) by driving
/// it through the unified [`boatramp_http::serve_connection`] dispatcher, bridged
/// into `router`. A clean close is silent; an unexpected IO error is logged at
/// debug. Generic over the IO so a raw `TcpStream`, a rewound stream, or a
/// `TlsStream` all serve identically.
pub async fn serve_router_conn<IO>(io: IO, peer: SocketAddr, serve: impl Into<ServeInput>)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if let Err(err) = boatramp_http::serve_connection(io, RouterHandler::new(serve, peer)).await {
        tracing::debug!(%peer, %err, "connection served with error");
    }
}

/// Serve one TLS-terminated connection, routing on the **negotiated ALPN** rather
/// than re-sniffing the stream: ALPN already told us the protocol, so we hand the
/// decrypted stream straight to the h2 mux driver or the h1 loop with no preface
/// sniff and no [`Rewind`] wrapper (that wrapper would otherwise sit on the write
/// path and break the h2 writer's vectored `IoSlice` fast-path). A completed
/// `acme-tls/1` challenge handshake carries no request and is dropped. A connection
/// that negotiated no ALPN falls back to the sniffing dispatcher.
async fn serve_tls_stream(
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    serve: ServeInput,
) {
    let (alpn, client_rpk) = {
        let conn = stream.get_ref().1;
        let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
        // The client's presented RFC 7250 raw public key (SPKI DER), if it sent one —
        // only the channel-binding RPK listener requests a client cert, so this is
        // `None` for every server-auth-only / ACME / custom-cert handshake. rustls has
        // already verified possession (the TLS 1.3 CertificateVerify) for any cert
        // present here, so the app layer only needs to compare it to the token's `cnf`.
        let client_rpk = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| cert.as_ref().to_vec());
        (alpn, client_rpk)
    };
    let handler = RouterHandler::with_client_rpk(serve, peer, client_rpk);
    let result = match alpn.as_deref() {
        // The challenge handshake alone satisfies the CA — nothing to serve.
        Some(p) if p == ACME_TLS_ALPN => {
            tracing::debug!(%peer, "completed an ACME tls-alpn-01 challenge");
            return;
        }
        Some(b"h2") => boatramp_http::h2::serve_connection_mux(stream, handler).await,
        Some(b"http/1.1") => boatramp_http::h1::serve_connection(stream, handler).await,
        // No ALPN negotiated (a bare TLS client): let the dispatcher sniff h2c-vs-h1.
        _ => boatramp_http::serve_connection(stream, handler).await,
    };
    if let Err(err) = result {
        tracing::debug!(%peer, %err, "TLS connection served with error");
    }
}

/// A rustls [`ServerConfig`] the accept loop reads afresh per connection, so a
/// background task (ACME renewal) can hot-swap the served certificate without a
/// restart — the same capability `axum_server`'s `RustlsConfig` gave us. Reads are
/// a single lock-free atomic load ([`ArcSwap`]).
#[derive(Clone)]
pub struct ReloadableTls(Arc<ArcSwap<ServerConfig>>);

impl ReloadableTls {
    /// Wrap a config that will be served (and may later be [`reload`](Self::reload)ed).
    pub fn new(config: ServerConfig) -> Self {
        Self(Arc::new(ArcSwap::from_pointee(config)))
    }

    /// Atomically replace the served config; connections accepted after this use it,
    /// in-flight ones are unaffected.
    pub fn reload(&self, config: ServerConfig) {
        self.0.store(Arc::new(config));
    }

    fn current(&self) -> Arc<ServerConfig> {
        self.0.load_full()
    }
}

impl From<ServerConfig> for ReloadableTls {
    fn from(config: ServerConfig) -> Self {
        Self::new(config)
    }
}

/// How long the serve loops wait for in-flight connections to finish after the
/// shutdown signal before dropping them — matches the plaintext drain deadline.
const DRAIN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Serve HTTPS on `addr`: accept TCP, terminate TLS with the (reloadable) rustls
/// config, and drive the negotiated protocol through [`serve_router_conn`]. An
/// ACME `acme-tls/1` challenge handshake completes and is dropped (it carries no
/// request). Returns once `shutdown` resolves, after a bounded drain of in-flight
/// connections. The config SHOULD advertise ALPN `h2`/`http/1.1` ([`alpn_h1_h2`]);
/// an ACME config additionally carries `acme-tls/1`.
pub async fn serve_tls<S>(
    addr: SocketAddr,
    tls: ReloadableTls,
    serve: impl Into<ServeInput>,
    shutdown: S,
) -> std::io::Result<()>
where
    S: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind(addr).await?;
    serve_tls_listener(listener, tls, serve, shutdown).await
}

/// [`serve_tls`] on an already-bound [`TcpListener`] — for callers that must learn
/// the bound port first (an ephemeral `:0` bind) or that inherit the socket
/// (systemd activation, tests).
pub async fn serve_tls_listener<S>(
    listener: TcpListener,
    tls: ReloadableTls,
    serve: impl Into<ServeInput>,
    shutdown: S,
) -> std::io::Result<()>
where
    S: Future<Output = ()> + Send,
{
    if let Ok(addr) = listener.local_addr() {
        tracing::info!(%addr, "serving HTTPS (boatramp-http)");
    }
    let serve = serve.into();
    let inflight = Arc::new(AtomicUsize::new(0));
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (mut tcp, peer) = match accepted {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::debug!(%err, "TLS serve: accept error");
                        continue;
                    }
                };
                crate::disable_nagle(&mut tcp);
                let acceptor = TlsAcceptor::from(tls.current());
                let serve = serve.clone();
                let inflight = inflight.clone();
                inflight.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    match acceptor.accept(tcp).await {
                        Ok(stream) => serve_tls_stream(stream, peer, serve).await,
                        Err(err) => tracing::debug!(%peer, %err, "TLS handshake failed"),
                    }
                    inflight.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }
    }
    drain(&inflight).await;
    Ok(())
}

/// Serve plaintext HTTP on `addr` through the unified dispatcher (h1, or h2c via
/// the preface sniff), bridged into `router`. Used by the `:80` HTTP→HTTPS
/// redirect listener. Returns once `shutdown` resolves, after a bounded drain.
pub async fn serve_plaintext<S>(
    addr: SocketAddr,
    serve: impl Into<ServeInput>,
    shutdown: S,
) -> std::io::Result<()>
where
    S: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind(addr).await?;
    serve_plaintext_listener(listener, serve, shutdown).await
}

/// [`serve_plaintext`] on an already-bound [`TcpListener`] (see
/// [`serve_tls_listener`]).
pub async fn serve_plaintext_listener<S>(
    listener: TcpListener,
    serve: impl Into<ServeInput>,
    shutdown: S,
) -> std::io::Result<()>
where
    S: Future<Output = ()> + Send,
{
    let serve = serve.into();
    let inflight = Arc::new(AtomicUsize::new(0));
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (mut tcp, peer) = match accepted {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::debug!(%err, "plaintext serve: accept error");
                        continue;
                    }
                };
                crate::disable_nagle(&mut tcp);
                let serve = serve.clone();
                let inflight = inflight.clone();
                inflight.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    serve_router_conn(tcp, peer, serve).await;
                    inflight.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }
    }
    drain(&inflight).await;
    Ok(())
}

/// Wait for in-flight connections to drop to zero, or the [`DRAIN_DEADLINE`],
/// whichever comes first (then the caller returns and any stragglers are dropped).
async fn drain(inflight: &AtomicUsize) {
    let deadline = tokio::time::Instant::now() + DRAIN_DEADLINE;
    while inflight.load(Ordering::SeqCst) > 0 {
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!("TLS/plaintext drain deadline exceeded; dropping in-flight connections");
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// WHERE the opt-in dedicated control-plane `/api` listener binds — the server-side analog of the
/// node-config `ControlListen` enum (boatramp-server does not depend on boatramp-node, so the bin
/// crate translates one into the other). Threaded on [`ServerOptions`](crate::ServerOptions) and
/// consumed by [`spawn_control_listener`].
#[derive(Debug, Clone)]
pub enum ControlListenTarget {
    /// A dedicated TCP address. Served with the SAME transport as the public listener (TLS with the
    /// node cert when the node serves TLS, else plaintext).
    Tcp(SocketAddr),
    /// A local unix-domain socket (always PLAINTEXT — the filesystem permissions are the access gate).
    Unix {
        /// Absolute socket path to bind. Its directory must already exist.
        path: std::path::PathBuf,
        /// Resolved octal socket file mode (owner-only `0o600` by default). Fail-closed on chmod error.
        mode: u32,
        /// Optional group name to `chown` the socket to. Fail-closed if it does not exist or chown fails.
        group: Option<String>,
    },
}

/// Bind the control-plane listener NOW and spawn its serve loop, returning the spawned task's handle.
///
/// **FAIL-CLOSED**: the bind (and, for a unix socket, the chmod/chown) happens synchronously here and
/// any error is returned to the caller, so a caller that `?`s this NEVER starts serving the public
/// listener while the control listener silently failed. This is the exact guard against re-exposing
/// `/api` on the public edge: if the dedicated listener cannot come up, the node refuses to serve.
///
/// `control` is the standalone control-plane `/api` router (no fast path). `tls` selects the transport
/// for a [`Tcp`](ControlListenTarget::Tcp) target — `Some` ⇒ serve TLS with that (reloadable) config,
/// `None` ⇒ plaintext; a [`Unix`](ControlListenTarget::Unix) target is ALWAYS plaintext (`tls` ignored).
pub async fn spawn_control_listener<S>(
    target: ControlListenTarget,
    control: impl Into<ServeInput>,
    tls: Option<ReloadableTls>,
    shutdown: S,
) -> std::io::Result<tokio::task::JoinHandle<()>>
where
    S: Future<Output = ()> + Send + 'static,
{
    let control = control.into();
    match target {
        ControlListenTarget::Tcp(addr) => {
            // Bind BEFORE serving the public listener: a bind error (addr in use, perms) is returned so
            // the node refuses to serve rather than leaving `/api` on the public edge.
            let listener = TcpListener::bind(addr).await?;
            match tls {
                Some(tls) => {
                    tracing::info!(%addr, "serving control-plane /api on a dedicated TLS listener");
                    Ok(tokio::spawn(async move {
                        if let Err(err) = serve_tls_listener(listener, tls, control, shutdown).await
                        {
                            tracing::error!(%addr, %err, "control-plane TLS listener failed");
                        }
                    }))
                }
                None => {
                    tracing::info!(%addr, "serving control-plane /api on a dedicated plaintext listener");
                    Ok(tokio::spawn(async move {
                        if let Err(err) =
                            serve_plaintext_listener(listener, control, shutdown).await
                        {
                            tracing::error!(%addr, %err, "control-plane plaintext listener failed");
                        }
                    }))
                }
            }
        }
        #[cfg(unix)]
        ControlListenTarget::Unix { path, mode, group } => {
            // Bind + chmod + (optional) chown BEFORE serving the public listener; any error is returned.
            let listener = bind_control_unix(&path, mode, group.as_deref())?;
            tracing::info!(
                path = %path.display(), mode = format_args!("{mode:#o}"),
                "serving control-plane /api on a dedicated unix-domain socket (plaintext; fs-perms gated)"
            );
            Ok(tokio::spawn(async move {
                if let Err(err) =
                    serve_plaintext_unix(listener, path.clone(), control, shutdown).await
                {
                    tracing::error!(path = %path.display(), %err, "control-plane unix listener failed");
                }
            }))
        }
        #[cfg(not(unix))]
        ControlListenTarget::Unix { .. } => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unix-domain control listener is only supported on unix platforms",
        )),
    }
}

/// Bind a unix-domain [`UnixListener`](tokio::net::UnixListener) for the control plane at `path`, set
/// its file `mode`, and optionally `chown` it to `group`. **FAIL-CLOSED** throughout:
///
/// - If a SOCKET already exists at `path` it is unlinked (a stale socket from a prior run); a
///   pre-existing NON-socket (regular file, dir, symlink) is NEVER unlinked — this returns an error so
///   the node never clobbers unrelated data and never serves from an unexpected path.
/// - After `bind`, `set_permissions(mode)` runs; **if the chmod fails the error is returned** so the
///   caller refuses to serve rather than exposing an over-permissioned admin socket.
/// - If `group` is set, the gid is looked up and the socket `chown`ed to it; a missing group or a
///   failed chown is likewise returned as an error.
///
/// The containing directory must already exist (the node does not create it).
#[cfg(unix)]
pub fn bind_control_unix(
    path: &std::path::Path,
    mode: u32,
    group: Option<&str>,
) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    // Unlink a stale socket (only if it IS a socket); refuse any other pre-existing node.
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                std::fs::remove_file(path)?;
            } else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "control socket path {} already exists and is not a socket — refusing to \
                         replace it",
                        path.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    // FAIL-CLOSED: an over-permissioned admin socket must never be served. If the chmod fails, unlink
    // what we just bound (best effort) and return the error so the caller refuses to serve.
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    if let Some(group) = group {
        let chown = control_socket_gid(group).and_then(|gid| chown_to_group(path, gid));
        if let Err(e) = chown {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
    }
    Ok(listener)
}

/// Look up a group's numeric gid by name (startup-only; fail-closed if the group does not exist).
#[cfg(unix)]
fn control_socket_gid(name: &str) -> std::io::Result<u32> {
    let c = std::ffi::CString::new(name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "group name contains a NUL byte",
        )
    })?;
    // SAFETY: `getgrnam` returns a pointer into static storage; we read `gr_gid` out immediately and
    // copy it. This runs once at startup before the serve loops spin up.
    let grp = unsafe { libc::getgrnam(c.as_ptr()) };
    if grp.is_null() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("control socket group {name:?} not found"),
        ));
    }
    Ok(unsafe { (*grp).gr_gid } as u32)
}

/// `chown` `path`'s group to `gid`, leaving the owner unchanged. Fail-closed on error.
#[cfg(unix)]
fn chown_to_group(path: &std::path::Path, gid: u32) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket path contains a NUL byte",
        )
    })?;
    // `(uid_t)-1` leaves the owner unchanged; only the group is set.
    let rc = unsafe { libc::chown(c.as_ptr(), u32::MAX as libc::uid_t, gid as libc::gid_t) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// [`serve_plaintext_listener`] over a unix-domain socket (the control-plane listener). Mirrors the
/// TCP accept loop + bounded drain, with two differences a UDS requires: no `disable_nagle` (TCP-only),
/// and a synthesized loopback `peer` (`127.0.0.1:0`) since a unix socket carries no `SocketAddr` — the
/// control handlers only use `peer` for logging / XFF / per-IP rate-limit, which are moot for a local
/// fs-gated socket, so a loopback sentinel is correct. On shutdown the socket file is removed
/// best-effort so a stale socket is not left behind.
#[cfg(unix)]
pub async fn serve_plaintext_unix<S>(
    listener: tokio::net::UnixListener,
    path: std::path::PathBuf,
    serve: impl Into<ServeInput>,
    shutdown: S,
) -> std::io::Result<()>
where
    S: Future<Output = ()> + Send,
{
    // A unix socket has no network peer; the control handlers only log it / gate per-IP, which is moot
    // for a local fs-gated socket, so a loopback sentinel is correct.
    const UDS_PEER: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
    let serve = serve.into();
    let inflight = Arc::new(AtomicUsize::new(0));
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let uds = match accepted {
                    Ok((uds, _addr)) => uds,
                    Err(err) => {
                        tracing::debug!(%err, "control unix serve: accept error");
                        continue;
                    }
                };
                let serve = serve.clone();
                let inflight = inflight.clone();
                inflight.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    serve_router_conn(uds, UDS_PEER, serve).await;
                    inflight.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }
    }
    drain(&inflight).await;
    // Don't leave a stale socket behind (best-effort; only if it is still our socket).
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        use std::os::unix::fs::FileTypeExt;
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(&path);
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod control_unix_tests {
    //! PLAN-control-listener (UDS leg): the dedicated control-plane `/api` listener on a unix-domain
    //! socket. Proves the fail-closed filesystem gate (default 0600; refuse a non-socket; group lookup
    //! fails closed) and that the control `/api` router is served + auth-gated over the socket.
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use boatramp_core::cose::Signer as _;
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::kv::MemoryKv;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::{bind_control_unix, serve_plaintext_unix};
    use crate::{Auth, HandlerRuntime, ServerOptions};

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    /// Fail-closed bind semantics: the default mode is 0600; a pre-existing NON-socket is refused; a
    /// stale socket is unlinked and rebound; an unknown group fails closed.
    #[tokio::test]
    async fn bind_control_unix_is_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("api.sock");

        // Default 0600 (owner-only) is applied to the bound socket.
        let listener = bind_control_unix(&sock, 0o600, None).expect("bind owner-only socket");
        assert_eq!(
            mode_of(&sock),
            0o600,
            "default control socket mode must be 0600"
        );
        drop(listener);

        // A stale socket file (left after the listener dropped) is unlinked + rebound.
        assert!(
            sock.exists(),
            "the socket file persists after the listener drops"
        );
        let listener =
            bind_control_unix(&sock, 0o660, None).expect("rebind unlinks the stale socket");
        assert_eq!(mode_of(&sock), 0o660, "an operator-set mode is honoured");
        drop(listener);

        // A pre-existing NON-socket (a regular file) is NEVER clobbered — fail closed.
        let regular = dir.path().join("not-a-socket");
        std::fs::write(&regular, b"i am a regular file").unwrap();
        let err = bind_control_unix(&regular, 0o600, None)
            .expect_err("binding over a regular file must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err:?}");
        assert!(regular.exists(), "the regular file must NOT be removed");

        // An unknown group fails closed (chown path). The socket we just tried to bind is cleaned up.
        let grouped = dir.path().join("grouped.sock");
        let err = bind_control_unix(&grouped, 0o660, Some("boatramp-no-such-group-zzq"))
            .expect_err("an unknown group must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{err:?}");
    }

    /// The control `/api` router is served over the unix socket AND is auth-gated: an unauthenticated
    /// `GET /api/sites` over the socket is challenged 401. Also asserts the socket is 0600 and is removed
    /// on shutdown.
    #[tokio::test]
    async fn serves_auth_gated_api_over_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("api.sock");

        let deploy = DeployStore::new(
            Arc::new(boatramp_storage::FsStorage::new(std::env::temp_dir())),
            Arc::new(MemoryKv::new()),
        );
        let signer =
            boatramp_core::cose::LocalSigner::generate(boatramp_core::cose::TokenAlg::Es256);
        let auth = Auth::with_key(signer.public_key(), Arc::new(MemoryKv::new()));
        let (_public, control, _fast) = crate::router_with_fast_split(
            deploy,
            auth,
            HandlerRuntime::disabled(),
            ServerOptions::default(),
        );

        let listener = bind_control_unix(&sock, 0o600, None).expect("bind control socket");
        assert_eq!(mode_of(&sock), 0o600);

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let serve = {
            let sock = sock.clone();
            tokio::spawn(async move {
                serve_plaintext_unix(listener, sock, control, async move {
                    let _ = rx.await;
                })
                .await
            })
        };

        // Connect over the socket and issue an unauthenticated request.
        let mut stream = tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect uds");
        stream
            .write_all(b"GET /api/sites HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 401") || resp.contains(" 401 "),
            "an unauthenticated /api request over the control socket must be 401; got:\n{resp}"
        );

        // Shut the listener down and confirm the socket file is cleaned up.
        let _ = tx.send(());
        serve.await.unwrap().unwrap();
        assert!(
            !sock.exists(),
            "the socket file must be removed on graceful shutdown"
        );
    }
}
