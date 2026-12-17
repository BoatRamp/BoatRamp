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
        /// Absolute socket path to bind. Its directory must already exist, be owned by root or the
        /// node's user, and not be group/other-writable without the sticky bit (see
        /// [`bind_control_unix`]).
        path: std::path::PathBuf,
        /// Resolved octal socket file mode (owner-only `0o600` by default). Fail-closed on chmod error.
        mode: u32,
        /// Optional group name to `chown` the socket to. Fail-closed if it does not exist or chown fails.
        group: Option<String>,
    },
}

/// The spawned control-surface serve task: resolves when its accept loop has stopped AND its in-flight
/// connections have drained (or with the error that ended it). Supervised by
/// [`run_with_control_listener`].
pub type ControlListenerTask = tokio::task::JoinHandle<std::io::Result<()>>;

/// Bind the control-surface listener NOW and spawn its serve loop, returning the task handle.
///
/// **FAIL-CLOSED**: the bind (and, for a unix socket, the staged chown/chmod + rename) happens here and
/// any error is returned to the caller, so a caller that `?`s this NEVER starts serving the public
/// listener while the control listener silently failed — the control surface is never re-exposed on
/// the public edge. The returned [`ControlListenerTask`] MUST be supervised
/// ([`run_with_control_listener`]) so an early exit fails the node and its drain is awaited before the
/// store closes; `shutdown` should be the SAME shutdown the public listener uses
/// ([`shutdown_when_fired`]).
///
/// `control` is the standalone control-surface router (no fast path). `tls` selects the transport for a
/// [`Tcp`](ControlListenTarget::Tcp) target — `Some` ⇒ TLS with that (reloadable) config, `None` ⇒
/// plaintext; a [`Unix`](ControlListenTarget::Unix) target is ALWAYS plaintext (`tls` ignored).
pub async fn spawn_control_listener<S>(
    target: ControlListenTarget,
    control: impl Into<ServeInput>,
    tls: Option<ReloadableTls>,
    shutdown: S,
) -> std::io::Result<ControlListenerTask>
where
    S: Future<Output = ()> + Send + 'static,
{
    let control = control.into();
    match target {
        ControlListenTarget::Tcp(addr) => {
            // Bind BEFORE serving the public listener: a bind error (addr in use, perms) is returned so
            // the node refuses to serve rather than leaving the control surface on the public edge.
            let listener = TcpListener::bind(addr).await?;
            match tls {
                Some(tls) => {
                    tracing::info!(%addr, "serving the control surface on a dedicated TLS listener");
                    Ok(tokio::spawn(serve_tls_listener(
                        listener, tls, control, shutdown,
                    )))
                }
                None => {
                    tracing::info!(%addr, "serving the control surface on a dedicated plaintext listener");
                    Ok(tokio::spawn(serve_plaintext_listener(
                        listener, control, shutdown,
                    )))
                }
            }
        }
        #[cfg(unix)]
        ControlListenTarget::Unix { path, mode, group } => {
            // Stage + chown + chmod + atomic rename BEFORE serving the public listener; errors return.
            let socket = bind_control_unix(&path, mode, group.as_deref()).await?;
            tracing::info!(
                path = %path.display(), mode = format_args!("{mode:#o}"),
                "serving the control surface on a dedicated unix-domain socket (plaintext; fs-perms gated)"
            );
            Ok(tokio::spawn(serve_plaintext_unix(
                socket, control, shutdown,
            )))
        }
        #[cfg(not(unix))]
        ControlListenTarget::Unix { .. } => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unix-domain control listener is only supported on unix platforms",
        )),
    }
}

/// A shutdown future for a listener that must stop together with the public listener: resolves once
/// `fired` flips to `true` (the public listener's drain-aware shutdown sends it), or when the sender is
/// dropped. Lets ONE drain-aware shutdown drive both the public and the control listener.
pub async fn shutdown_when_fired(mut fired: tokio::sync::watch::Receiver<bool>) {
    let _ = fired.wait_for(|f| *f).await;
}

/// Run the public serve future while SUPERVISING the optional dedicated control-surface listener (M2):
///
/// - the control task ending while the node is still serving (`shutdown_fired` not yet `true`) is a
///   node failure — the error is returned (the node stops) rather than running on with a dead control
///   surface that nobody notices;
/// - on graceful shutdown (`shutdown_fired == true`) BOTH drains are awaited before returning, so the
///   caller closes the store only after in-flight control requests (kv/project import, sql move, blob
///   purge, token mint …) have finished;
/// - if the PUBLIC listener ends without a shutdown (an error), the control task is aborted and the
///   public result returned.
///
/// `control = None` is exactly `public.await` (the merged build).
pub async fn run_with_control_listener<F, E>(
    public: F,
    control: Option<ControlListenerTask>,
    shutdown_fired: tokio::sync::watch::Receiver<bool>,
) -> Result<(), E>
where
    F: Future<Output = Result<(), E>>,
    E: From<std::io::Error>,
{
    let Some(mut control) = control else {
        return public.await;
    };
    tokio::pin!(public);
    tokio::select! {
        res = &mut public => {
            if *shutdown_fired.borrow() {
                // Graceful: the control listener received the same shutdown — wait for its drain.
                let ctrl = control_outcome(control.await);
                res?;
                ctrl.map_err(E::from)
            } else {
                // The public listener ended unexpectedly; stop the control listener with it.
                control.abort();
                let _ = control.await;
                res
            }
        }
        ctrl = &mut control => {
            if *shutdown_fired.borrow() {
                // Graceful: the control drain just finished first — finish the public drain too.
                let res = public.await;
                res?;
                control_outcome(ctrl).map_err(E::from)
            } else {
                let why = match control_outcome(ctrl) {
                    Err(e) => e.to_string(),
                    Ok(()) => "it stopped without an error".to_string(),
                };
                tracing::error!(%why, "the control-surface listener exited while the node was serving");
                Err(E::from(std::io::Error::other(format!(
                    "control-surface listener exited before shutdown: {why}"
                ))))
            }
        }
    }
}

/// Flatten a control task's join result.
fn control_outcome(
    joined: Result<std::io::Result<()>, tokio::task::JoinError>,
) -> std::io::Result<()> {
    match joined {
        Ok(res) => res,
        Err(join) => Err(std::io::Error::other(format!(
            "control-surface listener task failed: {join}"
        ))),
    }
}

/// A bound control-surface unix socket: the listener plus the `(dev, ino)` identity of the socket file
/// it was renamed to, so shutdown removes the path ONLY if it is still this socket (L1 — never a
/// replacement created by a newer instance).
#[cfg(unix)]
pub struct BoundControlSocket {
    listener: tokio::net::UnixListener,
    path: std::path::PathBuf,
    ident: (u64, u64),
}

#[cfg(unix)]
impl BoundControlSocket {
    /// The served socket path.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Whether `path` still names the socket this listener owns (same device + inode).
    pub fn is_still_ours(&self) -> bool {
        file_ident(&self.path).is_some_and(|id| id == self.ident)
    }
}

/// `(dev, ino)` of `path` WITHOUT following a symlink.
#[cfg(unix)]
fn file_ident(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// Name prefix of the private staging directory [`bind_control_unix`] creates next to the socket.
#[cfg(unix)]
const STAGING_PREFIX: &str = ".cbind";

/// How long the startup liveness probe of a pre-existing control socket may wait for `connect()`.
/// Generous (a loaded host must not mistake a slow live listener for a dead one); a probe that times
/// out is treated as LIVE (fail-closed: never unlink a socket another instance may be serving).
#[cfg(unix)]
const STALE_SOCKET_PROBE: std::time::Duration = std::time::Duration::from_secs(5);

/// Bind the control-surface unix socket at `path` with file `mode` (and optional `group`), race-free
/// and **fail-closed** throughout (M1 + L1):
///
/// 1. **Parent directory gate.** The parent must exist, be a directory, NOT be group/other-writable
///    unless it carries the sticky bit, and be owned by root or by this process's user. The parent's
///    permissions are the PORTABLE access gate: some platforms (BSD/macOS) do not enforce the socket
///    file's own mode on `connect()`, so operators should put the socket in a directory only the
///    intended principals can traverse.
/// 2. **Pre-existing path (L1).** A pre-existing SOCKET is probed with `connect()`: if something is
///    listening (a second instance / blue-green peer) — or the probe can't tell — binding is REFUSED;
///    only a DEAD socket (connection refused) is unlinked. A pre-existing NON-socket is never touched.
/// 3. **Staged bind.** The socket is bound inside a freshly created PRIVATE `0700` directory next to the
///    target, so no other principal can connect during the bind→chmod window (`bind()` also listens,
///    and a permissive umask would otherwise leave a connectable socket), and nobody can swap the entry
///    for a symlink. There the group is set (`lchown`, non-following) and THEN the mode (on the socket
///    we just created in a directory only we can write), and finally the socket is `rename()`d into
///    place atomically — it only ever appears at `path` with its final owner + mode.
/// 4. The final `(dev, ino)` is recorded so shutdown unlinks the path only if it is still ours.
///
/// Any failure removes the staging entries and returns the error, so the caller refuses to serve.
#[cfg(unix)]
pub async fn bind_control_unix(
    path: &std::path::Path,
    mode: u32,
    group: Option<&str>,
) -> std::io::Result<BoundControlSocket> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "control socket path {} has no parent directory",
                    path.display()
                ),
            ));
        }
    };
    path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("control socket path {} has no file name", path.display()),
        )
    })?;
    check_control_socket_parent(parent)?;

    // (2) A pre-existing path: refuse a non-socket; probe a socket; unlink only a dead one.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            match tokio::time::timeout(STALE_SOCKET_PROBE, tokio::net::UnixStream::connect(path))
                .await
            {
                Ok(Ok(_live)) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        format!(
                            "control socket {} is LIVE (another instance is serving it) — refusing \
                             to replace it",
                            path.display()
                        ),
                    ));
                }
                Ok(Err(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) =>
                {
                    // Dead socket from a prior run — safe to remove.
                    match std::fs::remove_file(path) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                }
                Ok(Err(e)) => {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!(
                            "control socket {} exists and its liveness could not be determined \
                             ({e}) — refusing to replace it",
                            path.display()
                        ),
                    ));
                }
                Err(_timeout) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        format!(
                            "control socket {} did not answer a liveness probe within {:?} — \
                             treating it as live and refusing to replace it",
                            path.display(),
                            STALE_SOCKET_PROBE
                        ),
                    ));
                }
            }
        }
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "control socket path {} already exists and is not a socket — refusing to \
                     replace it",
                    path.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    // (3) Staged bind in a private 0700 directory adjacent to the target (same filesystem ⇒ the final
    // rename is atomic). `create` (not `create_all`) fails if the name is taken — never reuse a dir.
    // Names are kept SHORT: a unix socket path is limited to ~104 bytes (`sun_path`), and the staged
    // path is the parent + this dir + the socket name.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() ^ (d.as_secs() as u32))
        .unwrap_or(0);
    let staging_dir = parent.join(format!("{STAGING_PREFIX}{:x}{nonce:x}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging_dir)?;
    let staged = staging_dir.join("s");
    let cleanup = |staged: &std::path::Path| {
        let _ = std::fs::remove_file(staged);
        let _ = std::fs::remove_dir(&staging_dir);
    };

    let staged_result = (|| -> std::io::Result<tokio::net::UnixListener> {
        let listener = tokio::net::UnixListener::bind(&staged)?;
        // Belt-and-braces: the entry we chown/chmod must be the socket we just bound (nobody else can
        // write the 0700 staging dir, so this cannot have been swapped for a symlink).
        let meta = std::fs::symlink_metadata(&staged)?;
        if !meta.file_type().is_socket() {
            return Err(std::io::Error::other(
                "staged control socket is not a socket",
            ));
        }
        // chown (non-following) THEN chmod, both before the socket is reachable at `path`.
        if let Some(group) = group {
            let gid = control_socket_gid(group)?;
            lchown_group(&staged, gid)?;
        }
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode))?;
        // Atomically publish it at `path` with its final owner + mode.
        std::fs::rename(&staged, path)?;
        Ok(listener)
    })();
    let listener = match staged_result {
        Ok(listener) => listener,
        Err(e) => {
            cleanup(&staged);
            return Err(e);
        }
    };
    let _ = std::fs::remove_dir(&staging_dir);

    // (4) Record the identity so shutdown removes only OUR socket.
    let ident = file_ident(path).ok_or_else(|| {
        std::io::Error::other(format!(
            "control socket {} vanished right after binding",
            path.display()
        ))
    })?;
    Ok(BoundControlSocket {
        listener,
        path: path.to_path_buf(),
        ident,
    })
}

/// The parent-directory gate for the control socket (M1): it must be a directory owned by root or by
/// this process's user, and must not be group/other-writable unless sticky — otherwise another local
/// principal could replace or pre-empt the socket entry.
#[cfg(unix)]
fn check_control_socket_parent(parent: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::metadata(parent).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "control socket directory {} is not accessible ({e}) — it must already exist",
                parent.display()
            ),
        )
    })?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "control socket parent {} is not a directory",
                parent.display()
            ),
        ));
    }
    let dir_mode = meta.permissions().mode();
    if dir_mode & 0o022 != 0 && dir_mode & 0o1000 == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "control socket directory {} is group/other-writable without the sticky bit (mode \
                 {:#o}) — another user could replace the socket; use a directory only the node's \
                 user (or root) can write",
                parent.display(),
                dir_mode & 0o7777
            ),
        ));
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "control socket directory {} is owned by uid {} (not root or this node's uid {euid})",
                parent.display(),
                meta.uid()
            ),
        ));
    }
    Ok(())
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

/// Set `path`'s group to `gid` WITHOUT following a symlink (`lchown`), leaving the owner unchanged.
/// Fail-closed on error.
#[cfg(unix)]
fn lchown_group(path: &std::path::Path, gid: u32) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket path contains a NUL byte",
        )
    })?;
    // SAFETY: `c` is a valid NUL-terminated path; `(uid_t)-1` leaves the owner unchanged.
    let rc = unsafe { libc::lchown(c.as_ptr(), u32::MAX as libc::uid_t, gid as libc::gid_t) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// [`serve_plaintext_listener`] over a unix-domain socket (the control-surface listener). Mirrors the
/// TCP accept loop + bounded drain, with two differences a UDS requires: no `disable_nagle` (TCP-only),
/// and a synthesized loopback `peer` (`127.0.0.1:0`) since a unix socket carries no `SocketAddr` — the
/// control handlers only use `peer` for logging / XFF / per-IP rate-limit, which are moot for a local
/// fs-gated socket, so a loopback sentinel is correct. On shutdown the socket file is removed ONLY if
/// the path still names THIS socket (same `(dev, ino)`) — never a replacement a newer instance bound.
#[cfg(unix)]
pub async fn serve_plaintext_unix<S>(
    socket: BoundControlSocket,
    serve: impl Into<ServeInput>,
    shutdown: S,
) -> std::io::Result<()>
where
    S: Future<Output = ()> + Send,
{
    let listener = &socket.listener;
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
    // Don't leave a stale socket behind — but remove the path ONLY if it is still this socket, so a
    // newer instance that took over the path (blue-green) is never unlinked out from under itself.
    if socket.is_still_ours() {
        let _ = std::fs::remove_file(&socket.path);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod control_unix_tests {
    //! PLAN-control-listener (UDS leg + supervision): the dedicated control-surface listener on a
    //! unix-domain socket. Proves the fail-closed filesystem gate (staged bind with the final mode in
    //! place before the path is reachable; parent-directory gate; live-socket refusal; dead-socket
    //! reuse; identity-checked cleanup; group lookup fails closed), that the control router is served +
    //! auth-gated over the socket, and that the control task is supervised (early exit fails the node;
    //! its drain is awaited on shutdown).
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use boatramp_core::cose::Signer as _;
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::kv::MemoryKv;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::{
        bind_control_unix, run_with_control_listener, serve_plaintext_unix, shutdown_when_fired,
    };
    use crate::{Auth, HandlerRuntime, ServerOptions};

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    /// A private (0700, owned-by-us) directory for socket tests — the parent gate requires it.
    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// The staging directory never leaks next to the socket (success or failure).
    fn no_staging_leftovers(dir: &std::path::Path) {
        let leftovers: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(super::STAGING_PREFIX))
            .collect();
        assert!(leftovers.is_empty(), "staging leftovers: {leftovers:?}");
    }

    /// Fail-closed bind semantics: the requested mode is applied; a pre-existing NON-socket is refused;
    /// an unknown group fails closed (and leaves nothing behind).
    #[tokio::test]
    async fn bind_control_unix_is_fail_closed() {
        let dir = private_dir();
        let sock = dir.path().join("api.sock");

        // Default 0600 (owner-only) is applied to the bound socket.
        let bound = bind_control_unix(&sock, 0o600, None)
            .await
            .expect("bind owner-only socket");
        assert_eq!(
            mode_of(&sock),
            0o600,
            "default control socket mode must be 0600"
        );
        assert!(bound.is_still_ours());
        no_staging_leftovers(dir.path());
        drop(bound);

        // A pre-existing NON-socket (a regular file) is NEVER clobbered — fail closed.
        let regular = dir.path().join("not-a-socket");
        std::fs::write(&regular, b"i am a regular file").unwrap();
        let err = bind_control_unix(&regular, 0o600, None)
            .await
            .err()
            .expect("binding over a regular file must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err:?}");
        assert!(regular.exists(), "the regular file must NOT be removed");

        // An unknown group fails closed (chown path) and leaves no socket / staging dir behind.
        let grouped = dir.path().join("grouped.sock");
        let err = bind_control_unix(&grouped, 0o660, Some("boatramp-no-such-group-zzq"))
            .await
            .err()
            .expect("an unknown group must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{err:?}");
        assert!(
            !grouped.exists(),
            "a failed bind must not publish the socket"
        );
        no_staging_leftovers(dir.path());
    }

    /// M1: the socket only ever APPEARS at its path with the final mode — it is bound + chmodded in a
    /// private staging directory and atomically renamed in, so even under a permissive umask nothing can
    /// connect during the bind→chmod window. Asserted under umask 000 (the container worst case): the
    /// socket at `path` is already the requested mode, and a parent directory another user could write
    /// (group/other-writable, no sticky bit) is refused; a sticky one is allowed.
    #[tokio::test]
    async fn m1_staged_bind_publishes_final_mode_and_gates_the_parent() {
        let dir = private_dir();
        // SAFETY: `umask` is process-global; this test restores it. A wide-open umask is the worst case
        // for a bind-then-chmod sequence (the socket would briefly be 0777 at `path`).
        let old = unsafe { libc::umask(0) };
        let sock = dir.path().join("api.sock");
        let res = bind_control_unix(&sock, 0o600, None).await;
        unsafe { libc::umask(old) };
        let bound = res.expect("bind under umask 000");
        assert_eq!(
            mode_of(&sock),
            0o600,
            "the socket must appear at its path already at the final mode"
        );
        // The bind happened in the private staging directory and was renamed in (so the socket was never
        // reachable at `path` before its mode was set) — the listener's bound name is NOT `path`. A
        // bind-at-path-then-chmod implementation (the pre-fix window) would report `path` here.
        let bound_at = bound.listener.local_addr().unwrap();
        let bound_at = bound_at.as_pathname().map(std::path::Path::to_path_buf);
        assert!(bound_at.is_some(), "a pathname socket");
        assert_ne!(
            bound_at.as_deref(),
            Some(sock.as_path()),
            "the socket must be bound in the staging dir and renamed in, not bound at its final path"
        );
        no_staging_leftovers(dir.path());
        drop(bound);

        // Parent gate: a group/other-writable directory WITHOUT the sticky bit is refused.
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = bind_control_unix(&open.join("api.sock"), 0o600, None)
            .await
            .err()
            .expect("a world-writable non-sticky parent must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err:?}");
        // …while a sticky one (like /tmp) is acceptable.
        let sticky = dir.path().join("sticky");
        std::fs::create_dir(&sticky).unwrap();
        std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
        bind_control_unix(&sticky.join("api.sock"), 0o600, None)
            .await
            .expect("a sticky world-writable parent is acceptable");
        // A missing parent fails closed.
        assert!(
            bind_control_unix(&dir.path().join("nope/api.sock"), 0o600, None)
                .await
                .is_err()
        );
    }

    /// L1: a LIVE socket at the path (a second instance / blue-green peer) is refused, never unlinked; a
    /// DEAD one (nothing listening) is reused; and shutdown removes the path only if it is still OUR
    /// socket (identity check), never a newer instance's.
    #[tokio::test]
    async fn l1_live_socket_refused_dead_socket_reused_identity_checked_cleanup() {
        let dir = private_dir();
        let sock = dir.path().join("api.sock");

        // A live listener owns the path ⇒ refused, and the path is left intact.
        let live = bind_control_unix(&sock, 0o600, None).await.unwrap();
        let err = bind_control_unix(&sock, 0o600, None)
            .await
            .err()
            .expect("a LIVE socket must not be replaced");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse, "{err:?}");
        assert!(
            live.is_still_ours(),
            "the live instance's socket must be untouched"
        );

        // The first instance dies (its listener closes, the file remains) ⇒ the path is reusable.
        drop(live);
        assert!(sock.exists());
        let second = bind_control_unix(&sock, 0o600, None)
            .await
            .expect("a dead socket is reused");

        // Identity-checked cleanup: if a newer instance replaced the path, the old one must not unlink
        // it. Simulate by replacing the path with a fresh socket bound elsewhere and renamed in.
        let (tx, rx) = tokio::sync::watch::channel(false);
        let serve = tokio::spawn(serve_plaintext_unix(
            second,
            axum::Router::new(),
            shutdown_when_fired(rx),
        ));
        let other_dir = private_dir();
        let replacement = bind_control_unix(&other_dir.path().join("x.sock"), 0o600, None)
            .await
            .unwrap();
        std::fs::rename(replacement.path(), &sock).unwrap();
        let _ = tx.send(true);
        serve.await.unwrap().unwrap();
        assert!(
            sock.exists(),
            "shutdown must not unlink a socket that is no longer ours"
        );

        // And the normal case: the path is still ours ⇒ removed on shutdown.
        std::fs::remove_file(&sock).unwrap();
        let third = bind_control_unix(&sock, 0o600, None).await.unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let serve = tokio::spawn(serve_plaintext_unix(
            third,
            axum::Router::new(),
            shutdown_when_fired(rx),
        ));
        let _ = tx.send(true);
        serve.await.unwrap().unwrap();
        assert!(!sock.exists(), "our socket is removed on graceful shutdown");
    }

    /// The control router is served over the unix socket AND is auth-gated: an unauthenticated
    /// `GET /api/sites` over the socket is challenged 401. Also asserts the socket mode and cleanup.
    #[tokio::test]
    async fn serves_auth_gated_api_over_the_socket() {
        let dir = private_dir();
        let sock = dir.path().join("api.sock");

        let deploy = DeployStore::new(
            Arc::new(boatramp_storage::FsStorage::new(std::env::temp_dir())),
            Arc::new(MemoryKv::new()),
        );
        let signer =
            boatramp_core::cose::LocalSigner::generate(boatramp_core::cose::TokenAlg::Es256);
        let auth = Auth::with_key(signer.public_key(), Arc::new(MemoryKv::new()));
        let target = crate::ControlListenTarget::Unix {
            path: sock.clone(),
            mode: 0o600,
            group: None,
        };
        let (_public, control, _fast) = crate::router_with_fast_split(
            deploy,
            auth,
            HandlerRuntime::disabled(),
            ServerOptions::default(),
            &target,
        );

        let bound = bind_control_unix(&sock, 0o600, None)
            .await
            .expect("bind control socket");
        assert_eq!(mode_of(&sock), 0o600);

        let (tx, rx) = tokio::sync::watch::channel(false);
        let serve = tokio::spawn(serve_plaintext_unix(
            bound,
            control,
            shutdown_when_fired(rx),
        ));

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

        let _ = tx.send(true);
        serve.await.unwrap().unwrap();
        assert!(
            !sock.exists(),
            "the socket file must be removed on graceful shutdown"
        );
    }

    /// M2: an early control-listener exit (while the node is serving) FAILS the node instead of going
    /// unnoticed — even though the public listener would serve forever.
    #[tokio::test]
    async fn m2_early_control_exit_fails_the_node() {
        let (_tx, fired) = tokio::sync::watch::channel(false);
        let control =
            tokio::spawn(async { Err::<(), _>(std::io::Error::other("control accept loop died")) });
        let public = std::future::pending::<std::io::Result<()>>();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            run_with_control_listener(public, Some(control), fired),
        )
        .await
        .expect("supervision must return promptly when the control task dies");
        let err = res.expect_err("an early control exit must fail the node");
        assert!(
            err.to_string().contains("control-surface listener exited"),
            "{err}"
        );
    }

    /// M2: on graceful shutdown the supervisor WAITS for the control drain before returning (so the
    /// caller closes the store only after in-flight control requests finish), even when the public
    /// listener drains first.
    #[tokio::test]
    async fn m2_shutdown_awaits_the_control_drain() {
        let (tx, fired) = tokio::sync::watch::channel(false);
        let drained = Arc::new(AtomicBool::new(false));
        let control = {
            let drained = drained.clone();
            let stop = shutdown_when_fired(fired.clone());
            tokio::spawn(async move {
                stop.await;
                // A slow in-flight control request draining after the shutdown signal.
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                drained.store(true, Ordering::SeqCst);
                Ok(())
            })
        };
        let public = {
            let stop = shutdown_when_fired(fired.clone());
            async move {
                stop.await;
                Ok::<(), std::io::Error>(())
            }
        };
        let _ = tx.send(true);
        run_with_control_listener(public, Some(control), fired)
            .await
            .expect("graceful shutdown");
        assert!(
            drained.load(Ordering::SeqCst),
            "the supervisor returned before the control listener finished draining"
        );
    }
}
