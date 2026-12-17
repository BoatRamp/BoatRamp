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

/// The dedicated control-surface listener's own drain deadline — STRICTLY shorter than the public
/// listener's outer drain cap (`serve_with`'s `DRAIN_DEADLINE`, armed by the same shutdown signal), so
/// the control drain always completes (or gives up) while the supervisor is still awaiting it: the
/// outer cap can never drop the supervisor mid-control-drain (M2).
pub(crate) const CONTROL_DRAIN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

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
    serve_tls_listener_draining(listener, tls, serve, shutdown, DRAIN_DEADLINE).await
}

/// [`serve_tls_listener`] with an explicit post-shutdown drain deadline.
async fn serve_tls_listener_draining<S>(
    listener: TcpListener,
    tls: ReloadableTls,
    serve: impl Into<ServeInput>,
    shutdown: S,
    drain_deadline: std::time::Duration,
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
    drain(&inflight, drain_deadline).await;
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
    serve_plaintext_listener_draining(listener, serve, shutdown, DRAIN_DEADLINE).await
}

/// [`serve_plaintext_listener`] with an explicit post-shutdown drain deadline.
async fn serve_plaintext_listener_draining<S>(
    listener: TcpListener,
    serve: impl Into<ServeInput>,
    shutdown: S,
    drain_deadline: std::time::Duration,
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
    drain(&inflight, drain_deadline).await;
    Ok(())
}

/// Wait for in-flight connections to drop to zero, or `drain_deadline` ([`DRAIN_DEADLINE`] for the
/// public listeners, [`CONTROL_DRAIN_DEADLINE`] for the control listener), whichever comes first
/// (then the caller returns and any stragglers are dropped).
async fn drain(inflight: &AtomicUsize, drain_deadline: std::time::Duration) {
    let deadline = tokio::time::Instant::now() + drain_deadline;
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
        /// Absolute socket path to bind. Its directory must already exist, and every directory on its
        /// resolved path must be owned by root or the node's user and not group/other-writable
        /// without the sticky bit (see [`bind_control_unix`]).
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

/// A control-surface listener that is BOUND (and, for a unix socket, staged/chmodded/renamed into
/// place) but not yet serving. Splitting bind from serve lets the serve path bind FIRST — before it
/// spawns the scheduler, the gateway prober, or anything else that would need tearing down — so a bind
/// failure returns with nothing to quiesce (N1).
pub enum BoundControlListener {
    /// A bound TCP control listener.
    Tcp(TcpListener),
    /// A bound unix-domain control socket.
    #[cfg(unix)]
    Unix(BoundControlSocket),
}

/// A control listener bound EARLY by the serve entry point and handed down to whichever serve tail
/// runs it, through [`ServerOptions::control_bound`](crate::ServerOptions::control_bound). Take-once
/// (the first [`take`](Self::take) gets it); cheap to clone (clones share the slot), so it rides the
/// `Clone` `ServerOptions` unchanged. Empty (the default) ⇒ the tail binds the target itself.
#[derive(Clone, Default)]
pub struct PreboundControlListener(Arc<std::sync::Mutex<Option<BoundControlListener>>>);

impl PreboundControlListener {
    /// Wrap an already-bound control listener for hand-off.
    pub fn new(bound: BoundControlListener) -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(bound))))
    }

    /// Take the bound listener (once); `None` if empty or already taken.
    pub fn take(&self) -> Option<BoundControlListener> {
        self.0.lock().ok().and_then(|mut slot| slot.take())
    }
}

impl std::fmt::Debug for PreboundControlListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let held = self.0.lock().map(|s| s.is_some()).unwrap_or(false);
        f.debug_struct("PreboundControlListener")
            .field("held", &held)
            .finish()
    }
}

/// The control listener a serve tail should run for `target`: the one bound earlier by the serve
/// entry point (taken from `prebound`), or — for an embedder that bound nothing — a fresh bind now
/// (fail-closed). `target = None` ⇒ `None` (no split).
pub async fn take_or_bind_control_listener(
    target: Option<&ControlListenTarget>,
    prebound: &PreboundControlListener,
) -> std::io::Result<Option<BoundControlListener>> {
    match target {
        None => Ok(None),
        Some(target) => match prebound.take() {
            Some(bound) => Ok(Some(bound)),
            None => Ok(Some(bind_control_listener(target).await?)),
        },
    }
}

/// Bind the control-surface listener described by `target`. **FAIL-CLOSED**: any error (address in
/// use, unsafe/missing socket directory, live socket at the path, chmod/chown failure) is returned so
/// the caller refuses to serve — the control surface is never silently re-merged onto the public edge.
pub async fn bind_control_listener(
    target: &ControlListenTarget,
) -> std::io::Result<BoundControlListener> {
    match target {
        ControlListenTarget::Tcp(addr) => {
            Ok(BoundControlListener::Tcp(TcpListener::bind(*addr).await?))
        }
        #[cfg(unix)]
        ControlListenTarget::Unix { path, mode, group } => Ok(BoundControlListener::Unix(
            bind_control_unix(path, *mode, group.as_deref()).await?,
        )),
        #[cfg(not(unix))]
        ControlListenTarget::Unix { .. } => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unix-domain control listener is only supported on unix platforms",
        )),
    }
}

/// Start serving an already-[bound](bind_control_listener) control listener; infallible. The serve loop
/// drains with [`CONTROL_DRAIN_DEADLINE`] (strictly inside the public listener's outer drain cap).
/// `tls` selects the transport for a TCP listener (`Some` ⇒ TLS with that reloadable config); a unix
/// socket is ALWAYS plaintext. The returned [`ControlListenerTask`] MUST be supervised
/// ([`run_with_control_listener`]); `shutdown` should be [`shutdown_when_any`] over the public
/// listener's "fired" signal and the supervisor's stop signal.
pub fn serve_bound_control_listener<S>(
    bound: BoundControlListener,
    control: impl Into<ServeInput>,
    tls: Option<ReloadableTls>,
    shutdown: S,
) -> ControlListenerTask
where
    S: Future<Output = ()> + Send + 'static,
{
    let control = control.into();
    match bound {
        BoundControlListener::Tcp(listener) => {
            let addr = listener.local_addr().ok();
            match tls {
                Some(tls) => {
                    tracing::info!(
                        ?addr,
                        "serving the control surface on a dedicated TLS listener"
                    );
                    tokio::spawn(serve_tls_listener_draining(
                        listener,
                        tls,
                        control,
                        shutdown,
                        CONTROL_DRAIN_DEADLINE,
                    ))
                }
                None => {
                    tracing::info!(
                        ?addr,
                        "serving the control surface on a dedicated plaintext listener"
                    );
                    tokio::spawn(serve_plaintext_listener_draining(
                        listener,
                        control,
                        shutdown,
                        CONTROL_DRAIN_DEADLINE,
                    ))
                }
            }
        }
        #[cfg(unix)]
        BoundControlListener::Unix(socket) => {
            tracing::info!(
                path = %socket.path().display(),
                "serving the control surface on a dedicated unix-domain socket (plaintext; fs-perms gated)"
            );
            tokio::spawn(serve_plaintext_unix(socket, control, shutdown))
        }
    }
}

/// [`bind_control_listener`] + [`serve_bound_control_listener`] in one step (bind errors returned,
/// fail-closed). Prefer the two-step form on a serve path that spawns other tasks, binding first.
pub async fn spawn_control_listener<S>(
    target: ControlListenTarget,
    control: impl Into<ServeInput>,
    tls: Option<ReloadableTls>,
    shutdown: S,
) -> std::io::Result<ControlListenerTask>
where
    S: Future<Output = ()> + Send + 'static,
{
    let bound = bind_control_listener(&target).await?;
    Ok(serve_bound_control_listener(bound, control, tls, shutdown))
}

/// A shutdown future for a listener that must stop together with the public listener: resolves once
/// `fired` flips to `true` (the public listener's drain-aware shutdown sends it), or when the sender is
/// dropped.
pub async fn shutdown_when_fired(mut fired: tokio::sync::watch::Receiver<bool>) {
    let _ = fired.wait_for(|f| *f).await;
}

/// Resolves when EITHER signal fires — the control listener's shutdown: the public listener's
/// graceful "fired" signal, or the supervisor's stop signal (used when the public listener ended on
/// its own and the control listener must drain too).
pub async fn shutdown_when_any(
    a: tokio::sync::watch::Receiver<bool>,
    b: tokio::sync::watch::Receiver<bool>,
) {
    tokio::select! {
        () = shutdown_when_fired(a) => {}
        () = shutdown_when_fired(b) => {}
    }
}

/// Run the public serve future while SUPERVISING the optional dedicated control-surface listener (M2).
///
/// `fired` is the public listener's graceful-shutdown signal (it flips when the drain-aware shutdown
/// resolves); `stop` is a signal THIS supervisor raises to stop the other listener when one side ends
/// unexpectedly. The caller wires the public listener's shutdown to also resolve on `stop`, and the
/// control listener's shutdown to `fired ∨ stop` ([`shutdown_when_any`]). Then:
///
/// - graceful shutdown (`fired`): BOTH drains are awaited before returning, so the caller closes the
///   store only after in-flight control requests (kv/project import, sql move, blob purge, token mint …)
///   have finished;
/// - the control task ends while the node is serving: `stop` is raised and the PUBLIC listener is
///   drained (its per-connection tasks finish) before the error is returned — the node fails, and the
///   caller never closes the store under live public connections;
/// - the public listener ends on its own (an error): `stop` is raised and the CONTROL drain is awaited
///   before the public result is returned (never an abort that strands its per-connection tasks).
///
/// `control = None` is exactly `public.await` (the merged build).
pub async fn run_with_control_listener<F, E>(
    public: F,
    control: Option<ControlListenerTask>,
    fired: tokio::sync::watch::Receiver<bool>,
    stop: tokio::sync::watch::Sender<bool>,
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
            if !*fired.borrow() {
                // The public listener ended without a graceful shutdown: stop the control listener and
                // wait for ITS drain (never abort — that would strand its in-flight connections).
                let _ = stop.send(true);
            }
            let ctrl = control_outcome(control.await);
            res?;
            ctrl.map_err(E::from)
        }
        ctrl = &mut control => {
            if *fired.borrow() {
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
                // Stop the public listener and wait for its drain before failing the node, so the caller
                // never closes the store under live public connections.
                let _ = stop.send(true);
                let _ = public.await;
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
/// 1. **Directory chain gate (N3).** The parent is resolved to its canonical (symlink-free) path and
///    EVERY directory from `/` down to it must be owned by root or by this process's user and must not
///    be group/other-writable unless it carries the sticky bit; the parent is then opened
///    `O_DIRECTORY|O_NOFOLLOW` and its `fstat` identity must match. Since no other principal can modify
///    any directory on that resolved path, every later path-based operation (bind, chown, chmod,
///    rename, unlink) is race-free. The directory permissions are also the PORTABLE access gate: some
///    platforms (BSD/macOS) do not enforce the socket file's own mode on `connect()`, so operators
///    should put the socket in a directory only the intended principals can traverse.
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
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("control socket path {} has no file name", path.display()),
        )
    })?;
    // (1) Resolve + verify the directory chain; from here on everything uses the CANONICAL path.
    let parent_buf = trusted_control_socket_dir(parent)?;
    let parent = parent_buf.as_path();
    let path_buf = parent.join(file_name);
    let path = path_buf.as_path();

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

/// How this process's user namespace maps uids — the input to the control-socket directory-chain
/// OWNER rule ([`chain_verdict`]).
///
/// Inside a Linux user namespace whose uid map does not cover every host uid (a rootless container, the
/// nix build sandbox, our own privsep namespaces), files owned by a host uid that is NOT mapped into the
/// namespace report the kernel's overflow uid (`/proc/sys/kernel/overflowuid`, normally 65534) — e.g.
/// `/` owned by the real host root. The strict rule (owner must be root or the node's uid) would then
/// refuse every path. This view says whether, and for which uid, that case applies.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UserNsView {
    /// `true` ONLY when `/proc` is a real procfs, the uid map is incomplete, AND the overflow uid is not
    /// itself mapped into the namespace — so an `overflow_uid` owner can only be an UNMAPPED host
    /// principal, never a user that exists inside the namespace.
    trust_overflow_owner: bool,
    /// The kernel overflow uid unmapped owners appear as.
    overflow_uid: u32,
}

#[cfg(unix)]
impl UserNsView {
    /// The kernel default overflow uid (used if `/proc/sys/kernel/overflowuid` can't be read).
    const DEFAULT_OVERFLOW_UID: u32 = 65534;

    /// The strict view: no overflow owner is trusted (the initial user namespace, a non-Linux platform,
    /// a `/proc` that isn't procfs, or an undeterminable mapping).
    const STRICT: Self = Self {
        trust_overflow_owner: false,
        overflow_uid: Self::DEFAULT_OVERFLOW_UID,
    };

    /// The current process's view, from `/proc/self/uid_map` + `/proc/sys/kernel/overflowuid` — trusted
    /// only if `/proc` really is procfs (a bind-mounted or forged `/proc` could fake a partial map).
    fn current() -> Self {
        let procfs = proc_is_procfs();
        let uid_map = std::fs::read_to_string("/proc/self/uid_map").ok();
        let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowuid").ok();
        Self::from_proc(procfs, uid_map.as_deref(), overflow.as_deref())
    }

    /// Build the view from whether `/proc` is procfs plus the raw `/proc/self/uid_map`
    /// (`inside outside count` per line) and `/proc/sys/kernel/overflowuid` contents. Fail-CLOSED: a
    /// non-procfs `/proc`, an absent or unparseable map, a map whose ranges cover the full 32-bit uid
    /// space (the initial namespace's `0 0 4294967295`), or a map in which the overflow uid is itself
    /// mapped (an overflow-owned file may then belong to a real in-namespace user) are all strict.
    pub(crate) fn from_proc(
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

/// Whether `/proc` is a real procfs mount (`statfs` magic `PROC_SUPER_MAGIC`), so its uid map can be
/// trusted. Anything else (including a failed `statfs`) is `false`, which keeps the gate strict.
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
#[cfg(all(unix, not(target_os = "linux")))]
fn proc_is_procfs() -> bool {
    false
}

/// The verdict for the control socket's WHOLE resolved directory chain (pure). `chain` is ordered
/// TOP-DOWN — `/` first, the socket's own directory last — as `(dir, owner uid, mode)`:
///
/// 1. every component must not be group/other-writable unless it carries the sticky bit — for EVERY
///    owner (root, the node's uid, or an unmapped host principal);
/// 2. a component owned by root or the node's effective uid is trusted;
/// 3. a component owned by the overflow uid is trusted ONLY inside a user namespace whose uid map is
///    incomplete and does not map the overflow uid itself ([`UserNsView`]) AND only as part of a
///    CONTIGUOUS PREFIX starting at `/` — once a root/euid-owned component has been seen, every component
///    below it must be root/euid-owned too;
/// 4. the socket's own directory (the last component) must be root/euid-owned — i.e. the prefix of
///    unmapped owners must end before the chain does.
///
/// Why: an unmapped owner can be host root (e.g. `/` in a container or the nix sandbox) — outside the
/// namespace's threat boundary — but it can just as well be a PEER (another tenant's container uid
/// range, another user-namespaced pod, an ordinary host user), and that owner can chmod or swap its own
/// directory from outside regardless of the mode bits. Limiting unmapped owners to the rootfs prefix
/// above the first directory the node (or namespace root) owns means a peer-owned directory DEEPER in the
/// path (a shared/hostPath `/run/boatramp`) is refused, and rule 4 means the socket always lives in a
/// directory the node controls. The remaining trade-off: a peer owning a top-level rootfs directory is
/// indistinguishable from host root. Operators who need more should place the socket under a directory
/// owned by the node's uid on a path whose ancestors are all root/node-owned.
#[cfg(unix)]
pub(crate) fn chain_verdict(
    chain: &[(&std::path::Path, u32, u32)],
    euid: u32,
    userns: &UserNsView,
) -> std::io::Result<()> {
    let mut in_unmapped_prefix = true;
    for &(dir, owner, mode) in chain {
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "control socket directory chain: {} is group/other-writable without the sticky \
                     bit (mode {:#o}) — whoever else can write it could replace a path component; no \
                     directory on the socket path may be group/other-writable (unless sticky), \
                     whatever its owner (root, the node's uid, or an owner unmapped in this user \
                     namespace)",
                    dir.display(),
                    mode & 0o7777
                ),
            ));
        }
        if owner == 0 || owner == euid {
            in_unmapped_prefix = false;
            continue;
        }
        let unmapped = userns.trust_overflow_owner && owner == userns.overflow_uid;
        if unmapped && in_unmapped_prefix {
            continue;
        }
        let hint = if unmapped {
            " — an owner unmapped in this user namespace is only trusted for the top-level prefix of \
             the path, never BELOW a directory owned by root or the node's uid (it could be another \
             workload's host uid)"
        } else if owner == userns.overflow_uid {
            " — this is the kernel overflow uid (an owner not mapped into this user namespace); it is \
             only trusted inside a user namespace whose uid map is incomplete and does not map the \
             overflow uid itself"
        } else {
            ""
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "control socket directory chain: {} is owned by uid {owner} (not root or this node's \
                 uid {euid}){hint}",
                dir.display()
            ),
        ));
    }
    if in_unmapped_prefix {
        let dir = chain
            .last()
            .map(|(d, _, _)| d.display().to_string())
            .unwrap_or_default();
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "control socket directory {dir} is not owned by root or this node's uid {euid} — the \
                 socket must live in a directory the node controls (owners unmapped in this user \
                 namespace are only trusted for the path's top-level prefix)"
            ),
        ));
    }
    Ok(())
}

/// The directory-chain gate for the control socket (M1 + N3). Resolves `parent` to its canonical,
/// symlink-free path and checks EVERY directory on it, from `/` down to the socket's parent: each must
/// be a real directory, none may be group/other-writable unless it carries the sticky bit (like `/tmp`),
/// and the owners must satisfy [`chain_verdict`] (root or this process's user; inside a user namespace
/// with an incomplete uid map, unmapped host owners only for the top-level prefix; the socket's own
/// directory always root/node-owned). Checking only the immediate parent — by a path that follows
/// symlinks — would let a principal who controls an ancestor (or a symlink on the way) swap the
/// directory out between the check and the bind; with the whole resolved chain trusted, nobody else can
/// change any component, so subsequent path-based operations on the canonical path are race-free. As a
/// final pin the parent is opened `O_DIRECTORY|O_NOFOLLOW` and its `fstat` `(dev, ino)` must match the
/// directory that was checked. Returns the canonical parent.
#[cfg(unix)]
pub(crate) fn trusted_control_socket_dir(
    parent: &std::path::Path,
) -> std::io::Result<std::path::PathBuf> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let canonical = std::fs::canonicalize(parent).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "control socket directory {} is not accessible ({e}) — it must already exist",
                parent.display()
            ),
        )
    })?;
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let userns = UserNsView::current();
    // Collect the chain top-down (`/` first) — the owner rule depends on position.
    let mut chain: Vec<(&std::path::Path, u32, u32)> = Vec::new();
    for dir in canonical.ancestors() {
        let meta = std::fs::symlink_metadata(dir)?;
        if !meta.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "control socket path component {} is not a directory",
                    dir.display()
                ),
            ));
        }
        // Mode bits don't show a macOS extended ACL that grants access; refuse such a component.
        control_dir_acl_check(dir)?;
        chain.push((dir, meta.uid(), meta.permissions().mode()));
    }
    chain.reverse();
    chain_verdict(&chain, euid, &userns)?;
    // Identity pin: open the (now symlink-free) parent WITHOUT following and compare its fstat identity
    // with the directory we just checked.
    let checked = std::fs::symlink_metadata(&canonical)?;
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&canonical)?;
    let opened = dir.metadata()?;
    if (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) {
        return Err(std::io::Error::other(format!(
            "control socket directory {} changed while it was being checked",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// The extended-ACL gate for one directory on the control socket's path: refuse a directory whose ACL
/// GRANTS access to anyone (mode bits alone don't reveal it), and fail CLOSED if the ACL can't be
/// determined.
///
/// - macOS: extended ACLs are separate from the mode bits, so the directory-chain gate and the
///   auth-disabled traversal check would otherwise be blind to e.g. `everyone allow search`. Any ALLOW
///   entry refuses; DENY-only ACLs (like the default `group:everyone deny delete` on a home directory)
///   only remove rights and are accepted.
/// - Linux: a POSIX ACL's grants are already reflected in the group mode bits (the ACL mask), which the
///   chain gate checks, so there is nothing extra to probe.
pub fn control_dir_acl_check(dir: &std::path::Path) -> std::io::Result<()> {
    acl_gate(dir, extended_acl_grants_access(dir))
}

/// The ACL gate DECISION for one directory, given the probe result: no granting ACL ⇒ OK; a granting
/// ACL ⇒ refuse; the probe failed ⇒ refuse (fail-closed — an undeterminable ACL is not trusted).
pub(crate) fn acl_gate(
    dir: &std::path::Path,
    grants: std::io::Result<bool>,
) -> std::io::Result<()> {
    match grants {
        Ok(false) => Ok(()),
        Ok(true) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "control socket directory {} carries an extended ACL that GRANTS access — mode bits \
                 cannot gate it; remove the ACL (`chmod -N`) or use another directory",
                dir.display()
            ),
        )),
        Err(e) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "could not determine the extended ACL of control socket directory {} ({e}) — \
                 refusing (fail-closed)",
                dir.display()
            ),
        )),
    }
}

/// Whether `path` carries an extended ACL with any ALLOW entry (macOS). `Ok(false)` when it has no
/// extended ACL or only DENY entries; an error (including an entry that can't be classified) when the
/// ACL can't be determined.
#[cfg(target_os = "macos")]
pub fn extended_acl_grants_access(path: &std::path::Path) -> std::io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    // SAFETY: `c` is a valid NUL-terminated path; a non-null result is owned and freed below.
    let acl = unsafe { macos_acl::acl_get_link_np(c.as_ptr(), macos_acl::ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let err = std::io::Error::last_os_error();
        // ENOENT from `acl_get_link_np` on an existing path means "no extended ACL".
        return if err.raw_os_error() == Some(libc::ENOENT) && path.exists() {
            Ok(false)
        } else {
            Err(err)
        };
    }
    let mut verdict: std::io::Result<bool> = Ok(false);
    let mut entry: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut which = macos_acl::ACL_FIRST_ENTRY;
    // SAFETY: `acl` is a valid ACL handle; `entry`/`tag` are out-params written by libSystem.
    while unsafe { macos_acl::acl_get_entry(acl, which, &mut entry) } == 0 {
        which = macos_acl::ACL_NEXT_ENTRY;
        let mut tag: std::ffi::c_int = 0;
        if unsafe { macos_acl::acl_get_tag_type(entry, &mut tag) } != 0 {
            verdict = Err(std::io::Error::last_os_error());
            break;
        }
        match tag {
            macos_acl::ACL_EXTENDED_ALLOW => {
                verdict = Ok(true);
                break;
            }
            macos_acl::ACL_EXTENDED_DENY => {}
            other => {
                verdict = Err(std::io::Error::other(format!(
                    "unrecognised extended ACL entry tag {other}"
                )));
                break;
            }
        }
    }
    // SAFETY: `acl` came from `acl_get_link_np` and is freed exactly once.
    unsafe { macos_acl::acl_free(acl) };
    verdict
}

/// Non-macOS: no extended-ACL probe is needed (see [`control_dir_acl_check`]).
#[cfg(not(target_os = "macos"))]
pub fn extended_acl_grants_access(_path: &std::path::Path) -> std::io::Result<bool> {
    Ok(false)
}

/// The macOS (libSystem) extended-ACL API (`<sys/acl.h>`).
#[cfg(target_os = "macos")]
mod macos_acl {
    use std::ffi::{c_char, c_int, c_void};

    pub(super) const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    pub(super) const ACL_FIRST_ENTRY: c_int = 0;
    pub(super) const ACL_NEXT_ENTRY: c_int = -1;
    pub(super) const ACL_EXTENDED_ALLOW: c_int = 1;
    pub(super) const ACL_EXTENDED_DENY: c_int = 2;

    unsafe extern "C" {
        pub(super) fn acl_get_link_np(path: *const c_char, ty: c_int) -> *mut c_void;
        pub(super) fn acl_get_entry(
            acl: *mut c_void,
            entry_id: c_int,
            entry: *mut *mut c_void,
        ) -> c_int;
        pub(super) fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
        pub(super) fn acl_free(obj: *mut c_void) -> c_int;
        #[cfg(test)]
        pub(super) fn acl_from_text(text: *const c_char) -> *mut c_void;
        #[cfg(test)]
        pub(super) fn acl_set_link_np(path: *const c_char, ty: c_int, acl: *mut c_void) -> c_int;
    }
}

/// Test support: set an extended ACL (in `acl_to_text` form) on `path` IN-PROCESS (no `chmod +a`
/// subprocess — a child would inherit other tests' listening sockets; see the M1 test notes). `Ok(false)`
/// if this filesystem doesn't support extended ACLs.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn test_set_extended_acl(path: &std::path::Path, text: &str) -> std::io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let p = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let t = std::ffi::CString::new(text).unwrap();
    // SAFETY: valid C strings; the ACL handle is freed after use.
    let acl = unsafe { macos_acl::acl_from_text(t.as_ptr()) };
    if acl.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let rc = unsafe { macos_acl::acl_set_link_np(p.as_ptr(), macos_acl::ACL_TYPE_EXTENDED, acl) };
    let err = std::io::Error::last_os_error();
    unsafe { macos_acl::acl_free(acl) };
    if rc == 0 {
        Ok(true)
    } else if err.raw_os_error() == Some(libc::ENOTSUP) {
        Ok(false)
    } else {
        Err(err)
    }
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
    drain(&inflight, CONTROL_DRAIN_DEADLINE).await;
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

    /// The staged-bind assertions: the socket at `path` already has the final mode, and the listener was bound in the private staging directory and
    /// renamed in (its bound name is NOT `path`) — a bind-at-path-then-chmod implementation (the pre-fix
    /// window) would report `path` here.
    fn assert_staged_bind(bound: &super::BoundControlSocket, sock: &std::path::Path) {
        assert_eq!(
            mode_of(sock),
            0o600,
            "the socket must appear at its path already at the final mode"
        );
        let bound_at = bound.listener.local_addr().unwrap();
        let bound_at = bound_at.as_pathname().map(std::path::Path::to_path_buf);
        assert!(bound_at.is_some(), "a pathname socket");
        assert_ne!(
            bound_at.as_deref(),
            Some(bound.path()),
            "the socket must be bound in the staging dir and renamed in, not bound at its final path"
        );
    }

    /// M1: the socket is bound + chmodded in a private staging directory and atomically renamed in, so it
    /// only ever APPEARS at its path with the final mode. The parent gate refuses a group/other-writable
    /// non-sticky parent, accepts a sticky one, and fails closed on a missing parent.
    ///
    /// N4: this deliberately does NOT change the process-wide `umask` (and does not spawn a subprocess to
    /// do so). The staged-bind property is proven umask-independently by the listener's bound name being
    /// the staging path (see [`assert_staged_bind`]) — whatever the umask, the socket was never reachable
    /// at its final path before its mode was set. Mutating `umask` would race concurrent tests' file
    /// modes, and spawning a child from a test lets it inherit other tests' listening fds (macOS sets
    /// `FD_CLOEXEC` after `socket()`), keeping their sockets alive — both make other tests flaky under
    /// load, so neither is used.
    #[tokio::test]
    async fn m1_staged_bind_publishes_final_mode_and_gates_the_parent() {
        let dir = private_dir();
        let sock = dir.path().join("api.sock");
        let bound = bind_control_unix(&sock, 0o600, None).await.expect("bind");
        assert_staged_bind(&bound, &sock);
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

    /// N3: the WHOLE resolved directory chain is gated, not just the immediate parent: a private (0700)
    /// parent under a world-writable non-sticky ANCESTOR is refused (whoever controls that ancestor
    /// could swap the parent out between check and bind). A symlinked parent is resolved, and the socket
    /// is published at the canonical (symlink-free) location; a symlink into an untrusted chain is
    /// refused.
    #[tokio::test]
    async fn n3_whole_directory_chain_is_gated_and_symlinks_resolved() {
        let dir = private_dir();
        // World-writable, non-sticky ancestor with a private child.
        let open = dir.path().join("open-ancestor");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let inner = open.join("inner");
        std::fs::create_dir(&inner).unwrap();
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = bind_control_unix(&inner.join("api.sock"), 0o600, None)
            .await
            .err()
            .expect("a private parent under a world-writable ancestor must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err:?}");

        // A symlink into that untrusted chain is refused too.
        let bad_link = dir.path().join("bad-link");
        std::os::unix::fs::symlink(&inner, &bad_link).unwrap();
        assert!(
            bind_control_unix(&bad_link.join("api.sock"), 0o600, None)
                .await
                .is_err()
        );

        // A symlinked parent into a TRUSTED directory works, and binds at the canonical location.
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let bound = bind_control_unix(&link.join("api.sock"), 0o600, None)
            .await
            .expect("a symlinked parent into a trusted dir is fine");
        let canonical_real = std::fs::canonicalize(&real).unwrap();
        assert_eq!(bound.path(), canonical_real.join("api.sock"));
        assert!(
            link.join("api.sock").exists(),
            "reachable via the configured path"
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
    /// unnoticed — and the PUBLIC listener is stopped and DRAINED before the error is returned, so the
    /// caller never closes the store under live public connections.
    #[tokio::test]
    async fn m2_early_control_exit_stops_and_drains_public_then_fails() {
        let (_fired_tx, fired) = tokio::sync::watch::channel(false);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let public_drained = Arc::new(AtomicBool::new(false));
        let control =
            tokio::spawn(async { Err::<(), _>(std::io::Error::other("control accept loop died")) });
        let public = {
            let drained = public_drained.clone();
            async move {
                // The public listener serves until told to stop, then drains in-flight work.
                shutdown_when_fired(stop_rx).await;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                drained.store(true, Ordering::SeqCst);
                Ok::<(), std::io::Error>(())
            }
        };
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            run_with_control_listener(public, Some(control), fired, stop_tx),
        )
        .await
        .expect("supervision must return promptly when the control task dies");
        let err = res.expect_err("an early control exit must fail the node");
        assert!(
            err.to_string().contains("control-surface listener exited"),
            "{err}"
        );
        assert!(
            public_drained.load(Ordering::SeqCst),
            "the public listener must be stopped and drained before the error is returned"
        );
    }

    /// M2: if the PUBLIC listener ends on its own (an error, no graceful shutdown), the control listener
    /// is told to stop and its drain is AWAITED (never aborted, which would strand its in-flight
    /// connections), then the public result is returned.
    #[tokio::test]
    async fn m2_public_exit_stops_and_drains_control() {
        let (_fired_tx, fired) = tokio::sync::watch::channel(false);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let control_drained = Arc::new(AtomicBool::new(false));
        let control = {
            let drained = control_drained.clone();
            let stop = super::shutdown_when_any(fired.clone(), stop_rx);
            tokio::spawn(async move {
                stop.await;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                drained.store(true, Ordering::SeqCst);
                Ok(())
            })
        };
        let public = async { Err::<(), _>(std::io::Error::other("public accept loop died")) };
        let res = run_with_control_listener(public, Some(control), fired, stop_tx).await;
        assert!(
            res.unwrap_err()
                .to_string()
                .contains("public accept loop died")
        );
        assert!(
            control_drained.load(Ordering::SeqCst),
            "the control listener must be stopped and drained, not aborted"
        );
    }

    /// M2: on graceful shutdown the supervisor WAITS for the control drain before returning (so the
    /// caller closes the store only after in-flight control requests finish), even when the public
    /// listener drains first.
    #[tokio::test]
    async fn m2_shutdown_awaits_the_control_drain() {
        let (tx, fired) = tokio::sync::watch::channel(false);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let drained = Arc::new(AtomicBool::new(false));
        let control = {
            let drained = drained.clone();
            let stop = super::shutdown_when_any(fired.clone(), stop_rx);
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
        run_with_control_listener(public, Some(control), fired, stop_tx)
            .await
            .expect("graceful shutdown");
        assert!(
            drained.load(Ordering::SeqCst),
            "the supervisor returned before the control listener finished draining"
        );
    }

    /// N1 / fail-closed, end to end through the real plaintext `serve_with`: if the dedicated control
    /// listener cannot bind (its address is already taken), `serve_with` returns the bind error promptly
    /// and never starts serving — the control surface is not silently re-merged onto the public
    /// listener. (The control bind now happens before the scheduler / gateway prober are spawned, so this
    /// early return has nothing to quiesce.)
    #[tokio::test]
    async fn n1_serve_with_refuses_to_serve_when_the_control_listener_cannot_bind() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let control_addr = taken.local_addr().unwrap();
        let deploy = DeployStore::new(
            Arc::new(boatramp_storage::FsStorage::new(std::env::temp_dir())),
            Arc::new(MemoryKv::new()),
        );
        let options = ServerOptions {
            control_listen: Some(crate::ControlListenTarget::Tcp(control_addr)),
            ..Default::default()
        };
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            crate::serve_with(
                "127.0.0.1:0".parse().unwrap(),
                deploy,
                Auth::disabled(),
                HandlerRuntime::disabled(),
                options,
            ),
        )
        .await
        .expect("serve_with must return (refuse), not serve, when the control bind fails");
        let err = res.expect_err("a control bind failure must refuse to serve");
        assert!(
            err.to_string().to_lowercase().contains("in use"),
            "expected an address-in-use refusal, got: {err}"
        );
        drop(taken);
    }

    /// Item 1 (single fail-early point): the serve tails (`serve_with`, `serve_router_over_tls`) get their
    /// control listener from `take_or_bind_control_listener`, which must hand back the listener the entry
    /// point bound EARLIER rather than binding the target again (a re-bind would fail "address in use",
    /// since the pre-bound listener holds the address). With nothing pre-bound (an embedder), it binds.
    /// (Deliberately not driven through the real serve loop: that installs process-wide SIGINT/SIGTERM
    /// handlers, which would change how the whole test binary reacts to cancellation.)
    #[tokio::test]
    async fn serve_tails_take_the_prebound_control_listener_instead_of_rebinding() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target = crate::ControlListenTarget::Tcp(addr);
        let prebound =
            crate::PreboundControlListener::new(super::BoundControlListener::Tcp(listener));
        match super::take_or_bind_control_listener(Some(&target), &prebound).await {
            Ok(Some(super::BoundControlListener::Tcp(l))) => {
                assert_eq!(
                    l.local_addr().unwrap(),
                    addr,
                    "the pre-bound listener is reused"
                );
            }
            Ok(_) => panic!("expected the pre-bound TCP listener"),
            Err(e) => panic!("must not re-bind the pre-bound address: {e}"),
        }
        // Nothing pre-bound ⇒ bind now (an embedder calling `serve_with` directly).
        let fresh = crate::ControlListenTarget::Tcp("127.0.0.1:0".parse().unwrap());
        let empty = crate::PreboundControlListener::default();
        assert!(matches!(
            super::take_or_bind_control_listener(Some(&fresh), &empty).await,
            Ok(Some(super::BoundControlListener::Tcp(_)))
        ));
        // No split ⇒ nothing.
        assert!(
            super::take_or_bind_control_listener(None, &empty)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// The take-once hand-off: the first `take` gets the listener; clones share the slot.
    #[tokio::test]
    async fn prebound_control_listener_is_take_once() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let prebound = crate::PreboundControlListener::new(super::BoundControlListener::Tcp(l));
        let clone = prebound.clone();
        assert!(clone.take().is_some());
        assert!(prebound.take().is_none(), "a clone shares the one slot");
        assert!(crate::PreboundControlListener::default().take().is_none());
    }

    /// Item 2: the ACL gate decision — no granting ACL passes; a granting ACL is refused; an
    /// undeterminable ACL is refused (fail-closed).
    #[test]
    fn acl_gate_decision_is_fail_closed() {
        let dir = std::path::Path::new("/some/dir");
        assert!(super::acl_gate(dir, Ok(false)).is_ok());
        let e = super::acl_gate(dir, Ok(true)).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(e.to_string().contains("ACL"), "{e}");
        let e = super::acl_gate(dir, Err(std::io::Error::other("probe failed"))).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(e.to_string().contains("fail-closed"), "{e}");
    }

    /// Item 2 (macOS): a directory on the socket path whose extended ACL GRANTS access is refused by the
    /// chain gate even though its mode is a private 0700; a DENY-only ACL (like the default one on a
    /// home directory) is accepted. The ACLs are set IN-PROCESS (no `chmod +a` child).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_granting_acl_on_the_chain_is_refused_deny_only_is_accepted() {
        const EVERYONE: &str = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C";
        let dir = private_dir();
        let plain = dir.path().join("plain");
        let granting = dir.path().join("granting");
        let deny_only = dir.path().join("deny-only");
        for d in [&plain, &granting, &deny_only] {
            std::fs::create_dir(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let set_grant = super::test_set_extended_acl(
            &granting,
            &format!("!#acl 1\ngroup:{EVERYONE}:everyone:12:allow:read\n"),
        )
        .expect("set a granting ACL");
        let set_deny = super::test_set_extended_acl(
            &deny_only,
            &format!("!#acl 1\ngroup:{EVERYONE}:everyone:12:deny:delete\n"),
        )
        .expect("set a deny-only ACL");
        if !(set_grant && set_deny) {
            eprintln!(
                "SKIP: this filesystem does not support extended ACLs; the decision function is \
                 covered by acl_gate_decision_is_fail_closed"
            );
            return;
        }
        assert!(!super::extended_acl_grants_access(&plain).unwrap());
        assert!(super::extended_acl_grants_access(&granting).unwrap());
        assert!(!super::extended_acl_grants_access(&deny_only).unwrap());

        let err = bind_control_unix(&granting.join("api.sock"), 0o600, None)
            .await
            .err()
            .expect("a granting ACL on the chain must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err:?}");
        assert!(err.to_string().contains("ACL"), "{err}");
        bind_control_unix(&deny_only.join("api.sock"), 0o600, None)
            .await
            .expect("a deny-only ACL is accepted");
        bind_control_unix(&plain.join("api.sock"), 0o600, None)
            .await
            .expect("no ACL is accepted");
    }

    /// User-namespace owner rule: the view is derived purely from INJECTED `/proc` contents (so these
    /// tests don't depend on who owns `/` on the host — macOS, Linux, or the nix sandbox).
    #[test]
    fn userns_view_trusts_overflow_only_for_an_incomplete_map_that_does_not_map_it() {
        use super::UserNsView;
        let ov = Some("65534\n");
        // The initial namespace (full identity map) ⇒ strict.
        let initial = UserNsView::from_proc(true, Some("         0          0 4294967295\n"), ov);
        assert!(!initial.trust_overflow_owner);
        // No procfs / non-Linux ⇒ strict.
        assert_eq!(UserNsView::from_proc(true, None, ov), UserNsView::STRICT);
        // The nix build sandbox (one uid mapped) ⇒ unmapped owners (host root of `/`) show as 65534.
        let sandbox = UserNsView::from_proc(true, Some("      1000      30001          1\n"), ov);
        assert!(sandbox.trust_overflow_owner);
        assert_eq!(sandbox.overflow_uid, 65534);
        // …but NOT if `/proc` isn't a real procfs (a bind-mounted / forged `/proc` could fake the map).
        assert_eq!(
            UserNsView::from_proc(false, Some("1000 30001 1\n"), ov),
            UserNsView::STRICT
        );
        // Rootless podman maps 0..65537 — the overflow uid IS a real in-namespace user ⇒ strict.
        let podman = UserNsView::from_proc(
            true,
            Some("         0       1000          1\n         1     100000      65536\n"),
            ov,
        );
        assert!(!podman.trust_overflow_owner);
        // Unparseable / empty maps fail closed (strict).
        for bad in ["x y z\n", "1000 30001\n", "", "1000 30001 1 9\n"] {
            assert!(
                !UserNsView::from_proc(true, Some(bad), ov).trust_overflow_owner,
                "{bad:?}"
            );
        }
        // A non-default overflow uid is honoured; an unreadable one falls back to the kernel default.
        let custom = UserNsView::from_proc(true, Some("1000 30001 1\n"), Some("65000\n"));
        assert_eq!(custom.overflow_uid, 65000);
        assert_eq!(
            UserNsView::from_proc(true, Some("1000 30001 1\n"), None).overflow_uid,
            65534
        );
    }

    /// The whole-chain verdict (top-down): unmapped (overflow) owners are trusted ONLY as a contiguous
    /// prefix from `/`, never below a root/node-owned directory, and the socket's own directory must be
    /// root/node-owned; the mode rule applies to every owner; outside a partial user namespace it's
    /// strict.
    #[test]
    fn chain_verdict_trusts_unmapped_owners_only_as_the_rootfs_prefix() {
        use super::{UserNsView, chain_verdict};
        use std::path::Path;
        const OV: u32 = 65534;
        const EUID: u32 = 1000;
        let strict = UserNsView::from_proc(true, Some("0 0 4294967295\n"), Some("65534\n"));
        let sandbox = UserNsView::from_proc(true, Some("1000 30001 1\n"), Some("65534\n"));
        let ok =
            |chain: &[(&Path, u32, u32)], v: &UserNsView| chain_verdict(chain, EUID, v).is_ok();
        let (root, build, sock_dir) = (Path::new("/"), Path::new("/build"), Path::new("/build/s"));

        // The nix sandbox shape: `/` unmapped → `/build` node-owned → socket dir node-owned ⇒ accepted.
        let nix = [
            (root, OV, 0o755),
            (build, EUID, 0o700),
            (sock_dir, EUID, 0o700),
        ];
        assert!(ok(&nix, &sandbox));
        // …but strict outside a partial user namespace (the overflow uid could be a real `nobody`).
        let e = chain_verdict(&nix, EUID, &strict).unwrap_err();
        assert!(e.to_string().contains("overflow uid"), "{e}");

        // A PREFIX of several unmapped top-level dirs, then node-owned ⇒ accepted.
        let deep_prefix = [
            (Path::new("/"), OV, 0o755),
            (Path::new("/var"), OV, 0o755),
            (Path::new("/var/lib"), OV, 0o755),
            (Path::new("/var/lib/node"), EUID, 0o700),
        ];
        assert!(ok(&deep_prefix, &sandbox));

        // An unmapped owner BELOW a root/node-owned directory ⇒ refused (the shared/hostPath
        // `/run/boatramp` owned by another workload's host uid).
        let peer_below_root = [
            (Path::new("/"), 0, 0o755),
            (Path::new("/run"), 0, 0o755),
            (Path::new("/run/boatramp"), OV, 0o755),
        ];
        let e = chain_verdict(&peer_below_root, EUID, &sandbox).unwrap_err();
        assert!(e.to_string().contains("BELOW"), "{e}");
        let peer_below_node = [
            (Path::new("/"), OV, 0o755),
            (Path::new("/srv"), EUID, 0o755),
            (Path::new("/srv/shared"), OV, 0o755),
            (Path::new("/srv/shared/s"), EUID, 0o700),
        ];
        assert!(!ok(&peer_below_node, &sandbox));

        // The socket's OWN directory must be root/node-owned: an all-unmapped chain is refused.
        let all_unmapped = [(Path::new("/"), OV, 0o755), (Path::new("/run"), OV, 0o755)];
        let e = chain_verdict(&all_unmapped, EUID, &sandbox).unwrap_err();
        assert!(e.to_string().contains("directory the node controls"), "{e}");

        // The mode rule applies to unmapped owners too (and the message says so).
        let writable_prefix = [(root, OV, 0o777), (build, EUID, 0o700)];
        let e = chain_verdict(&writable_prefix, EUID, &sandbox).unwrap_err();
        assert!(
            e.to_string().contains("unmapped in this user namespace"),
            "{e}"
        );
        assert!(
            ok(&[(root, OV, 0o1777), (build, EUID, 0o700)], &sandbox),
            "sticky like /tmp"
        );

        // Any OTHER foreign owner is refused everywhere; root/node owners always pass (mode allowing).
        assert!(!ok(&[(root, 0, 0o755), (build, 12345, 0o755)], &sandbox));
        assert!(ok(&[(root, 0, 0o755), (build, EUID, 0o700)], &strict));
        assert!(!ok(&[(root, 0, 0o755), (build, EUID, 0o777)], &strict));
    }

    /// M2: the control listener's own drain deadline is STRICTLY inside the public serve path's outer
    /// drain cap (both are armed by the same shutdown signal), so the outer cap can never drop the
    /// supervisor while the control drain is still running.
    #[test]
    fn m2_control_drain_is_strictly_inside_the_outer_drain_cap() {
        assert!(super::CONTROL_DRAIN_DEADLINE < crate::DRAIN_DEADLINE);
        assert!(super::CONTROL_DRAIN_DEADLINE < super::DRAIN_DEADLINE);
    }
}
