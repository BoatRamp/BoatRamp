//! `tcp` — raw TCP: serve connections on a host-owned listener, and dial out through the host.
//!
//! - **Serve** with [`#[tcp_connection]`](macro@crate::tcp_connection): the host accepts a client
//!   on an operator-declared `[serve.listeners.<name>]` and calls the component once per
//!   connection with the peer address and the connection's two byte streams. A component that
//!   declares one exposes the `boatramp:handlers/tcp-connection-handler` entry point (and requires
//!   the host's `tcp-listener` feature); one that declares none does not. [`context`] reads the
//!   connection's current wire security (the `tcp-connection-context` feature).
//! - **Dial** with [`connect_tls`] / [`connect_plaintext`] (`boatramp:handlers/tcp-egress`): the host
//!   resolves, gates (posture `allow_guest_tcp_egress`, the handler's `egress_allowlist`, the SSRF
//!   floor) and, for TLS, terminates TLS itself — the guest never does crypto. A plaintext
//!   connection upgrades in place with [`Plaintext::start_tls`] (STARTTLS), a type-state: only a
//!   plaintext connection can be upgraded, and only once.
//!
//! ```ignore
//! use boatramp_sdk::tcp::{self, TcpConnection, Verify};
//! use std::io::{Read, Write};
//!
//! #[boatramp_sdk::tcp_connection]
//! fn echo(mut conn: TcpConnection) -> boatramp_sdk::Result<()> {
//!     std::io::copy(&mut conn.input, &mut conn.output)?;
//!     Ok(())
//! }
//!
//! let mut smtp = tcp::connect_plaintext("mx.example.com", 25)?;
//! // … EHLO / STARTTLS …
//! let mut tls = smtp.start_tls("mx.example.com", Verify::Strict)?;
//! let imaps = tcp::connect_tls("imap.example.com", 993, "imap.example.com")?;
//! ```

use crate::error::{Error, Result};
use crate::io::{InputStream, OutputStream};

// ---- serving --------------------------------------------------------------------------------------

/// One accepted connection: the peer and its two byte streams.
#[derive(Debug)]
#[non_exhaustive]
pub struct TcpConnection {
    /// The client's `ip:port`.
    pub peer: String,
    /// Bytes from the client (`Ok(0)` once it closed its side).
    pub input: InputStream,
    /// Bytes to the client.
    pub output: OutputStream,
}

impl TcpConnection {
    /// A connection (for tests: the streams are inert off-host).
    #[must_use]
    pub fn new(peer: impl Into<String>, input: InputStream, output: OutputStream) -> Self {
        Self {
            peer: peer.into(),
            input,
            output,
        }
    }
}

/// A connection entry (what `#[tcp_connection]` registers).
pub type TcpConnectionFn = fn(TcpConnection) -> Result<()>;

/// The registered connection handler (what `#[tcp_connection]` submits).
#[derive(Clone, Copy)]
pub struct TcpConnectionDef {
    name: &'static str,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    entry: TcpConnectionFn,
}

impl TcpConnectionDef {
    pub(crate) const fn new(name: &'static str, entry: TcpConnectionFn) -> Self {
        Self { name, entry }
    }

    /// `module::fn` of the handler.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }
}

inventory::collect!(TcpConnectionDef);

/// Run the component's one connection handler (two is an error: which one serves is undecidable).
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn dispatch(conn: TcpConnection) -> Result<()> {
    let mut defs = inventory::iter::<TcpConnectionDef>.into_iter();
    match (defs.next(), defs.next()) {
        (Some(d), None) => (d.entry)(conn),
        (None, _) => Err(Error::internal(
            "no #[tcp_connection] handler is registered",
        )),
        (Some(_), Some(_)) => Err(Error::internal(
            "more than one #[tcp_connection] handler: a component serves connections with exactly one",
        )),
    }
}

/// The current connection's wire security (`boatramp:handlers/tcp-connection-context`), for a
/// protocol that must know whether STARTTLS completed before it accepts credentials.
pub mod context {
    /// The connection's wire security.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Security {
        /// Cleartext.
        Plaintext,
        /// TLS terminated by the host (implicit TLS, or STARTTLS completed).
        Tls,
        /// A STARTTLS upgrade was requested but has not completed.
        StarttlsPending,
    }

    /// The current connection's wire security.
    pub fn security() -> crate::Result<Security> {
        #[cfg(target_arch = "wasm32")]
        {
            use crate::raw::boatramp::handlers::tcp_connection_context as c;
            Ok(match c::security() {
                c::TransportSecurity::Plaintext => Security::Plaintext,
                c::TransportSecurity::Tls => Security::Tls,
                c::TransportSecurity::StarttlsPending => Security::StarttlsPending,
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Err(crate::Error::OffHost {
                capability: "boatramp:handlers/tcp-connection-context",
            })
        }
    }

    /// Whether TLS is active on the current connection.
    pub fn tls_active() -> crate::Result<bool> {
        #[cfg(target_arch = "wasm32")]
        {
            Ok(crate::raw::boatramp::handlers::tcp_connection_context::tls_active())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Err(crate::Error::OffHost {
                capability: "boatramp:handlers/tcp-connection-context",
            })
        }
    }
}

// ---- dialing --------------------------------------------------------------------------------------

/// How the host verifies an upstream's certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verify {
    /// Full verification against the node's trust set (webpki ⊕ the operator's extra roots).
    Strict,
    /// Encrypt even when the certificate does not verify (opportunistic SMTP-style TLS); the host
    /// refuses it with [`EgressError::UnsupportedVerifyMode`] where its posture forbids that.
    Opportunistic,
}

/// Why a dial or a TLS upgrade failed (the host's `egress-error`, every case kept). Gate refusals
/// are deliberately undifferentiated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EgressError {
    /// Refused by the egress gate (posture, allowlist, SSRF floor).
    RefusedByGate,
    /// The host did not resolve.
    DnsFailure,
    /// The connect did not complete in time.
    ConnectTimeout,
    /// The connect failed (client-safe reason).
    ConnectFailed(String),
    /// The TLS handshake failed (client-safe reason).
    TlsFailure(String),
    /// The requested verification mode is not allowed on this node.
    UnsupportedVerifyMode,
    /// Any other failure, including a second `start_tls` (client-safe reason).
    Other(String),
}

impl std::fmt::Display for EgressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RefusedByGate => write!(f, "refused by the egress gate"),
            Self::DnsFailure => write!(f, "the host did not resolve"),
            Self::ConnectTimeout => write!(f, "connect timed out"),
            Self::ConnectFailed(m) => write!(f, "connect failed: {m}"),
            Self::TlsFailure(m) => write!(f, "TLS failure: {m}"),
            Self::UnsupportedVerifyMode => write!(f, "verification mode not allowed"),
            Self::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for EgressError {}

impl From<EgressError> for Error {
    fn from(e: EgressError) -> Self {
        Self::Tcp(e)
    }
}

/// An outbound connection whose bytes the host carries (plaintext, or TLS terminated host-side).
pub struct Connection {
    /// Bytes from the upstream.
    pub input: InputStream,
    /// Bytes to the upstream.
    pub output: OutputStream,
    #[cfg(target_arch = "wasm32")]
    inner: crate::raw::boatramp::handlers::tcp_egress::Connection,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    /// Half-close: no more bytes to the upstream (it sees end-of-file); reading continues.
    pub fn shutdown_output(&self) {
        #[cfg(target_arch = "wasm32")]
        self.inner.shutdown_output();
    }
}

impl std::io::Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}

impl std::io::Write for Connection {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}

/// A plaintext connection, upgradable once with [`start_tls`](Self::start_tls).
#[derive(Debug)]
pub struct Plaintext(Connection);

impl Plaintext {
    /// The connection.
    #[must_use]
    pub fn connection(&mut self) -> &mut Connection {
        &mut self.0
    }

    /// Upgrade in place to TLS terminated by the host (STARTTLS), verifying `sni` per `verify`.
    /// Call it after the protocol's own upgrade exchange (e.g. SMTP `STARTTLS` → `220`). On error
    /// the connection is gone (the upgrade is not retryable).
    ///
    /// **Never read past the peer's affirmative reply before upgrading**: read the plaintext phase
    /// line by line. The host itself never reads ahead, so bytes a peer pipelines after its reply
    /// reach the TLS handshake (and fail it) instead of your code as trusted plaintext — unless your
    /// own read consumed them first (the STARTTLS command-injection class, RFC 3207 §4).
    pub fn start_tls(self, sni: &str, verify: Verify) -> Result<Tls, EgressError> {
        host::start_tls(self.0, sni, verify).map(Tls)
    }
}

impl std::ops::Deref for Plaintext {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.0
    }
}

impl std::ops::DerefMut for Plaintext {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.0
    }
}

/// A connection with TLS terminated by the host.
#[derive(Debug)]
pub struct Tls(Connection);

impl std::ops::Deref for Tls {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.0
    }
}

impl std::ops::DerefMut for Tls {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.0
    }
}

/// Dial `host:port` with TLS terminated by the host from the start (implicit TLS), verifying `sni`
/// strictly — this path never downgrades (opportunistic verification exists only for a STARTTLS
/// upgrade, [`Plaintext::start_tls`]).
pub fn connect_tls(host: &str, port: u16, sni: &str) -> Result<Tls, EgressError> {
    host::connect_tls(host, port, sni, Verify::Strict).map(Tls)
}

/// Dial `host:port` in plaintext (upgradable once with [`Plaintext::start_tls`]).
pub fn connect_plaintext(host: &str, port: u16) -> Result<Plaintext, EgressError> {
    host::connect_plaintext(host, port).map(Plaintext)
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{Connection, EgressError, Verify};
    use crate::io::{InputStream, OutputStream};
    use crate::raw::boatramp::handlers::tcp_egress as t;
    use crate::raw::boatramp::handlers::tcp_egress_types as tt;

    fn err(e: tt::EgressError) -> EgressError {
        match e {
            tt::EgressError::RefusedByGate => EgressError::RefusedByGate,
            tt::EgressError::DnsFailure => EgressError::DnsFailure,
            tt::EgressError::ConnectTimeout => EgressError::ConnectTimeout,
            tt::EgressError::ConnectFailed(m) => EgressError::ConnectFailed(m),
            tt::EgressError::TlsFailure(m) => EgressError::TlsFailure(m),
            tt::EgressError::UnsupportedVerifyMode => EgressError::UnsupportedVerifyMode,
            tt::EgressError::Other(m) => EgressError::Other(m),
        }
    }

    fn mode(v: Verify) -> tt::VerifyMode {
        match v {
            Verify::Strict => tt::VerifyMode::Strict,
            Verify::Opportunistic => tt::VerifyMode::Opportunistic,
        }
    }

    fn wrap(inner: t::Connection) -> Result<Connection, EgressError> {
        let missing = || EgressError::Other("the connection's streams were already taken".into());
        let input = inner.take_input().ok_or_else(missing)?;
        let output = inner.take_output().ok_or_else(missing)?;
        Ok(Connection {
            input: InputStream::from_raw(input),
            output: OutputStream::from_raw(output),
            inner,
        })
    }

    pub(super) fn connect_tls(
        host: &str,
        port: u16,
        sni: &str,
        verify: Verify,
    ) -> Result<Connection, EgressError> {
        wrap(t::connect_tls(host, port, sni, mode(verify)).map_err(err)?)
    }

    pub(super) fn connect_plaintext(host: &str, port: u16) -> Result<Connection, EgressError> {
        wrap(t::connect_plaintext(host, port).map_err(err)?)
    }

    pub(super) fn start_tls(
        conn: Connection,
        sni: &str,
        verify: Verify,
    ) -> Result<Connection, EgressError> {
        // The plaintext streams are child resources of the connection: drop them before the
        // upgrade, then take the TLS-carrying streams the host hands out afterwards.
        let Connection {
            input,
            output,
            inner,
        } = conn;
        drop(input);
        drop(output);
        inner.start_tls(sni, mode(verify)).map_err(err)?;
        wrap(inner)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{Connection, EgressError, Verify};

    fn off<T>() -> Result<T, EgressError> {
        Err(EgressError::Other(
            "boatramp:handlers/tcp-egress is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn connect_tls(
        _: &str,
        _: u16,
        _: &str,
        _: Verify,
    ) -> Result<Connection, EgressError> {
        off()
    }
    pub(super) fn connect_plaintext(_: &str, _: u16) -> Result<Connection, EgressError> {
        off()
    }
    pub(super) fn start_tls(_: Connection, _: &str, _: Verify) -> Result<Connection, EgressError> {
        off()
    }
}
