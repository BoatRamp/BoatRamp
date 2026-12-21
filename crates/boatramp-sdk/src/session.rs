//! `session` — duplex, resumable sessions (`boatramp:handlers/session`).
//!
//! The host owns a long-lived, client-addressable channel (an HTTP/SSE session or a TCP listener
//! connection) — its lifetime, ordering, backpressure and resume — and re-enters the component's
//! [`#[session]`](macro@crate::session) handler with each batch of inbound frames. Nothing in
//! memory survives between re-entries: state that must, goes in a [`checkpoint`] and comes back as
//! [`SessionInput::resumed`]. Every frame is opaque bytes. A component that declares a session
//! handler exposes the `boatramp:handlers/session-handler` entry point (and requires the host's
//! `session` feature); one that declares none does not.
//!
//! The functions here act on the CURRENT session only, bound host-side — there is no session id
//! to pass, so a handler cannot address another session (or another tenant's).
//!
//! ```ignore
//! use boatramp_sdk::{session::{self, SessionInput}, Result};
//!
//! #[boatramp_sdk::session]
//! fn echo(input: SessionInput) -> Result<()> {
//!     let mut count: u32 = input.resume_json()?.unwrap_or(0);
//!     for frame in input.frames() {
//!         count += 1;
//!         session::send(format!("echo#{count}:").as_bytes())?;
//!     }
//!     session::checkpoint_json(&count)?;
//!     Ok(())
//! }
//! ```

use crate::error::{Error, Result};

/// Why a session operation failed (the host's `session-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionError {
    /// The session capability was not granted to this component.
    AccessDenied,
    /// The frame exceeded the host's per-frame cap.
    FrameTooLarge,
    /// The unacked outbound buffer is full — backpressure; retry after the client acks.
    BufferFull,
    /// The session is closed.
    Closed,
    /// Any other backend error.
    Other(String),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "session capability not granted"),
            Self::FrameTooLarge => write!(f, "frame too large"),
            Self::BufferFull => write!(f, "outbound buffer full"),
            Self::Closed => write!(f, "session closed"),
            Self::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<SessionError> for Error {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

/// One re-entry's batch: the session id, the last checkpoint, and the pending inbound frames.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionInput {
    /// The session id (host-assigned).
    pub id: String,
    /// The last [`checkpoint`], if any.
    pub resumed: Option<Vec<u8>>,
    /// The inbound frames, in order.
    pub frames: Vec<Vec<u8>>,
}

impl SessionInput {
    /// A batch (for tests).
    #[must_use]
    pub fn new(id: impl Into<String>, resumed: Option<Vec<u8>>, frames: Vec<Vec<u8>>) -> Self {
        Self {
            id: id.into(),
            resumed,
            frames,
        }
    }

    /// The inbound frames, in order.
    pub fn frames(&self) -> impl Iterator<Item = &[u8]> {
        self.frames.iter().map(Vec::as_slice)
    }

    /// The last checkpoint parsed as JSON (`None` on the first entry).
    pub fn resume_json<T: serde::de::DeserializeOwned>(&self) -> Result<Option<T>> {
        Ok(match &self.resumed {
            Some(b) => Some(serde_json::from_slice(b)?),
            None => None,
        })
    }
}

/// Enqueue an outbound frame (host → client); the host returns its cursor and redelivers it until
/// the client acks.
pub fn send(frame: &[u8]) -> Result<u64, SessionError> {
    host::send(frame)
}

/// Set the resumable snapshot, replayed as [`SessionInput::resumed`] on the next re-entry.
pub fn checkpoint(snapshot: &[u8]) -> Result<(), SessionError> {
    host::checkpoint(snapshot)
}

/// [`checkpoint`] a value serialized as JSON.
pub fn checkpoint_json<T: serde::Serialize + ?Sized>(value: &T) -> Result<()> {
    Ok(checkpoint(&serde_json::to_vec(value)?)?)
}

/// End the session with `reason`; the client is notified and no further frames flow.
pub fn close(reason: &str) -> Result<(), SessionError> {
    host::close(reason)
}

/// How the host terminates TLS to a promoted connection's upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpstreamTls {
    /// Raw TCP to the upstream.
    Plaintext,
    /// Implicit TLS at connect, terminated by the host (strict verification).
    ImplicitTls,
}

/// Why [`promote`] failed (the host's `promote-error`, every case kept). On any error the session is
/// unchanged and continues.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PromoteError {
    /// Refused by the egress gate (deliberately undifferentiated).
    NotAuthorized,
    /// The (authorized) upstream could not be reached (client-safe reason).
    UpstreamUnreachable(String),
    /// This session cannot be spliced (not a listener session, already promoted, or closed).
    NotPromotable,
    /// The node is at its persistent-splice ceiling — retryable.
    Capacity,
    /// The preamble exceeded the host's cap.
    PreambleTooLarge,
    /// Any other failure (client-safe reason).
    Other(String),
}

impl std::fmt::Display for PromoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAuthorized => write!(f, "not authorized"),
            Self::UpstreamUnreachable(m) => write!(f, "upstream unreachable: {m}"),
            Self::NotPromotable => write!(f, "not promotable"),
            Self::Capacity => write!(f, "at capacity"),
            Self::PreambleTooLarge => write!(f, "preamble too large"),
            Self::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for PromoteError {}

impl From<PromoteError> for Error {
    fn from(e: PromoteError) -> Self {
        Self::Promote(e)
    }
}

/// A promotion of the current listener connection to a persistent splice with an upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Promote {
    /// The upstream host (gated exactly like a `tcp` dial).
    pub host: String,
    /// The upstream port.
    pub port: u16,
    /// Upstream TLS.
    pub tls: UpstreamTls,
    /// The SNI for an implicit-TLS upstream (`None`: the host name).
    pub sni: Option<String>,
    /// Bytes written to the upstream before splicing (e.g. a replayed authenticated `LOGIN`).
    pub preamble: Vec<u8>,
}

impl Promote {
    /// Splice to `host:port` (plaintext upstream, no preamble).
    #[must_use]
    pub fn to(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            tls: UpstreamTls::Plaintext,
            sni: None,
            preamble: Vec::new(),
        }
    }

    /// Terminate implicit TLS to the upstream (strict), optionally with an explicit SNI.
    #[must_use]
    pub fn implicit_tls(mut self, sni: Option<String>) -> Self {
        self.tls = UpstreamTls::ImplicitTls;
        self.sni = sni;
        self
    }

    /// The preamble to write to the upstream first.
    #[must_use]
    pub fn preamble(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.preamble = bytes.into();
        self
    }
}

/// Promote THIS listener-session connection to a persistent duplex splice with an upstream — call
/// it only after the connection is authenticated. On `Ok` the host splices client ⇄ upstream for the
/// rest of the connection and the handler is not re-entered again; on `Err` nothing changed.
pub fn promote(p: Promote) -> Result<(), PromoteError> {
    host::promote(p)
}

// ---- the entry point ------------------------------------------------------------------------------

/// A session entry (what `#[session]` registers).
pub type SessionFn = fn(SessionInput) -> Result<()>;

/// The registered session handler (what `#[session]` submits).
#[derive(Clone, Copy)]
pub struct SessionDef {
    name: &'static str,
    entry: SessionFn,
}

impl SessionDef {
    pub(crate) const fn new(name: &'static str, entry: SessionFn) -> Self {
        Self { name, entry }
    }

    /// `module::fn` of the handler.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }
}

inventory::collect!(SessionDef);

/// Run the component's one session handler (two is an error).
pub(crate) fn dispatch(input: SessionInput) -> Result<()> {
    let mut defs = inventory::iter::<SessionDef>.into_iter();
    match (defs.next(), defs.next()) {
        (Some(d), None) => (d.entry)(input),
        (None, _) => Err(Error::internal("no #[session] handler is registered")),
        (Some(_), Some(_)) => Err(Error::internal(
            "more than one #[session] handler: a component serves sessions with exactly one",
        )),
    }
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{Promote, PromoteError, SessionError, UpstreamTls};
    use crate::raw::boatramp::handlers::session as s;
    use crate::raw::boatramp::handlers::session_types as t;

    fn err(e: t::SessionError) -> SessionError {
        match e {
            t::SessionError::AccessDenied => SessionError::AccessDenied,
            t::SessionError::FrameTooLarge => SessionError::FrameTooLarge,
            t::SessionError::BufferFull => SessionError::BufferFull,
            t::SessionError::Closed => SessionError::Closed,
            t::SessionError::Other(m) => SessionError::Other(m),
        }
    }

    pub(super) fn send(frame: &[u8]) -> Result<u64, SessionError> {
        s::send(frame).map_err(err)
    }
    pub(super) fn checkpoint(snapshot: &[u8]) -> Result<(), SessionError> {
        s::checkpoint(snapshot).map_err(err)
    }
    pub(super) fn close(reason: &str) -> Result<(), SessionError> {
        s::close(reason).map_err(err)
    }
    pub(super) fn promote(p: Promote) -> Result<(), PromoteError> {
        let tls = match p.tls {
            UpstreamTls::Plaintext => t::PromoteTls::Plaintext,
            UpstreamTls::ImplicitTls => t::PromoteTls::ImplicitTls,
        };
        s::promote_connection(&p.host, p.port, tls, p.sni.as_deref(), &p.preamble).map_err(|e| {
            match e {
                t::PromoteError::NotAuthorized => PromoteError::NotAuthorized,
                t::PromoteError::UpstreamUnreachable(m) => PromoteError::UpstreamUnreachable(m),
                t::PromoteError::NotPromotable => PromoteError::NotPromotable,
                t::PromoteError::Capacity => PromoteError::Capacity,
                t::PromoteError::PreambleTooLarge => PromoteError::PreambleTooLarge,
                t::PromoteError::Other(m) => PromoteError::Other(m),
            }
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{Promote, PromoteError, SessionError};

    const OFF: &str = "boatramp:handlers/session is only available inside a boatramp host";
    pub(super) fn send(_: &[u8]) -> Result<u64, SessionError> {
        Err(SessionError::Other(OFF.into()))
    }
    pub(super) fn checkpoint(_: &[u8]) -> Result<(), SessionError> {
        Err(SessionError::Other(OFF.into()))
    }
    pub(super) fn close(_: &str) -> Result<(), SessionError> {
        Err(SessionError::Other(OFF.into()))
    }
    pub(super) fn promote(_: Promote) -> Result<(), PromoteError> {
        Err(PromoteError::Other(OFF.into()))
    }
}
