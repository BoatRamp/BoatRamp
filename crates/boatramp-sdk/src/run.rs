//! `run` — durable, resumable event streams (`boatramp:handlers/run`).
//!
//! A RUN correlates a long piece of work with its watchers: an emitter [`create`]s it and reports
//! [`progress`](Run::progress) and a terminal [`result`](Run::result) / [`fail`](Run::fail) /
//! [`end`](Run::end); any number of attachers [`attach`] and read its events in order, resuming
//! losslessly after a disconnect from the last `seq` they saw. The host fences a run to its
//! creator's tenant and project (it composes the key from this invocation's resolved tenant — the
//! guest names only the run id), so a run id from another tenant is simply not found. Within that
//! tenant and project the id is the only key: ANY component there holding it can attach, emit or
//! cancel — treat a run id as a capability and authorize the routes that take one.
//!
//! **Stopping.** When the run was cancelled, or already concluded, an emit returns
//! [`RunError::Cancelled`] / [`RunError::Terminal`]: [`RunError::is_stop`] is the signal a
//! long-lived emitter checks to stop working. A cheap [`status`](Run::status) poll between steps
//! notices a cancel early.
//!
//! The capability is off by default (node posture `allow_guest_run_streaming`); a component that
//! uses this module requires the host's `run` feature.
//!
//! ```ignore
//! use boatramp_sdk::run;
//!
//! let r = run::create()?;
//! for step in 0..10 {
//!     if let Err(e) = r.progress(&serde_json::json!({ "step": step })) {
//!         if e.is_stop() { break; } else { return Err(e.into()); }
//!     }
//! }
//! r.result(&serde_json::json!({ "ok": true }))?;
//!
//! for event in run::attach(r.id(), None)? {
//!     let event = event?;
//!     println!("{} {:?}", event.seq, event.kind);
//! }
//! ```

use crate::error::{Error, Result};

/// Why a run operation was refused (the host's `run-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunError {
    /// The run capability was not granted, or the node posture is off.
    AccessDenied,
    /// No such run under this invocation's tenant and project.
    NotFound,
    /// The run already concluded (`result` / `error` / `end`): stop emitting.
    Terminal,
    /// The run was cancelled: stop emitting.
    Cancelled,
    /// A malformed request (an invalid id, an over-cap payload).
    Invalid(String),
    /// A backend fault (sanitized).
    Backend(String),
}

impl RunError {
    /// Whether this is a STOP signal for an emitter ([`Terminal`](Self::Terminal) or
    /// [`Cancelled`](Self::Cancelled)) rather than a failure.
    #[must_use]
    pub fn is_stop(&self) -> bool {
        matches!(self, Self::Terminal | Self::Cancelled)
    }
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "run capability not granted"),
            Self::NotFound => write!(f, "no such run"),
            Self::Terminal => write!(f, "the run already concluded"),
            Self::Cancelled => write!(f, "the run was cancelled"),
            Self::Invalid(m) => write!(f, "invalid: {m}"),
            Self::Backend(m) => write!(f, "backend: {m}"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<RunError> for Error {
    fn from(e: RunError) -> Self {
        Self::Run(e)
    }
}

/// The kind of a run event. `Progress` is the only non-terminal kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventKind {
    /// Intermediate progress.
    Progress,
    /// The run's result (terminal).
    Result,
    /// The run failed (terminal).
    Error,
    /// The run ended without a result (terminal).
    End,
    /// The run was cancelled (terminal).
    Cancelled,
}

impl EventKind {
    /// Whether this kind concludes the run.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Progress)
    }

    /// The kind's stable name (`progress`, `result`, `error`, `end`, `cancelled`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Progress => "progress",
            Self::Result => "result",
            Self::Error => "error",
            Self::End => "end",
            Self::Cancelled => "cancelled",
        }
    }
}

/// A run's lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// Still running.
    Active,
    /// Concluded with `result` or `end`.
    Ended,
    /// Concluded with `error`.
    Errored,
    /// Cancelled.
    Cancelled,
}

/// One run event.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RunEvent {
    /// The run.
    pub run_id: String,
    /// The monotonic per-run cursor (resume after it).
    pub seq: u64,
    /// The event kind.
    pub kind: EventKind,
    /// When the host appended it.
    pub timestamp: jiff::Timestamp,
    /// The payload (the emitter's JSON bytes).
    pub payload: Vec<u8>,
}

impl RunEvent {
    /// The payload parsed as JSON.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_json::from_slice(&self.payload)?)
    }
}

/// A handle to a run (by id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    id: String,
}

/// Create a new run fenced to this invocation's tenant and project. If every attacher drops
/// before a terminal event, the host cancels it (so the emitter stops).
pub fn create() -> Result<Run, RunError> {
    host::create().map(|id| Run { id })
}

/// A handle to the run `id` (no host call; a wrong or foreign id surfaces as
/// [`RunError::NotFound`] on use).
#[must_use]
pub fn open(id: impl Into<String>) -> Run {
    Run { id: id.into() }
}

impl Run {
    /// The run id (hand it to the watchers).
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Emit an event of `kind` with raw payload bytes; the host-assigned `seq`.
    pub fn emit(&self, kind: EventKind, payload: &[u8]) -> Result<u64, RunError> {
        host::emit(&self.id, kind, payload)
    }

    fn emit_json<T: serde::Serialize + ?Sized>(&self, kind: EventKind, value: &T) -> Result<u64> {
        Ok(self.emit(kind, &serde_json::to_vec(value)?)?)
    }

    /// Report progress (non-terminal).
    pub fn progress<T: serde::Serialize + ?Sized>(&self, value: &T) -> Result<u64> {
        self.emit_json(EventKind::Progress, value)
    }

    /// Conclude with a result.
    pub fn result<T: serde::Serialize + ?Sized>(&self, value: &T) -> Result<u64> {
        self.emit_json(EventKind::Result, value)
    }

    /// Conclude with an error.
    pub fn fail<T: serde::Serialize + ?Sized>(&self, value: &T) -> Result<u64> {
        self.emit_json(EventKind::Error, value)
    }

    /// Conclude without a result.
    pub fn end(&self) -> Result<u64, RunError> {
        self.emit(EventKind::End, b"null")
    }

    /// Cancel the run (idempotent): emits the terminal `cancelled` event.
    pub fn cancel(&self) -> Result<(), RunError> {
        host::cancel(&self.id)
    }

    /// The run's current status.
    pub fn status(&self) -> Result<Status, RunError> {
        host::status(&self.id)
    }
}

/// Attach to the run `id`, resuming strictly after `after_seq` (`None`: from the first event).
/// Iterate the returned [`Attach`]: it blocks for each next event and ends after the terminal one.
pub fn attach(id: &str, after_seq: Option<u64>) -> Result<Attach, RunError> {
    host::attach(id, after_seq)
}

/// An attach stream: an iterator of events in `seq` order.
pub struct Attach {
    #[cfg(target_arch = "wasm32")]
    inner: Option<crate::raw::boatramp::handlers::run::RunStream>,
    #[cfg(not(target_arch = "wasm32"))]
    _off_host: (),
}

impl std::fmt::Debug for Attach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attach").finish_non_exhaustive()
    }
}

impl Iterator for Attach {
    type Item = Result<RunEvent, RunError>;

    fn next(&mut self) -> Option<Self::Item> {
        #[cfg(target_arch = "wasm32")]
        {
            let s = self.inner.as_ref()?;
            match s.next() {
                Ok(Some(e)) => Some(Ok(host::event(e))),
                Ok(None) => {
                    self.inner = None;
                    None
                }
                Err(e) => {
                    self.inner = None;
                    Some(Err(host::err(e)))
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            None
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{Attach, EventKind, RunError, RunEvent, Status};
    use crate::raw::boatramp::handlers::run as r;
    use crate::raw::boatramp::handlers::run_types as t;

    pub(super) fn err(e: t::RunError) -> RunError {
        match e {
            t::RunError::AccessDenied => RunError::AccessDenied,
            t::RunError::NotFound => RunError::NotFound,
            t::RunError::Terminal => RunError::Terminal,
            t::RunError::Cancelled => RunError::Cancelled,
            t::RunError::Invalid(m) => RunError::Invalid(m),
            t::RunError::Backend(m) => RunError::Backend(m),
        }
    }

    fn kind(k: EventKind) -> t::RunEventKind {
        match k {
            EventKind::Progress => t::RunEventKind::Progress,
            EventKind::Result => t::RunEventKind::Result,
            EventKind::Error => t::RunEventKind::Error,
            EventKind::End => t::RunEventKind::End,
            EventKind::Cancelled => t::RunEventKind::Cancelled,
        }
    }

    pub(super) fn event(e: t::RunEvent) -> RunEvent {
        RunEvent {
            run_id: e.run_id,
            seq: e.seq,
            kind: match e.kind {
                t::RunEventKind::Progress => EventKind::Progress,
                t::RunEventKind::Result => EventKind::Result,
                t::RunEventKind::Error => EventKind::Error,
                t::RunEventKind::End => EventKind::End,
                t::RunEventKind::Cancelled => EventKind::Cancelled,
            },
            timestamp: jiff::Timestamp::from_millisecond(
                i64::try_from(e.timestamp_ms).unwrap_or(i64::MAX),
            )
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH),
            payload: e.payload,
        }
    }

    pub(super) fn create() -> Result<String, RunError> {
        r::create().map_err(err)
    }
    pub(super) fn emit(id: &str, k: EventKind, payload: &[u8]) -> Result<u64, RunError> {
        r::emit(id, kind(k), payload).map_err(err)
    }
    pub(super) fn cancel(id: &str) -> Result<(), RunError> {
        r::cancel(id).map_err(err)
    }
    pub(super) fn status(id: &str) -> Result<Status, RunError> {
        r::status(id)
            .map(|s| match s {
                t::RunStatus::Active => Status::Active,
                t::RunStatus::Ended => Status::Ended,
                t::RunStatus::Errored => Status::Errored,
                t::RunStatus::Cancelled => Status::Cancelled,
            })
            .map_err(err)
    }
    pub(super) fn attach(id: &str, after: Option<u64>) -> Result<Attach, RunError> {
        r::attach(id, after)
            .map(|s| Attach { inner: Some(s) })
            .map_err(err)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{Attach, EventKind, RunError, Status};

    fn off<T>() -> Result<T, RunError> {
        Err(RunError::Backend(
            "boatramp:handlers/run is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn create() -> Result<String, RunError> {
        off()
    }
    pub(super) fn emit(_: &str, _: EventKind, _: &[u8]) -> Result<u64, RunError> {
        off()
    }
    pub(super) fn cancel(_: &str) -> Result<(), RunError> {
        off()
    }
    pub(super) fn status(_: &str) -> Result<Status, RunError> {
        off()
    }
    pub(super) fn attach(_: &str, _: Option<u64>) -> Result<Attach, RunError> {
        off()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_signals_are_typed() {
        assert!(RunError::Cancelled.is_stop());
        assert!(RunError::Terminal.is_stop());
        assert!(!RunError::NotFound.is_stop());
        assert!(EventKind::End.is_terminal());
        assert!(!EventKind::Progress.is_terminal());
        assert_eq!(EventKind::Result.as_str(), "result");
        assert_eq!(open("r1").id(), "r1");
    }
}
