//! `invoke` — call a sibling function in-process (`boatramp:handlers/invoke`), the same way the
//! platform invokes it from outside: an HTTP-shaped request in, a response out, no network hop.
//!
//! The host decides WHICH functions are callable (the operator's `invoke_targets` allowlist, `*`
//! wildcards allowed) and caps the call depth, so functions cannot invoke each other in a loop.
//!
//! ```ignore
//! use boatramp_sdk::invoke;
//!
//! let greeting = invoke::get("greeter", "/hello")?.text()?.to_string();
//! let created = invoke::Call::post("orders", "/orders").json(&order)?.send()?;
//! ```

use crate::error::{Error, Result};

/// Why an invoke failed (the host's `invoke-types.error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvokeError {
    /// The invoke capability was not granted to this function.
    AccessDenied,
    /// The target is not on this function's invoke allowlist.
    TargetNotAllowed(String),
    /// No function is registered under the target name.
    NotFound(String),
    /// The function-to-function call depth limit was exceeded (loop guard).
    LoopDetected,
    /// The callee ran but failed (trap, timeout, overload, …).
    Failed(String),
}

impl std::fmt::Display for InvokeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "invoke capability not granted"),
            Self::TargetNotAllowed(t) => write!(f, "target `{t}` is not in the invoke allowlist"),
            Self::NotFound(t) => write!(f, "no function named `{t}`"),
            Self::LoopDetected => write!(f, "call depth exceeded (loop guard)"),
            Self::Failed(r) => write!(f, "callee failed: {r}"),
        }
    }
}

impl std::error::Error for InvokeError {}

impl From<InvokeError> for Error {
    fn from(e: InvokeError) -> Self {
        Self::Invoke(e)
    }
}

/// A call to a sibling function.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Call {
    /// The target function's name.
    pub target: String,
    /// The method.
    pub method: String,
    /// The request target the callee sees (path plus any query).
    pub path: String,
    /// Headers, passed verbatim (`x-boatramp-*` authority headers are host-owned and stripped).
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Call {
    /// A `method path` call to `target`.
    #[must_use]
    pub fn new(
        target: impl Into<String>,
        method: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            target: target.into(),
            method: method.into(),
            path: path.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// `GET path` on `target`.
    #[must_use]
    pub fn get(target: impl Into<String>, path: impl Into<String>) -> Self {
        Self::new(target, "GET", path)
    }

    /// `POST path` on `target`.
    #[must_use]
    pub fn post(target: impl Into<String>, path: impl Into<String>) -> Self {
        Self::new(target, "POST", path)
    }

    /// Append a header.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Set the body.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Set a JSON body (and `content-type: application/json`).
    pub fn json<T: serde::Serialize + ?Sized>(self, value: &T) -> Result<Self> {
        Ok(self
            .header("content-type", "application/json")
            .body(serde_json::to_vec(value)?))
    }

    /// Call it; the whole (buffered) response.
    pub fn send(self) -> Result<Reply, InvokeError> {
        host::invoke(self)
    }

    /// Call it; status and headers now, the body read incrementally ([`std::io::Read`]).
    pub fn send_streaming(self) -> Result<StreamingReply, InvokeError> {
        host::invoke_streaming(self)
    }
}

impl std::fmt::Debug for Call {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Call")
            .field("target", &self.target)
            .field("method", &self.method)
            .field("path", &self.path.split(['?', '#']).next().unwrap_or(""))
            .field("headers", &crate::redact::Headers(&self.headers))
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .finish()
    }
}

/// `GET path` on `target`, the whole response.
pub fn get(target: &str, path: &str) -> Result<Reply, InvokeError> {
    Call::get(target, path).send()
}

/// The callee's buffered response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reply {
    /// The status code.
    pub status: u16,
    /// The headers.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Reply {
    /// Whether the status is 2xx.
    #[must_use]
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The first value of header `name` (case-insensitive) as text.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
    }

    /// The body as UTF-8 text.
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.body)
            .map_err(|e| Error::internal(format!("invoke response body is not UTF-8: {e}")))
    }

    /// The body parsed as JSON.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

/// A streamed response: status and headers up front, the body read with [`std::io::Read`].
pub struct StreamingReply {
    /// The status code.
    pub status: u16,
    /// The headers.
    pub headers: Vec<(String, Vec<u8>)>,
    #[cfg(target_arch = "wasm32")]
    inner: Option<crate::raw::boatramp::handlers::invoke::IncomingResponse>,
}

impl std::fmt::Debug for StreamingReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingReply")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

impl std::io::Read for StreamingReply {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(target_arch = "wasm32")]
        {
            let Some(r) = self.inner.as_ref() else {
                return Ok(0);
            };
            if buf.is_empty() {
                return Ok(0);
            }
            match r.read(buf.len() as u64) {
                Ok(chunk) if chunk.is_empty() => {
                    self.inner = None;
                    Ok(0)
                }
                Ok(chunk) => {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    Ok(n)
                }
                Err(e) => {
                    self.inner = None;
                    Err(std::io::Error::other(host::err(e).to_string()))
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = buf;
            Ok(0)
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{Call, InvokeError, Reply, StreamingReply};
    use crate::raw::boatramp::handlers::invoke as i;
    use crate::raw::boatramp::handlers::invoke_types as t;

    pub(super) fn err(e: t::Error) -> InvokeError {
        match e {
            t::Error::AccessDenied => InvokeError::AccessDenied,
            t::Error::TargetNotAllowed(x) => InvokeError::TargetNotAllowed(x),
            t::Error::NotFound(x) => InvokeError::NotFound(x),
            t::Error::LoopDetected => InvokeError::LoopDetected,
            t::Error::Failed(x) => InvokeError::Failed(x),
        }
    }

    fn request(c: Call) -> (String, t::InvokeRequest) {
        (
            c.target,
            t::InvokeRequest {
                method: c.method,
                path: c.path,
                headers: c
                    .headers
                    .into_iter()
                    .map(|(name, value)| t::Header { name, value })
                    .collect(),
                body: c.body,
            },
        )
    }

    fn headers(h: Vec<t::Header>) -> Vec<(String, Vec<u8>)> {
        h.into_iter().map(|h| (h.name, h.value)).collect()
    }

    pub(super) fn invoke(c: Call) -> Result<Reply, InvokeError> {
        let (target, req) = request(c);
        i::invoke(&target, &req)
            .map(|r| Reply {
                status: r.status,
                headers: headers(r.headers),
                body: r.body,
            })
            .map_err(err)
    }

    pub(super) fn invoke_streaming(c: Call) -> Result<StreamingReply, InvokeError> {
        let (target, req) = request(c);
        let r = i::invoke_streaming(&target, &req).map_err(err)?;
        Ok(StreamingReply {
            status: r.status(),
            headers: headers(r.headers()),
            inner: Some(r),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{Call, InvokeError, Reply, StreamingReply};

    fn off<T>() -> Result<T, InvokeError> {
        Err(InvokeError::Failed(
            "boatramp:handlers/invoke is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn invoke(_: Call) -> Result<Reply, InvokeError> {
        off()
    }
    pub(super) fn invoke_streaming(_: Call) -> Result<StreamingReply, InvokeError> {
        off()
    }
}
