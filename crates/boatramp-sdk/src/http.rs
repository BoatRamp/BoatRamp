//! `http` — outbound HTTP from a handler.
//!
//! - [`get`] / [`ClientRequest`] fetch a URL over the guest's own `wasi:http/outgoing-handler`:
//!   the host gates WHICH hosts a component may reach (the operator's per-handler egress allowlist
//!   and its SSRF floor — a refused destination is [`FetchError::Denied`]). Plain `http` and
//!   `https`; the response body is read whole ([`ClientRequest::send`]) or streamed
//!   ([`ClientRequest::send_streaming`]).
//! - [`dynamic`] reaches a host only known at runtime (a tenant's webhook, a federated peer) through
//!   the host-mediated `boatramp:handlers/http-egress` verb: HTTPS-only with strict TLS, the host
//!   resolved once and pinned, gated by the component's `dynamic_egress_hosts` allowlist and the
//!   operator's `allow_guest_dynamic_egress` posture.
//!
//! ```ignore
//! use boatramp_sdk::http;
//!
//! let rates = http::get("https://api.example.com/rates")?.json::<Rates>()?;
//! let created = http::ClientRequest::post("https://api.example.com/orders")
//!     .json(&order)?
//!     .header("authorization", format!("Bearer {token}"))
//!     .send()?;
//! ```

use crate::error::{Error, Result};

/// Why an outbound request failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FetchError {
    /// The URL is not an absolute `http://` / `https://` URL.
    InvalidUrl(String),
    /// The host refused the request (`HTTP-request-denied`): the destination is not on the
    /// component's egress allowlist, or fails the SSRF floor.
    Denied,
    /// The request failed: `code` is the `wasi:http` `error-code` case (kebab-case, e.g.
    /// `dns-timeout`, `connection-refused`, `tls-certificate-error`), `detail` its payload if any.
    Failed {
        /// The `wasi:http` error-code case.
        code: String,
        /// The case's payload, when it carries one.
        detail: Option<String>,
    },
    /// A request header could not be sent (an illegal name or value).
    InvalidHeader(String),
    /// Reading or writing a body failed mid-stream.
    Body(String),
    /// The response body exceeded the request's [`limit`](ClientRequest::limit).
    TooLarge {
        /// The limit in bytes.
        limit: u64,
    },
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl(u) => write!(f, "invalid URL: {u}"),
            Self::Denied => write!(f, "outbound request denied by the host's egress policy"),
            Self::Failed {
                code,
                detail: Some(d),
            } => write!(f, "{code}: {d}"),
            Self::Failed { code, detail: None } => write!(f, "{code}"),
            Self::InvalidHeader(h) => write!(f, "invalid header: {h}"),
            Self::Body(m) => write!(f, "body: {m}"),
            Self::TooLarge { limit } => write!(
                f,
                "the response body exceeds {limit} bytes (raise `limit` or use `send_streaming`)"
            ),
        }
    }
}

impl std::error::Error for FetchError {}

impl From<FetchError> for Error {
    fn from(e: FetchError) -> Self {
        Self::Fetch(e)
    }
}

/// An absolute URL split the way `wasi:http` takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) https: bool,
    pub(crate) authority: String,
    pub(crate) path_with_query: String,
}

/// `url` for an error message: `scheme://host/path` only. Nothing before the last `@` of the
/// authority (userinfo), no query, no fragment; a URL that is not `http(s)://…` prints as
/// `<invalid url>` — credentials never reach a log line, however malformed the URL.
fn redact(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<invalid url>".into();
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return "<invalid url>".into();
    }
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = authority.rsplit('@').next().unwrap_or("");
    format!("{}://{host}{path}", scheme.to_ascii_lowercase())
}

/// Split `http(s)://authority/path?query` (a fragment is dropped; no userinfo).
pub(crate) fn parse_url(url: &str) -> Result<Target, FetchError> {
    let bad = || FetchError::InvalidUrl(redact(url));
    let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
    let https = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        _ => return Err(bad()),
    };
    let rest = rest.split('#').next().unwrap_or("");
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return Err(bad());
    }
    let path_with_query = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    Ok(Target {
        https,
        authority: authority.to_string(),
        path_with_query,
    })
}

/// An outbound request (built with [`ClientRequest::get`] / [`post`](ClientRequest::post) /
/// [`new`](ClientRequest::new), sent with [`send`](ClientRequest::send)).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientRequest {
    /// The method.
    pub method: String,
    /// The absolute URL.
    pub url: String,
    /// The headers (appended in order; a name may repeat).
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body (empty for none).
    pub body: Vec<u8>,
    /// The most response-body bytes [`send`](Self::send) reads ([`DEFAULT_BODY_LIMIT`] unless
    /// raised with [`limit`](Self::limit)).
    pub limit: u64,
}

/// The default response-body cap of [`ClientRequest::send`] (16 MiB).
pub const DEFAULT_BODY_LIMIT: u64 = 16 * 1024 * 1024;

impl ClientRequest {
    /// A request with `method` to `url`.
    #[must_use]
    pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
            limit: DEFAULT_BODY_LIMIT,
        }
    }

    /// Read at most `bytes` of the response body in [`send`](Self::send) (a larger body is
    /// [`FetchError::TooLarge`]); for a body of any size, use [`send_streaming`](Self::send_streaming).
    #[must_use]
    pub fn limit(mut self, bytes: u64) -> Self {
        self.limit = bytes;
        self
    }

    /// `GET url`.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self::new("GET", url)
    }

    /// `POST url`.
    #[must_use]
    pub fn post(url: impl Into<String>) -> Self {
        Self::new("POST", url)
    }

    /// `PUT url`.
    #[must_use]
    pub fn put(url: impl Into<String>) -> Self {
        Self::new("PUT", url)
    }

    /// `DELETE url`.
    #[must_use]
    pub fn delete(url: impl Into<String>) -> Self {
        Self::new("DELETE", url)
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

    /// Send it and read the whole response (at most [`limit`](Self::limit) bytes of body).
    pub fn send(self) -> Result<ClientResponse, FetchError> {
        let limit = self.limit;
        let mut streaming = self.send_streaming()?;
        let mut body = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(&mut streaming.body, limit.saturating_add(1)),
            &mut body,
        )
        .map_err(|e| FetchError::Body(e.to_string()))?;
        if body.len() as u64 > limit {
            return Err(FetchError::TooLarge { limit });
        }
        Ok(ClientResponse {
            status: streaming.status,
            headers: streaming.headers,
            body,
        })
    }

    /// Send it; the response body is read incrementally ([`BodyReader`] is a [`std::io::Read`]).
    pub fn send_streaming(self) -> Result<StreamingResponse, FetchError> {
        let target = parse_url(&self.url)?;
        host::send(&self.method, &target, &self.headers, &self.body)
    }
}

impl std::fmt::Debug for ClientRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientRequest")
            .field("method", &self.method)
            .field("url", &redact(&self.url))
            .field("headers", &crate::redact::Headers(&self.headers))
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .finish()
    }
}

/// `GET url`, the whole response.
pub fn get(url: &str) -> Result<ClientResponse, FetchError> {
    ClientRequest::get(url).send()
}

/// A fully read response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientResponse {
    /// The status code.
    pub status: u16,
    /// The headers, as received.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: Vec<u8>,
}

impl ClientResponse {
    /// Whether the status is 2xx.
    #[must_use]
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The first value of header `name` (case-insensitive) as text.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }

    /// The body as UTF-8 text.
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.body)
            .map_err(|e| Error::internal(format!("response body is not UTF-8: {e}")))
    }

    /// The body parsed as JSON.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    /// `Ok(self)` for a 2xx status, else an internal error (a sanitized `500` if a handler returns
    /// it) naming the upstream status and the first 512 bytes of its body.
    pub fn error_for_status(self) -> Result<Self> {
        if self.ok() {
            Ok(self)
        } else {
            // Bounded: an upstream body may echo tokens and must not flood a log line.
            let body = String::from_utf8_lossy(&self.body[..self.body.len().min(512)]).into_owned();
            Err(Error::internal(format!(
                "upstream answered {}: {body}",
                self.status
            )))
        }
    }
}

fn header<'a, V: AsRef<[u8]>>(headers: &'a [(String, V)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| std::str::from_utf8(v.as_ref()).ok())
}

/// A response whose body is read incrementally.
#[non_exhaustive]
pub struct StreamingResponse {
    /// The status code.
    pub status: u16,
    /// The headers, as received.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: BodyReader,
}

impl std::fmt::Debug for StreamingResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

/// A response body, read with [`std::io::Read`] (end of stream is `Ok(0)`).
pub struct BodyReader {
    #[cfg(target_arch = "wasm32")]
    inner: Option<host::Body>,
    #[cfg(not(target_arch = "wasm32"))]
    _off_host: (),
}

impl std::io::Read for BodyReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(target_arch = "wasm32")]
        {
            host::read(&mut self.inner, buf)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = buf;
            Ok(0)
        }
    }
}

// ---- dynamic ------------------------------------------------------------------------------------

/// HTTPS to a host only known at runtime, through the host-mediated
/// `boatramp:handlers/http-egress` verb.
///
/// The WHOLE exchange runs host-side: the host resolves `host` exactly once and connects only to
/// that pinned, gate-checked address (no DNS rebinding), with strict TLS against the node's trust
/// set, under its per-call timeouts and a response-size cap. The gate: the operator's
/// `allow_guest_dynamic_egress` posture AND the component's `dynamic_egress_hosts` allowlist AND
/// the SSRF floor — any refusal is the single, undifferentiated [`EgressError::RefusedByGate`].
/// **Redirects are not followed**: a 3xx comes back as-is ([`DynamicResponse::redirect`]), and
/// calling again for the new host is re-gated.
///
/// ```ignore
/// use boatramp_sdk::http::dynamic;
///
/// let resp = dynamic::Request::post("/hooks/order")
///     .json(&event)?
///     .send(&tenant_webhook_host)?;
/// ```
pub mod dynamic {
    use crate::error::{Error, Result};

    /// Why a dynamic request failed (the host's `http-error`, every case kept).
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum EgressError {
        /// The egress gate refused it (posture off, host not allowlisted, or the SSRF floor) —
        /// deliberately undifferentiated.
        RefusedByGate,
        /// The host did not resolve.
        DnsFailure,
        /// A bad method token, header, or path (client-safe reason).
        InvalidRequest(String),
        /// Connect, handshake, send or read exceeded the host's per-call timeout.
        Timeout,
        /// The TCP connect failed (client-safe reason).
        ConnectFailed(String),
        /// The strict TLS handshake failed (client-safe reason).
        TlsFailure(String),
        /// The response exceeded the host's size cap (never truncated).
        ResponseTooLarge,
        /// Any other host-side HTTP failure (client-safe reason).
        Other(String),
    }

    impl std::fmt::Display for EgressError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::RefusedByGate => write!(f, "refused by the dynamic-egress gate"),
                Self::DnsFailure => write!(f, "the host did not resolve"),
                Self::InvalidRequest(m) => write!(f, "invalid request: {m}"),
                Self::Timeout => write!(f, "timed out"),
                Self::ConnectFailed(m) => write!(f, "connect failed: {m}"),
                Self::TlsFailure(m) => write!(f, "TLS failure: {m}"),
                Self::ResponseTooLarge => write!(f, "response too large"),
                Self::Other(m) => write!(f, "{m}"),
            }
        }
    }

    impl std::error::Error for EgressError {}

    impl From<EgressError> for Error {
        fn from(e: EgressError) -> Self {
            Self::Egress(e)
        }
    }

    /// A dynamic request: everything inside the request line and below — the `https` scheme and
    /// the authority are supplied by [`send`](Request::send).
    #[derive(Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct Request {
        /// The method token.
        pub method: String,
        /// Origin-form target: `/path?query`.
        pub path: String,
        /// Headers (the host owns `host`, `connection`, `content-length`, `transfer-encoding`).
        pub headers: Vec<(String, String)>,
        /// The body (empty for none).
        pub body: Vec<u8>,
    }

    impl Request {
        /// A request with `method` for `path`.
        #[must_use]
        pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
            Self {
                method: method.into(),
                path: path.into(),
                headers: Vec::new(),
                body: Vec::new(),
            }
        }

        /// `GET path`.
        #[must_use]
        pub fn get(path: impl Into<String>) -> Self {
            Self::new("GET", path)
        }

        /// `POST path`.
        #[must_use]
        pub fn post(path: impl Into<String>) -> Self {
            Self::new("POST", path)
        }

        /// Append a header.
        #[must_use]
        pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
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

        /// Send it to `host` on port 443.
        pub fn send(self, host: &str) -> Result<DynamicResponse, EgressError> {
            self.send_to(host, 443)
        }

        /// Send it to `host` on `port` (443 when `0`). The path must be origin-form (`/…`).
        pub fn send_to(self, host: &str, port: u16) -> Result<DynamicResponse, EgressError> {
            if !(self.path.is_empty() || self.path.starts_with('/')) {
                return Err(EgressError::InvalidRequest(
                    "the path is origin-form: it starts with `/`".into(),
                ));
            }
            super::host::dynamic(host, port, self)
        }
    }

    impl std::fmt::Debug for Request {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Request")
                .field("method", &self.method)
                .field("path", &self.path.split(['?', '#']).next().unwrap_or(""))
                .field("headers", &crate::redact::Headers(&self.headers))
                .field("body", &format_args!("<{} bytes>", self.body.len()))
                .finish()
        }
    }

    /// A fully buffered response.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct DynamicResponse {
        /// The status code (a 3xx is returned as-is — redirects are never followed).
        pub status: u16,
        /// The headers, as received.
        pub headers: Vec<(String, String)>,
        /// The body.
        pub body: Vec<u8>,
    }

    impl DynamicResponse {
        /// Whether the status is 2xx.
        #[must_use]
        pub fn ok(&self) -> bool {
            (200..300).contains(&self.status)
        }

        /// The first value of header `name` (case-insensitive).
        #[must_use]
        pub fn header(&self, name: &str) -> Option<&str> {
            super::header(&self.headers, name)
        }

        /// For a 3xx: its `location`. Following it is the caller's decision (and a new, re-gated
        /// [`Request::send`] to the new host).
        #[must_use]
        pub fn redirect(&self) -> Option<&str> {
            (300..400)
                .contains(&self.status)
                .then(|| self.header("location"))
                .flatten()
        }

        /// The body as UTF-8 text.
        pub fn text(&self) -> Result<&str> {
            std::str::from_utf8(&self.body)
                .map_err(|e| Error::internal(format!("response body is not UTF-8: {e}")))
        }

        /// The body parsed as JSON.
        pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
            Ok(serde_json::from_slice(&self.body)?)
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::dynamic::{DynamicResponse, EgressError, Request};
    use super::{BodyReader, FetchError, StreamingResponse, Target};
    use crate::raw::boatramp::handlers::http_egress as egress;
    use crate::raw::boatramp::handlers::http_egress_types as et;
    use crate::raw::wasi::http::outgoing_handler;
    use crate::raw::wasi::http::types::{
        ErrorCode, Fields, IncomingBody, Method, OutgoingBody, OutgoingRequest, Scheme,
    };
    use crate::raw::wasi::io::streams::{InputStream, StreamError};

    /// `DnsTimeout` / `DnsError(DnsErrorPayload { … })` → (`dns-timeout`, payload).
    fn code(e: &ErrorCode) -> FetchError {
        if matches!(e, ErrorCode::HttpRequestDenied) {
            return FetchError::Denied;
        }
        let dbg = format!("{e:?}");
        let (name, detail) = match dbg.split_once('(') {
            Some((n, rest)) => (n.to_string(), Some(rest.trim_end_matches(')').to_string())),
            None => (dbg.clone(), None),
        };
        let mut kebab = String::new();
        for (i, c) in name.chars().enumerate() {
            if c.is_ascii_uppercase() {
                if i > 0 {
                    kebab.push('-');
                }
                kebab.push(c.to_ascii_lowercase());
            } else {
                kebab.push(c);
            }
        }
        FetchError::Failed {
            code: kebab,
            detail,
        }
    }

    fn method(m: &str) -> Method {
        match m.to_ascii_uppercase().as_str() {
            "GET" => Method::Get,
            "HEAD" => Method::Head,
            "POST" => Method::Post,
            "PUT" => Method::Put,
            "DELETE" => Method::Delete,
            "CONNECT" => Method::Connect,
            "OPTIONS" => Method::Options,
            "TRACE" => Method::Trace,
            "PATCH" => Method::Patch,
            _ => Method::Other(m.to_string()),
        }
    }

    pub(crate) struct Body {
        stream: InputStream,
        // Keeps the parent body resource alive while the stream is read.
        _body: IncomingBody,
    }

    pub(super) fn send(
        m: &str,
        target: &Target,
        headers: &[(String, Vec<u8>)],
        body: &[u8],
    ) -> Result<StreamingResponse, FetchError> {
        let fields =
            Fields::from_list(headers).map_err(|e| FetchError::InvalidHeader(format!("{e:?}")))?;
        let req = OutgoingRequest::new(fields);
        let invalid = |what: &str| FetchError::InvalidUrl(format!("{what} not accepted"));
        req.set_method(&method(m)).map_err(|()| invalid("method"))?;
        req.set_scheme(Some(if target.https {
            &Scheme::Https
        } else {
            &Scheme::Http
        }))
        .map_err(|()| invalid("scheme"))?;
        req.set_authority(Some(&target.authority))
            .map_err(|()| invalid("authority"))?;
        req.set_path_with_query(Some(&target.path_with_query))
            .map_err(|()| invalid("path"))?;
        let out = req
            .body()
            .map_err(|()| FetchError::Body("request body unavailable".into()))?;
        let future = outgoing_handler::handle(req, None).map_err(|e| code(&e))?;
        {
            let stream = out
                .write()
                .map_err(|()| FetchError::Body("request body stream unavailable".into()))?;
            for chunk in body.chunks(4096) {
                stream
                    .blocking_write_and_flush(chunk)
                    .map_err(|e| FetchError::Body(format!("{e:?}")))?;
            }
        }
        OutgoingBody::finish(out, None).map_err(|e| code(&e))?;
        let response = loop {
            match future.get() {
                Some(r) => break r,
                None => future.subscribe().block(),
            }
        };
        let response = response
            .map_err(|()| FetchError::Body("response already taken".into()))?
            .map_err(|e| code(&e))?;
        let status = response.status();
        let headers = response.headers().entries();
        let incoming = response
            .consume()
            .map_err(|()| FetchError::Body("response body unavailable".into()))?;
        let stream = incoming
            .stream()
            .map_err(|()| FetchError::Body("response body stream unavailable".into()))?;
        Ok(StreamingResponse {
            status,
            headers,
            body: BodyReader {
                inner: Some(Body {
                    stream,
                    _body: incoming,
                }),
            },
        })
    }

    pub(super) fn read(body: &mut Option<Body>, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(b) = body.as_ref() else {
            return Ok(0);
        };
        if buf.is_empty() {
            return Ok(0);
        }
        match b.stream.blocking_read(buf.len() as u64) {
            Ok(chunk) => {
                buf[..chunk.len()].copy_from_slice(&chunk);
                Ok(chunk.len())
            }
            Err(StreamError::Closed) => {
                *body = None;
                Ok(0)
            }
            Err(StreamError::LastOperationFailed(e)) => {
                *body = None;
                Err(std::io::Error::other(e.to_debug_string()))
            }
        }
    }

    pub(super) fn dynamic(
        host: &str,
        port: u16,
        r: Request,
    ) -> Result<DynamicResponse, EgressError> {
        let req = et::Request {
            method: r.method,
            path: r.path,
            headers: r
                .headers
                .into_iter()
                .map(|(name, value)| et::Header { name, value })
                .collect(),
            body: r.body,
        };
        egress::emit_http_dynamic(host, port, &req)
            .map(|resp| DynamicResponse {
                status: resp.status,
                headers: resp
                    .headers
                    .into_iter()
                    .map(|h| (h.name, h.value))
                    .collect(),
                body: resp.body,
            })
            .map_err(|e| match e {
                et::HttpError::RefusedByGate => EgressError::RefusedByGate,
                et::HttpError::DnsFailure => EgressError::DnsFailure,
                et::HttpError::InvalidRequest(m) => EgressError::InvalidRequest(m),
                et::HttpError::Timeout => EgressError::Timeout,
                et::HttpError::ConnectFailed(m) => EgressError::ConnectFailed(m),
                et::HttpError::TlsFailure(m) => EgressError::TlsFailure(m),
                et::HttpError::ResponseTooLarge => EgressError::ResponseTooLarge,
                et::HttpError::Other(m) => EgressError::Other(m),
            })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::dynamic::{DynamicResponse, EgressError, Request};
    use super::{FetchError, StreamingResponse, Target};

    pub(super) fn send(
        _: &str,
        _: &Target,
        _: &[(String, Vec<u8>)],
        _: &[u8],
    ) -> Result<StreamingResponse, FetchError> {
        Err(FetchError::Failed {
            code: "off-host".into(),
            detail: Some(
                "wasi:http/outgoing-handler is only available inside a boatramp host".into(),
            ),
        })
    }

    pub(super) fn dynamic(_: &str, _: u16, _: Request) -> Result<DynamicResponse, EgressError> {
        Err(EgressError::Other(
            "boatramp:handlers/http-egress is only available inside a boatramp host".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_split_like_wasi_http_takes_them() {
        let t = parse_url("https://api.example.com:8443/v1/rates?x=1#frag").unwrap();
        assert_eq!(
            t,
            Target {
                https: true,
                authority: "api.example.com:8443".into(),
                path_with_query: "/v1/rates?x=1".into()
            }
        );
        assert_eq!(parse_url("http://h").unwrap().path_with_query, "/");
        assert_eq!(parse_url("http://h?q").unwrap().path_with_query, "/?q");
        for bad in [
            "ftp://h/x",
            "h/x",
            "https:///x",
            "https://u@h/x",
            "https://h h/",
        ] {
            assert!(
                matches!(parse_url(bad), Err(FetchError::InvalidUrl(_))),
                "{bad}"
            );
        }
    }

    /// `send` reads at most `limit` bytes of body (16 MiB unless raised).
    #[test]
    fn response_bodies_are_capped() {
        assert_eq!(ClientRequest::get("https://h/").limit, DEFAULT_BODY_LIMIT);
        assert_eq!(ClientRequest::get("https://h/").limit(10).limit, 10);
        assert!(
            FetchError::TooLarge { limit: 10 }
                .to_string()
                .contains("exceeds 10 bytes")
        );
    }

    #[test]
    fn redirects_are_surfaced_not_followed() {
        let r = dynamic::DynamicResponse {
            status: 302,
            headers: vec![("Location".into(), "https://next.example/".into())],
            body: Vec::new(),
        };
        assert_eq!(r.redirect(), Some("https://next.example/"));
        assert!(!r.ok());
    }
}
