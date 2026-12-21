//! The SDK's own HTTP types: [`Request`], [`Response`], [`ResponseStream`], and [`IntoResponse`].

use std::collections::BTreeMap;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::{Error, Result};

/// An incoming request, as the handler sees it: the **site-relative** path (the host strips its
/// own routing prefix), every header, and the fully-read body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    method: String,
    path_with_query: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    pub(crate) params: BTreeMap<String, String>,
    pub(crate) splat: Option<String>,
    /// Set only by the SDK's export glue on the request the HOST delivered (and by the off-host
    /// `testing::host` simulation): the host-verified identity headers are read only from such a
    /// request. Any change to the headers clears it, so a request app code builds, clones or
    /// rebuilds never carries host provenance.
    host: bool,
}

impl Request {
    /// A request (for tests and tooling; the dispatcher builds the real one).
    #[must_use]
    pub fn new(method: impl Into<String>, path_with_query: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            path_with_query: path_with_query.into(),
            headers: Vec::new(),
            body: Vec::new(),
            params: BTreeMap::new(),
            splat: None,
            host: false,
        }
    }

    /// Mark this request as the one the host delivered (the export glue only).
    #[must_use]
    pub(crate) fn delivered_by_host(mut self) -> Self {
        self.host = true;
        self
    }

    /// Whether the host delivered this request unchanged (see [`caller`](crate::caller)): only then
    /// are its identity headers host-verified facts.
    #[must_use]
    pub fn is_from_host(&self) -> bool {
        self.host
    }

    /// Add a header (appended; names are compared case-insensitively). The result is a request the
    /// app built: it no longer carries the host's provenance.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        self.headers
            .push((name.into().to_ascii_lowercase(), value.into()));
        self.host = false;
        self
    }

    /// Set the body.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// The method (`GET`, `POST`, … or an extension verb, as sent).
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// The path, without the query string (always begins with `/`).
    #[must_use]
    pub fn path(&self) -> &str {
        let p = self
            .path_with_query
            .split_once('?')
            .map_or(self.path_with_query.as_str(), |(p, _)| p);
        if p.is_empty() { "/" } else { p }
    }

    /// The raw query string (after `?`), if any.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.path_with_query.split_once('?').map(|(_, q)| q)
    }

    /// The first value of query parameter `name`, percent-decoded (`+` is a space).
    #[must_use]
    pub fn query_param(&self, name: &str) -> Option<String> {
        self.query()?.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(k) == name).then(|| percent_decode(v))
        })
    }

    /// The first value of header `name` as text (case-insensitive name; `None` if absent or
    /// not valid UTF-8).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
    }

    /// Every value of header `name`, raw.
    pub fn header_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// Every header, in arrival order (names lower-cased).
    #[must_use]
    pub fn headers(&self) -> &[(String, Vec<u8>)] {
        &self.headers
    }

    /// The raw body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The body as UTF-8 text (`400` if it is not).
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.body).map_err(|_| Error::bad_request("body is not UTF-8"))
    }

    /// The body parsed as JSON (`400` with the parse error if it does not parse as `T`).
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body)
            .map_err(|e| Error::bad_request(format!("invalid JSON body: {e}")))
    }

    /// A `:name` capture of the matched route.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }

    /// The `**` capture of the matched route.
    #[must_use]
    pub fn splat(&self) -> Option<&str> {
        self.splat.as_deref()
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Header name/value pairs, in order (names lower-cased).
pub(crate) type Headers = Vec<(String, Vec<u8>)>;

/// A response. Headers are **appended**, never replaced, so several `Set-Cookie` survive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Response {
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Response {
    /// An empty response with `status`.
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// `200` with no body.
    pub fn ok() -> Self {
        Self::new(200)
    }

    /// `200` `text/plain; charset=utf-8`.
    pub fn text(body: impl Into<String>) -> Self {
        Self::new(200)
            .with_header("content-type", "text/plain; charset=utf-8")
            .with_body(body.into())
    }

    /// `200` `application/json`. A value that cannot be serialized is a sanitized `500`.
    pub fn json<T: Serialize + ?Sized>(value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self::new(200)
                .with_header("content-type", "application/json")
                .with_body(body),
            Err(e) => {
                Error::internal(format!("serializing the JSON response: {e}")).into_response()
            }
        }
    }

    /// `200` with `content-type` and raw bytes.
    pub fn bytes(content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self::new(200)
            .with_header("content-type", content_type)
            .with_body(body)
    }

    /// A redirect (`status` should be 301/302/303/307/308).
    pub fn redirect(status: u16, location: &str) -> Self {
        Self::new(status).with_header("location", location)
    }

    /// `404 Not Found`.
    pub fn not_found() -> Self {
        Self::new(404)
            .with_header("content-type", "text/plain; charset=utf-8")
            .with_body("not found\n")
    }

    /// Replace the status.
    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    /// Append a header.
    pub fn with_header(mut self, name: &str, value: impl Into<Vec<u8>>) -> Self {
        self.headers.push((name.to_ascii_lowercase(), value.into()));
        self
    }

    /// Replace the body.
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// The status.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Every header, in order.
    #[must_use]
    pub fn headers(&self) -> &[(String, Vec<u8>)] {
        &self.headers
    }

    /// The first value of header `name` as text.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
    }

    /// The body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub(crate) fn into_parts(self) -> (u16, Headers, Vec<u8>) {
        (self.status, self.headers, self.body)
    }
}

/// What a handler may return: a [`Response`], text, `(status, text)`, `()` (`204`), or a
/// `Result` of any of these whose error converts into [`Error`].
pub trait IntoResponse {
    /// The response.
    fn into_response(self) -> Response;
}

impl IntoResponse for Response {
    fn into_response(self) -> Response {
        self
    }
}

impl IntoResponse for String {
    fn into_response(self) -> Response {
        Response::text(self)
    }
}

impl IntoResponse for &str {
    fn into_response(self) -> Response {
        Response::text(self)
    }
}

impl IntoResponse for () {
    fn into_response(self) -> Response {
        Response::new(204)
    }
}

impl<B: IntoResponse> IntoResponse for (u16, B) {
    fn into_response(self) -> Response {
        self.1.into_response().with_status(self.0)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        match self {
            // A status outside 200–599 is not a final response: a sanitized `500` instead (parity
            // with the TypeScript SDK's `HttpError` handling).
            Self::Http { status, message } if !(200..=599).contains(&status) => {
                crate::log::error(&format!(
                    "handler error with an invalid status {status}: {message}"
                ));
                Response::text("internal error\n").with_status(500)
            }
            Self::Http { status, message } => {
                let mut body = message;
                if !body.ends_with('\n') {
                    body.push('\n');
                }
                Response::text(body).with_status(status)
            }
            other => {
                // Sanitized: the detail goes to the guest's (host-captured) log, never the client.
                crate::log::error(&format!("handler error: {other}"));
                Response::text("internal error\n").with_status(500)
            }
        }
    }
}

impl<T: IntoResponse, E: Into<Error>> IntoResponse for std::result::Result<T, E> {
    fn into_response(self) -> Response {
        match self {
            Ok(r) => r.into_response(),
            Err(e) => e.into().into_response(),
        }
    }
}

/// The transport a [`ResponseStream`] writes through.
pub(crate) trait StreamSink {
    /// Send the head (once, before the first body byte).
    fn start(&mut self, status: u16, headers: Vec<(String, Vec<u8>)>) -> std::io::Result<()>;
    /// Write and flush a chunk of the body.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()>;
    /// Finish the body.
    fn finish(&mut self);
}

/// A streamed response for a `#[handler(stream)]` route: set the status/headers, then write the
/// body incrementally (each write is flushed to the client). The head is sent on the first
/// write (or when the handler returns).
pub struct ResponseStream {
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    started: bool,
    sink: Box<dyn StreamSink>,
}

impl std::fmt::Debug for ResponseStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseStream")
            .field("status", &self.status)
            .field("started", &self.started)
            .finish_non_exhaustive()
    }
}

impl ResponseStream {
    pub(crate) fn new(sink: Box<dyn StreamSink>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            started: false,
            sink,
        }
    }

    /// Set the status (before the first write; ignored after).
    pub fn set_status(&mut self, status: u16) {
        if !self.started {
            self.status = status;
        }
    }

    /// Append a header (before the first write; ignored after).
    pub fn append_header(&mut self, name: &str, value: impl Into<Vec<u8>>) {
        if !self.started {
            self.headers.push((name.to_ascii_lowercase(), value.into()));
        }
    }

    /// Whether the head has been sent.
    #[must_use]
    pub fn is_started(&self) -> bool {
        self.started
    }

    fn start(&mut self) -> Result<()> {
        if !self.started {
            self.started = true;
            let headers = std::mem::take(&mut self.headers);
            self.sink
                .start(self.status, headers)
                .map_err(|e| Error::internal(format!("stream head: {e}")))?;
        }
        Ok(())
    }

    /// Write (and flush) a chunk of the body. An error means the client went away: stop.
    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.start()?;
        self.sink
            .write(bytes)
            .map_err(|e| Error::internal(format!("stream write: {e}")))
    }

    /// Write text.
    pub fn write_str(&mut self, s: &str) -> Result<()> {
        self.write(s.as_bytes())
    }

    /// Write one Server-Sent Event (`event:` optional, `data:` per line).
    pub fn send_event(&mut self, event: Option<&str>, data: &str) -> Result<()> {
        let mut frame = String::new();
        if let Some(e) = event {
            frame.push_str("event: ");
            frame.push_str(e);
            frame.push('\n');
        }
        for line in data.split('\n') {
            frame.push_str("data: ");
            frame.push_str(line);
            frame.push('\n');
        }
        frame.push('\n');
        self.write(frame.as_bytes())
    }

    /// End the stream (sends the head if nothing was written). Called by the dispatcher when the
    /// handler returns.
    pub(crate) fn finish(mut self, outcome: Result<()>) {
        match outcome {
            Ok(()) => {
                let _ = self.start();
            }
            Err(e) if !self.started => {
                // Nothing sent yet: the error becomes the whole response.
                let (status, headers, body) = e.into_response().into_parts();
                self.status = status;
                self.headers = headers;
                if self.start().is_ok() {
                    let _ = self.sink.write(&body);
                }
            }
            Err(e) => {
                // Mid-stream: the head is gone; log and end the body.
                crate::log::error(&format!(
                    "stream handler error after the head was sent: {e}"
                ));
            }
        }
        self.sink.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An `Error::Http` with a status outside 200–599 is answered as a sanitized `500`.
    #[test]
    fn an_out_of_range_http_status_is_a_500() {
        for bad in [0u16, 99, 100, 199, 600, 1000] {
            let r = Error::http(bad, "secret").into_response();
            assert_eq!(
                (r.status(), r.body()),
                (500, &b"internal error\n"[..]),
                "{bad}"
            );
        }
        for ok in [200u16, 302, 418, 599] {
            assert_eq!(Error::http(ok, "x").into_response().status(), ok);
        }
    }

    #[test]
    fn request_accessors() {
        let r = Request::new("GET", "/orders/7?x=a%20b&y=c+d&z")
            .with_header("X-Thing", "1")
            .with_header("x-thing", "2")
            .with_body(r#"{"a":1}"#);
        assert_eq!(r.path(), "/orders/7");
        assert_eq!(r.query(), Some("x=a%20b&y=c+d&z"));
        assert_eq!(r.query_param("x").as_deref(), Some("a b"));
        assert_eq!(r.query_param("y").as_deref(), Some("c d"));
        assert_eq!(r.query_param("z").as_deref(), Some(""));
        assert_eq!(r.query_param("w"), None);
        assert_eq!(r.header("x-THING"), Some("1"));
        assert_eq!(r.header_all("x-thing").count(), 2);
        let v: serde_json::Value = r.json().unwrap();
        assert_eq!(v["a"], 1);
        assert_eq!(r.json::<Vec<u8>>().unwrap_err().status(), 400);
        assert_eq!(Request::new("GET", "").path(), "/");
    }

    #[test]
    fn percent_decoding_tolerates_truncation() {
        assert_eq!(percent_decode("a%2"), "a%2");
        assert_eq!(percent_decode("%41%"), "A%");
        assert_eq!(percent_decode("%zz"), "%zz");
    }

    #[test]
    fn headers_append_so_cookies_survive() {
        let r = Response::text("hi")
            .with_header("set-cookie", "a=1")
            .with_header("Set-Cookie", "b=2");
        let cookies: Vec<_> = r
            .headers()
            .iter()
            .filter(|(n, _)| n == "set-cookie")
            .collect();
        assert_eq!(cookies.len(), 2);
    }

    #[test]
    fn errors_map_to_responses() {
        let r = Error::http(409, "taken").into_response();
        assert_eq!((r.status(), r.body()), (409, &b"taken\n"[..]));
        let r = Error::internal("db password is hunter2").into_response();
        assert_eq!(r.status(), 500);
        assert_eq!(
            r.body(),
            b"internal error\n",
            "internal detail is never sent"
        );
        let r: Response = Ok::<_, Error>("fine").into_response();
        assert_eq!(r.status(), 200);
        assert_eq!(().into_response().status(), 204);
        assert_eq!((201, "made").into_response().status(), 201);
    }
}
