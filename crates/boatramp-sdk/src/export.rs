//! The component's `wasi:http/incoming-handler` export (wasm32 only): read the request, dispatch
//! to the registered handlers, write the response.
//!
//! The SDK owns this export: a component built on `boatramp-sdk` declares its handlers with
//! `#[handler]` / `#[http]` and never implements `wasi:http` itself.

use crate::raw::exports::wasi::http::incoming_handler::Guest;
use crate::raw::wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};
use crate::raw::wasi::io::streams::{OutputStream, StreamError};
use crate::router::{self, Reply};
use crate::web::{Request, Response, ResponseStream, StreamSink};

struct SdkHttp;

crate::raw::export!(SdkHttp with_types_in crate::raw);

impl Guest for SdkHttp {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let Some(req) = read_request(request) else {
            send(
                response_out,
                Response::text("the request body could not be read\n").with_status(400),
            );
            return;
        };
        let defs = router::registered();
        let mut out = Some(response_out);
        let reply = router::dispatch(&defs, req, || {
            ResponseStream::new(Box::new(WasiSink {
                outparam: out.take(),
                body: None,
                stream: None,
            }))
        });
        if let (Reply::Full(resp), Some(outparam)) = (reply, out) {
            send(outparam, resp);
        }
    }
}

fn method_name(m: Method) -> String {
    match m {
        Method::Get => "GET".into(),
        Method::Head => "HEAD".into(),
        Method::Post => "POST".into(),
        Method::Put => "PUT".into(),
        Method::Delete => "DELETE".into(),
        Method::Connect => "CONNECT".into(),
        Method::Options => "OPTIONS".into(),
        Method::Trace => "TRACE".into(),
        Method::Patch => "PATCH".into(),
        Method::Other(s) => s,
    }
}

/// The request, or `None` when its body could not be read completely (never dispatched on a
/// truncated body).
fn read_request(request: IncomingRequest) -> Option<Request> {
    let mut req = Request::new(
        method_name(request.method()),
        request.path_with_query().unwrap_or_else(|| "/".into()),
    );
    for (name, value) in request.headers().entries() {
        req = req.with_header(name, value);
    }
    let mut body = Vec::new();
    if let Ok(incoming) = request.consume() {
        if let Ok(stream) = incoming.stream() {
            loop {
                match stream.blocking_read(64 * 1024) {
                    Ok(chunk) => body.extend_from_slice(&chunk),
                    Err(StreamError::Closed) => break,
                    Err(StreamError::LastOperationFailed(_)) => return None,
                }
            }
            drop(stream);
        }
        let _ = crate::raw::wasi::http::types::IncomingBody::finish(incoming);
    }
    Some(req.with_body(body))
}

fn head(status: u16, headers: &[(String, Vec<u8>)]) -> OutgoingResponse {
    let fields = Fields::from_list(headers).unwrap_or_else(|_| {
        crate::log::error("boatramp-sdk: a response header is not valid; sending a 500");
        Fields::new()
    });
    let valid = fields.entries().len() == headers.len();
    let resp = OutgoingResponse::new(fields);
    let status = if valid { status } else { 500 };
    if resp.set_status_code(status).is_err() {
        let _ = resp.set_status_code(500);
    }
    resp
}

fn write_all(stream: &OutputStream, mut bytes: &[u8]) -> Result<(), StreamError> {
    while !bytes.is_empty() {
        let n = bytes.len().min(4096);
        stream.blocking_write_and_flush(&bytes[..n])?;
        bytes = &bytes[n..];
    }
    Ok(())
}

fn send(outparam: ResponseOutparam, resp: Response) {
    let (status, headers, body) = resp.into_parts();
    let response = head(status, &headers);
    let Ok(out_body) = response.body() else {
        return;
    };
    ResponseOutparam::set(outparam, Ok(response));
    if let Ok(stream) = out_body.write() {
        let _ = write_all(&stream, &body);
        drop(stream);
    }
    let _ = OutgoingBody::finish(out_body, None);
}

struct WasiSink {
    outparam: Option<ResponseOutparam>,
    body: Option<OutgoingBody>,
    stream: Option<OutputStream>,
}

fn io_err(e: StreamError) -> std::io::Error {
    match e {
        StreamError::Closed => std::io::Error::new(std::io::ErrorKind::BrokenPipe, "client closed"),
        StreamError::LastOperationFailed(err) => std::io::Error::other(err.to_debug_string()),
    }
}

impl StreamSink for WasiSink {
    fn start(&mut self, status: u16, headers: Vec<(String, Vec<u8>)>) -> std::io::Result<()> {
        let outparam = self
            .outparam
            .take()
            .ok_or_else(|| std::io::Error::other("response already started"))?;
        let response = head(status, &headers);
        let body = response
            .body()
            .map_err(|()| std::io::Error::other("response body"))?;
        ResponseOutparam::set(outparam, Ok(response));
        let stream = body
            .write()
            .map_err(|()| std::io::Error::other("response stream"))?;
        self.body = Some(body);
        self.stream = Some(stream);
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let stream = self
            .stream
            .as_ref()
            .ok_or_else(|| std::io::Error::other("stream not started"))?;
        write_all(stream, bytes).map_err(io_err)
    }

    fn finish(&mut self) {
        drop(self.stream.take());
        if let Some(body) = self.body.take() {
            let _ = OutgoingBody::finish(body, None);
        }
    }
}
