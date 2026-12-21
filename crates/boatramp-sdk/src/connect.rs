//! `connect` — serve Connect / gRPC-web RPCs (unary and server-streaming) from a handler, over the
//! shared `boatramp-connect-frame` codec the host's own Connect paths use.
//!
//! An RPC is an ordinary route, `POST /<package>.<Service>/<Method>`. [`unary`] and
//! [`server_stream`] do the wire work for every protocol a Connect or gRPC-web client speaks:
//!
//! | `Content-Type` | request | response |
//! |---|---|---|
//! | `application/proto`, `application/json` (Connect unary) | one bare message | one bare message; an error is its HTTP status + a JSON `{code, message}` body |
//! | `application/connect+proto`, `+json` (Connect streaming) | one enveloped message | enveloped messages + an EndStream frame (the status) |
//! | `application/grpc-web+proto`, `+json` | one enveloped message | enveloped messages + a trailers frame (`grpc-status`); HTTP 200 |
//!
//! Messages implement [`Message`]: binary protobuf, plus proto3 JSON when the type supports it.
//! `boatramp`'s Connect codegen (`just codegen`) emits the `prost` messages with both codecs, a
//! service trait per `.proto` service (`fn say_hello(&self, ctx, request) -> Result<Reply, Status>`),
//! and a `serve_<service>!(impl)` macro that declares one handler per RPC:
//!
//! ```ignore
//! use connect_services::connect::greeter::v1::{Greeter, SayHelloRequest, SayHelloResponse, serve_greeter};
//! use boatramp_sdk::{Ctx, connect::Status};
//!
//! struct Hello;
//! impl Greeter for Hello {
//!     fn say_hello(&self, _ctx: &Ctx, req: SayHelloRequest) -> Result<SayHelloResponse, Status> {
//!         Ok(SayHelloResponse { greeting: format!("hello, {}!", req.name) })
//!     }
//! }
//! serve_greeter!(Hello);
//! ```
//!
//! Without codegen, call [`unary`] / [`server_stream`] from a `#[handler]` yourself.
//!
//! **Errors.** A handler returns a [`Status`]: its code and message reach the client as written
//! (they are the RPC's API). Any other SDK error converted with `?` becomes `internal` with no
//! detail — the error is logged, never sent. Compressed requests are refused (`unimplemented`);
//! responses are never compressed. Only one request message is read (unary and server-streaming;
//! client- and bidi-streaming are not served over this transport).

use boatramp_connect_frame as frame;
pub use frame::Code;

use crate::ctx::Ctx;
use crate::error::Error;
use crate::web::{Request, Response, ResponseStream};

/// An RPC status: a [`Code`] and a client-visible message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// The code.
    pub code: Code,
    /// The message (sent to the client as written).
    pub message: String,
}

impl Status {
    /// A status with `code` and a client-visible `message`.
    #[must_use]
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// `invalid_argument`.
    #[must_use]
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(Code::InvalidArgument, message)
    }

    /// `not_found`.
    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(Code::NotFound, message)
    }

    /// `permission_denied`.
    #[must_use]
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(Code::PermissionDenied, message)
    }

    /// `unauthenticated`.
    #[must_use]
    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(Code::Unauthenticated, message)
    }

    /// `unimplemented`.
    #[must_use]
    pub fn unimplemented(message: impl Into<String>) -> Self {
        Self::new(Code::Unimplemented, message)
    }

    /// `internal` with no detail (what the client sees for an unexpected failure).
    #[must_use]
    pub fn internal() -> Self {
        Self::new(Code::Internal, "internal error")
    }

    fn wire(&self) -> frame::Status {
        frame::Status::new(self.code, self.message.clone())
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.wire())
    }
}

impl std::error::Error for Status {}

/// Any other SDK error inside an RPC: an HTTP error keeps its client-visible message under the
/// matching code; everything else is logged and becomes `internal` with no detail.
impl From<Error> for Status {
    fn from(e: Error) -> Self {
        match e {
            Error::Http { status, message } if (400..600).contains(&status) => {
                Self::new(Code::from_http_status(status), message)
            }
            other => {
                crate::log::error(&format!("rpc failed: {other}"));
                Self::internal()
            }
        }
    }
}

/// Why a message could not be decoded or encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodecError {
    /// The bytes are not a valid message (the client's error).
    Malformed(String),
    /// The type has no such codec (e.g. no proto3 JSON).
    Unsupported,
}

/// A protobuf message this module can (de)serialize. Generated code implements it for every
/// message (binary protobuf with `prost`, proto3 JSON with `pbjson`); implement it by hand for any
/// other encoding of the same wire format.
pub trait Message: Sized {
    /// Decode binary protobuf.
    fn decode_proto(bytes: &[u8]) -> Result<Self, CodecError>;
    /// Encode binary protobuf.
    fn encode_proto(&self) -> Vec<u8>;
    /// Decode proto3 JSON (`Unsupported` unless the type implements it).
    fn decode_json(bytes: &[u8]) -> Result<Self, CodecError> {
        let _ = bytes;
        Err(CodecError::Unsupported)
    }
    /// Encode proto3 JSON (`Unsupported` unless the type implements it).
    fn encode_json(&self) -> Result<Vec<u8>, CodecError> {
        Err(CodecError::Unsupported)
    }
}

/// The response for a request no RPC wire matches: `415` (Connect's answer to an unknown codec).
fn unsupported_media_type() -> Response {
    Response::text("unsupported content type: a Connect or gRPC-web request is expected\n")
        .with_status(415)
}

/// The request's wire, refusing compression (identity only) — `Err` is the finished response.
#[allow(clippy::result_large_err)]
fn wire_of(req: &Request) -> Result<frame::Wire, Response> {
    let Some(wire) = req
        .header("content-type")
        .and_then(frame::parse_content_type)
    else {
        return Err(unsupported_media_type());
    };
    for h in [
        "content-encoding",
        "connect-content-encoding",
        "grpc-encoding",
    ] {
        if let Some(enc) = req.header(h)
            && !enc.trim().eq_ignore_ascii_case("identity")
        {
            return Err(error_response(
                wire,
                &Status::unimplemented("compressed requests are not supported"),
            ));
        }
    }
    Ok(wire)
}

fn decode<M: Message>(wire: frame::Wire, body: &[u8]) -> Result<M, Status> {
    let raw = frame::request_message(&wire, body).map_err(|e| match e {
        frame::FrameError::Compressed => Status::unimplemented(e.to_string()),
        other => Status::invalid_argument(other.to_string()),
    })?;
    // Exactly one request message: trailing frames (a client-streaming body) are refused, not
    // silently dropped.
    if wire.is_enveloped() && body.len() != 5 + raw.len() {
        return Err(Status::invalid_argument(
            "expected exactly one request message (client streaming is not served)",
        ));
    }
    let m = match wire.codec {
        frame::Codec::Proto => M::decode_proto(raw),
        frame::Codec::Json => M::decode_json(raw),
    };
    m.map_err(|e| match e {
        CodecError::Malformed(why) => Status::invalid_argument(format!("malformed request: {why}")),
        CodecError::Unsupported => Status::unimplemented("this service does not accept JSON"),
    })
}

fn encode<M: Message>(wire: frame::Wire, msg: &M) -> Result<Vec<u8>, Status> {
    match wire.codec {
        frame::Codec::Proto => Ok(msg.encode_proto()),
        frame::Codec::Json => msg.encode_json().map_err(|e| match e {
            CodecError::Unsupported => Status::unimplemented("this service does not produce JSON"),
            CodecError::Malformed(why) => {
                crate::log::error(&format!("rpc response does not encode: {why}"));
                Status::internal()
            }
        }),
    }
}

/// The whole response for a failed RPC on `wire`.
fn error_response(wire: frame::Wire, status: &Status) -> Response {
    let s = status.wire();
    match wire.protocol {
        frame::Protocol::ConnectUnary => Response::new(s.code.http_status())
            .with_header("content-type", "application/json")
            .with_body(frame::connect_error_json(&s)),
        frame::Protocol::ConnectStreaming => Response::new(200)
            .with_header("content-type", wire.response_content_type())
            .with_body(frame::encode_connect_end_stream(&s, &[])),
        frame::Protocol::GrpcWeb => Response::new(200)
            .with_header("content-type", wire.response_content_type())
            .with_body(frame::encode_grpc_web_trailers(&s, &[])),
    }
}

/// The end-of-stream frame carrying `status` for an enveloped wire.
fn end_frame(wire: frame::Wire, status: &Status) -> Vec<u8> {
    let s = status.wire();
    match wire.protocol {
        frame::Protocol::GrpcWeb => frame::encode_grpc_web_trailers(&s, &[]),
        _ => frame::encode_connect_end_stream(&s, &[]),
    }
}

/// Serve one UNARY RPC: decode the request message for the request's wire, run `f`, and answer in
/// the same wire (Connect unary, Connect streaming or gRPC-web; proto or JSON).
pub fn unary<Req, Resp, F>(ctx: &Ctx, req: &Request, f: F) -> Response
where
    Req: Message,
    Resp: Message,
    F: FnOnce(&Ctx, Req) -> Result<Resp, Status>,
{
    let wire = match wire_of(req) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let outcome = decode::<Req>(wire, req.body())
        .and_then(|m| f(ctx, m))
        .and_then(|reply| encode(wire, &reply));
    match outcome {
        Err(status) => error_response(wire, &status),
        Ok(payload) if wire.is_enveloped() => {
            let mut body = frame::encode_envelope(0, &payload);
            body.extend(end_frame(wire, &Status::new(Code::Ok, "")));
            Response::new(200)
                .with_header("content-type", wire.response_content_type())
                .with_body(body)
        }
        Ok(payload) => Response::new(200)
            .with_header("content-type", wire.response_content_type())
            .with_body(payload),
    }
}

/// The sending half of a server-streaming RPC: each [`send`](Self::send) writes (and flushes) one
/// response message.
pub struct Sender<'a, M> {
    out: &'a mut ResponseStream,
    wire: frame::Wire,
    sent: u64,
    gone: bool,
    _msg: std::marker::PhantomData<fn(&M)>,
}

impl<M> std::fmt::Debug for Sender<'_, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sender")
            .field("sent", &self.sent)
            .finish_non_exhaustive()
    }
}

impl<M: Message> Sender<'_, M> {
    /// Send one message. `Err(canceled)` means the client went away: stop and return it.
    pub fn send(&mut self, msg: &M) -> Result<(), Status> {
        if self.gone {
            return Err(Status::new(Code::Canceled, "the client went away"));
        }
        let payload = encode(self.wire, msg)?;
        if self
            .out
            .write(&frame::encode_envelope(0, &payload))
            .is_err()
        {
            self.gone = true;
            return Err(Status::new(Code::Canceled, "the client went away"));
        }
        self.sent += 1;
        Ok(())
    }

    /// How many messages were sent.
    #[must_use]
    pub fn sent(&self) -> u64 {
        self.sent
    }
}

/// Serve one SERVER-STREAMING RPC from a `#[handler(route = …, authorize = …, stream)]`: decode the request
/// message, run `f` with a [`Sender`], and end the stream with `f`'s status (an EndStream or
/// trailers frame). The route must be streaming on the host (`streaming = true`). A Connect-unary
/// content type is refused (`415`): a streaming RPC is always enveloped.
pub fn server_stream<Req, Resp, F>(
    ctx: &Ctx,
    req: &Request,
    out: &mut ResponseStream,
    f: F,
) -> crate::Result<()>
where
    Req: Message,
    Resp: Message,
    F: FnOnce(&Ctx, Req, &mut Sender<'_, Resp>) -> Result<(), Status>,
{
    let wire = match wire_of(req) {
        Ok(w) if w.is_enveloped() => w,
        Ok(_) => return write_whole(out, unsupported_media_type()),
        Err(r) => return write_whole(out, r),
    };
    out.set_status(200);
    out.append_header("content-type", wire.response_content_type());
    let status = match decode::<Req>(wire, req.body()) {
        Err(s) => s,
        Ok(m) => {
            let mut sender = Sender {
                out: &mut *out,
                wire,
                sent: 0,
                gone: false,
                _msg: std::marker::PhantomData,
            };
            let status = match f(ctx, m, &mut sender) {
                Ok(()) => Status::new(Code::Ok, ""),
                Err(s) => s,
            };
            if sender.gone {
                return Ok(()); // nobody to tell
            }
            status
        }
    };
    // A client that left during the last message cannot be told either.
    let _ = out.write(&end_frame(wire, &status));
    Ok(())
}

/// Write a whole (non-streamed) response through a stream.
fn write_whole(out: &mut ResponseStream, r: Response) -> crate::Result<()> {
    let (status, headers, body) = r.into_parts();
    out.set_status(status);
    for (n, v) in headers {
        out.append_header(&n, v);
    }
    out.write(&body)
}

#[doc(hidden)]
pub mod __private {
    //! What the generated `serve_<service>!` macros expand to.
    pub use super::{server_stream, unary};
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-string message (`string value = 1`), hand-encoded — the codegen-free [`Message`] path.
    #[derive(Debug, PartialEq)]
    struct Text(String);

    impl Message for Text {
        fn decode_proto(b: &[u8]) -> Result<Self, CodecError> {
            match b {
                [] => Ok(Self(String::new())),
                [0x0a, n, rest @ ..] if usize::from(*n) == rest.len() => {
                    String::from_utf8(rest.to_vec())
                        .map(Self)
                        .map_err(|e| CodecError::Malformed(e.to_string()))
                }
                _ => Err(CodecError::Malformed("not a Text".into())),
            }
        }
        fn encode_proto(&self) -> Vec<u8> {
            let mut v = vec![0x0a, self.0.len() as u8];
            v.extend_from_slice(self.0.as_bytes());
            v
        }
        fn decode_json(b: &[u8]) -> Result<Self, CodecError> {
            let v: serde_json::Value =
                serde_json::from_slice(b).map_err(|e| CodecError::Malformed(e.to_string()))?;
            Ok(Self(v["value"].as_str().unwrap_or_default().to_string()))
        }
        fn encode_json(&self) -> Result<Vec<u8>, CodecError> {
            Ok(serde_json::to_vec(&serde_json::json!({ "value": self.0 })).unwrap())
        }
    }

    fn ctx() -> Ctx {
        Ctx::for_test(None)
    }

    fn call(ct: &str, body: Vec<u8>) -> Response {
        let req = Request::new("POST", "/x.v1.Svc/Echo")
            .with_header("content-type", ct)
            .with_body(body);
        unary(&ctx(), &req, |_, m: Text| {
            if m.0 == "deny" {
                return Err(Status::permission_denied("no"));
            }
            if m.0 == "boom" {
                return Err(Error::internal("db password=hunter2").into());
            }
            Ok(Text(format!("hello, {}!", m.0)))
        })
    }

    #[test]
    fn unary_speaks_every_wire() {
        let r = call("application/proto", Text("ada".into()).encode_proto());
        assert_eq!(
            (r.status(), r.header("content-type")),
            (200, Some("application/proto"))
        );
        assert_eq!(Text::decode_proto(r.body()).unwrap().0, "hello, ada!");

        let r = call("application/json", br#"{"value":"ada"}"#.to_vec());
        assert_eq!(r.body(), br#"{"value":"hello, ada!"}"#);

        let r = call(
            "application/grpc-web+proto",
            frame::encode_envelope(0, &Text("gw".into()).encode_proto()),
        );
        let frames: Vec<_> = frame::frames(r.body()).map(Result::unwrap).collect();
        assert_eq!(frames.len(), 2);
        assert_eq!(
            Text::decode_proto(frames[0].payload).unwrap().0,
            "hello, gw!"
        );
        assert_eq!(
            frame::parse_grpc_web_trailers(frames[1].payload).code,
            Code::Ok
        );
    }

    #[test]
    fn errors_keep_the_status_but_never_an_internal_detail() {
        let r = call("application/proto", Text("deny".into()).encode_proto());
        assert_eq!(r.status(), 403);
        assert_eq!(r.body(), br#"{"code":"permission_denied","message":"no"}"#);

        let r = call("application/proto", Text("boom".into()).encode_proto());
        assert_eq!(r.status(), 500);
        assert!(!String::from_utf8_lossy(r.body()).contains("hunter2"));

        let r = call(
            "application/connect+proto",
            Text("deny".into()).encode_proto(),
        );
        // Not enveloped: the request is malformed for this wire.
        let end = frame::frames(r.body()).last().unwrap().unwrap();
        assert!(end.is_connect_end_stream());

        assert_eq!(call("text/plain", vec![]).status(), 415);
        let gz = Request::new("POST", "/x")
            .with_header("content-type", "application/proto")
            .with_header("content-encoding", "gzip");
        let r = unary(&ctx(), &gz, |_, m: Text| Ok(m));
        assert_eq!(r.status(), 501);
        let r = call("application/proto", vec![0xff, 0x01]);
        assert_eq!(r.status(), 400);
        // Two request messages (client streaming) are refused, not truncated.
        let mut two = frame::encode_envelope(0, &Text("a".into()).encode_proto());
        two.extend(frame::encode_envelope(0, &Text("b".into()).encode_proto()));
        let r = call("application/grpc-web+proto", two);
        let end = frame::frames(r.body()).last().unwrap().unwrap();
        assert_eq!(
            frame::parse_grpc_web_trailers(end.payload).code,
            Code::InvalidArgument
        );
    }

    /// (status, headers, body, client gone)
    type Captured = (u16, Vec<(String, Vec<u8>)>, Vec<u8>, bool);
    struct Capture(std::rc::Rc<std::cell::RefCell<Captured>>);
    impl crate::web::StreamSink for Capture {
        fn start(&mut self, status: u16, headers: Vec<(String, Vec<u8>)>) -> std::io::Result<()> {
            let mut c = self.0.borrow_mut();
            c.0 = status;
            c.1 = headers;
            Ok(())
        }
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
            let mut c = self.0.borrow_mut();
            if c.3 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            c.2.extend_from_slice(bytes);
            Ok(())
        }
        fn finish(&mut self) {}
    }

    fn stream(ct: &str, count: u8, fail_at: Option<u8>) -> (u16, Vec<u8>) {
        let cap = std::rc::Rc::new(std::cell::RefCell::new((0, Vec::new(), Vec::new(), false)));
        let mut out = ResponseStream::new(Box::new(Capture(cap.clone())));
        let req = Request::new("POST", "/x.v1.Ticker/Sub")
            .with_header("content-type", ct)
            .with_body(frame::encode_envelope(
                0,
                &Text(count.to_string()).encode_proto(),
            ));
        server_stream(
            &ctx(),
            &req,
            &mut out,
            |_, m: Text, tx: &mut Sender<'_, Text>| {
                let n: u8 = m.0.parse().map_err(|_| Status::invalid_argument("count"))?;
                for i in 1..=n {
                    if Some(i) == fail_at {
                        return Err(Status::new(Code::ResourceExhausted, "slow down"));
                    }
                    tx.send(&Text(i.to_string()))?;
                }
                Ok(())
            },
        )
        .unwrap();
        let c = cap.borrow();
        (c.0, c.2.clone())
    }

    #[test]
    fn server_streams_end_with_the_status_frame() {
        let (status, body) = stream("application/connect+proto", 3, None);
        assert_eq!(status, 200);
        let frames: Vec<_> = frame::frames(&body).map(Result::unwrap).collect();
        assert_eq!(frames.len(), 4);
        assert_eq!(Text::decode_proto(frames[2].payload).unwrap().0, "3");
        assert_eq!(
            frame::parse_connect_end_stream(frames[3].payload).code,
            Code::Ok
        );

        let (_, body) = stream("application/grpc-web+proto", 3, Some(2));
        let frames: Vec<_> = frame::frames(&body).map(Result::unwrap).collect();
        assert_eq!(frames.len(), 2);
        let end = frame::parse_grpc_web_trailers(frames[1].payload);
        assert_eq!(
            (end.code, end.message.as_str()),
            (Code::ResourceExhausted, "slow down")
        );

        // A streaming RPC is always enveloped.
        assert_eq!(stream("application/proto", 1, None).0, 415);
    }
}
