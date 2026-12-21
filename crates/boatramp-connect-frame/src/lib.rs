//! # boatramp-connect-frame
//!
//! Connect / gRPC-web **wire framing** — the one codec the host serving path (the `boatramp-server`
//! stream fan-out's Connect framing mode, PLAN-connect-grpc §7 / IU-4) and the guest-side
//! `boatramp-connect` serving shim share, so the 5-byte envelope is never hand-rolled twice.
//!
//! Three on-the-wire shapes, all reachable over the **existing** boatramp wasi:http / h2+h1
//! streaming body — none needs HTTP/2 trailers (see PLAN-connect-grpc §4):
//!
//! * **Connect unary** (`application/proto` / `application/json`): the request body is the single
//!   bare encoded message; the response is the single bare encoded message (success) or a JSON
//!   `{"code","message"}` error body with the mapped HTTP status.
//! * **Connect streaming** (`application/connect+proto` / `application/connect+json`): a sequence
//!   of length-prefixed *envelope* frames terminated by an in-body **EndStream** frame
//!   (`flags = 0x02`) carrying a JSON `{error?, metadata?}` trailer block.
//! * **gRPC-web** (`application/grpc-web+proto` / `application/grpc-web`): the same 5-byte
//!   envelope; the stream (and the unary response) terminate with a **trailers** frame
//!   (`flags = 0x80`) whose payload is an HTTP/1-style `grpc-status: N\r\ngrpc-message: …\r\n`
//!   block. The HTTP status is always `200`; the RPC status rides the trailers frame.
//!
//! The envelope is identical for Connect-streaming and gRPC-web:
//!
//! ```text
//! ┌────────┬───────────────────┬──────────────────┐
//! │ flags  │ length (u32, BE)  │ payload (length) │
//! │ 1 byte │ 4 bytes           │ length bytes     │
//! └────────┴───────────────────┴──────────────────┘
//! ```
//!
//! This crate is pure byte-manipulation — no protobuf runtime, no wasm, no host — so it unit-tests
//! natively and compiles unchanged for the host triple and wasm32-wasip2 alike.

#![forbid(unsafe_code)]

use std::fmt;

/// The high (MSB) envelope flag: a gRPC-web **trailers** frame.
pub const FLAG_GRPC_WEB_TRAILER: u8 = 0b1000_0000;
/// The Connect-streaming **EndStream** frame flag (bit 1).
pub const FLAG_CONNECT_END_STREAM: u8 = 0b0000_0010;
/// The envelope **compression** flag (bit 0). The shim emits uncompressed frames; an inbound
/// compressed frame is refused (the shim negotiates identity-only for now).
pub const FLAG_COMPRESSED: u8 = 0b0000_0001;

/// The Connect protocol version the shim implements. Connect clients send it as the
/// `Connect-Protocol-Version` header on unary requests (PLAN §11.3: confirm it matches the
/// clients — it is `1`).
pub const CONNECT_PROTOCOL_VERSION: &str = "1";

/// The wire protocol a request/response uses, selected by its `Content-Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Connect unary: the body is one bare message; errors use the HTTP status + a JSON body.
    ConnectUnary,
    /// Connect streaming: enveloped frames + an in-body EndStream frame.
    ConnectStreaming,
    /// gRPC-web (binary): enveloped frames + an in-body trailers frame; HTTP status always 200.
    GrpcWeb,
}

/// The message codec within a protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// Binary protobuf (`prost`).
    Proto,
    /// JSON. Recognized at the framing layer; message-level proto⇔JSON transcoding is a later
    /// increment (needs proto descriptors), so the serving layer reports `unimplemented` for it.
    Json,
}

/// A parsed `Content-Type`: the protocol plus its codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wire {
    pub protocol: Protocol,
    pub codec: Codec,
}

impl Wire {
    /// Does this wire terminate the response with an in-body end-of-stream frame (vs the bare
    /// Connect-unary shape)?
    pub fn is_enveloped(&self) -> bool {
        matches!(
            self.protocol,
            Protocol::ConnectStreaming | Protocol::GrpcWeb
        )
    }

    /// The `Content-Type` to echo on the response for this wire.
    pub fn response_content_type(&self) -> &'static str {
        match (self.protocol, self.codec) {
            (Protocol::ConnectUnary, Codec::Proto) => "application/proto",
            (Protocol::ConnectUnary, Codec::Json) => "application/json",
            (Protocol::ConnectStreaming, Codec::Proto) => "application/connect+proto",
            (Protocol::ConnectStreaming, Codec::Json) => "application/connect+json",
            (Protocol::GrpcWeb, Codec::Proto) => "application/grpc-web+proto",
            (Protocol::GrpcWeb, Codec::Json) => "application/grpc-web+json",
        }
    }
}

/// Recognize a Connect / gRPC-web `Content-Type` (parameters such as `; charset=…` are ignored).
/// Returns `None` for anything the shim does not serve — the caller answers `415`.
///
/// The exact set the host must route as streaming-capable (PLAN §5.1):
/// `application/connect+proto`, `application/connect+json`, `application/grpc-web+proto`,
/// `application/grpc-web`, plus the Connect-unary `application/proto` / `application/json`.
pub fn parse_content_type(content_type: &str) -> Option<Wire> {
    let main = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let wire = match main.as_str() {
        "application/proto" | "application/protobuf" | "application/x-protobuf" => Wire {
            protocol: Protocol::ConnectUnary,
            codec: Codec::Proto,
        },
        "application/json" => Wire {
            protocol: Protocol::ConnectUnary,
            codec: Codec::Json,
        },
        "application/connect+proto" => Wire {
            protocol: Protocol::ConnectStreaming,
            codec: Codec::Proto,
        },
        "application/connect+json" => Wire {
            protocol: Protocol::ConnectStreaming,
            codec: Codec::Json,
        },
        // Bare `application/grpc-web` defaults to proto (connect-es / grpc-web convention).
        "application/grpc-web+proto" | "application/grpc-web" => Wire {
            protocol: Protocol::GrpcWeb,
            codec: Codec::Proto,
        },
        "application/grpc-web+json" => Wire {
            protocol: Protocol::GrpcWeb,
            codec: Codec::Json,
        },
        _ => return None,
    };
    Some(wire)
}

/// The canonical gRPC / Connect status codes (0‥=16). The one status vocabulary both protocols
/// carry — Connect by its lower-snake-case name, gRPC-web by its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    Ok,
    Canceled,
    Unknown,
    InvalidArgument,
    DeadlineExceeded,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    ResourceExhausted,
    FailedPrecondition,
    Aborted,
    OutOfRange,
    Unimplemented,
    Internal,
    Unavailable,
    DataLoss,
    Unauthenticated,
}

impl Code {
    /// The [`Code`] for a gRPC numeric status (the inverse of [`Code::grpc_status`]). An unknown
    /// number maps to [`Code::Unknown`] (a client must still surface a non-zero status as an error).
    pub fn from_grpc_status(n: u32) -> Code {
        match n {
            0 => Code::Ok,
            1 => Code::Canceled,
            2 => Code::Unknown,
            3 => Code::InvalidArgument,
            4 => Code::DeadlineExceeded,
            5 => Code::NotFound,
            6 => Code::AlreadyExists,
            7 => Code::PermissionDenied,
            8 => Code::ResourceExhausted,
            9 => Code::FailedPrecondition,
            10 => Code::Aborted,
            11 => Code::OutOfRange,
            12 => Code::Unimplemented,
            13 => Code::Internal,
            14 => Code::Unavailable,
            15 => Code::DataLoss,
            16 => Code::Unauthenticated,
            _ => Code::Unknown,
        }
    }

    /// The [`Code`] for a Connect lower-snake-case name (the inverse of [`Code::connect_name`]). An
    /// unrecognized name maps to [`Code::Unknown`].
    pub fn from_connect_name(name: &str) -> Code {
        match name {
            "ok" => Code::Ok,
            "canceled" => Code::Canceled,
            "unknown" => Code::Unknown,
            "invalid_argument" => Code::InvalidArgument,
            "deadline_exceeded" => Code::DeadlineExceeded,
            "not_found" => Code::NotFound,
            "already_exists" => Code::AlreadyExists,
            "permission_denied" => Code::PermissionDenied,
            "resource_exhausted" => Code::ResourceExhausted,
            "failed_precondition" => Code::FailedPrecondition,
            "aborted" => Code::Aborted,
            "out_of_range" => Code::OutOfRange,
            "unimplemented" => Code::Unimplemented,
            "internal" => Code::Internal,
            "unavailable" => Code::Unavailable,
            "data_loss" => Code::DataLoss,
            "unauthenticated" => Code::Unauthenticated,
            _ => Code::Unknown,
        }
    }

    /// The [`Code`] a **Connect unary** error's HTTP status maps to (the inverse of
    /// [`Code::http_status`], used by a client when the response body omits a `code`). The Connect
    /// spec's HTTP→code fallback: an unmapped status folds to the nearest class default.
    pub fn from_http_status(status: u16) -> Code {
        match status {
            200 => Code::Ok,
            400 => Code::InvalidArgument,
            401 => Code::Unauthenticated,
            403 => Code::PermissionDenied,
            404 => Code::NotFound,
            409 => Code::Aborted,
            412 => Code::FailedPrecondition,
            429 => Code::ResourceExhausted,
            499 => Code::Canceled,
            501 => Code::Unimplemented,
            503 => Code::Unavailable,
            504 => Code::DeadlineExceeded,
            _ => Code::Unknown,
        }
    }

    /// The gRPC numeric status (the `grpc-status` trailer value).
    pub fn grpc_status(self) -> u32 {
        match self {
            Code::Ok => 0,
            Code::Canceled => 1,
            Code::Unknown => 2,
            Code::InvalidArgument => 3,
            Code::DeadlineExceeded => 4,
            Code::NotFound => 5,
            Code::AlreadyExists => 6,
            Code::PermissionDenied => 7,
            Code::ResourceExhausted => 8,
            Code::FailedPrecondition => 9,
            Code::Aborted => 10,
            Code::OutOfRange => 11,
            Code::Unimplemented => 12,
            Code::Internal => 13,
            Code::Unavailable => 14,
            Code::DataLoss => 15,
            Code::Unauthenticated => 16,
        }
    }

    /// The Connect lower-snake-case name (the `code` field of a Connect error body / EndStream).
    pub fn connect_name(self) -> &'static str {
        match self {
            Code::Ok => "ok",
            Code::Canceled => "canceled",
            Code::Unknown => "unknown",
            Code::InvalidArgument => "invalid_argument",
            Code::DeadlineExceeded => "deadline_exceeded",
            Code::NotFound => "not_found",
            Code::AlreadyExists => "already_exists",
            Code::PermissionDenied => "permission_denied",
            Code::ResourceExhausted => "resource_exhausted",
            Code::FailedPrecondition => "failed_precondition",
            Code::Aborted => "aborted",
            Code::OutOfRange => "out_of_range",
            Code::Unimplemented => "unimplemented",
            Code::Internal => "internal",
            Code::Unavailable => "unavailable",
            Code::DataLoss => "data_loss",
            Code::Unauthenticated => "unauthenticated",
        }
    }

    /// The HTTP status a **Connect unary** error maps to (the Connect protocol error-code table).
    /// Streaming + gRPC-web never use this — their head is always `200` and the RPC status rides
    /// the in-body end frame.
    pub fn http_status(self) -> u16 {
        match self {
            Code::Ok => 200,
            Code::Canceled => 499,
            Code::Unknown => 500,
            Code::InvalidArgument => 400,
            Code::DeadlineExceeded => 504,
            Code::NotFound => 404,
            Code::AlreadyExists => 409,
            Code::PermissionDenied => 403,
            Code::ResourceExhausted => 429,
            Code::FailedPrecondition => 412,
            Code::Aborted => 409,
            Code::OutOfRange => 400,
            Code::Unimplemented => 501,
            Code::Internal => 500,
            Code::Unavailable => 503,
            Code::DataLoss => 500,
            Code::Unauthenticated => 401,
        }
    }
}

/// An RPC status: a [`Code`] and a human-readable message (empty for `Ok`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub code: Code,
    pub message: String,
}

impl Status {
    /// An `ok` status (no message).
    pub fn ok() -> Self {
        Self {
            code: Code::Ok,
            message: String::new(),
        }
    }

    /// A status with `code` and `message`.
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Is this the success status?
    pub fn is_ok(&self) -> bool {
        self.code == Code::Ok
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "{}", self.code.connect_name())
        } else {
            write!(f, "{}: {}", self.code.connect_name(), self.message)
        }
    }
}

/// A framing error: a malformed inbound envelope, or a frame the shim will not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// The 5-byte envelope prefix is incomplete.
    ShortPrefix,
    /// The declared payload length overruns the buffer.
    ShortPayload { declared: usize, available: usize },
    /// A compressed inbound frame (the shim negotiates identity-only for now).
    Compressed,
    /// No data frame was present where one message was required.
    MissingMessage,
    /// The frame's flags marked it as an end/trailers frame where a data frame was expected.
    UnexpectedEndFrame,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::ShortPrefix => write!(f, "truncated envelope prefix"),
            FrameError::ShortPayload {
                declared,
                available,
            } => write!(
                f,
                "envelope declares {declared} payload bytes but only {available} are present"
            ),
            FrameError::Compressed => {
                write!(
                    f,
                    "compressed frames are not supported (identity encoding only)"
                )
            }
            FrameError::MissingMessage => write!(f, "expected one request message, found none"),
            FrameError::UnexpectedEndFrame => {
                write!(f, "expected a data frame, found an end-of-stream frame")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// Encode one envelope frame: `flags`, a big-endian `u32` length, then `payload`.
pub fn encode_envelope(flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// One decoded envelope frame borrowed out of a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub flags: u8,
    pub payload: &'a [u8],
}

impl Frame<'_> {
    /// Is this a gRPC-web trailers frame?
    pub fn is_grpc_web_trailer(&self) -> bool {
        self.flags & FLAG_GRPC_WEB_TRAILER != 0
    }
    /// Is this a Connect-streaming EndStream frame?
    pub fn is_connect_end_stream(&self) -> bool {
        self.flags & FLAG_CONNECT_END_STREAM != 0
    }
    /// Is this a plain data (message) frame?
    pub fn is_data(&self) -> bool {
        self.flags & (FLAG_GRPC_WEB_TRAILER | FLAG_CONNECT_END_STREAM) == 0
    }
}

/// Decode exactly one envelope frame from the front of `buf`, returning the frame and the number
/// of bytes it consumed. Refuses a compressed frame.
pub fn decode_one(buf: &[u8]) -> Result<(Frame<'_>, usize), FrameError> {
    if buf.len() < 5 {
        return Err(FrameError::ShortPrefix);
    }
    let flags = buf[0];
    if flags & FLAG_COMPRESSED != 0 {
        return Err(FrameError::Compressed);
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    // Compare against what is present (never `5 + len`, which wraps on a 32-bit target such as
    // wasm32 when `len` is near `u32::MAX`, and would then slice out of bounds).
    let available = buf.len() - 5;
    if len > available {
        return Err(FrameError::ShortPayload {
            declared: len,
            available,
        });
    }
    let end = 5 + len;
    Ok((
        Frame {
            flags,
            payload: &buf[5..end],
        },
        end,
    ))
}

/// Pull the **single request message** out of an inbound body for a given wire. For
/// [`Protocol::ConnectUnary`] the body *is* the message; for the enveloped protocols it is the
/// first data frame's payload. (Unary + server-stream both take exactly one request message.)
pub fn request_message<'a>(wire: &Wire, body: &'a [u8]) -> Result<&'a [u8], FrameError> {
    if !wire.is_enveloped() {
        return Ok(body);
    }
    if body.is_empty() {
        return Err(FrameError::MissingMessage);
    }
    let (frame, _) = decode_one(body)?;
    if !frame.is_data() {
        return Err(FrameError::UnexpectedEndFrame);
    }
    Ok(frame.payload)
}

/// Percent-encode a gRPC status message for the `grpc-message` trailer (RFC 7230 token-safe: the
/// trailer block is `name: value\r\n` lines, so bytes outside `0x20‥0x7E` and `%` are escaped).
fn pct_encode(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for &b in message.as_bytes() {
        if (0x20..=0x7e).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

/// Encode a **gRPC-web trailers** frame carrying `status` (and any `metadata`), as the trailers
/// block `grpc-status: N\r\ngrpc-message: …\r\n` wrapped in an envelope with the MSB flag set.
pub fn encode_grpc_web_trailers(status: &Status, metadata: &[(String, String)]) -> Vec<u8> {
    let mut block = String::new();
    block.push_str(&format!("grpc-status: {}\r\n", status.code.grpc_status()));
    if !status.message.is_empty() {
        block.push_str(&format!(
            "grpc-message: {}\r\n",
            pct_encode(&status.message)
        ));
    }
    for (k, v) in metadata {
        block.push_str(&format!("{}: {}\r\n", k.to_ascii_lowercase(), v));
    }
    encode_envelope(FLAG_GRPC_WEB_TRAILER, block.as_bytes())
}

/// Encode a **Connect EndStream** frame: `{"error":{"code","message"}?,"metadata":{…}?}` wrapped
/// in an envelope with the EndStream flag set. An `ok` status with no metadata is the empty `{}`.
pub fn encode_connect_end_stream(status: &Status, metadata: &[(String, String)]) -> Vec<u8> {
    let payload = connect_end_stream_json(status, metadata);
    encode_envelope(FLAG_CONNECT_END_STREAM, payload.as_bytes())
}

/// The JSON object body of a Connect EndStream frame (also the shape of a unary error body's
/// `error` member).
fn connect_end_stream_json(status: &Status, metadata: &[(String, String)]) -> String {
    let mut obj = String::from("{");
    let mut first = true;
    if !status.is_ok() {
        obj.push_str(&format!("\"error\":{}", connect_error_json(status)));
        first = false;
    }
    if !metadata.is_empty() {
        if !first {
            obj.push(',');
        }
        obj.push_str("\"metadata\":{");
        for (i, (k, v)) in metadata.iter().enumerate() {
            if i > 0 {
                obj.push(',');
            }
            // Connect metadata values are arrays of strings.
            obj.push_str(&format!(
                "{}:[{}]",
                json_string(&k.to_ascii_lowercase()),
                json_string(v)
            ));
        }
        obj.push('}');
    }
    obj.push('}');
    obj
}

/// The JSON body of a **Connect unary error**: `{"code":"…","message":"…"}`.
pub fn connect_error_json(status: &Status) -> String {
    let mut obj = format!("{{\"code\":{}", json_string(status.code.connect_name()));
    if !status.message.is_empty() {
        obj.push_str(&format!(",\"message\":{}", json_string(&status.message)));
    }
    obj.push('}');
    obj
}

/// Minimal JSON string escaping (the only JSON we emit is a status code/message + metadata, so a
/// full serde dependency is unwarranted here).
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Split a Connect/gRPC request path `"/pkg.Service/Method"` into `("pkg.Service", "Method")`.
/// A leading slash is required; a trailing query is ignored.
pub fn split_rpc_path(path: &str) -> Option<(&str, &str)> {
    let path = path.split('?').next().unwrap_or(path);
    let rest = path.strip_prefix('/')?;
    let (service, method) = rest.rsplit_once('/')?;
    if service.is_empty() || method.is_empty() || method.contains('/') {
        return None;
    }
    Some((service, method))
}

// ---- client-side decode (the inverses of the serving-side encoders above) ----------------------
//
// The serving path (and the guest shim) ENCODE the end-of-stream frames; a CLIENT reading a
// response must DECODE them. These functions are the exact inverses of `encode_envelope` /
// `encode_grpc_web_trailers` / `encode_connect_end_stream` / `connect_error_json`, kept in this
// shared crate so the client shim and the serving shim speak one vocabulary (and so the shim can
// vendor them unchanged, like the rest of this crate).

/// Iterate every complete envelope frame in `buf` (a buffered streaming / gRPC-web response body).
/// Stops at the first truncated or compressed frame (yielding the [`FrameError`] once, then ending).
pub fn frames(buf: &[u8]) -> Frames<'_> {
    Frames { buf, done: false }
}

/// Iterator over the envelope frames of a buffered body — see [`frames`].
pub struct Frames<'a> {
    buf: &'a [u8],
    done: bool,
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Frame<'a>, FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.buf.is_empty() {
            return None;
        }
        match decode_one(self.buf) {
            Ok((frame, consumed)) => {
                self.buf = &self.buf[consumed..];
                Some(Ok(frame))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// Parse a **gRPC-web trailers** frame payload (the `grpc-status: N\r\ngrpc-message: …\r\n` block
/// produced by [`encode_grpc_web_trailers`]) back into a [`Status`]. A missing `grpc-status` line is
/// treated as `grpc-status: 0` (ok), per the gRPC-web convention that an absent status means success.
pub fn parse_grpc_web_trailers(payload: &[u8]) -> Status {
    let text = String::from_utf8_lossy(payload);
    let mut code = Code::Ok;
    let mut message = String::new();
    for line in text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "grpc-status" => {
                if let Ok(n) = value.trim().parse::<u32>() {
                    code = Code::from_grpc_status(n);
                }
            }
            "grpc-message" => message = pct_decode(value.trim()),
            _ => {}
        }
    }
    Status { code, message }
}

/// Parse a **Connect EndStream** frame payload (the `{"error":{…},"metadata":{…}}` JSON produced by
/// [`encode_connect_end_stream`]) back into a [`Status`]. The empty object `{}` (and any payload
/// with no `error`) is [`Status::ok`].
pub fn parse_connect_end_stream(payload: &[u8]) -> Status {
    let text = String::from_utf8_lossy(payload);
    // The only `code`/`message` string fields in the payload live inside the `error` object, so a
    // global scan for them recovers the status (an `ok` EndStream has neither).
    match json_find_string(&text, "code") {
        Some(code) => Status {
            code: Code::from_connect_name(&code),
            message: json_find_string(&text, "message").unwrap_or_default(),
        },
        None => Status::ok(),
    }
}

/// Parse a **Connect unary error** body (the `{"code":"…","message":"…"}` JSON produced by
/// [`connect_error_json`]) back into a [`Status`], falling back to `http_status` when the body
/// carries no `code` (a non-Connect error page from an intermediary). `http_status` 200 with no
/// `code` is [`Status::ok`].
pub fn parse_connect_unary_error(http_status: u16, body: &[u8]) -> Status {
    let text = String::from_utf8_lossy(body);
    let code = match json_find_string(&text, "code") {
        Some(name) => Code::from_connect_name(&name),
        None => Code::from_http_status(http_status),
    };
    let message = json_find_string(&text, "message").unwrap_or_default();
    Status { code, message }
}

/// Percent-decode a `grpc-message` trailer value (the inverse of [`pct_encode`]).
fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Find the first JSON string value for `"<key>"` in `src` and return it unescaped. A minimal scan
/// (the only JSON this crate exchanges is a status `code`/`message` + metadata — the inverse of
/// [`json_string`]); returns `None` if the key is absent or its value is not a string.
fn json_find_string(src: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut from = 0;
    // The key could appear as a substring of a longer key (e.g. `"message"` inside `"xmessage"`), so
    // require the match to be preceded by a non-identifier byte (`{`, `,`, or whitespace) — JSON
    // object keys are always preceded by `{` or `,`.
    while let Some(rel) = src[from..].find(&needle) {
        let at = from + rel;
        let preceded_ok = at == 0
            || matches!(
                src.as_bytes()[at - 1],
                b'{' | b',' | b' ' | b'\t' | b'\n' | b'\r'
            );
        let after = at + needle.len();
        if preceded_ok {
            // Expect optional whitespace, a `:`, optional whitespace, then a `"`-string.
            let rest = src[after..].trim_start();
            if let Some(rest) = rest.strip_prefix(':') {
                let rest = rest.trim_start();
                if let Some(rest) = rest.strip_prefix('"') {
                    return Some(json_unescape_until_quote(rest));
                }
            }
        }
        from = after;
    }
    None
}

/// Read a JSON string body (the bytes after the opening `"`) up to the closing unescaped `"`,
/// resolving the escapes [`json_string`] emits.
fn json_unescape_until_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(n) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(n) {
                            out.push(ch);
                        }
                    }
                }
                Some(other) => out.push(other),
                None => break,
            },
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_types_round_trip() {
        assert_eq!(
            parse_content_type("application/connect+proto"),
            Some(Wire {
                protocol: Protocol::ConnectStreaming,
                codec: Codec::Proto
            })
        );
        assert_eq!(
            parse_content_type("application/grpc-web+proto"),
            Some(Wire {
                protocol: Protocol::GrpcWeb,
                codec: Codec::Proto
            })
        );
        assert_eq!(
            parse_content_type("application/grpc-web"),
            Some(Wire {
                protocol: Protocol::GrpcWeb,
                codec: Codec::Proto
            })
        );
        assert_eq!(
            parse_content_type("application/proto"),
            Some(Wire {
                protocol: Protocol::ConnectUnary,
                codec: Codec::Proto
            })
        );
        assert_eq!(
            parse_content_type("application/json; charset=utf-8"),
            Some(Wire {
                protocol: Protocol::ConnectUnary,
                codec: Codec::Json
            })
        );
        assert_eq!(parse_content_type("text/html"), None);
    }

    #[test]
    fn envelope_round_trip() {
        let body = b"hello world";
        let framed = encode_envelope(0, body);
        assert_eq!(framed.len(), 5 + body.len());
        assert_eq!(framed[0], 0);
        assert_eq!(&framed[1..5], &(body.len() as u32).to_be_bytes());
        let (frame, consumed) = decode_one(&framed).unwrap();
        assert_eq!(consumed, framed.len());
        assert!(frame.is_data());
        assert_eq!(frame.payload, body);
    }

    #[test]
    fn decode_rejects_compressed_and_short() {
        let mut framed = encode_envelope(0, b"x");
        framed[0] = FLAG_COMPRESSED;
        assert_eq!(decode_one(&framed), Err(FrameError::Compressed));
        assert_eq!(decode_one(&[0, 0, 0]), Err(FrameError::ShortPrefix));
        // declares 10 bytes, provides 1
        assert_eq!(
            decode_one(&[0, 0, 0, 0, 10, b'x']),
            Err(FrameError::ShortPayload {
                declared: 10,
                available: 1
            })
        );
    }

    #[test]
    fn request_message_bare_vs_enveloped() {
        let unary = Wire {
            protocol: Protocol::ConnectUnary,
            codec: Codec::Proto,
        };
        assert_eq!(request_message(&unary, b"raw").unwrap(), b"raw");

        let streaming = Wire {
            protocol: Protocol::ConnectStreaming,
            codec: Codec::Proto,
        };
        let framed = encode_envelope(0, b"msg");
        assert_eq!(request_message(&streaming, &framed).unwrap(), b"msg");
        assert_eq!(
            request_message(&streaming, b""),
            Err(FrameError::MissingMessage)
        );
    }

    #[test]
    fn grpc_web_trailers_frame() {
        let framed = encode_grpc_web_trailers(&Status::new(Code::NotFound, "no room"), &[]);
        let (frame, _) = decode_one(&framed).unwrap();
        assert!(frame.is_grpc_web_trailer());
        let block = std::str::from_utf8(frame.payload).unwrap();
        assert!(block.contains("grpc-status: 5\r\n"), "{block}");
        // The gRPC `grpc-message` percent-encoding keeps printable ASCII 0x20-0x7E except `%`, so a
        // plain space stays literal; a control/high byte is escaped.
        assert!(block.contains("grpc-message: no room\r\n"), "{block}");
    }

    #[test]
    fn grpc_message_percent_encodes_non_printable() {
        let framed = encode_grpc_web_trailers(&Status::new(Code::Internal, "a\nb%c"), &[]);
        let (frame, _) = decode_one(&framed).unwrap();
        let block = std::str::from_utf8(frame.payload).unwrap();
        assert!(block.contains("grpc-message: a%0Ab%25c\r\n"), "{block}");
    }

    #[test]
    fn connect_end_stream_ok_is_empty_object() {
        let framed = encode_connect_end_stream(&Status::ok(), &[]);
        let (frame, _) = decode_one(&framed).unwrap();
        assert!(frame.is_connect_end_stream());
        assert_eq!(frame.payload, b"{}");
    }

    #[test]
    fn connect_end_stream_error() {
        let framed = encode_connect_end_stream(&Status::new(Code::PermissionDenied, "nope"), &[]);
        let (frame, _) = decode_one(&framed).unwrap();
        let json = std::str::from_utf8(frame.payload).unwrap();
        assert_eq!(
            json,
            "{\"error\":{\"code\":\"permission_denied\",\"message\":\"nope\"}}"
        );
    }

    #[test]
    fn connect_unary_error_body() {
        assert_eq!(
            connect_error_json(&Status::new(Code::InvalidArgument, "bad")),
            "{\"code\":\"invalid_argument\",\"message\":\"bad\"}"
        );
    }

    #[test]
    fn status_http_mapping() {
        assert_eq!(Code::Unauthenticated.http_status(), 401);
        assert_eq!(Code::PermissionDenied.http_status(), 403);
        assert_eq!(Code::NotFound.http_status(), 404);
        assert_eq!(Code::Internal.http_status(), 500);
        assert_eq!(Code::Unauthenticated.grpc_status(), 16);
    }

    #[test]
    fn grpc_web_trailers_round_trip() {
        // Encode on the server side, decode on the client side — the status survives, message and all.
        let status = Status::new(Code::NotFound, "a\nb%c room");
        let framed = encode_grpc_web_trailers(&status, &[]);
        let (frame, _) = decode_one(&framed).unwrap();
        assert!(frame.is_grpc_web_trailer());
        assert_eq!(parse_grpc_web_trailers(frame.payload), status);
        // An absent grpc-status line decodes as ok (gRPC-web convention).
        assert_eq!(parse_grpc_web_trailers(b"\r\n").code, Code::Ok);
    }

    #[test]
    fn connect_end_stream_round_trip() {
        assert_eq!(
            parse_connect_end_stream(b"{}"),
            Status::ok(),
            "the empty EndStream object is ok"
        );
        let status = Status::new(Code::PermissionDenied, "nope \"quoted\"");
        let framed = encode_connect_end_stream(&status, &[]);
        let (frame, _) = decode_one(&framed).unwrap();
        assert!(frame.is_connect_end_stream());
        assert_eq!(parse_connect_end_stream(frame.payload), status);
    }

    #[test]
    fn connect_unary_error_round_trip() {
        let status = Status::new(Code::InvalidArgument, "bad input");
        let body = connect_error_json(&status).into_bytes();
        assert_eq!(
            parse_connect_unary_error(status.code.http_status(), &body),
            status
        );
        // No `code` in the body ⇒ fall back to the HTTP status.
        assert_eq!(
            parse_connect_unary_error(503, b"upstream unavailable").code,
            Code::Unavailable
        );
    }

    #[test]
    fn frames_iterates_data_then_end() {
        let mut body = encode_envelope(0, b"one");
        body.extend_from_slice(&encode_envelope(0, b"two"));
        body.extend_from_slice(&encode_connect_end_stream(&Status::ok(), &[]));
        let collected: Vec<_> = frames(&body).map(|f| f.unwrap()).collect();
        assert_eq!(collected.len(), 3);
        assert_eq!(collected[0].payload, b"one");
        assert_eq!(collected[1].payload, b"two");
        assert!(collected[2].is_connect_end_stream());
    }

    #[test]
    fn code_inverses_round_trip_every_variant() {
        for code in [
            Code::Ok,
            Code::Canceled,
            Code::Unknown,
            Code::InvalidArgument,
            Code::DeadlineExceeded,
            Code::NotFound,
            Code::AlreadyExists,
            Code::PermissionDenied,
            Code::ResourceExhausted,
            Code::FailedPrecondition,
            Code::Aborted,
            Code::OutOfRange,
            Code::Unimplemented,
            Code::Internal,
            Code::Unavailable,
            Code::DataLoss,
            Code::Unauthenticated,
        ] {
            assert_eq!(Code::from_grpc_status(code.grpc_status()), code);
            assert_eq!(Code::from_connect_name(code.connect_name()), code);
        }
        assert_eq!(Code::from_grpc_status(999), Code::Unknown);
        assert_eq!(Code::from_connect_name("bogus"), Code::Unknown);
    }

    #[test]
    fn json_find_string_is_not_fooled_by_suffix_keys() {
        // `"xcode"` must not match a scan for `"code"`.
        assert_eq!(
            json_find_string("{\"xcode\":\"no\",\"code\":\"yes\"}", "code"),
            Some("yes".to_string())
        );
    }

    #[test]
    fn rpc_path_split() {
        assert_eq!(
            split_rpc_path("/pms.v1.Reservations/Watch"),
            Some(("pms.v1.Reservations", "Watch"))
        );
        assert_eq!(
            split_rpc_path("/pms.v1.Reservations/Watch?x=1"),
            Some(("pms.v1.Reservations", "Watch"))
        );
        assert_eq!(split_rpc_path("/nomethod"), None);
        assert_eq!(split_rpc_path("noslash/Method"), None);
    }
}

#[cfg(test)]
mod overflow_tests {
    use super::*;

    /// A declared length near `u32::MAX` is a short payload, never an out-of-bounds slice (on a
    /// 32-bit target `5 + len` would wrap).
    #[test]
    fn a_huge_declared_length_is_refused() {
        for len in [u32::MAX, u32::MAX - 4, u32::MAX - 5] {
            let mut buf = vec![0u8];
            buf.extend_from_slice(&len.to_be_bytes());
            assert!(matches!(
                decode_one(&buf),
                Err(FrameError::ShortPayload { available: 0, .. })
            ));
        }
    }
}
