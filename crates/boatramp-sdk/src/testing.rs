//! Run requests (and messages) through the component's real router off-host — for unit-testing handlers with
//! `cargo test` (the same dispatch, prologue and error mapping the `wasi:http` export uses).
//!
//! ```ignore
//! #[test]
//! fn unknown_orders_are_404() {
//!     let r = boatramp_sdk::testing::call(Request::new("GET", "/orders/999"));
//!     assert_eq!(r.status(), 404);
//! }
//! ```
//!
//! This module exists only off-host (it is not compiled for `wasm32`), so nothing in it can reach
//! a component: [`host`] — the one way to simulate the host's verified identity headers — cannot
//! be called from a built handler.

use std::cell::RefCell;
use std::rc::Rc;

use crate::router::{self, Reply};
use crate::web::{Request, Response, ResponseStream, StreamSink};

#[derive(Default)]
struct Captured {
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

struct Sink(Rc<RefCell<Captured>>);

impl StreamSink for Sink {
    fn start(&mut self, status: u16, headers: Vec<(String, Vec<u8>)>) -> std::io::Result<()> {
        let mut c = self.0.borrow_mut();
        c.status = status;
        c.headers = headers;
        Ok(())
    }
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.borrow_mut().body.extend_from_slice(bytes);
        Ok(())
    }
    fn finish(&mut self) {}
}

/// `req` as if the HOST had delivered it, so its identity headers
/// ([`VERIFIED_CLAIMS_HEADER`](crate::caller::VERIFIED_CLAIMS_HEADER), …) are read as host-verified
/// facts — for testing authorization off-host. Without it a test request is one the app built, and
/// its identity headers are ignored (as they are on a node). Call it after the last `with_header`.
#[must_use]
pub fn host(req: Request) -> Request {
    req.delivered_by_host()
}

/// Dispatch `req` to the registered handlers and return the response (a streamed response is
/// buffered).
#[must_use]
pub fn call(req: Request) -> Response {
    let cap = Rc::new(RefCell::new(Captured::default()));
    let sink = cap.clone();
    match router::dispatch(router::table(), req, move || {
        ResponseStream::new(Box::new(Sink(sink)))
    }) {
        Reply::Full(r) => r,
        Reply::Streamed => {
            let c = cap.borrow();
            let mut r = Response::new(c.status).with_body(c.body.clone());
            for (n, v) in &c.headers {
                r = r.with_header(n, v.clone());
            }
            r
        }
    }
}

/// Deliver a message to the registered `#[consumer]`s and return what the component would answer
/// the host (`Ok` acks; `Err` redelivers) — the same topic routing the messaging-handler export
/// uses.
pub fn deliver(topic: &str, data: impl Into<Vec<u8>>) -> crate::Result<()> {
    crate::messaging::dispatch(crate::messaging::Delivered::new(topic, data))
}

/// Re-enter the registered `#[session]` handler with `input`, as the host would (`Ok` commits;
/// off-host the session calls inside it return their off-host errors).
pub fn reenter(input: crate::session::SessionInput) -> crate::Result<()> {
    crate::session::dispatch(input)
}
