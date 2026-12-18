//! Run requests through the component's real router off-host — for unit-testing handlers with
//! `cargo test` (the same dispatch, prologue and error mapping the `wasi:http` export uses).
//!
//! ```ignore
//! #[test]
//! fn unknown_orders_are_404() {
//!     let r = boatramp_sdk::testing::call(Request::new("GET", "/orders/999"));
//!     assert_eq!(r.status(), 404);
//! }
//! ```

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

/// Dispatch `req` to the registered handlers and return the response (a streamed response is
/// buffered).
#[must_use]
pub fn call(req: Request) -> Response {
    let defs = router::registered();
    let cap = Rc::new(RefCell::new(Captured::default()));
    let sink = cap.clone();
    match router::dispatch(&defs, req, move || {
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
