//! Writes a row through the host's `sql` binding, answers `200` in full, then traps. A host that
//! committed on the strength of the response would keep a write the guest never finished; the
//! handler commit gate must roll it back and answer `500`.

wit_bindgen::generate!({
    world: "guest",
    path: "wit",
    generate_all,
});

use boatramp::handlers::sql_query;
use exports::wasi::http::incoming_handler::Guest;
use wasi::http::types::{Fields, IncomingRequest, OutgoingBody, OutgoingResponse, ResponseOutparam};

struct Component;

impl Guest for Component {
    fn handle(_request: IncomingRequest, outparam: ResponseOutparam) {
        let db = sql_query::open("").expect("the sql binding is granted");
        db.execute("INSERT INTO hits (id) VALUES (?1)", &[sql_query::Value::Integer(1)])
            .expect("the write is accepted");
        let resp = OutgoingResponse::new(Fields::new());
        resp.set_status_code(200).unwrap();
        let body = resp.body().unwrap();
        ResponseOutparam::set(outparam, Ok(resp));
        let stream = body.write().unwrap();
        stream.blocking_write_and_flush(b"written\n").unwrap();
        drop(stream);
        OutgoingBody::finish(body, None).unwrap();
        panic!("boatramp test trap after a sql write and a response");
    }
}

export!(Component);
