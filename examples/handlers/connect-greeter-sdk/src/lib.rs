//! The Connect greeter on the boatramp SDK: `SayHello` answers `hello, <name>!` (`hello, world!`
//! for an empty name), over Connect unary, Connect streaming or gRPC-web, in protobuf or JSON.

use boatramp_connect_services::connect::greeter::v1::{Greeter, SayHelloRequest, SayHelloResponse};
use boatramp_sdk::Ctx;
use boatramp_sdk::connect::Status;

struct Hello;

impl Greeter for Hello {
    fn say_hello(&self, _ctx: &Ctx, request: SayHelloRequest) -> Result<SayHelloResponse, Status> {
        if request.name.len() > 256 {
            return Err(Status::invalid_argument("name is longer than 256 bytes"));
        }
        let name = if request.name.is_empty() {
            "world"
        } else {
            &request.name
        };
        Ok(SayHelloResponse {
            greeting: format!("hello, {name}!"),
        })
    }
}

// `authorize` is required (a service is never public by omission); further route arguments apply to
// every RPC, as on `#[handler]` (`caller = required`, …).
boatramp_connect_services::serve_connect_greeter_v1_greeter!(Hello, authorize = "public");
