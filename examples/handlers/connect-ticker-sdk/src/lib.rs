//! The Connect ticker on the boatramp SDK: `Subscribe` streams `count` ticks (`seq` 1..=count;
//! 3 when `count` is 0, at most 100), each flushed as it is sent, then ends the stream cleanly.

use boatramp_connect_services::connect::ticker::v1::{SubscribeRequest, Tick, Ticker};
use boatramp_sdk::Ctx;
use boatramp_sdk::connect::{Sender, Status};

/// The tick count when the request asks for 0.
const DEFAULT_TICKS: u32 = 3;
/// The most ticks one subscription emits.
const MAX_TICKS: u32 = 100;

struct Ticks;

impl Ticker for Ticks {
    fn subscribe(
        &self,
        _ctx: &Ctx,
        request: SubscribeRequest,
        out: &mut Sender<'_, Tick>,
    ) -> Result<(), Status> {
        let count = match request.count {
            0 => DEFAULT_TICKS,
            n if n > MAX_TICKS => {
                return Err(Status::invalid_argument(format!(
                    "count is at most {MAX_TICKS}"
                )));
            }
            n => n,
        };
        for seq in 1..=i64::from(count) {
            out.send(&Tick {
                seq,
                note: format!("tick {seq} of {count}"),
            })?;
        }
        Ok(())
    }
}

// `authorize` is required: a service is never public by omission.
boatramp_connect_services::serve_connect_ticker_v1_ticker!(Ticks, authorize = "public");
