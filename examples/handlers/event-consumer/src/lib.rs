//! A messaging consumer on the boatramp SDK: the host calls it once per delivered message. It
//! counts deliveries in the `kv` store, keyed by topic (so a test can observe at-least-once
//! delivery); a message whose payload is exactly `fail` returns an error — exercising the
//! redelivery + dead-letter path. The host scopes the bucket to the consumer's namespace
//! (`hkv/{scope}/`).
//!
//! It declares no HTTP handler, so the component exposes ONLY the messaging-handler entry point.

use boatramp_sdk::messaging::Delivered;
use boatramp_sdk::{Error, Result, consumer, kv};

#[consumer]
fn handle(msg: Delivered) -> Result<()> {
    // A poison-pill payload always fails, so the dispatcher retries it and eventually
    // dead-letters it.
    if msg.data() == b"fail" {
        return Err(Error::internal("intentional consumer failure"));
    }
    let bucket = kv::open_default().map_err(|e| Error::internal(format!("open: {e:?}")))?;
    // One counter per topic, so a test can assert how many messages of each topic were delivered
    // (incremented once per successful handle).
    bucket
        .increment(&format!("delivered/{}", msg.topic()), 1)
        .map_err(|e| Error::internal(format!("increment: {e:?}")))?;
    Ok(())
}
