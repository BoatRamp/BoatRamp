//! A duplex session on the boatramp SDK: each inbound frame is echoed back as `echo#<n>:<frame>`,
//! where `n` counts frames across re-entries (restored from the checkpoint — nothing in memory
//! survives a re-entry); a `cancel` frame closes the session.

use boatramp_sdk::Result;
use boatramp_sdk::session::{self, SessionInput};

#[boatramp_sdk::session]
fn echo(input: SessionInput) -> Result<()> {
    // The checkpoint is the count as 4 little-endian bytes (the raw fixture's format).
    let mut count = match input.resumed.as_deref() {
        Some(&[a, b, c, d]) => u32::from_le_bytes([a, b, c, d]),
        _ => 0,
    };
    for frame in input.frames() {
        if frame == b"cancel" {
            session::close("client cancel")?;
            return Ok(());
        }
        count += 1;
        let mut out = format!("echo#{count}:").into_bytes();
        out.extend_from_slice(frame);
        session::send(&out)?;
    }
    session::checkpoint(&count.to_le_bytes())?;
    Ok(())
}
