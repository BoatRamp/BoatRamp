//! An IMAP-proxy-shaped listener session on the boatramp SDK: it greets on connect, echoes frames
//! as `GOT:<frame>`, and on `BRIDGE <host> <port>` promotes the connection to a persistent splice
//! with that upstream (after writing a preamble) — or answers `REFUSED` when the host's egress gate
//! refuses it, and carries on.

use boatramp_sdk::Result;
use boatramp_sdk::session::{self, Promote, SessionInput};

const GREETING: &[u8] = b"* OK session-imap-bridge ready\r\n";
const PREAMBLE: &[u8] = b"PREAMBLE\r\n";

#[boatramp_sdk::session]
fn bridge(input: SessionInput) -> Result<()> {
    let mut greeted = matches!(input.resumed.as_deref(), Some([1]));
    if !greeted {
        session::send(GREETING)?;
        greeted = true;
    }
    for frame in input.frames() {
        let line = String::from_utf8_lossy(frame);
        if let Some(rest) = line.trim().strip_prefix("BRIDGE ") {
            let mut parts = rest.split_whitespace();
            let host = parts.next().unwrap_or("");
            let port: u16 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
            match session::promote(Promote::plaintext(host, port).preamble(PREAMBLE)) {
                // Spliced: no further re-entry on this connection.
                Ok(()) => return Ok(()),
                Err(_) => {
                    session::send(b"REFUSED\r\n")?;
                }
            }
            continue;
        }
        let mut out = b"GOT:".to_vec();
        out.extend_from_slice(frame);
        session::send(&out)?;
    }
    session::checkpoint(&[u8::from(greeted)])?;
    Ok(())
}
