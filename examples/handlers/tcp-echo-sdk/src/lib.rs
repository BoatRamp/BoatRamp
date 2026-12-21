//! A raw-TCP echo on the boatramp SDK: every byte the client sends comes back, until it closes.

use boatramp_sdk::tcp::TcpConnection;
use boatramp_sdk::{Error, Result};
use std::io::Write;

#[boatramp_sdk::tcp_connection]
fn echo(mut conn: TcpConnection) -> Result<()> {
    while let Some(bytes) = conn
        .input
        .read_chunk(4096)
        .map_err(|_| Error::internal("read failed"))?
    {
        conn.output.write_all(&bytes).map_err(|e| {
            Error::internal(if e.kind() == std::io::ErrorKind::BrokenPipe {
                "peer closed while writing"
            } else {
                "write failed"
            })
        })?;
    }
    Ok(())
}
