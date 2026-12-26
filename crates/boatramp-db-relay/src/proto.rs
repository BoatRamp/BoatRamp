//! The first bytes of a database session, read far enough to check WHO the client asks to log in
//! as — never further (authentication itself stays between client and server, end to end).

use std::collections::BTreeMap;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The largest first message accepted from a client (a Postgres startup packet or a MySQL
/// handshake response is a few hundred bytes).
pub const MAX_FIRST_MESSAGE: usize = 16 * 1024;

const PG_SSL_REQUEST: u32 = 80_877_103;
const PG_GSSENC_REQUEST: u32 = 80_877_104;
const PG_CANCEL_REQUEST: u32 = 80_877_102;
const PG_PROTOCOL_3: u32 = 196_608;

/// What a client's opening asked for.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opening {
    /// A Postgres startup packet: its parameters (`user`, `database`, …).
    PgStartup(BTreeMap<String, String>),
    /// A Postgres cancel request (carries a backend secret; harmless to forward).
    PgCancel,
    /// A MySQL handshake response naming `user`.
    MysqlLogin { user: String },
    /// A MySQL client switching to TLS: the login is not visible to the relay.
    MysqlTls,
}

/// Why an opening was refused.
#[non_exhaustive]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtoError {
    /// Not a message this relay understands.
    #[error("malformed opening: {0}")]
    Malformed(&'static str),
    /// Bigger than [`MAX_FIRST_MESSAGE`].
    #[error("opening too large")]
    TooLarge,
    /// The connection ended early.
    #[error("connection closed during the opening")]
    Closed,
}

impl From<std::io::Error> for ProtoError {
    fn from(_: std::io::Error) -> Self {
        Self::Closed
    }
}

/// Read a Postgres client's opening from `client`, answering an SSL / GSS encryption request
/// with `N` (plaintext: the managed servers serve plaintext on the compute network), and return
/// the raw bytes of the startup (or cancel) message to forward plus what it asked for.
pub async fn read_pg_opening<S>(client: &mut S) -> Result<(Vec<u8>, Opening), ProtoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    for _ in 0..3 {
        let len = client.read_u32().await? as usize;
        if !(8..=MAX_FIRST_MESSAGE).contains(&len) {
            return Err(if len > MAX_FIRST_MESSAGE {
                ProtoError::TooLarge
            } else {
                ProtoError::Malformed("length")
            });
        }
        let mut body = vec![0u8; len - 4];
        client.read_exact(&mut body).await?;
        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        let mut raw = (len as u32).to_be_bytes().to_vec();
        raw.extend_from_slice(&body);
        match code {
            PG_SSL_REQUEST | PG_GSSENC_REQUEST if len == 8 => {
                client.write_all(b"N").await?;
            }
            PG_CANCEL_REQUEST if len == 16 => return Ok((raw, Opening::PgCancel)),
            PG_PROTOCOL_3 => return Ok((raw, Opening::PgStartup(pg_params(&body[4..])?))),
            _ => return Err(ProtoError::Malformed("startup code")),
        }
    }
    Err(ProtoError::Malformed("too many encryption requests"))
}

/// The `key\0value\0…\0` parameters of a startup packet.
fn pg_params(mut b: &[u8]) -> Result<BTreeMap<String, String>, ProtoError> {
    let mut out = BTreeMap::new();
    loop {
        let end = b
            .iter()
            .position(|c| *c == 0)
            .ok_or(ProtoError::Malformed("parameters"))?;
        if end == 0 {
            return Ok(out);
        }
        let key = String::from_utf8_lossy(&b[..end]).into_owned();
        b = &b[end + 1..];
        let vend = b
            .iter()
            .position(|c| *c == 0)
            .ok_or(ProtoError::Malformed("parameter value"))?;
        out.insert(key, String::from_utf8_lossy(&b[..vend]).into_owned());
        b = &b[vend + 1..];
    }
}

/// One MySQL packet (`len[3] seq[1] payload`), raw.
pub async fn read_mysql_packet<S: AsyncRead + Unpin>(s: &mut S) -> Result<Vec<u8>, ProtoError> {
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    let len = usize::from(head[0]) | (usize::from(head[1]) << 8) | (usize::from(head[2]) << 16);
    if len > MAX_FIRST_MESSAGE {
        return Err(ProtoError::TooLarge);
    }
    let mut raw = head.to_vec();
    raw.resize(4 + len, 0);
    s.read_exact(&mut raw[4..]).await?;
    Ok(raw)
}

const CLIENT_SSL: u32 = 0x0800;
const CLIENT_PROTOCOL_41: u32 = 0x0200;

/// What a MySQL client's first packet (after the server greeting) asks for.
pub fn mysql_opening(packet: &[u8]) -> Result<Opening, ProtoError> {
    let p = packet
        .get(4..)
        .ok_or(ProtoError::Malformed("mysql packet"))?;
    let caps = u32::from_le_bytes(
        p.get(..4)
            .ok_or(ProtoError::Malformed("capabilities"))?
            .try_into()
            .map_err(|_| ProtoError::Malformed("capabilities"))?,
    );
    if caps & CLIENT_PROTOCOL_41 == 0 {
        return Err(ProtoError::Malformed("pre-4.1 handshake"));
    }
    // A client that asks for TLS hides its real login inside the TLS session. Any packet
    // carrying CLIENT_SSL counts as that — also a full-length one with a (decoy) user after the
    // fixed part, which a server may still treat as the start of TLS.
    if caps & CLIENT_SSL != 0 {
        return Ok(Opening::MysqlTls);
    }
    let rest = p.get(32..).ok_or(ProtoError::Malformed("handshake"))?;
    let end = rest
        .iter()
        .position(|c| *c == 0)
        .ok_or(ProtoError::Malformed("user"))?;
    Ok(Opening::MysqlLogin {
        user: String::from_utf8_lossy(&rest[..end]).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn startup(params: &[(&str, &str)]) -> Vec<u8> {
        let mut body = PG_PROTOCOL_3.to_be_bytes().to_vec();
        for (k, v) in params {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);
        let mut out = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    #[tokio::test]
    async fn a_pg_startup_is_read_after_answering_an_ssl_request() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let mut sent = 8u32.to_be_bytes().to_vec();
        sent.extend_from_slice(&PG_SSL_REQUEST.to_be_bytes());
        let pkt = startup(&[("user", "acme_rt"), ("database", "app_acme")]);
        sent.extend_from_slice(&pkt);
        a.write_all(&sent).await.unwrap();
        let (raw, opening) = read_pg_opening(&mut b).await.unwrap();
        assert_eq!(raw, pkt, "the startup is forwarded byte for byte");
        let Opening::PgStartup(p) = opening else {
            panic!("startup expected")
        };
        assert_eq!(p["user"], "acme_rt");
        assert_eq!(p["database"], "app_acme");
        let mut n = [0u8; 1];
        a.read_exact(&mut n).await.unwrap();
        assert_eq!(&n, b"N", "the SSL request was answered with N");
    }

    #[tokio::test]
    async fn malformed_and_oversized_openings_are_refused() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&(1_000_000u32).to_be_bytes()).await.unwrap();
        assert_eq!(read_pg_opening(&mut b).await, Err(ProtoError::TooLarge));
        let (mut a, mut b) = tokio::io::duplex(64);
        let mut m = 8u32.to_be_bytes().to_vec();
        m.extend_from_slice(&7u32.to_be_bytes());
        a.write_all(&m).await.unwrap();
        assert!(matches!(
            read_pg_opening(&mut b).await,
            Err(ProtoError::Malformed(_))
        ));
    }

    #[test]
    fn a_mysql_handshake_response_names_its_user() {
        let mut p = (CLIENT_PROTOCOL_41 | 0x8000).to_le_bytes().to_vec();
        p.extend_from_slice(&[0u8; 28]);
        p.extend_from_slice(b"acme_app\0");
        p.extend_from_slice(&[20u8]);
        let mut pkt = vec![p.len() as u8, 0, 0, 1];
        pkt.extend_from_slice(&p);
        assert_eq!(
            mysql_opening(&pkt).unwrap(),
            Opening::MysqlLogin {
                user: "acme_app".into()
            }
        );
        let mut ssl = (CLIENT_PROTOCOL_41 | CLIENT_SSL).to_le_bytes().to_vec();
        ssl.extend_from_slice(&[0u8; 28]);
        let mut pkt = vec![32, 0, 0, 1];
        pkt.extend_from_slice(&ssl);
        assert_eq!(mysql_opening(&pkt).unwrap(), Opening::MysqlTls);
        // A full-length response with CLIENT_SSL and a (decoy) user is TLS too: its user is not
        // the login that will be authenticated.
        let mut decoy = (CLIENT_PROTOCOL_41 | CLIENT_SSL).to_le_bytes().to_vec();
        decoy.extend_from_slice(&[0u8; 28]);
        decoy.extend_from_slice(b"acme_app\0");
        let mut pkt = vec![decoy.len() as u8, 0, 0, 1];
        pkt.extend_from_slice(&decoy);
        assert_eq!(mysql_opening(&pkt).unwrap(), Opening::MysqlTls);
    }
}
