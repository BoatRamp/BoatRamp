//! One newline-terminated message over a Unix stream, with file descriptors attached
//! (`SCM_RIGHTS`): how the relay and the node pass listening sockets to each other, so a relay's
//! ports stay held while it restarts or hands over (see `control`).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// The most descriptors one message carries (below the kernel's `SCM_MAX_FD`, 253).
pub const MAX_FDS: usize = 240;
/// The largest message accepted.
const MAX_MESSAGE: usize = 16 * 1024 * 1024;

/// Send `line` (a newline is appended) with `fds` attached to its first byte.
pub fn send(stream: &UnixStream, line: &[u8], fds: &[RawFd]) -> std::io::Result<()> {
    assert!(
        fds.len() <= MAX_FDS,
        "at most MAX_FDS descriptors per message"
    );
    let mut data = line.to_vec();
    data.push(b'\n');
    let mut sent = 0;
    let mut first = true;
    while sent < data.len() {
        let n = sendmsg(
            stream.as_raw_fd(),
            &data[sent..],
            if first { fds } else { &[] },
        )?;
        first = false;
        sent += n;
    }
    Ok(())
}

/// Receive one newline-terminated message and every descriptor attached to it.
pub fn recv(stream: &UnixStream) -> std::io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut data = Vec::new();
    let mut fds = Vec::new();
    loop {
        let mut buf = [0u8; 64 * 1024];
        let n = recvmsg(stream.as_raw_fd(), &mut buf, &mut fds)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the peer closed the connection",
            ));
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.iter().position(|b| *b == b'\n') {
            data.truncate(end);
            return Ok((data, fds));
        }
        if data.len() > MAX_MESSAGE {
            return Err(std::io::Error::other("control message too large"));
        }
    }
}

/// Whether `fd` is a listening TCP socket bound exactly as the listener `key` says
/// (`policy::listen_key`: its address, port and — on Linux — interface). A descriptor that is
/// anything else (a connected stream, another port's socket, a file) is never held or handed on.
pub fn listens_for(fd: std::os::fd::BorrowedFd<'_>, key: &str) -> bool {
    let mut parts = key.split('|');
    let (Some(device), Some(addr), Some(port), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (Ok(addr), Ok(port)) = (addr.parse::<std::net::IpAddr>(), port.parse::<u16>()) else {
        return false;
    };
    let sock = socket2::SockRef::from(&fd);
    if sock.r#type().ok() != Some(socket2::Type::STREAM) {
        return false;
    }
    let bound = sock.local_addr().ok().and_then(|a| a.as_socket());
    if bound != Some(std::net::SocketAddr::new(addr, port)) {
        return false;
    }
    // Listening (Linux: SO_ACCEPTCONN; elsewhere, where that option is not reported: a stream
    // socket with no peer).
    #[cfg(target_os = "linux")]
    let listening = accepts_connections(fd.as_raw_fd()) && in_own_netns(fd.as_raw_fd());
    #[cfg(not(target_os = "linux"))]
    let listening = sock.peer_addr().is_err();
    if !listening {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let bound_device = sock.device().ok().flatten().unwrap_or_default();
        if bound_device != device.as_bytes() {
            return false;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = device;
    true
}

/// Whether the socket lives in this process's network namespace: a listener from another
/// namespace would accept connections that never cross the compute bridge this node guards.
///
/// Compared by the namespace cookie (`SO_NETNS_COOKIE`, Linux 5.14+, no privilege needed) of the
/// socket and of a socket made here; on an older kernel by the namespace inode (`SIOCGSKNS` vs
/// `/proc/self/ns/net`, which needs `CAP_NET_ADMIN`). Neither available: refused (the relay then
/// binds its ports itself instead of taking the descriptor).
#[cfg(target_os = "linux")]
fn in_own_netns(fd: RawFd) -> bool {
    match (netns_cookie(fd), own_netns_cookie()) {
        (Ok(theirs), Ok(ours)) => return theirs == ours,
        (Err(e), _) | (_, Err(e)) if e.raw_os_error() != Some(libc::ENOPROTOOPT) => return false,
        _ => {}
    }
    netns_inode(fd).is_some_and(|theirs| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self/ns/net").is_ok_and(|m| (m.dev(), m.ino()) == theirs)
    })
}

#[cfg(target_os = "linux")]
fn netns_cookie(fd: RawFd) -> std::io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `cookie`.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            (&raw mut cookie).cast(),
            &mut len,
        )
    };
    if r == 0 {
        Ok(cookie)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The cookie of this process's (this thread's) network namespace, from a socket made here.
#[cfg(target_os = "linux")]
fn own_netns_cookie() -> std::io::Result<u64> {
    let probe = std::os::unix::net::UnixDatagram::unbound()?;
    netns_cookie(probe.as_raw_fd())
}

#[cfg(target_os = "linux")]
fn netns_inode(fd: RawFd) -> Option<(u64, u64)> {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    /// `SIOCGSKNS` (linux/sockios.h): a descriptor of the socket's network namespace.
    const SIOCGSKNS: libc::c_ulong = 0x894C;
    // SAFETY: SIOCGSKNS takes no argument and returns a new descriptor or -1.
    let ns = unsafe { libc::ioctl(fd, SIOCGSKNS as _) };
    if ns < 0 {
        return None;
    }
    // SAFETY: `ns` was just returned by the ioctl and is owned here.
    let ns = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(ns) });
    ns.metadata().ok().map(|m| (m.dev(), m.ino()))
}

/// `SO_ACCEPTCONN`: whether the socket is listening.
#[cfg(target_os = "linux")]
fn accepts_connections(fd: RawFd) -> bool {
    let mut on: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `on`.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&raw mut on).cast(),
            &mut len,
        )
    };
    r == 0 && on != 0
}

fn cmsg_space() -> usize {
    // SAFETY: CMSG_SPACE is a pure size computation.
    unsafe { libc::CMSG_SPACE((MAX_FDS * std::mem::size_of::<RawFd>()) as u32) as usize }
}

fn sendmsg(sock: RawFd, data: &[u8], fds: &[RawFd]) -> std::io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut control = vec![0u8; cmsg_space()];
    // SAFETY: msghdr is plain data; every pointer set below stays valid for the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        let bytes = std::mem::size_of_val(fds);
        // SAFETY: `control` is sized by CMSG_SPACE for MAX_FDS descriptors (>= fds.len()); the
        // CMSG_* macros address within it.
        unsafe {
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(bytes as u32) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(bytes as u32) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr(),
                libc::CMSG_DATA(cmsg).cast::<RawFd>(),
                fds.len(),
            );
        }
    }
    loop {
        // SAFETY: `msg` points at live buffers.
        let n = unsafe { libc::sendmsg(sock, &msg, 0) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

fn recvmsg(sock: RawFd, buf: &mut [u8], fds: &mut Vec<OwnedFd>) -> std::io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = vec![0u8; cmsg_space()];
    // SAFETY: as in `sendmsg`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as _;
    let n = loop {
        // SAFETY: `msg` points at live buffers. MSG_CMSG_CLOEXEC: received descriptors never leak
        // into a child.
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;
        let n = unsafe { libc::recvmsg(sock, &mut msg, flags) };
        if n >= 0 {
            break n as usize;
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    // SAFETY: walking the control messages the kernel filled in.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let payload = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let count = payload / std::mem::size_of::<RawFd>();
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for i in 0..count {
                    fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(std::io::Error::other("descriptors truncated"));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_named_listening_socket_passes() {
        use std::os::fd::AsFd;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let key = format!("|127.0.0.1|{port}");
        assert!(listens_for(l.as_fd(), &key));
        assert!(!listens_for(
            l.as_fd(),
            &format!("|127.0.0.1|{}", port.wrapping_add(1))
        ));
        assert!(!listens_for(l.as_fd(), &format!("|127.0.0.2|{port}")));
        assert!(!listens_for(l.as_fd(), "garbage"));
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (accepted, _) = l.accept().unwrap();
        let peer_key = format!("|127.0.0.1|{}", stream.local_addr().unwrap().port());
        assert!(
            !listens_for(stream.as_fd(), &peer_key),
            "a connected stream is no listener"
        );
        assert!(
            !listens_for(accepted.as_fd(), &key),
            "an accepted stream is no listener"
        );
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(!listens_for(file.as_fd(), &key));
        #[cfg(target_os = "linux")]
        assert!(
            !listens_for(l.as_fd(), &format!("eth9|127.0.0.1|{port}")),
            "another device"
        );
        drop(accepted);
    }

    /// A listening socket from another network namespace is refused (Linux, needs the right to
    /// create one: skipped where `unshare` is not permitted).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_listener_from_another_netns_is_refused() {
        use std::os::fd::AsFd;
        let made = std::thread::spawn(|| {
            // SAFETY: unshare of this thread's network namespace only.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return None;
            }
            Some(std::net::TcpListener::bind("0.0.0.0:0").unwrap())
        })
        .join()
        .unwrap();
        let Some(foreign) = made else {
            eprintln!("skipped: no permission to create a network namespace");
            return;
        };
        let port = foreign.local_addr().unwrap().port();
        assert!(!listens_for(foreign.as_fd(), &format!("|0.0.0.0|{port}")));
        let own = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let own_port = own.local_addr().unwrap().port();
        assert!(listens_for(own.as_fd(), &format!("|0.0.0.0|{own_port}")));
    }

    #[test]
    fn a_message_carries_its_descriptors() {
        let (a, b) = UnixStream::pair().unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        send(&a, br#"{"fds":["x"]}"#, &[l.as_raw_fd()]).unwrap();
        drop(l);
        let (line, fds) = recv(&b).unwrap();
        assert_eq!(line, br#"{"fds":["x"]}"#);
        assert_eq!(fds.len(), 1);
        // The received descriptor is the same listening socket: the port is still held.
        let got = std::net::TcpListener::from(fds.into_iter().next().unwrap());
        assert_eq!(got.local_addr().unwrap().port(), port);
        assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_err());
    }
}
