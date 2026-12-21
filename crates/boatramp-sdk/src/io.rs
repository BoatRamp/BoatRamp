//! `io` — byte streams (`wasi:io/streams`) as [`std::io::Read`] / [`std::io::Write`].
//!
//! A TCP connection ([`tcp`](crate::tcp)) hands the component an input and an output stream. These
//! wrappers block until bytes are available or written (`wasi:io` pollables stay internal), and
//! map a closed stream to end-of-file / [`std::io::ErrorKind::BrokenPipe`].

/// The read half of a byte stream. `read` returns `Ok(0)` once the peer closed its side.
pub struct InputStream {
    #[cfg(target_arch = "wasm32")]
    inner: Option<crate::raw::wasi::io::streams::InputStream>,
    #[cfg(not(target_arch = "wasm32"))]
    _off_host: (),
}

/// The write half of a byte stream; every `write` is flushed before it returns.
pub struct OutputStream {
    #[cfg(target_arch = "wasm32")]
    inner: Option<crate::raw::wasi::io::streams::OutputStream>,
    #[cfg(not(target_arch = "wasm32"))]
    _off_host: (),
}

impl std::fmt::Debug for InputStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputStream").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for OutputStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputStream").finish_non_exhaustive()
    }
}

/// The largest chunk read or written per host call.
#[cfg(target_arch = "wasm32")]
const CHUNK: usize = 64 * 1024;

#[cfg(target_arch = "wasm32")]
impl InputStream {
    pub(crate) fn from_raw(inner: crate::raw::wasi::io::streams::InputStream) -> Self {
        Self { inner: Some(inner) }
    }
}

#[cfg(target_arch = "wasm32")]
impl OutputStream {
    pub(crate) fn from_raw(inner: crate::raw::wasi::io::streams::OutputStream) -> Self {
        Self { inner: Some(inner) }
    }
}

impl InputStream {
    /// The next chunk of at most `max` bytes, blocking until one is available; `None` once the
    /// stream ended.
    pub fn read_chunk(&mut self, max: usize) -> std::io::Result<Option<Vec<u8>>> {
        #[cfg(target_arch = "wasm32")]
        {
            use crate::raw::wasi::io::streams::StreamError;
            loop {
                let Some(s) = self.inner.as_ref() else {
                    return Ok(None);
                };
                match s.blocking_read(max.clamp(1, CHUNK) as u64) {
                    // A zero-byte read is a spurious wake-up, not EOF: keep waiting.
                    Ok(bytes) if bytes.is_empty() => continue,
                    Ok(bytes) => return Ok(Some(bytes)),
                    Err(StreamError::Closed) => {
                        self.inner = None;
                        return Ok(None);
                    }
                    Err(StreamError::LastOperationFailed(e)) => {
                        self.inner = None;
                        return Err(std::io::Error::other(e.to_debug_string()));
                    }
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = max;
            Ok(None)
        }
    }
}

impl std::io::Read for InputStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.read_chunk(buf.len())? {
            Some(chunk) => {
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                Ok(n)
            }
            None => Ok(0),
        }
    }
}

impl std::io::Write for OutputStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        #[cfg(target_arch = "wasm32")]
        {
            use crate::raw::wasi::io::streams::StreamError;
            let Some(s) = self.inner.as_ref() else {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            };
            let n = buf.len().min(4096);
            match s.blocking_write_and_flush(&buf[..n]) {
                Ok(()) => Ok(n),
                Err(StreamError::Closed) => {
                    self.inner = None;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "the peer closed the stream",
                    ))
                }
                Err(StreamError::LastOperationFailed(e)) => {
                    self.inner = None;
                    Err(std::io::Error::other(e.to_debug_string()))
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = buf;
            Err(std::io::Error::other(
                "wasi:io streams are only available inside a boatramp host",
            ))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // Every write is already flushed.
        Ok(())
    }
}
