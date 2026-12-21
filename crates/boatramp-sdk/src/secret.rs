//! Values that must never leak: secrets read from the host, credentials the guest hands it, and
//! tokens it mints.
//!
//! [`SecretBytes`] and [`SecretString`] own their bytes, print as `[redacted]` in `Debug` (they
//! deliberately do not implement `Display`), and overwrite their memory with zeros when dropped.
//! Reading the value is always an explicit [`expose`](SecretBytes::expose), so it shows up in
//! review.
//!
//! ```ignore
//! let key = boatramp_sdk::secrets::get("stripe_key")?.ok_or_else(|| Error::internal("unset"))?;
//! let header = format!("Bearer {}", key.expose_str()?);
//! ```

use crate::error::{Error, Result};

/// Overwrite `buf` with zeros in a way the optimizer may not elide.
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference into `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Secret bytes: redacted in `Debug`, zeroed on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wrap `bytes` (they are zeroed when this value is dropped).
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// The secret bytes. Every read of a secret goes through this call.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The secret as UTF-8 text.
    pub fn expose_str(&self) -> Result<&str> {
        std::str::from_utf8(&self.0).map_err(|_| Error::internal("the secret is not UTF-8"))
    }

    /// The length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes([redacted])")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

/// Secret text: redacted in `Debug`, zeroed on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap `text` (it is zeroed when this value is dropped).
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The secret text. Every read of a secret goes through this call.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString([redacted])")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // SAFETY: zeros are valid UTF-8, so the String stays well-formed.
        wipe(unsafe { self.0.as_bytes_mut() });
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_never_print() {
        let b = SecretBytes::new(b"hunter2".to_vec());
        let s = SecretString::new("hunter2");
        assert_eq!(format!("{b:?}"), "SecretBytes([redacted])");
        assert_eq!(format!("{s:?}"), "SecretString([redacted])");
        assert!(!format!("{b:?}{s:?}").contains("hunter2"));
        assert_eq!(b.expose(), b"hunter2");
        assert_eq!(s.expose(), "hunter2");
    }

    #[test]
    fn wipe_zeroes() {
        let mut v = b"secret".to_vec();
        wipe(&mut v);
        assert_eq!(v, vec![0; 6]);
    }
}
