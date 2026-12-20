//! `kv` — the key/value store (`wasi:keyvalue`: store, atomics, batch).
//!
//! The host scopes every bucket to the calling site (and, under tenancy, the tenant): a guest only
//! ever names keys inside its own space. Values are bytes; [`Bucket::get_json`] /
//! [`Bucket::set_json`] carry serde values, and [`Bucket::increment`] is an atomic counter.
//!
//! ```ignore
//! use boatramp_sdk::kv;
//!
//! let bucket = kv::open_default()?;
//! let hits = bucket.increment("hits", 1)?;
//! bucket.set_json("last", &serde_json::json!({ "hits": hits }))?;
//! ```

use crate::error::{Error, Result};

/// Why a key/value operation failed (the `wasi:keyvalue` `error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KvError {
    /// No bucket is bound under the requested name.
    NoSuchStore,
    /// The key/value capability was not granted to this component.
    AccessDenied,
    /// Any other backend error.
    Other(String),
}

impl std::fmt::Display for KvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSuchStore => write!(f, "no such key/value store"),
            Self::AccessDenied => write!(f, "key/value capability not granted"),
            Self::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for KvError {}

impl From<KvError> for Error {
    fn from(e: KvError) -> Self {
        Self::Kv(e)
    }
}

/// One page of keys and the cursor to resume after (`None` when the listing is exhausted).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct KeyPage {
    /// The keys of this page.
    pub keys: Vec<String>,
    /// Pass to [`Bucket::list_keys`] for the next page; `None` when exhausted.
    pub cursor: Option<u64>,
}

/// An open bucket.
pub struct Bucket {
    #[cfg(target_arch = "wasm32")]
    inner: crate::raw::wasi::keyvalue::store::Bucket,
    #[cfg(not(target_arch = "wasm32"))]
    _off_host: (),
}

impl std::fmt::Debug for Bucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bucket").finish_non_exhaustive()
    }
}

/// Open the bucket bound under `name` (`""` is the component's default bucket).
pub fn open(name: &str) -> Result<Bucket, KvError> {
    host::open(name)
}

/// Open the default bucket (`""`).
pub fn open_default() -> Result<Bucket, KvError> {
    open("")
}

impl Bucket {
    /// The value under `key` (`None` when absent).
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>, KvError> {
        host::get(self, key)
    }

    /// The value under `key` as UTF-8 text.
    pub fn get_text(&self, key: &str) -> Result<Option<String>> {
        self.get(key)?
            .map(|b| {
                String::from_utf8(b)
                    .map_err(|e| Error::internal(format!("kv value `{key}` is not UTF-8: {e}")))
            })
            .transpose()
    }

    /// The value under `key` parsed as JSON.
    pub fn get_json<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        Ok(match self.get(key)? {
            Some(b) => Some(serde_json::from_slice(&b)?),
            None => None,
        })
    }

    /// Set `key` to `value`.
    pub fn set(&self, key: &str, value: impl AsRef<[u8]>) -> Result<(), KvError> {
        host::set(self, key, value.as_ref())
    }

    /// Set `key` to `value` serialized as JSON.
    pub fn set_json<T: serde::Serialize + ?Sized>(&self, key: &str, value: &T) -> Result<()> {
        Ok(self.set(key, serde_json::to_vec(value)?)?)
    }

    /// Delete `key` (absent is not an error).
    pub fn delete(&self, key: &str) -> Result<(), KvError> {
        host::delete(self, key)
    }

    /// Whether `key` exists.
    pub fn exists(&self, key: &str) -> Result<bool, KvError> {
        host::exists(self, key)
    }

    /// One page of keys, resuming after `cursor` (`None` = from the start).
    pub fn list_keys(&self, cursor: Option<u64>) -> Result<KeyPage, KvError> {
        host::list_keys(self, cursor)
    }

    /// Every key (pages through [`list_keys`](Self::list_keys) until exhausted).
    pub fn keys(&self) -> Result<Vec<String>, KvError> {
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.list_keys(cursor)?;
            out.extend(page.keys);
            match page.cursor {
                Some(c) if Some(c) != cursor => cursor = Some(c),
                _ => return Ok(out),
            }
        }
    }

    /// Atomically add `delta` to the counter under `key` (created at `delta` when absent); the new
    /// value.
    pub fn increment(&self, key: &str, delta: u64) -> Result<u64, KvError> {
        host::increment(self, key, delta)
    }

    /// Several values at once, in `keys` order (`None` for an absent key).
    pub fn get_many<S: AsRef<str>>(&self, keys: &[S]) -> Result<Vec<Option<Vec<u8>>>, KvError> {
        let keys: Vec<String> = keys.iter().map(|k| k.as_ref().to_string()).collect();
        host::get_many(self, keys)
    }

    /// Set several keys at once.
    pub fn set_many<K, V>(&self, entries: impl IntoIterator<Item = (K, V)>) -> Result<(), KvError>
    where
        K: Into<String>,
        V: Into<Vec<u8>>,
    {
        host::set_many(
            self,
            entries
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }

    /// Delete several keys at once.
    pub fn delete_many<S: AsRef<str>>(&self, keys: &[S]) -> Result<(), KvError> {
        let keys: Vec<String> = keys.iter().map(|k| k.as_ref().to_string()).collect();
        host::delete_many(self, keys)
    }
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{Bucket, KeyPage, KvError};
    use crate::raw::wasi::keyvalue::{atomics, batch, store};

    fn err(e: store::Error) -> KvError {
        match e {
            store::Error::NoSuchStore => KvError::NoSuchStore,
            store::Error::AccessDenied => KvError::AccessDenied,
            store::Error::Other(m) => KvError::Other(m),
        }
    }

    pub(super) fn open(name: &str) -> Result<Bucket, KvError> {
        store::open(name).map(|inner| Bucket { inner }).map_err(err)
    }
    pub(super) fn get(b: &Bucket, key: &str) -> Result<Option<Vec<u8>>, KvError> {
        b.inner.get(key).map_err(err)
    }
    pub(super) fn set(b: &Bucket, key: &str, value: &[u8]) -> Result<(), KvError> {
        b.inner.set(key, value).map_err(err)
    }
    pub(super) fn delete(b: &Bucket, key: &str) -> Result<(), KvError> {
        b.inner.delete(key).map_err(err)
    }
    pub(super) fn exists(b: &Bucket, key: &str) -> Result<bool, KvError> {
        b.inner.exists(key).map_err(err)
    }
    pub(super) fn list_keys(b: &Bucket, cursor: Option<u64>) -> Result<KeyPage, KvError> {
        b.inner
            .list_keys(cursor)
            .map(|r| KeyPage {
                keys: r.keys,
                cursor: r.cursor,
            })
            .map_err(err)
    }
    pub(super) fn increment(b: &Bucket, key: &str, delta: u64) -> Result<u64, KvError> {
        atomics::increment(&b.inner, key, delta).map_err(err)
    }
    pub(super) fn get_many(b: &Bucket, keys: Vec<String>) -> Result<Vec<Option<Vec<u8>>>, KvError> {
        let found = batch::get_many(&b.inner, &keys).map_err(err)?;
        Ok(found.into_iter().map(|e| e.map(|(_, v)| v)).collect())
    }
    pub(super) fn set_many(b: &Bucket, entries: Vec<(String, Vec<u8>)>) -> Result<(), KvError> {
        batch::set_many(&b.inner, &entries).map_err(err)
    }
    pub(super) fn delete_many(b: &Bucket, keys: Vec<String>) -> Result<(), KvError> {
        batch::delete_many(&b.inner, &keys).map_err(err)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{Bucket, KeyPage, KvError};

    fn off<T>() -> Result<T, KvError> {
        Err(KvError::Other(
            "wasi:keyvalue is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn open(_: &str) -> Result<Bucket, KvError> {
        off()
    }
    pub(super) fn get(_: &Bucket, _: &str) -> Result<Option<Vec<u8>>, KvError> {
        off()
    }
    pub(super) fn set(_: &Bucket, _: &str, _: &[u8]) -> Result<(), KvError> {
        off()
    }
    pub(super) fn delete(_: &Bucket, _: &str) -> Result<(), KvError> {
        off()
    }
    pub(super) fn exists(_: &Bucket, _: &str) -> Result<bool, KvError> {
        off()
    }
    pub(super) fn list_keys(_: &Bucket, _: Option<u64>) -> Result<KeyPage, KvError> {
        off()
    }
    pub(super) fn increment(_: &Bucket, _: &str, _: u64) -> Result<u64, KvError> {
        off()
    }
    pub(super) fn get_many(_: &Bucket, _: Vec<String>) -> Result<Vec<Option<Vec<u8>>>, KvError> {
        off()
    }
    pub(super) fn set_many(_: &Bucket, _: Vec<(String, Vec<u8>)>) -> Result<(), KvError> {
        off()
    }
    pub(super) fn delete_many(_: &Bucket, _: Vec<String>) -> Result<(), KvError> {
        off()
    }
}
