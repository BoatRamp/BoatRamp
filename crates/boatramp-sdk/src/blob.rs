//! `blob` — object storage (`wasi:blobstore`, plus the bounded prefix listing of
//! `boatramp:handlers/blob-list`).
//!
//! The host confines every container to the calling site (and tenant): a container name is a
//! single segment inside the component's own space, and an object name is any string inside it.
//!
//! ```ignore
//! use boatramp_sdk::blob;
//!
//! let photos = blob::container("photos")?;
//! photos.put("cat.jpg", &bytes)?;
//! let back = photos.get("cat.jpg")?;
//! let page = photos.list_page(Some("der/"), None, 100)?; // nested keys, resumable
//! ```

use crate::error::{Error, Result};

/// Why a blob operation failed. `wasi:blobstore` reports every failure as one message, kept whole.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlobError {
    /// The host's message.
    Failed(String),
}

impl std::fmt::Display for BlobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for BlobError {}

impl From<BlobError> for Error {
    fn from(e: BlobError) -> Self {
        Self::Blob(e)
    }
}

/// A container's metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContainerInfo {
    /// The container name.
    pub name: String,
    /// Creation time (seconds since the Unix epoch, as the host reports it).
    pub created_at: u64,
}

/// An object's metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ObjectInfo {
    /// The object name.
    pub name: String,
    /// Its container.
    pub container: String,
    /// Creation time (seconds since the Unix epoch, as the host reports it).
    pub created_at: u64,
    /// Size in bytes.
    pub size: u64,
}

/// One bounded page of a listing ([`Container::list_page`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Page {
    /// Container-relative object names (nested keys included).
    pub names: Vec<String>,
    /// An OPAQUE cursor to resume after; `None` once the listing is exhausted.
    pub cursor: Option<String>,
}

/// The error for an object over a read limit.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn too_large(name: &str, size: u64, limit: u64) -> BlobError {
    BlobError::Failed(format!(
        "object `{name}` is {size} bytes, over the {limit}-byte read limit (use get_limited or \
         get_range)"
    ))
}

/// The default read cap of [`Container::get`] (64 MiB).
pub const DEFAULT_READ_LIMIT: u64 = 64 * 1024 * 1024;

/// An open container.
pub struct Container {
    name: String,
    #[cfg(target_arch = "wasm32")]
    inner: crate::raw::wasi::blobstore::container::Container,
}

impl std::fmt::Debug for Container {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Container")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Open the existing container `name`.
pub fn container(name: &str) -> Result<Container, BlobError> {
    host::get_container(name)
}

/// Create the container `name` (an error if it exists).
pub fn create_container(name: &str) -> Result<Container, BlobError> {
    host::create_container(name)
}

/// Open `name`, creating it when it does not exist yet.
pub fn container_or_create(name: &str) -> Result<Container, BlobError> {
    if container_exists(name)? {
        container(name)
    } else {
        create_container(name)
    }
}

/// Delete the container `name` and every object in it.
pub fn delete_container(name: &str) -> Result<(), BlobError> {
    host::delete_container(name)
}

/// Whether the container `name` exists.
pub fn container_exists(name: &str) -> Result<bool, BlobError> {
    host::container_exists(name)
}

/// Copy `(container, object)` to `(container, object)`, overwriting the destination.
pub fn copy(from: (&str, &str), to: (&str, &str)) -> Result<(), BlobError> {
    host::copy_object(from, to)
}

/// Move (rename) `(container, object)` to `(container, object)`, overwriting the destination.
pub fn rename(from: (&str, &str), to: (&str, &str)) -> Result<(), BlobError> {
    host::move_object(from, to)
}

impl Container {
    /// The container name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The container's metadata.
    pub fn info(&self) -> Result<ContainerInfo, BlobError> {
        host::info(self)
    }

    /// The whole object `name`, at most [`DEFAULT_READ_LIMIT`] bytes (a larger object is an error:
    /// use [`get_limited`](Self::get_limited) or read it in ranges with
    /// [`get_range`](Self::get_range)).
    pub fn get(&self, name: &str) -> Result<Vec<u8>, BlobError> {
        self.get_limited(name, DEFAULT_READ_LIMIT)
    }

    /// The whole object `name`, refused (before reading it) when larger than `limit` bytes.
    pub fn get_limited(&self, name: &str, limit: u64) -> Result<Vec<u8>, BlobError> {
        host::get_data(self, name, 0, u64::MAX, limit)
    }

    /// Bytes `start..=end` of the object `name` (inclusive offsets, clamped by the host).
    pub fn get_range(&self, name: &str, start: u64, end: u64) -> Result<Vec<u8>, BlobError> {
        host::get_data(self, name, start, end, u64::MAX)
    }

    /// The object `name` as UTF-8 text.
    pub fn get_text(&self, name: &str) -> Result<String> {
        String::from_utf8(self.get(name)?)
            .map_err(|e| Error::internal(format!("blob `{name}` is not UTF-8: {e}")))
    }

    /// The object `name` parsed as JSON.
    pub fn get_json<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<T> {
        Ok(serde_json::from_slice(&self.get(name)?)?)
    }

    /// Create or replace the object `name`.
    pub fn put(&self, name: &str, data: impl AsRef<[u8]>) -> Result<(), BlobError> {
        host::write_data(self, name, data.as_ref())
    }

    /// Create or replace the object `name` with `value` serialized as JSON.
    pub fn put_json<T: serde::Serialize + ?Sized>(&self, name: &str, value: &T) -> Result<()> {
        Ok(self.put(name, serde_json::to_vec(value)?)?)
    }

    /// Delete the object `name` (absent is not an error).
    pub fn delete(&self, name: &str) -> Result<(), BlobError> {
        host::delete_object(self, name)
    }

    /// Delete several objects.
    pub fn delete_many<S: AsRef<str>>(&self, names: &[S]) -> Result<(), BlobError> {
        host::delete_objects(self, names.iter().map(|n| n.as_ref().to_string()).collect())
    }

    /// Whether the object `name` exists.
    pub fn has(&self, name: &str) -> Result<bool, BlobError> {
        host::has_object(self, name)
    }

    /// The object's metadata.
    pub fn object_info(&self, name: &str) -> Result<ObjectInfo, BlobError> {
        host::object_info(self, name)
    }

    /// Remove every object, keeping the container.
    pub fn clear(&self) -> Result<(), BlobError> {
        host::clear(self)
    }

    /// Every top-level object name (order undefined). For nested keys, a prefix, or bounded
    /// per-call work, use [`list_page`](Self::list_page).
    pub fn list(&self) -> Result<Vec<String>, BlobError> {
        host::list_objects(self)
    }

    /// One bounded page of up to `limit` names under `prefix` (container-relative, nested keys
    /// included), resuming strictly after the opaque cursor `after` of a previous page.
    pub fn list_page(
        &self,
        prefix: Option<&str>,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Page, BlobError> {
        host::list_page(&self.name, prefix, after, limit)
    }
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{BlobError, Container, ContainerInfo, ObjectInfo, Page};
    use crate::raw::boatramp::handlers::blob_list;
    use crate::raw::wasi::blobstore::{blobstore, types};

    fn err(e: String) -> BlobError {
        BlobError::Failed(e)
    }

    fn wrap(name: &str, inner: crate::raw::wasi::blobstore::container::Container) -> Container {
        Container {
            name: name.to_string(),
            inner,
        }
    }

    pub(super) fn get_container(name: &str) -> Result<Container, BlobError> {
        blobstore::get_container(name)
            .map(|c| wrap(name, c))
            .map_err(err)
    }
    pub(super) fn create_container(name: &str) -> Result<Container, BlobError> {
        blobstore::create_container(name)
            .map(|c| wrap(name, c))
            .map_err(err)
    }
    pub(super) fn delete_container(name: &str) -> Result<(), BlobError> {
        blobstore::delete_container(name).map_err(err)
    }
    pub(super) fn container_exists(name: &str) -> Result<bool, BlobError> {
        blobstore::container_exists(name).map_err(err)
    }
    fn id((container, object): (&str, &str)) -> types::ObjectId {
        types::ObjectId {
            container: container.to_string(),
            object: object.to_string(),
        }
    }
    pub(super) fn copy_object(from: (&str, &str), to: (&str, &str)) -> Result<(), BlobError> {
        blobstore::copy_object(&id(from), &id(to)).map_err(err)
    }
    pub(super) fn move_object(from: (&str, &str), to: (&str, &str)) -> Result<(), BlobError> {
        blobstore::move_object(&id(from), &id(to)).map_err(err)
    }
    pub(super) fn info(c: &Container) -> Result<ContainerInfo, BlobError> {
        c.inner
            .info()
            .map(|m| ContainerInfo {
                name: m.name,
                created_at: m.created_at,
            })
            .map_err(err)
    }
    pub(super) fn get_data(
        c: &Container,
        name: &str,
        start: u64,
        end: u64,
        limit: u64,
    ) -> Result<Vec<u8>, BlobError> {
        let value = c.inner.get_data(name, start, end).map_err(err)?;
        let size = value.size();
        if size > limit {
            return Err(super::too_large(name, size, limit));
        }
        types::IncomingValue::incoming_value_consume_sync(value).map_err(err)
    }
    pub(super) fn write_data(c: &Container, name: &str, data: &[u8]) -> Result<(), BlobError> {
        let value = types::OutgoingValue::new_outgoing_value();
        {
            let stream = value
                .outgoing_value_write_body()
                .map_err(|()| err("blob: the value's body stream is unavailable".into()))?;
            for chunk in data.chunks(4096) {
                stream
                    .blocking_write_and_flush(chunk)
                    .map_err(|e| err(format!("blob write: {e:?}")))?;
            }
        }
        c.inner.write_data(name, &value).map_err(err)?;
        types::OutgoingValue::finish(value).map_err(err)
    }
    pub(super) fn delete_object(c: &Container, name: &str) -> Result<(), BlobError> {
        c.inner.delete_object(name).map_err(err)
    }
    pub(super) fn delete_objects(c: &Container, names: Vec<String>) -> Result<(), BlobError> {
        c.inner.delete_objects(&names).map_err(err)
    }
    pub(super) fn has_object(c: &Container, name: &str) -> Result<bool, BlobError> {
        c.inner.has_object(name).map_err(err)
    }
    pub(super) fn object_info(c: &Container, name: &str) -> Result<ObjectInfo, BlobError> {
        c.inner
            .object_info(name)
            .map(|m| ObjectInfo {
                name: m.name,
                container: m.container,
                created_at: m.created_at,
                size: m.size,
            })
            .map_err(err)
    }
    pub(super) fn clear(c: &Container) -> Result<(), BlobError> {
        c.inner.clear().map_err(err)
    }
    pub(super) fn list_objects(c: &Container) -> Result<Vec<String>, BlobError> {
        let names = c.inner.list_objects().map_err(err)?;
        let mut out = Vec::new();
        loop {
            let (batch, done) = names.read_stream_object_names(256).map_err(err)?;
            let empty = batch.is_empty();
            out.extend(batch);
            if done || empty {
                return Ok(out);
            }
        }
    }
    pub(super) fn list_page(
        container: &str,
        prefix: Option<&str>,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Page, BlobError> {
        blob_list::list_page(container, prefix, after, limit)
            .map(|p| Page {
                names: p.names,
                cursor: p.cursor,
            })
            .map_err(err)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{BlobError, Container, ContainerInfo, ObjectInfo, Page};

    fn off<T>() -> Result<T, BlobError> {
        Err(BlobError::Failed(
            "wasi:blobstore is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn get_container(_: &str) -> Result<Container, BlobError> {
        off()
    }
    pub(super) fn create_container(_: &str) -> Result<Container, BlobError> {
        off()
    }
    pub(super) fn delete_container(_: &str) -> Result<(), BlobError> {
        off()
    }
    pub(super) fn container_exists(_: &str) -> Result<bool, BlobError> {
        off()
    }
    pub(super) fn copy_object(_: (&str, &str), _: (&str, &str)) -> Result<(), BlobError> {
        off()
    }
    pub(super) fn move_object(_: (&str, &str), _: (&str, &str)) -> Result<(), BlobError> {
        off()
    }
    pub(super) fn info(_: &Container) -> Result<ContainerInfo, BlobError> {
        off()
    }
    pub(super) fn get_data(
        _: &Container,
        _: &str,
        _: u64,
        _: u64,
        _: u64,
    ) -> Result<Vec<u8>, BlobError> {
        off()
    }
    pub(super) fn write_data(_: &Container, _: &str, _: &[u8]) -> Result<(), BlobError> {
        off()
    }
    pub(super) fn delete_object(_: &Container, _: &str) -> Result<(), BlobError> {
        off()
    }
    pub(super) fn delete_objects(_: &Container, _: Vec<String>) -> Result<(), BlobError> {
        off()
    }
    pub(super) fn has_object(_: &Container, _: &str) -> Result<bool, BlobError> {
        off()
    }
    pub(super) fn object_info(_: &Container, _: &str) -> Result<ObjectInfo, BlobError> {
        off()
    }
    pub(super) fn clear(_: &Container) -> Result<(), BlobError> {
        off()
    }
    pub(super) fn list_objects(_: &Container) -> Result<Vec<String>, BlobError> {
        off()
    }
    pub(super) fn list_page(
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
        _: u32,
    ) -> Result<Page, BlobError> {
        off()
    }
}
