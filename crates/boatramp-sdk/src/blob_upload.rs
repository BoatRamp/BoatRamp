//! `blob_upload` — mint a short-lived, scoped S3 upload credential (`boatramp:handlers/blob-upload`).
//!
//! An external client (a browser, a bulk agent) then uploads DIRECTLY into one of this site's blob
//! containers over plain S3, and the component reads the object back with [`blob`](crate::blob).
//! Project and site are host-forced (no parameter); the TTL and size cap are clamped to the
//! operator ceilings; the container must be on the component's `upload_containers` allowlist. A
//! handler with no single resolved site gets [`UploadError::NoResolvedSite`].
//!
//! ```ignore
//! use boatramp_sdk::blob_upload::{self, Upload, Credentials};
//!
//! match blob_upload::mint(Upload::key("photos", "cat.jpg").max_bytes(5 << 20).ttl_seconds(300))? {
//!     Credentials::PresignedPut(put) => respond_with(put.url.expose()),
//!     Credentials::Temporary(t) => configure_sdk(&t),
//!     _ => {}
//! }
//! ```

use crate::error::Error;
use crate::secret::SecretString;

/// Why a mint failed (the host's `mint-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UploadError {
    /// The write/multipart right is not granted, or the container is not allowlisted.
    AccessDenied,
    /// No single resolved site to confine the credential to.
    NoResolvedSite,
    /// Malformed request (client-safe reason).
    InvalidRequest(String),
    /// The host failed to mint.
    Failed(String),
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "blob-upload not granted for this container"),
            Self::NoResolvedSite => write!(f, "no resolved site for this invocation"),
            Self::InvalidRequest(m) => write!(f, "invalid request: {m}"),
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for UploadError {}

impl From<UploadError> for Error {
    fn from(e: UploadError) -> Self {
        Self::Upload(e)
    }
}

/// A permitted upload operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Perm {
    /// A single-shot PUT (`blob-upload:write`).
    Put,
    /// Resumable multipart (`blob-upload:multipart`).
    Multipart,
}

/// What to mint a credential for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Upload {
    /// The container (allowlisted).
    pub container: String,
    /// The single key (exclusive with `prefix`).
    pub key: Option<String>,
    /// The key prefix (exclusive with `key`).
    pub prefix: Option<String>,
    /// The operations (empty: single-shot PUT).
    pub perms: Vec<Perm>,
    /// Maximum object size.
    pub max_bytes: Option<u64>,
    /// Required content type.
    pub content_type: Option<String>,
    /// Require a content SHA-256 (content addressing).
    pub require_sha256: bool,
    /// Refuse overwriting an existing object.
    pub create_only: bool,
    /// Requested lifetime in seconds (clamped by the host).
    pub ttl_seconds: u64,
}

impl Upload {
    fn base(container: impl Into<String>) -> Self {
        Self {
            container: container.into(),
            key: None,
            prefix: None,
            perms: Vec::new(),
            max_bytes: None,
            content_type: None,
            require_sha256: false,
            create_only: false,
            ttl_seconds: 300,
        }
    }

    /// A credential for the single object `key` in `container` (5 minutes).
    #[must_use]
    pub fn key(container: impl Into<String>, key: impl Into<String>) -> Self {
        let mut u = Self::base(container);
        u.key = Some(key.into());
        u
    }

    /// A credential for every key under `prefix` in `container` (5 minutes).
    #[must_use]
    pub fn prefix(container: impl Into<String>, prefix: impl Into<String>) -> Self {
        let mut u = Self::base(container);
        u.prefix = Some(prefix.into());
        u
    }

    /// Allow `perm` too.
    #[must_use]
    pub fn perm(mut self, perm: Perm) -> Self {
        self.perms.push(perm);
        self
    }

    /// Cap the object size.
    #[must_use]
    pub fn max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes = Some(bytes);
        self
    }

    /// Require a content type.
    #[must_use]
    pub fn content_type(mut self, ct: impl Into<String>) -> Self {
        self.content_type = Some(ct.into());
        self
    }

    /// Require a content SHA-256.
    #[must_use]
    pub fn require_sha256(mut self) -> Self {
        self.require_sha256 = true;
        self
    }

    /// Refuse overwrites.
    #[must_use]
    pub fn create_only(mut self) -> Self {
        self.create_only = true;
        self
    }

    /// Request a lifetime.
    #[must_use]
    pub fn ttl_seconds(mut self, ttl: u64) -> Self {
        self.ttl_seconds = ttl;
        self
    }
}

/// A one-shot presigned PUT. The URL embeds the signature: it is a bearer, redacted in `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PresignedPut {
    /// The presigned URL.
    pub url: SecretString,
    /// The method (`PUT`).
    pub method: String,
    /// Headers the client must send verbatim.
    pub required_headers: Vec<(String, String)>,
    /// Absolute expiry, unix seconds.
    pub expires_at: u64,
    /// Lifetime in seconds.
    pub expires_in_secs: u64,
}

/// S3 STS-style temporary credentials (prefix / multipart / bulk). The secret and session token are
/// redacted in `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Temporary {
    /// The access-key id.
    pub access_key_id: String,
    /// The secret access key.
    pub secret: SecretString,
    /// The session token (`x-amz-security-token`).
    pub session_token: SecretString,
    /// The S3 endpoint.
    pub endpoint: String,
    /// The signing region.
    pub region: String,
    /// The bucket.
    pub bucket: String,
    /// Path-style addressing.
    pub force_path_style: bool,
    /// Absolute expiry, unix seconds.
    pub expires_at: u64,
    /// Lifetime in seconds.
    pub expires_in_secs: u64,
    /// Hard-enforced constraints.
    pub enforced: Vec<String>,
    /// Advisory-only constraints.
    pub advisory: Vec<String>,
}

/// A minted credential.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Credentials {
    /// A one-shot presigned PUT.
    PresignedPut(PresignedPut),
    /// Temporary S3 credentials.
    Temporary(Temporary),
}

/// Mint an upload credential.
pub fn mint(upload: Upload) -> Result<Credentials, UploadError> {
    host::mint(upload)
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{Credentials, Perm, PresignedPut, Temporary, Upload, UploadError};
    use crate::raw::boatramp::handlers::blob_upload as b;
    use crate::raw::boatramp::handlers::blob_upload_types as t;
    use crate::secret::SecretString;

    pub(super) fn mint(u: Upload) -> Result<Credentials, UploadError> {
        let req = t::MintRequest {
            container: u.container,
            target: t::UploadTarget {
                key: u.key,
                prefix: u.prefix,
            },
            perms: u
                .perms
                .into_iter()
                .map(|p| match p {
                    Perm::Put => t::UploadPerm::Put,
                    Perm::Multipart => t::UploadPerm::Multipart,
                })
                .collect(),
            constraints: t::UploadConstraints {
                max_bytes: u.max_bytes,
                content_type: u.content_type,
                require_sha256: u.require_sha256,
                create_only: u.create_only,
            },
            ttl_seconds: u.ttl_seconds,
        };
        b::mint(&req)
            .map(|c| match c {
                t::Credentials::PresignedPut(p) => Credentials::PresignedPut(PresignedPut {
                    url: SecretString::new(p.url),
                    method: p.method,
                    required_headers: p.required_headers,
                    expires_at: p.expires_at,
                    expires_in_secs: p.expires_in_secs,
                }),
                t::Credentials::TempCredentials(c) => Credentials::Temporary(Temporary {
                    access_key_id: c.access_key_id,
                    secret: SecretString::new(c.secret),
                    session_token: SecretString::new(c.session_token),
                    endpoint: c.endpoint,
                    region: c.region,
                    bucket: c.bucket,
                    force_path_style: c.force_path_style,
                    expires_at: c.expires_at,
                    expires_in_secs: c.expires_in_secs,
                    enforced: c.enforced,
                    advisory: c.advisory,
                }),
            })
            .map_err(|e| match e {
                t::MintError::AccessDenied => UploadError::AccessDenied,
                t::MintError::NoResolvedSite => UploadError::NoResolvedSite,
                t::MintError::InvalidRequest(m) => UploadError::InvalidRequest(m),
                t::MintError::Failed(m) => UploadError::Failed(m),
            })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{Credentials, Upload, UploadError};

    pub(super) fn mint(_: Upload) -> Result<Credentials, UploadError> {
        Err(UploadError::Failed(
            "boatramp:handlers/blob-upload is only available inside a boatramp host".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_never_print() {
        let t = Temporary {
            access_key_id: "AKID".into(),
            secret: SecretString::new("sk-very-secret"),
            session_token: SecretString::new("st-very-secret"),
            endpoint: "https://s3".into(),
            region: "auto".into(),
            bucket: "b".into(),
            force_path_style: true,
            expires_at: 0,
            expires_in_secs: 0,
            enforced: vec![],
            advisory: vec![],
        };
        let p = PresignedPut {
            url: SecretString::new("https://s3/b/k?X-Amz-Signature=sig-very-secret"),
            method: "PUT".into(),
            required_headers: vec![],
            expires_at: 0,
            expires_in_secs: 0,
        };
        let d = format!(
            "{:?} {:?}",
            Credentials::Temporary(t),
            Credentials::PresignedPut(p)
        );
        assert!(!d.contains("very-secret"), "{d}");
    }
}
