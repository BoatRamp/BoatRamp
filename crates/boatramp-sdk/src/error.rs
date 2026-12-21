//! The SDK error type.

use crate::value::DecodeError;

/// Why a SQL statement or `orm` query failed (the host's `sql-types.error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SqlError {
    /// The statement could not be parsed/planned (also: a malformed or refused `orm` query).
    Syntax(String),
    /// A constraint (unique, type, …) was violated.
    Constraint(String),
    /// Any other backend error (including "database not granted").
    Other(String),
    /// The host refused a well-formed `orm` query the bound database's ENGINE cannot run safely —
    /// retrying it unchanged never helps; the message names the remedy. Today, on MySQL:
    /// - `returning(…)` on an insert / update / delete (MySQL has no `RETURNING`: re-read the
    ///   written rows with a `select`);
    /// - a tenant-scoped upsert (`on_conflict_update` / `on_conflict_do_nothing`) on a table whose
    ///   unique keys are not tenant-partitioned and whose UPDATE triggers the host cannot rule out
    ///   (`ON DUPLICATE KEY UPDATE` matches ANY unique key, so it could touch another tenant's row):
    ///   add the tenant column to every unique key, or grant the account `TRIGGER` on the table.
    ///
    /// The same builders compile unchanged on SQLite and Postgres.
    Unsupported(String),
}

impl SqlError {
    /// Classify an `orm` call's host `syntax` error: the host reports an engine refusal (the
    /// [`Unsupported`](Self::Unsupported) cases) through the WIT `syntax` variant with a fixed
    /// message shape, which this recognises; anything else stays [`Syntax`](Self::Syntax). The
    /// host-side message shapes are pinned against this by the host's golden tests.
    #[doc(hidden)]
    #[must_use]
    pub fn from_orm_syntax(message: String) -> Self {
        let dialect_unsupported =
            message.contains(" is not supported on the ") && message.contains(" dialect: ");
        let unsafe_upsert = message.starts_with("tenant-scoped upsert on `")
            && message.contains(" refused on MySQL");
        if dialect_unsupported || unsafe_upsert {
            Self::Unsupported(message)
        } else {
            Self::Syntax(message)
        }
    }
}

impl std::fmt::Display for SqlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax(m) => write!(f, "syntax: {m}"),
            Self::Constraint(m) => write!(f, "constraint: {m}"),
            Self::Other(m) => write!(f, "{m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
        }
    }
}

impl std::error::Error for SqlError {}

/// An SDK error. A handler may return it directly (`Result<Response, Error>`): an [`Error::Http`]
/// becomes that status with its message; anything else becomes a sanitized `500` (the detail is
/// logged to the guest's stderr, never sent to the client).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// A host capability was called outside a boatramp host (a native build or test).
    OffHost {
        /// The capability interface that was called.
        capability: &'static str,
    },
    /// A `sql` / `orm` call failed.
    Sql(SqlError),
    /// A returned cell did not decode into the requested type.
    Decode(DecodeError),
    /// An HTTP error the handler chose to return as-is (status + client-visible message).
    Http {
        /// The status code.
        status: u16,
        /// The client-visible message.
        message: String,
    },
    /// Any other failure: a sanitized `500` (the message is logged, not sent).
    Internal(String),
    /// A `migrate` call failed.
    Migrate(crate::migrate::MigrateError),
    /// A `kv` call failed.
    Kv(crate::kv::KvError),
    /// A `blob` call failed.
    Blob(crate::blob::BlobError),
    /// A `messaging` publish failed.
    Messaging(crate::messaging::MessagingError),
    /// A `messaging::stats` read failed.
    Stats(crate::messaging::stats::StatsError),
    /// An outbound `http` request failed.
    Fetch(crate::http::FetchError),
    /// An `http::dynamic` request failed.
    Egress(crate::http::dynamic::EgressError),
    /// An `email` send was refused.
    Email(crate::email::EmailError),
    /// An `invoke` call failed.
    Invoke(crate::invoke::InvokeError),
    /// A `graphql` run was refused.
    Graphql(crate::graphql::GraphqlError),
    /// A `session` call failed.
    Session(crate::session::SessionError),
    /// A `session::promote` was refused.
    Promote(crate::session::PromoteError),
    /// A `tcp` dial or TLS upgrade failed.
    Tcp(crate::tcp::EgressError),
    /// A `run` call failed.
    Run(crate::run::RunError),
    /// A `dns` lookup failed.
    Resolve(crate::dns::ResolveError),
    /// A `dns::publish` write was refused.
    Publish(crate::dns::publish::PublishError),
    /// A `secrets` call was refused.
    Secret(crate::secrets::SecretError),
    /// A `sealed_state::mint` was refused.
    SealedState(crate::sealed_state::StateError),
    /// A `tenancy::present_token` was refused.
    Tenancy(crate::tenancy::TenancyError),
    /// A `capability::mint` was refused.
    Capability(crate::capability::CapabilityError),
    /// A `blob_upload::mint` was refused.
    Upload(crate::blob_upload::UploadError),
    /// An `admin` call was refused.
    Admin(crate::admin::AdminError),
    /// An `egress::set` was refused.
    EgressRegister(crate::egress::RegisterError),
}

impl Error {
    /// An HTTP error returned to the client as-is.
    #[must_use]
    pub fn http(status: u16, message: impl Into<String>) -> Self {
        Self::Http {
            status,
            message: message.into(),
        }
    }

    /// `400 Bad Request` with a client-visible message.
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::http(400, message)
    }

    /// `404 Not Found`.
    #[must_use]
    pub fn not_found() -> Self {
        Self::http(404, "not found")
    }

    /// An internal failure (sanitized `500`).
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    /// The HTTP status this error maps to.
    #[must_use]
    pub fn status(&self) -> u16 {
        match self {
            Self::Http { status, .. } => *status,
            _ => 500,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OffHost { capability } => {
                write!(f, "`{capability}` is only available inside a boatramp host")
            }
            Self::Sql(e) => write!(f, "sql: {e}"),
            Self::Decode(e) => write!(f, "decode: {e}"),
            Self::Http { status, message } => write!(f, "{status}: {message}"),
            Self::Internal(m) => write!(f, "{m}"),
            Self::Migrate(e) => write!(f, "migrate: {e}"),
            Self::Kv(e) => write!(f, "kv: {e}"),
            Self::Blob(e) => write!(f, "blob: {e}"),
            Self::Messaging(e) => write!(f, "messaging: {e}"),
            Self::Stats(e) => write!(f, "messaging stats: {e}"),
            Self::Fetch(e) => write!(f, "http: {e}"),
            Self::Egress(e) => write!(f, "http dynamic: {e}"),
            Self::Email(e) => write!(f, "email: {e}"),
            Self::Invoke(e) => write!(f, "invoke: {e}"),
            Self::Graphql(e) => write!(f, "graphql: {e}"),
            Self::Session(e) => write!(f, "session: {e}"),
            Self::Promote(e) => write!(f, "promote: {e}"),
            Self::Tcp(e) => write!(f, "tcp: {e}"),
            Self::Run(e) => write!(f, "run: {e}"),
            Self::Resolve(e) => write!(f, "resolve: {e}"),
            Self::Publish(e) => write!(f, "publish: {e}"),
            Self::Secret(e) => write!(f, "secret: {e}"),
            Self::SealedState(e) => write!(f, "sealed state: {e}"),
            Self::Tenancy(e) => write!(f, "tenancy: {e}"),
            Self::Capability(e) => write!(f, "capability: {e}"),
            Self::Upload(e) => write!(f, "upload: {e}"),
            Self::Admin(e) => write!(f, "admin: {e}"),
            Self::EgressRegister(e) => write!(f, "egress register: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<SqlError> for Error {
    fn from(e: SqlError) -> Self {
        Self::Sql(e)
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Internal(format!("json: {e}"))
    }
}

/// A stream read or write failed (a `tcp` connection's [`io`](crate::io) streams): an internal
/// failure, so `?` works on `std::io::copy` and friends inside a handler.
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Internal(format!("io: {e}"))
    }
}

/// `Result<T, boatramp_sdk::Error>`.
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::SqlError;

    #[test]
    fn io_errors_are_internal() {
        let e: super::Error =
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "peer closed").into();
        assert_eq!(e.status(), 500);
        assert_eq!(e.to_string(), "io: peer closed");
    }

    /// The host's engine refusals (their exact message shapes, as `boatramp-core` renders them)
    /// become `Unsupported`; an ordinary syntax error stays `Syntax`. The host side pins the same
    /// shapes from the real `OrmError` values (`boatramp-handlers` golden tests).
    #[test]
    fn engine_refusals_are_classified_unsupported() {
        for m in [
            "RETURNING is not supported on the Mysql dialect: MySQL has no RETURNING clause; \
             re-read the written row(s) with a SELECT",
            "tenant-scoped upsert on `tags` refused on MySQL: the table has a unique key without \
             the tenant column. MySQL's ON DUPLICATE KEY UPDATE fires on any unique key",
        ] {
            assert_eq!(
                SqlError::from_orm_syntax(m.to_string()),
                SqlError::Unsupported(m.to_string())
            );
        }
        for m in [
            "invalid identifier: \"x;y\"",
            "near \"FORM\": syntax error",
            "upsert on `t` refused on MySQL",
        ] {
            assert_eq!(
                SqlError::from_orm_syntax(m.to_string()),
                SqlError::Syntax(m.to_string())
            );
        }
        assert!(
            SqlError::Unsupported("x".into())
                .to_string()
                .starts_with("unsupported: ")
        );
    }
}
