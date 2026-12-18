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
}

impl std::fmt::Display for SqlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax(m) => write!(f, "syntax: {m}"),
            Self::Constraint(m) => write!(f, "constraint: {m}"),
            Self::Other(m) => write!(f, "{m}"),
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

/// `Result<T, boatramp_sdk::Error>`.
pub type Result<T, E = Error> = std::result::Result<T, E>;
