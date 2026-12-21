//! `graphql` — run an operation against the project's composed federation supergraph in-process
//! (`boatramp:handlers/graphql`): the same planner and executor an external `/graphql` request
//! uses, without a network hop.
//!
//! Deny-by-default: only operations on the project's registered safelist run, and the caller's own
//! `Authorization` (forwarded with [`Query::authorization`]) is re-verified by every subgraph — a
//! guest cannot escalate by running a query.
//!
//! ```ignore
//! use boatramp_sdk::graphql::Query;
//!
//! let me: Me = Query::new("{ me { name } }")
//!     .authorization(req.header("authorization"))
//!     .run()?
//!     .data()?;
//! ```

use crate::error::{Error, Result};

/// Why a supergraph run was refused (the host's `graphql-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GraphqlError {
    /// The graphql capability was not granted to this function.
    AccessDenied,
    /// The operation is not on the project's safelist.
    NotSafelisted,
    /// The operation could not be planned against the supergraph.
    PlanFailed(String),
    /// The in-process call depth limit was exceeded (shared with `invoke`).
    DepthExceeded,
    /// The run failed.
    Failed(String),
}

impl std::fmt::Display for GraphqlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "graphql capability not granted"),
            Self::NotSafelisted => write!(f, "operation not on the safelist"),
            Self::PlanFailed(r) => write!(f, "cannot plan: {r}"),
            Self::DepthExceeded => write!(f, "call depth exceeded (loop guard)"),
            Self::Failed(r) => write!(f, "run failed: {r}"),
        }
    }
}

impl std::error::Error for GraphqlError {}

impl From<GraphqlError> for Error {
    fn from(e: GraphqlError) -> Self {
        Self::Graphql(e)
    }
}

/// What to run: the query text, or a persisted operation's safelist hash.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// The GraphQL document.
    Text(String),
    /// A pre-registered operation by its safelist hash (sha256-hex of the query text).
    Persisted(String),
}

/// One operation run.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Query {
    /// The operation.
    pub operation: Operation,
    /// The variables, as a JSON object.
    pub variables: serde_json::Map<String, serde_json::Value>,
    /// Selects one of several operations in the document.
    pub operation_name: Option<String>,
    /// The caller's raw `Authorization` header value, forwarded to every subgraph.
    pub authorization: Option<String>,
}

impl std::fmt::Debug for Query {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Query")
            .field("operation", &self.operation)
            .field(
                "variables",
                &format_args!("<{} variables>", self.variables.len()),
            )
            .field("operation_name", &self.operation_name)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

impl Query {
    /// Run the GraphQL document `query`.
    #[must_use]
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            operation: Operation::Text(query.into()),
            variables: serde_json::Map::new(),
            operation_name: None,
            authorization: None,
        }
    }

    /// Run the persisted operation whose safelist hash is `hash`.
    #[must_use]
    pub fn persisted(hash: impl Into<String>) -> Self {
        Self {
            operation: Operation::Persisted(hash.into()),
            ..Self::new("")
        }
    }

    /// Set one variable.
    pub fn variable<T: serde::Serialize + ?Sized>(mut self, name: &str, value: &T) -> Result<Self> {
        self.variables
            .insert(name.to_string(), serde_json::to_value(value)?);
        Ok(self)
    }

    /// Set every variable from a serializable object.
    pub fn variables<T: serde::Serialize + ?Sized>(mut self, value: &T) -> Result<Self> {
        match serde_json::to_value(value)? {
            serde_json::Value::Object(m) => {
                self.variables = m;
                Ok(self)
            }
            other => Err(Error::internal(format!(
                "graphql variables must be a JSON object, not {other}"
            ))),
        }
    }

    /// Select the operation named `name` in the document.
    #[must_use]
    pub fn operation_name(mut self, name: impl Into<String>) -> Self {
        self.operation_name = Some(name.into());
        self
    }

    /// Forward the caller's raw `Authorization` header value (scheme included).
    #[must_use]
    pub fn authorization<S: Into<String>>(mut self, value: Option<S>) -> Self {
        self.authorization = value.map(Into::into);
        self
    }

    /// Run it; the supergraph's `{data, errors}` response.
    pub fn run(self) -> Result<GraphqlResponse, GraphqlError> {
        let variables = serde_json::Value::Object(self.variables).to_string();
        let bytes = match self.operation {
            Operation::Text(q) => host::run(q, variables, self.operation_name, self.authorization)?,
            Operation::Persisted(h) => host::run_persisted(&h, &variables, self.authorization)?,
        };
        Ok(GraphqlResponse { body: bytes })
    }
}

/// The supergraph's response (`{data, errors}` JSON, as an external `/graphql` POST returns it).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GraphqlResponse {
    /// The raw JSON bytes.
    pub body: Vec<u8>,
}

impl GraphqlResponse {
    /// The whole response parsed as `T`.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    /// The `data` member parsed as `T` — an error when the response carries `errors` (their
    /// messages are joined).
    pub fn data<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        let v: serde_json::Value = self.json()?;
        let errors = graphql_errors(&v);
        if !errors.is_empty() {
            return Err(Error::internal(format!("graphql: {}", errors.join("; "))));
        }
        Ok(serde_json::from_value(
            v.get("data").cloned().unwrap_or(serde_json::Value::Null),
        )?)
    }

    /// The `errors[].message` strings (empty when there is none).
    pub fn errors(&self) -> Result<Vec<String>> {
        Ok(graphql_errors(&self.json()?))
    }
}

fn graphql_errors(v: &serde_json::Value) -> Vec<String> {
    v.get("errors")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .map(|e| {
                    e.get("message")
                        .and_then(serde_json::Value::as_str)
                        .map_or_else(|| e.to_string(), str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::GraphqlError;
    use crate::raw::boatramp::handlers::graphql as g;
    use crate::raw::boatramp::handlers::graphql_types as t;

    fn err(e: t::GraphqlError) -> GraphqlError {
        match e {
            t::GraphqlError::AccessDenied => GraphqlError::AccessDenied,
            t::GraphqlError::NotSafelisted => GraphqlError::NotSafelisted,
            t::GraphqlError::PlanFailed(r) => GraphqlError::PlanFailed(r),
            t::GraphqlError::DepthExceeded => GraphqlError::DepthExceeded,
            t::GraphqlError::Failed(r) => GraphqlError::Failed(r),
        }
    }

    pub(super) fn run(
        query: String,
        variables: String,
        operation_name: Option<String>,
        authorization: Option<String>,
    ) -> Result<Vec<u8>, GraphqlError> {
        g::run(&t::GraphqlRequest {
            query,
            variables,
            operation_name,
            authorization,
        })
        .map_err(err)
    }

    pub(super) fn run_persisted(
        hash: &str,
        variables: &str,
        authorization: Option<String>,
    ) -> Result<Vec<u8>, GraphqlError> {
        g::run_persisted(hash, variables, authorization.as_deref()).map_err(err)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::GraphqlError;

    fn off<T>() -> Result<T, GraphqlError> {
        Err(GraphqlError::Failed(
            "boatramp:handlers/graphql is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn run(
        _: String,
        _: String,
        _: Option<String>,
        _: Option<String>,
    ) -> Result<Vec<u8>, GraphqlError> {
        off()
    }
    pub(super) fn run_persisted(
        _: &str,
        _: &str,
        _: Option<String>,
    ) -> Result<Vec<u8>, GraphqlError> {
        off()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_and_errors_are_read_from_the_response() {
        let ok = GraphqlResponse {
            body: br#"{"data":{"me":{"name":"Ada"}}}"#.to_vec(),
        };
        let me: serde_json::Value = ok.data().unwrap();
        assert_eq!(me["me"]["name"], "Ada");
        let bad = GraphqlResponse {
            body: br#"{"data":null,"errors":[{"message":"nope"},{"x":1}]}"#.to_vec(),
        };
        assert_eq!(
            bad.errors().unwrap(),
            vec!["nope".to_string(), r#"{"x":1}"#.to_string()]
        );
        assert!(bad.data::<serde_json::Value>().is_err());
    }

    #[test]
    fn variables_must_be_an_object() {
        assert!(Query::new("q").variables(&[1, 2]).is_err());
        let q = Query::new("q").variable("id", &7).unwrap();
        assert_eq!(q.variables["id"], 7);
    }
}
