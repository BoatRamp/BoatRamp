//! [`Ctx`]: the per-request context every handler receives first.

use crate::caller::{self, Authenticator, Caller, Decision, Policy};
use crate::error::{Error, Result};
use crate::web::Request;

/// The per-request context: the verified caller, the authorization policy, and the matched route.
pub struct Ctx {
    caller: Option<Caller>,
    policy: &'static dyn Policy,
    route: &'static str,
    handler: &'static str,
}

impl std::fmt::Debug for Ctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx")
            .field("caller", &self.caller)
            .field("route", &self.route)
            .field("handler", &self.handler)
            .finish_non_exhaustive()
    }
}

impl Ctx {
    pub(crate) fn new(
        caller: Option<Caller>,
        policy: &'static dyn Policy,
        route: &'static str,
        handler: &'static str,
    ) -> Self {
        Self {
            caller,
            policy,
            route,
            handler,
        }
    }

    /// A context for unit-testing a handler function directly (default policy).
    #[must_use]
    pub fn for_test(caller: Option<Caller>) -> Self {
        static P: caller::DefaultPolicy = caller::DefaultPolicy::new();
        Self::new(caller, &P, "", "")
    }

    /// The verified caller (`None` when the route declares no `verify_caller` or the request was
    /// otherwise anonymous).
    #[must_use]
    pub fn caller(&self) -> Option<&Caller> {
        self.caller.as_ref()
    }

    /// The verified caller, or a `401`.
    pub fn require_caller(&self) -> Result<&Caller> {
        self.caller
            .as_ref()
            .ok_or_else(|| Error::http(401, "a verified caller is required"))
    }

    /// Whether the policy allows `criterion` for this caller (malformed/unknown ⇒ `false`).
    #[must_use]
    pub fn can(&self, criterion: &str) -> bool {
        caller::decide(self.policy, self.caller.as_ref(), criterion) == Decision::Allow
    }

    /// `Ok(())` if [`Ctx::can`], else `401` (no caller) / `403`.
    pub fn authorize(&self, criterion: &str) -> Result<()> {
        if self.can(criterion) {
            Ok(())
        } else if self.caller.is_none() {
            Err(Error::http(401, "unauthorized"))
        } else {
            Err(Error::http(403, "forbidden"))
        }
    }

    /// Replace the caller with the result of an in-guest [`Authenticator`] (opt-in; the host-verified
    /// caller is the default). A credential the authenticator rejects is a `401`.
    pub fn authenticate(
        &mut self,
        auth: &dyn Authenticator,
        req: &Request,
    ) -> Result<Option<&Caller>> {
        self.caller = auth
            .authenticate(req)
            .map_err(|_| Error::http(401, "invalid credential"))?;
        Ok(self.caller.as_ref())
    }

    /// The matched route pattern (`""` for an `#[http]` component).
    #[must_use]
    pub fn route(&self) -> &'static str {
        self.route
    }

    /// The handler function's path (`module::fn`).
    #[must_use]
    pub fn handler(&self) -> &'static str {
        self.handler
    }
}
