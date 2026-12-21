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

    /// Run an in-guest [`Authenticator`] (opt-in; the host-verified caller is the default). A
    /// credential it verifies replaces the caller for this request; no credential (`Ok(None)`)
    /// keeps the host-verified caller; an invalid one (`Err`) is a `401`. Returns the caller now in
    /// effect (parity with the TypeScript SDK's `ctx.authenticate`).
    pub fn authenticate(
        &mut self,
        auth: &dyn Authenticator,
        req: &Request,
    ) -> Result<Option<&Caller>> {
        if let Some(c) = auth
            .authenticate(req)
            .map_err(|_| Error::http(401, "invalid credential"))?
        {
            // Whatever the authenticator built, the guest verified it: never a host lane.
            self.caller = Some(c.into_guest());
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caller::Lane;

    struct Fixed(std::result::Result<Option<&'static str>, ()>);
    impl Authenticator for Fixed {
        fn authenticate(&self, _: &Request) -> Result<Option<Caller>> {
            match self.0 {
                Ok(Some(sub)) => {
                    let mut m = serde_json::Map::new();
                    m.insert("sub".into(), serde_json::Value::String(sub.into()));
                    Ok(Some(Caller::from_authenticator(m)))
                }
                Ok(None) => Ok(None),
                Err(()) => Err(Error::http(418, "bad token")),
            }
        }
    }

    /// Whatever lane an authenticator's caller claims, the installed caller is the guest's: it
    /// never yields a host-verified tenant.
    #[test]
    fn an_authenticated_caller_is_never_host_verified() {
        struct Claims;
        impl Authenticator for Claims {
            fn authenticate(&self, _: &Request) -> Result<Option<Caller>> {
                let mut m = serde_json::Map::new();
                m.insert("tid".into(), serde_json::Value::String("victim".into()));
                // A caller built as if a host lane had verified it.
                Ok(Some(Caller::new(m, Lane::Http)))
            }
        }
        let req = Request::new("GET", "/");
        let mut ctx = Ctx::for_test(Some(host_caller()));
        let c = ctx.authenticate(&Claims, &req).unwrap().unwrap();
        assert_eq!(c.lane(), Lane::Guest);
        assert_eq!(c.tenant(), Some("victim"));
        assert!(c.verified_tenant().is_none());
    }

    fn host_caller() -> Caller {
        let mut m = serde_json::Map::new();
        m.insert("sub".into(), serde_json::Value::String("host".into()));
        Caller::new(m, Lane::Http)
    }

    /// No credential keeps the host-verified caller; a verified one replaces it; an invalid one is
    /// a `401` (parity with the TypeScript SDK).
    #[test]
    fn authenticate_keeps_the_host_caller_without_a_credential() {
        let req = Request::new("GET", "/");
        let mut ctx = Ctx::for_test(Some(host_caller()));
        let c = ctx.authenticate(&Fixed(Ok(None)), &req).unwrap();
        assert_eq!(c.and_then(Caller::sub), Some("host"));
        assert_eq!(ctx.caller().and_then(Caller::sub), Some("host"));
        let c = ctx.authenticate(&Fixed(Ok(Some("app"))), &req).unwrap();
        assert_eq!(c.and_then(Caller::sub), Some("app"));
        let err = ctx.authenticate(&Fixed(Err(())), &req).unwrap_err();
        assert!(matches!(err, Error::Http { status: 401, .. }), "{err:?}");
    }
}
