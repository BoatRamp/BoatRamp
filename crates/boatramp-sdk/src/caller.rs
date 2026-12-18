//! The caller identity a handler may trust, and authorization over it.
//!
//! # Where the caller comes from (D5: host-verified by default)
//!
//! The host verifies identity; the SDK only **reads** facts the host already verified:
//!
//! | Lane | Source | SDK |
//! |---|---|---|
//! | HTTP (a route with `verify_caller`) | `x-boatramp-verified-claims` (compact JSON of the verified JWT claims) | [`crate::Ctx::caller`] |
//! | Async (consumer / durable lane) | `tenancy.current-principal()` | [`async_principal`] |
//! | Capability target | `target-context.get()` | [`target_context`] |
//! | Stream authorizer | `x-boatramp-stream-principal` | [`stream_principal`] |
//!
//! The host is the **sole writer** of `x-boatramp-verified-claims`: it strips any client- or
//! guest-supplied copy at dispatch entry for *every* handler (opted in or not) and in the invoke
//! builders, then sets it only after full verification. A route that declares `verify_caller` and
//! receives no/invalid bearer is refused `401` by the host before the guest runs. So
//! [`crate::Ctx::caller`] is `Some` exactly when the host verified a caller for this request.
//!
//! # Policy
//!
//! `#[handler(authorize = "<criterion>")]` (checked before the handler runs) and
//! [`crate::Ctx::can`] evaluate a [`Policy`] over the verified caller. The built-in
//! [`DefaultPolicy`] understands `public`, `authenticated`, and `role(<name>)` (read from the
//! `role` claim — a string or an array of strings — or the claim a custom policy names). **Any
//! other criterion is denied** (fail closed); a custom policy is registered with
//! [`register_policy!`](crate::register_policy).
//!
//! # In-guest verification (opt-in)
//!
//! An app that verifies its own tokens implements [`Authenticator`] and calls
//! [`crate::Ctx::authenticate`]; the result is used for that request only.

use serde_json::{Map, Value};

use crate::error::Result;
use crate::web::Request;

/// The header the host writes the verified caller claims into.
pub const VERIFIED_CLAIMS_HEADER: &str = "x-boatramp-verified-claims";

/// The header the host passes a stream authorizer's verified principal in.
pub const STREAM_PRINCIPAL_HEADER: &str = "x-boatramp-stream-principal";

/// Where a [`Caller`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Lane {
    /// The host-verified claims of an HTTP route declaring `verify_caller`.
    Http,
    /// A stream authorizer's host-verified principal.
    Stream,
    /// The async lane's host-sealed principal (`tenancy.current-principal`).
    Async,
    /// An [`Authenticator`] the app ran in-guest.
    Guest,
}

/// A verified caller: the claims of the token the host (or an opted-in [`Authenticator`])
/// verified.
#[derive(Debug, Clone, PartialEq)]
pub struct Caller {
    claims: Map<String, Value>,
    lane: Lane,
}

impl Caller {
    /// A caller from verified claims.
    #[must_use]
    pub fn new(claims: Map<String, Value>, lane: Lane) -> Self {
        Self { claims, lane }
    }

    /// The `sub` claim.
    #[must_use]
    pub fn sub(&self) -> Option<&str> {
        self.claims.get("sub").and_then(Value::as_str)
    }

    /// The caller's tenant: the `tid` claim, else `tenant`.
    #[must_use]
    pub fn tenant(&self) -> Option<&str> {
        self.claims
            .get("tid")
            .or_else(|| self.claims.get("tenant"))
            .and_then(Value::as_str)
    }

    /// Any claim.
    #[must_use]
    pub fn claim(&self, name: &str) -> Option<&Value> {
        self.claims.get(name)
    }

    /// Every claim.
    #[must_use]
    pub fn claims(&self) -> &Map<String, Value> {
        &self.claims
    }

    /// Where this caller came from.
    #[must_use]
    pub fn lane(&self) -> Lane {
        self.lane
    }

    /// Whether claim `claim` holds `role` (a string equal to it, or an array containing it).
    #[must_use]
    pub fn has_role_in(&self, claim: &str, role: &str) -> bool {
        match self.claims.get(claim) {
            Some(Value::String(s)) => s == role,
            Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(role)),
            _ => false,
        }
    }

    /// Whether the `role` (or `roles`) claim holds `role`.
    #[must_use]
    pub fn has_role(&self, role: &str) -> bool {
        self.has_role_in("role", role) || self.has_role_in("roles", role)
    }
}

/// Parse the claims JSON the host wrote. A malformed value (which the sole-writer host never
/// produces) yields `None` — fail closed, never a partial identity.
fn claims_from(raw: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(raw).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

/// The host-verified caller of an HTTP request (`x-boatramp-verified-claims`), if any.
#[must_use]
pub fn http_caller(req: &Request) -> Option<Caller> {
    // Exactly one host-written value; anything else is not a verified identity.
    let mut values = req.header_all(VERIFIED_CLAIMS_HEADER);
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    claims_from(first).map(|c| Caller::new(c, Lane::Http))
}

/// A stream authorizer's verified principal (`x-boatramp-stream-principal`).
///
/// **Trust it only when the stream lane invoked the component** (as a stream authorizer). The host
/// does not (yet) strip a client- or guest-supplied copy of this header on the HTTP lane or on
/// `invoke`, so a caller able to reach the authorizer function directly can forge it; it is never
/// read implicitly, and an authorizer must not take side effects on it.
#[must_use]
pub fn stream_principal(req: &Request) -> Option<Caller> {
    let mut values = req.header_all(STREAM_PRINCIPAL_HEADER);
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    claims_from(first).map(|c| Caller::new(c, Lane::Stream))
}

/// The async lane's host-sealed principal (`tenancy.current-principal()`): `tenant` and, when the
/// operator configured a persona claim, `role`. `None` on the HTTP lane and when nothing was
/// sealed. Imports `tenancy.current-principal` (the component then requires `tenancy-persona` and
/// the `tenancy` grant).
pub fn async_principal() -> Result<Option<Caller>> {
    #[cfg(target_arch = "wasm32")]
    {
        use crate::raw::boatramp::handlers::tenancy;
        Ok(tenancy::current_principal().map(|p| {
            let mut m = Map::new();
            m.insert("tenant".into(), Value::String(p.tenant));
            if let Some(role) = p.persona {
                m.insert("role".into(), Value::String(role));
            }
            Caller::new(m, Lane::Async)
        }))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err(crate::Error::OffHost {
            capability: "boatramp:handlers/tenancy",
        })
    }
}

/// The app-context a verified capability **target** carried (`target-context.get()`), as
/// `(key, value)` pairs; empty when the request was not resolved through a capability. The
/// host-forced target tenant is never exposed.
pub fn target_context() -> Result<Vec<(String, String)>> {
    #[cfg(target_arch = "wasm32")]
    {
        Ok(crate::raw::boatramp::handlers::target_context::get())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err(crate::Error::OffHost {
            capability: "boatramp:handlers/target-context",
        })
    }
}

/// An authorization criterion, as written in `authorize = "…"` / [`crate::Ctx::can`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Criterion {
    /// Anyone.
    Public,
    /// Any verified caller.
    Authenticated,
    /// A verified caller holding the role.
    Role(String),
    /// Anything else: `name` or `name(arg, …)`, for a custom [`Policy`].
    Custom {
        /// The criterion name.
        name: String,
        /// Its arguments.
        args: Vec<String>,
    },
}

impl Criterion {
    /// Parse `name` / `name(arg, …)`. `None` for a malformed criterion (which every policy must
    /// treat as a denial).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let ident_ok = |n: &str| {
            !n.is_empty()
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        };
        let (name, args) = match s.split_once('(') {
            None => (s, Vec::new()),
            Some((name, rest)) => {
                let inner = rest.strip_suffix(')')?;
                if inner.contains(['(', ')']) {
                    return None;
                }
                let args: Vec<String> = inner
                    .split(',')
                    .map(|a| a.trim().to_owned())
                    .filter(|a| !a.is_empty())
                    .collect();
                let arg_ok = |a: &str| {
                    a.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_-.:".contains(c))
                };
                if args.iter().any(|a| !arg_ok(a)) {
                    return None;
                }
                (name.trim(), args)
            }
        };
        if !ident_ok(name) {
            return None;
        }
        Some(match (name, args.as_slice()) {
            ("public", []) => Self::Public,
            ("authenticated", []) => Self::Authenticated,
            ("role", [r]) => Self::Role(r.clone()),
            _ => Self::Custom {
                name: name.to_owned(),
                args,
            },
        })
    }
}

/// A policy's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    /// Allowed.
    Allow,
    /// Denied (`401` when there is no caller, `403` otherwise).
    Deny,
}

/// Authorization over the verified caller. Implementations **must fail closed**: an unknown or
/// malformed criterion is a [`Decision::Deny`].
pub trait Policy: Sync + 'static {
    /// Decide `criterion` for `caller` (`None` = no verified caller).
    fn decide(&self, caller: Option<&Caller>, criterion: &Criterion) -> Decision;
}

/// The built-in policy: `public`, `authenticated`, `role(x)` (from [`DefaultPolicy::role_claim`],
/// or `role`/`roles` by default). Everything else is denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DefaultPolicy {
    role_claim: Option<&'static str>,
}

impl DefaultPolicy {
    /// The default policy (roles from `role` / `roles`).
    #[must_use]
    pub const fn new() -> Self {
        Self { role_claim: None }
    }

    /// Read roles from `claim` instead.
    #[must_use]
    pub const fn role_claim(claim: &'static str) -> Self {
        Self {
            role_claim: Some(claim),
        }
    }
}

impl Policy for DefaultPolicy {
    fn decide(&self, caller: Option<&Caller>, criterion: &Criterion) -> Decision {
        let allow = match criterion {
            Criterion::Public => true,
            Criterion::Authenticated => caller.is_some(),
            Criterion::Role(r) => caller.is_some_and(|c| match self.role_claim {
                Some(claim) => c.has_role_in(claim, r),
                None => c.has_role(r),
            }),
            Criterion::Custom { .. } => false,
        };
        if allow {
            Decision::Allow
        } else {
            Decision::Deny
        }
    }
}

/// Evaluate a textual criterion: a malformed one is denied without consulting the policy.
pub(crate) fn decide(policy: &dyn Policy, caller: Option<&Caller>, criterion: &str) -> Decision {
    match Criterion::parse(criterion) {
        Some(c) => policy.decide(caller, &c),
        None => Decision::Deny,
    }
}

/// A registered application policy (see [`register_policy!`](crate::register_policy)).
///
/// It carries a registration marker (`"\0BRPOLICY:<path>\0"`) that is kept in the built component
/// only when this registration is linked; the macro also emits a `{"policy": …}` manifest line that
/// is always kept. `boatramp function build` fails when a declared policy's marker is missing — a
/// dropped registration would otherwise silently fall back to [`DefaultPolicy`].
pub struct PolicyDef {
    policy: &'static dyn Policy,
    marker: &'static str,
}

impl PolicyDef {
    /// Wrap a policy for registration (`marker` is generated by the macro).
    #[must_use]
    pub const fn new(policy: &'static dyn Policy, marker: &'static str) -> Self {
        Self { policy, marker }
    }
}

inventory::collect!(PolicyDef);

static DEFAULT_POLICY: DefaultPolicy = DefaultPolicy::new();

/// The active policy: the one registered, else [`DefaultPolicy`]. `Err` when more than one is
/// registered (ambiguous — the dispatcher fails closed with a `500`).
pub(crate) fn active_policy() -> std::result::Result<&'static dyn Policy, &'static str> {
    let mut it = inventory::iter::<PolicyDef>.into_iter();
    match (it.next(), it.next()) {
        (None, _) => Ok(&DEFAULT_POLICY),
        (Some(p), None) => {
            std::hint::black_box(p.marker.as_ptr());
            Ok(p.policy)
        }
        (Some(_), Some(_)) => Err("more than one policy is registered"),
    }
}

/// Register the component's [`Policy`] (at most one per component).
///
/// ```ignore
/// struct StaffOnly;
/// impl boatramp_sdk::Policy for StaffOnly { /* … */ }
/// static POLICY: StaffOnly = StaffOnly;
/// boatramp_sdk::register_policy!(POLICY);
/// ```
#[macro_export]
macro_rules! register_policy {
    ($policy:path) => {
        $crate::__private::inventory::submit! {
            $crate::caller::PolicyDef::new(
                &$policy,
                ::core::concat!(
                    "\0BRPOLICY:",
                    ::core::module_path!(),
                    "::",
                    ::core::stringify!($policy),
                    "\0"
                ),
            )
        }
        #[cfg(target_arch = "wasm32")]
        const _: () = {
            const __LINE: &str = ::core::concat!(
                "{\"policy\":\"",
                ::core::module_path!(),
                "::",
                ::core::stringify!($policy),
                "\"}\n"
            );
            #[unsafe(link_section = "boatramp:function-manifest")]
            #[used]
            static __BOATRAMP_POLICY_MANIFEST: [u8; __LINE.len()] =
                $crate::__private::bytes::<{ __LINE.len() }>(__LINE);
        };
    };
}

/// In-guest token verification, for apps that verify their own bearer (opt-in; the default is the
/// host-verified [`http_caller`]).
pub trait Authenticator {
    /// Verify the request's credential. `Ok(None)` = no credential; `Err` = an invalid one (the
    /// handler decides whether that is a `401`).
    fn authenticate(&self, req: &Request) -> Result<Option<Caller>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(json: &str) -> Caller {
        Caller::new(
            serde_json::from_str::<Map<String, Value>>(json).unwrap(),
            Lane::Http,
        )
    }

    /// A registered policy is the active one, and its registration carries the marker the build
    /// tool checks against the `policy` manifest line.
    struct Delegating;
    impl Policy for Delegating {
        fn decide(&self, caller: Option<&Caller>, criterion: &Criterion) -> Decision {
            DefaultPolicy::new().decide(caller, criterion)
        }
    }
    static DELEGATING: Delegating = Delegating;
    crate::register_policy!(DELEGATING);

    #[test]
    fn a_registered_policy_is_active_and_marked() {
        assert!(active_policy().is_ok());
        let def = inventory::iter::<PolicyDef>.into_iter().next().unwrap();
        assert_eq!(
            def.marker,
            "\0BRPOLICY:boatramp_sdk::caller::tests::DELEGATING\0"
        );
        assert!(
            def.marker
                .starts_with(crate::requires::POLICY_MARKER_PREFIX)
        );
    }

    #[test]
    fn criteria_parse_and_fail_closed() {
        assert_eq!(Criterion::parse("public"), Some(Criterion::Public));
        assert_eq!(
            Criterion::parse(" role( staff ) "),
            Some(Criterion::Role("staff".into()))
        );
        assert_eq!(
            Criterion::parse("scope(orders:write)"),
            Some(Criterion::Custom {
                name: "scope".into(),
                args: vec!["orders:write".into()]
            })
        );
        for bad in ["", "role(", "role(a))", "ro le", "role((x))", "a;b"] {
            assert_eq!(Criterion::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_default_policy_denies_what_it_does_not_know() {
        let p = DefaultPolicy::new();
        let staff = caller(r#"{"sub":"u1","role":["staff","x"]}"#);
        let user = caller(r#"{"sub":"u2","role":"user"}"#);
        assert_eq!(decide(&p, None, "public"), Decision::Allow);
        assert_eq!(decide(&p, None, "authenticated"), Decision::Deny);
        assert_eq!(decide(&p, Some(&user), "authenticated"), Decision::Allow);
        assert_eq!(decide(&p, Some(&staff), "role(staff)"), Decision::Allow);
        assert_eq!(decide(&p, Some(&user), "role(staff)"), Decision::Deny);
        assert_eq!(decide(&p, Some(&staff), "scope(x)"), Decision::Deny);
        assert_eq!(decide(&p, Some(&staff), "role(staff"), Decision::Deny);
        let custom = DefaultPolicy::role_claim("groups");
        let g = caller(r#"{"groups":["staff"]}"#);
        assert_eq!(decide(&custom, Some(&g), "role(staff)"), Decision::Allow);
        assert_eq!(decide(&custom, Some(&staff), "role(staff)"), Decision::Deny);
    }

    #[test]
    fn verified_claims_are_read_only_from_one_well_formed_header() {
        let req = Request::new("GET", "/").with_header(
            VERIFIED_CLAIMS_HEADER,
            r#"{"sub":"u42","tid":"acme","role":"staff"}"#,
        );
        let c = http_caller(&req).unwrap();
        assert_eq!(c.sub(), Some("u42"));
        assert_eq!(c.tenant(), Some("acme"));
        assert!(c.has_role("staff"));
        assert_eq!(c.lane(), Lane::Http);
        assert!(http_caller(&Request::new("GET", "/")).is_none());
        let twice = req.clone().with_header(VERIFIED_CLAIMS_HEADER, "{}");
        assert!(
            http_caller(&twice).is_none(),
            "two values: not host-written"
        );
        let junk = Request::new("GET", "/").with_header(VERIFIED_CLAIMS_HEADER, "[1]");
        assert!(http_caller(&junk).is_none());
        // The stream principal is never read as the HTTP caller.
        let spoof = Request::new("GET", "/").with_header(STREAM_PRINCIPAL_HEADER, r#"{"sub":"x"}"#);
        assert!(http_caller(&spoof).is_none());
        assert_eq!(stream_principal(&spoof).unwrap().sub(), Some("x"));
    }
}
