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
//! `role` or `roles` claim — a string or an array of strings — or the claim a custom policy
//! names). **Any
//! other criterion is denied** (fail closed); a custom policy is registered with
//! [`register_policy!`](crate::register_policy).
//!
//! ## Roles are issuer-bound
//!
//! A role claim is only as trustworthy as the issuer that minted it. When the route's verifier
//! trusts several issuers (the host's multi-issuer `issuer_trust`: an allow-list of more than one
//! issuer, or a suffix family such as `.my.salesforce.com`), every one of them can mint a token
//! saying `"role": "admin"` — so a bare `role(admin)` would let any trusted org's IdP grant itself
//! your app's admin role. The [`DefaultPolicy`] therefore honours a role only when its minting
//! issuer is unambiguous:
//!
//! - **Single-issuer trust** (the host says so — [`IssuerTrust::Single`]): `role(x)` checks the
//!   role claim, as you would expect. Every role was minted by THE app IdP.
//! - **Otherwise** (multi-issuer trust, a stream principal, or a host that did not say):
//!   `role(x)` is **denied** unless the policy names the issuers it takes roles from —
//!   [`DefaultPolicy::role_issuers`] — and the caller's verified `iss` is one of them (exact match).
//!
//! The async lane follows the same rule: its sealed principal carries the verified `iss` it was
//! sealed from and the host's trust verdict (`tenancy.current-principal-issuer()` — `single` under
//! single-issuer trust or for the operator's bound `persona_issuer`). A seal that names no issuer
//! (an older host, or a producer stamp with no presented bearer) is `Multi`.
//!
//! When [`DefaultPolicy::role_issuers`] is set it applies on every lane: the caller's `iss` must
//! be listed, whatever the trust mode (a principal with no `iss` never matches).
//! `public` / `authenticated` are issuer-independent.
//!
//! "Single" means one *issuer*, not one *application*: an IdP that serves several apps mints
//! tokens for all of them. Set `audience` on the route's `verify_caller` so a token minted for
//! another app of the same IdP is refused before its roles are ever read.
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

/// The host-set companion of [`VERIFIED_CLAIMS_HEADER`]: `single` when the route's verifier trusts
/// exactly one issuer, `multi` when it trusts several (see [`IssuerTrust`]).
pub const VERIFIED_ISSUER_TRUST_HEADER: &str = "x-boatramp-verified-issuer-trust";

/// The host-set provenance of a host-originated invocation (`cron` for a scheduler-fired cron route,
/// `subgraph-introspection` for the deploy-time `{ _service { sdl } }` fetch). Host-authority like
/// the identity headers: stripped from every client/guest/upstream request, set only by the host.
pub const TRIGGER_HEADER: &str = "x-boatramp-trigger";

/// The host's provenance marker for `req` ([`TRIGGER_HEADER`]) — only on the request the host
/// delivered, and only when it carries exactly one value.
#[must_use]
pub fn host_trigger(req: &Request) -> Option<&str> {
    if !req.is_from_host() {
        return None;
    }
    single_header(req, TRIGGER_HEADER).and_then(|v| std::str::from_utf8(v).ok())
}

/// How many issuers could have minted a [`Caller`]'s token — what decides whether a bare
/// `role(x)` is meaningful (see the [module docs](self#roles-are-issuer-bound)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuerTrust {
    /// Exactly one issuer is trusted (the host said `single` — for an async principal: single-issuer
    /// trust, or the bound `persona_issuer` — or the app verified the token itself with an
    /// [`Authenticator`]).
    Single,
    /// Several issuers may have minted it, or it is not known: roles need
    /// [`DefaultPolicy::role_issuers`].
    Multi,
}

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
    trust: IssuerTrust,
}

impl Caller {
    /// The caller an in-guest [`Authenticator`] verified: lane [`Lane::Guest`], single-issuer trust
    /// (the app checked its own key). Only the SDK builds a host-lane caller, so a caller an app
    /// constructs never claims the host verified it (and never yields a
    /// [`verified_tenant`](Self::verified_tenant)).
    #[must_use]
    pub fn from_authenticator(claims: Map<String, Value>) -> Self {
        Self::new(claims, Lane::Guest)
    }

    /// A caller from verified claims on `lane`. Its [`IssuerTrust`] defaults by lane: [`Lane::Guest`]
    /// is [`IssuerTrust::Single`]; [`Lane::Http`], [`Lane::Stream`] and [`Lane::Async`] are
    /// [`IssuerTrust::Multi`] until the host says otherwise.
    #[must_use]
    pub(crate) fn new(claims: Map<String, Value>, lane: Lane) -> Self {
        let trust = match lane {
            Lane::Guest => IssuerTrust::Single,
            Lane::Http | Lane::Stream | Lane::Async => IssuerTrust::Multi,
        };
        Self {
            claims,
            lane,
            trust,
        }
    }

    /// The same caller with `trust` as its issuer trust (set only from what the host stamped).
    #[must_use]
    pub(crate) fn with_issuer_trust(mut self, trust: IssuerTrust) -> Self {
        self.trust = trust;
        self
    }

    /// How many issuers could have minted this caller's token.
    #[must_use]
    pub fn issuer_trust(&self) -> IssuerTrust {
        self.trust
    }

    /// The verified `iss` claim.
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.claims.get("iss").and_then(Value::as_str)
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

    /// The same caller, re-labelled as verified in-guest (what [`Ctx::authenticate`](crate::Ctx::authenticate)
    /// installs, whatever an [`Authenticator`] returned).
    pub(crate) fn into_guest(mut self) -> Self {
        self.lane = Lane::Guest;
        self
    }

    /// The caller's tenant as a host-verified [`Tenant`](crate::tenancy::Tenant) — `None` when the
    /// caller has no tenant, or when an in-guest [`Authenticator`] (not the host) verified it.
    #[must_use]
    pub fn verified_tenant(&self) -> Option<crate::tenancy::Tenant> {
        if self.lane == Lane::Guest {
            return None;
        }
        self.tenant().map(crate::tenancy::Tenant::verified)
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

/// The host-verified caller of an HTTP request (`x-boatramp-verified-claims`), if any — read only
/// from the request the host delivered ([`Request::is_from_host`]); a request app code built is
/// never a verified identity. (Handlers read it as `ctx.caller()`.)
#[must_use]
pub(crate) fn http_caller(req: &Request) -> Option<Caller> {
    if !req.is_from_host() {
        return None;
    }
    // Exactly one host-written value; anything else is not a verified identity.
    let mut values = req.header_all(VERIFIED_CLAIMS_HEADER);
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let trust = match single_header(req, VERIFIED_ISSUER_TRUST_HEADER) {
        Some(b"single") => IssuerTrust::Single,
        _ => IssuerTrust::Multi,
    };
    claims_from(first).map(|c| Caller::new(c, Lane::Http).with_issuer_trust(trust))
}

/// The value of a header the request carries exactly once.
fn single_header<'a>(req: &'a Request, name: &'a str) -> Option<&'a [u8]> {
    let mut values = req.header_all(name);
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

/// A stream authorizer's verified principal (`x-boatramp-stream-principal`).
///
/// The host is the sole writer of this header: a client- or guest-supplied copy is stripped on every
/// lane (HTTP, `invoke`, the external invoke API), and the host sets it only when it invokes the
/// component as a stream authorizer. So it is present only in that role; it is never read
/// implicitly by the dispatcher. Like every identity header, it is read only from the request the
/// host delivered ([`Request::is_from_host`]): a request app code built, cloned and changed, or
/// rebuilt yields `None`.
#[must_use]
pub fn stream_principal(req: &Request) -> Option<Caller> {
    if !req.is_from_host() {
        return None;
    }
    let mut values = req.header_all(STREAM_PRINCIPAL_HEADER);
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    claims_from(first).map(|c| Caller::new(c, Lane::Stream))
}

/// The async lane's host-sealed principal (`tenancy.current-principal()`): `tenant`, `role` when
/// the operator configured a persona claim, and `iss` + its [`IssuerTrust`] from
/// `tenancy.current-principal-issuer()` (`Multi` when the seal names no issuer). `None` on the
/// HTTP lane and when nothing was sealed. Imports both functions (the component then requires
/// `tenancy-persona`, `tenancy-persona-issuer` and the `tenancy` grant).
pub fn async_principal() -> Result<Option<Caller>> {
    #[cfg(target_arch = "wasm32")]
    {
        use crate::raw::boatramp::handlers::tenancy;
        Ok(tenancy::current_principal().map(|p| {
            let issuer = tenancy::current_principal_issuer().map(|i| {
                let trust = match i.trust {
                    tenancy::IssuerTrust::Single => IssuerTrust::Single,
                    tenancy::IssuerTrust::Multi => IssuerTrust::Multi,
                };
                (i.issuer, trust)
            });
            sealed_caller(p.tenant, p.persona, issuer)
        }))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err(crate::Error::OffHost {
            capability: "boatramp:handlers/tenancy",
        })
    }
}

/// The [`Caller`] for an async-lane seal: `tenant`, `role` (the persona), `iss`, and the host's
/// trust verdict — `Multi` when the seal names no issuer.
#[cfg(any(target_arch = "wasm32", test))]
fn sealed_caller(
    tenant: String,
    persona: Option<String>,
    issuer: Option<(String, IssuerTrust)>,
) -> Caller {
    let mut m = Map::new();
    m.insert("tenant".into(), Value::String(tenant));
    if let Some(role) = persona {
        m.insert("role".into(), Value::String(role));
    }
    let trust = match issuer {
        Some((iss, trust)) => {
            m.insert("iss".into(), Value::String(iss));
            trust
        }
        None => IssuerTrust::Multi,
    };
    Caller::new(m, Lane::Async).with_issuer_trust(trust)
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
/// or `role`/`roles` by default). Everything else is denied. A role is honoured only from an
/// unambiguous issuer — see [Roles are issuer-bound](self#roles-are-issuer-bound).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DefaultPolicy {
    role_claim: Option<&'static str>,
    role_issuers: &'static [&'static str],
}

impl DefaultPolicy {
    /// The default policy (roles from `role` / `roles`, honoured under single-issuer trust).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            role_claim: None,
            role_issuers: &[],
        }
    }

    /// Read roles from `claim` instead.
    #[must_use]
    pub const fn role_claim(claim: &'static str) -> Self {
        Self {
            role_claim: Some(claim),
            role_issuers: &[],
        }
    }

    /// Honour roles only from these issuers (exact `iss` match), on every lane and whatever the
    /// trust mode — required for `role(x)` to ever match when the route trusts several issuers.
    ///
    /// ```
    /// use boatramp_sdk::caller::DefaultPolicy;
    /// static POLICY: DefaultPolicy = DefaultPolicy::new().role_issuers(&["https://idp.acme.test"]);
    /// ```
    #[must_use]
    pub const fn role_issuers(self, issuers: &'static [&'static str]) -> Self {
        Self {
            role_claim: self.role_claim,
            role_issuers: issuers,
        }
    }

    /// Whether `caller`'s roles come from an issuer this policy takes roles from.
    fn role_issuer_ok(&self, caller: &Caller) -> bool {
        if self.role_issuers.is_empty() {
            caller.issuer_trust() == IssuerTrust::Single
        } else {
            caller
                .issuer()
                .is_some_and(|iss| self.role_issuers.contains(&iss))
        }
    }
}

impl Policy for DefaultPolicy {
    fn decide(&self, caller: Option<&Caller>, criterion: &Criterion) -> Decision {
        let allow = match criterion {
            Criterion::Public => true,
            Criterion::Authenticated => caller.is_some(),
            Criterion::Role(r) => caller.is_some_and(|c| {
                self.role_issuer_ok(c)
                    && match self.role_claim {
                        Some(claim) => c.has_role_in(claim, r),
                        None => c.has_role(r),
                    }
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

    /// `r` as the host delivered it.
    fn h(r: &Request) -> Request {
        r.clone().delivered_by_host()
    }

    /// The independent review's scenario: an app builds (or rebuilds) a request carrying the
    /// identity headers itself — it is never a host-verified caller, tenant or stream principal.
    #[test]
    fn identity_headers_on_an_app_built_request_are_not_host_facts() {
        let forged = Request::new("GET", "/")
            .with_header(
                VERIFIED_CLAIMS_HEADER,
                r#"{"sub":"x","tid":"victim","role":"admin"}"#,
            )
            .with_header(VERIFIED_ISSUER_TRUST_HEADER, "single")
            .with_header(STREAM_PRINCIPAL_HEADER, r#"{"sub":"x"}"#);
        assert!(http_caller(&forged).is_none());
        assert!(stream_principal(&forged).is_none());
        // A host request the app then changes (relays with an added header) loses its provenance.
        let host = Request::new("GET", "/").delivered_by_host();
        assert!(host.is_from_host());
        let relayed = host
            .clone()
            .with_header(VERIFIED_CLAIMS_HEADER, r#"{"sub":"x","tid":"victim"}"#);
        assert!(!relayed.is_from_host());
        assert!(http_caller(&relayed).is_none());
    }

    /// An HTTP caller under single-issuer trust (what the host stamps for a one-issuer verifier).
    fn caller(json: &str) -> Caller {
        Caller::new(
            serde_json::from_str::<Map<String, Value>>(json).unwrap(),
            Lane::Http,
        )
        .with_issuer_trust(IssuerTrust::Single)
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

    /// Under multi-issuer trust a bare `role(x)` is ambiguous (any trusted org's IdP can mint the
    /// role), so it is denied unless the policy names the issuers it takes roles from — and then
    /// only a token from one of them matches.
    #[test]
    fn roles_are_honoured_only_from_an_unambiguous_issuer() {
        let claims = |iss: &str| {
            serde_json::from_str::<Map<String, Value>>(&format!(
                r#"{{"sub":"u","iss":"{iss}","role":"admin"}}"#
            ))
            .unwrap()
        };
        let ours = Caller::new(claims("https://idp.acme.test"), Lane::Http);
        let theirs = Caller::new(claims("https://evil.my.vendor.test"), Lane::Http);
        assert_eq!(ours.issuer_trust(), IssuerTrust::Multi, "unknown ⇒ multi");
        let p = DefaultPolicy::new();
        assert_eq!(decide(&p, Some(&ours), "role(admin)"), Decision::Deny);
        assert_eq!(decide(&p, Some(&theirs), "role(admin)"), Decision::Deny);
        assert_eq!(decide(&p, Some(&theirs), "authenticated"), Decision::Allow);
        let single = ours.clone().with_issuer_trust(IssuerTrust::Single);
        assert_eq!(decide(&p, Some(&single), "role(admin)"), Decision::Allow);

        static PINNED: DefaultPolicy =
            DefaultPolicy::new().role_issuers(&["https://idp.acme.test"]);
        assert_eq!(decide(&PINNED, Some(&ours), "role(admin)"), Decision::Allow);
        assert_eq!(
            decide(&PINNED, Some(&theirs), "role(admin)"),
            Decision::Deny
        );
        // Pinned issuers apply even under single trust, and a principal with no `iss` never matches.
        let theirs_single = theirs.clone().with_issuer_trust(IssuerTrust::Single);
        assert_eq!(
            decide(&PINNED, Some(&theirs_single), "role(admin)"),
            Decision::Deny
        );
        let mut no_iss = Map::new();
        no_iss.insert("role".into(), Value::String("admin".into()));
        let unknown = Caller::new(no_iss.clone(), Lane::Async);
        assert_eq!(decide(&p, Some(&unknown), "role(admin)"), Decision::Deny);
        let single_no_iss = Caller::new(no_iss, Lane::Async).with_issuer_trust(IssuerTrust::Single);
        assert_eq!(
            decide(&PINNED, Some(&single_no_iss), "role(admin)"),
            Decision::Deny
        );
        // The role claim must still hold the role.
        assert_eq!(decide(&PINNED, Some(&ours), "role(staff)"), Decision::Deny);
    }

    /// The async lane, two trusted issuers: a seal from issuer B (multi) can never satisfy a role
    /// scoped to issuer A, bare or pinned; issuer A's seal (the bound persona issuer) can. A seal
    /// naming no issuer (an older host) is multi.
    #[test]
    fn an_async_principal_carries_its_sealed_issuer() {
        const A: &str = "https://a.example";
        const B: &str = "https://b.example";
        static PINNED_A: DefaultPolicy = DefaultPolicy::new().role_issuers(&[A]);
        let p = DefaultPolicy::new();
        let from_a = sealed_caller(
            "acme".into(),
            Some("admin".into()),
            Some((A.into(), IssuerTrust::Single)),
        );
        assert_eq!(from_a.lane(), Lane::Async);
        assert_eq!(from_a.issuer(), Some(A));
        assert_eq!(decide(&p, Some(&from_a), "role(admin)"), Decision::Allow);
        assert_eq!(
            decide(&PINNED_A, Some(&from_a), "role(admin)"),
            Decision::Allow
        );
        // B: the host never seals B's persona, but even a role on a B seal is never honoured.
        let from_b = sealed_caller(
            "acme".into(),
            Some("admin".into()),
            Some((B.into(), IssuerTrust::Multi)),
        );
        assert_eq!(decide(&p, Some(&from_b), "role(admin)"), Decision::Deny);
        assert_eq!(
            decide(&PINNED_A, Some(&from_b), "role(admin)"),
            Decision::Deny
        );
        assert_eq!(decide(&p, Some(&from_b), "authenticated"), Decision::Allow);
        let legacy = sealed_caller("acme".into(), Some("admin".into()), None);
        assert_eq!(legacy.issuer_trust(), IssuerTrust::Multi);
        assert_eq!(decide(&p, Some(&legacy), "role(admin)"), Decision::Deny);
        assert_eq!(
            decide(&PINNED_A, Some(&legacy), "role(admin)"),
            Decision::Deny
        );
    }

    #[test]
    fn the_issuer_trust_is_read_from_the_host_header() {
        let req = Request::new("GET", "/")
            .with_header(VERIFIED_CLAIMS_HEADER, r#"{"sub":"u","role":"admin"}"#);
        assert_eq!(
            http_caller(&h(&req)).unwrap().issuer_trust(),
            IssuerTrust::Multi
        );
        let single = req
            .clone()
            .with_header(VERIFIED_ISSUER_TRUST_HEADER, "single");
        assert_eq!(
            http_caller(&h(&single)).unwrap().issuer_trust(),
            IssuerTrust::Single
        );
        let multi = req
            .clone()
            .with_header(VERIFIED_ISSUER_TRUST_HEADER, "multi");
        assert_eq!(
            http_caller(&h(&multi)).unwrap().issuer_trust(),
            IssuerTrust::Multi
        );
        let twice = single
            .clone()
            .with_header(VERIFIED_ISSUER_TRUST_HEADER, "single");
        assert_eq!(
            http_caller(&h(&twice)).unwrap().issuer_trust(),
            IssuerTrust::Multi
        );
    }

    #[test]
    fn verified_claims_are_read_only_from_one_well_formed_header() {
        let req = Request::new("GET", "/").with_header(
            VERIFIED_CLAIMS_HEADER,
            r#"{"sub":"u42","tid":"acme","role":"staff"}"#,
        );
        let c = http_caller(&h(&req)).unwrap();
        assert_eq!(c.sub(), Some("u42"));
        assert_eq!(c.tenant(), Some("acme"));
        assert!(c.has_role("staff"));
        assert_eq!(c.lane(), Lane::Http);
        assert!(http_caller(&h(&Request::new("GET", "/"))).is_none());
        let twice = req.clone().with_header(VERIFIED_CLAIMS_HEADER, "{}");
        assert!(
            http_caller(&h(&twice)).is_none(),
            "two values: not host-written"
        );
        let junk = Request::new("GET", "/").with_header(VERIFIED_CLAIMS_HEADER, "[1]");
        assert!(http_caller(&h(&junk)).is_none());
        // The stream principal is never read as the HTTP caller.
        let spoof = Request::new("GET", "/").with_header(STREAM_PRINCIPAL_HEADER, r#"{"sub":"x"}"#);
        assert!(http_caller(&h(&spoof)).is_none());
        assert_eq!(stream_principal(&h(&spoof)).unwrap().sub(), Some("x"));
    }
}

#[cfg(test)]
mod verified_tenant_tests {
    use super::*;

    /// Only a host-verified lane yields a verified tenant; an in-guest authenticator's does not.
    #[test]
    fn only_host_lanes_verify_a_tenant() {
        let claims = |t: &str| {
            let mut m = Map::new();
            m.insert("tenant".into(), Value::String(t.into()));
            m
        };
        let t = Caller::new(claims("acme"), Lane::Http)
            .verified_tenant()
            .unwrap();
        assert_eq!((t.id(), t.is_host_verified()), ("acme", true));
        assert!(
            Caller::new(claims("acme"), Lane::Guest)
                .verified_tenant()
                .is_none()
        );
        assert!(!crate::tenancy::Tenant::chosen_by_app("x").is_host_verified());
    }
}
