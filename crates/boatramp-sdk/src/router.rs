//! Handler registration and dispatch.
//!
//! `#[handler]` / `#[http]` register a [`HandlerDef`] through `inventory` (auto-collection, ratified
//! D4 amendment); the SDK's single `wasi:http/incoming-handler` export dispatches to it:
//!
//! 1. match the path with boatramp's route glob rules (the same as the host's `[[handlers]]`
//!    `route`: `:name` one segment, `*` within a segment, `**` anything incl. `/`), the most
//!    specific route winning; a path that matches with no method is `405` (with `allow`), no match
//!    is `404`;
//! 2. the prologue: `caller = required` with no verified caller is `401`; the route's REQUIRED
//!    `authorize = "…"` (`"public"` for an open route — a route is never public by omission) is
//!    evaluated by the [`Policy`](crate::Policy) — denied is `401` (no caller) / `403` — all
//!    **before** the handler body runs. `"trigger"` / `"trigger(<kind>)"` instead admit only a
//!    request the host fired for a declared trigger (its sealed provenance marker);
//! 3. the handler; an `Err` becomes its [`Error::Http`](crate::Error::Http) status or a sanitized
//!    `500`.

use std::collections::BTreeMap;

use crate::caller::{self, Decision};

/// `Some(None)` for the `trigger` criterion (any host-fired trigger), `Some(Some(kind))` for
/// `trigger(<kind>)` (`cron`, `queue`, `blob`, `webhook`), `None` for any other criterion. These
/// admit exactly the requests the HOST fired for a trigger — its sealed `x-boatramp-trigger`
/// provenance, which no client, `invoke` caller or guest can set — and are decided by the dispatch
/// prologue, not the [`Policy`](crate::Policy).
/// The trigger kinds the host fires for a declared trigger (what `"trigger"` admits — never its
/// other provenance values, e.g. the deploy-time `subgraph-introspection` fetch).
const TRIGGER_KINDS: [&str; 4] = ["cron", "queue", "blob", "webhook"];

pub(crate) fn trigger_criterion(criterion: &str) -> Option<Option<&str>> {
    let c = criterion.trim();
    if c == "trigger" {
        return Some(None);
    }
    let arg = c.strip_prefix("trigger(")?.strip_suffix(')')?.trim();
    Some(Some(arg))
}
use crate::ctx::Ctx;
use crate::web::{IntoResponse, Request, Response, ResponseStream};

/// Whether a route requires a verified caller before the handler runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallerRule {
    /// The handler runs with or without a caller (the default).
    Optional,
    /// No verified caller ⇒ `401` before the handler runs.
    Required,
}

/// A plain handler entry: request in, response out.
pub type PlainFn = fn(Ctx, Request) -> Response;
/// A streaming handler entry.
pub type StreamFn = fn(Ctx, Request, &mut ResponseStream) -> crate::Result<()>;

/// How a handler produces its response.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum Entry {
    /// Returns a whole response.
    Plain(PlainFn),
    /// Writes a [`ResponseStream`].
    Stream(StreamFn),
}

/// One registered handler (what `#[handler]` / `#[http]` submit).
///
/// Its fields are private and its constructor is the macros' doc-hidden `__private::handler_def`,
/// so it is not built by hand in ordinary code — but that item is reachable by any crate linked
/// into the component, so a route without a manifest line is possible. The manifest's route table
/// (`boatramp function routes`) is therefore advisory; what is enforced is this dispatch's
/// prologue (`caller` / `authorize`), which every registered handler runs behind.
///
/// Every route declares `authorize` (`"public"` for an open one) — this compiles:
///
/// ```
/// #[boatramp_sdk::handler(route = "GET /x", authorize = "public")]
/// fn x(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// #[boatramp_sdk::handler(route = "GET /y", authorize = "role(staff)", caller = required)]
/// fn y(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("y")
/// }
/// ```
///
/// and a route without one does not (a route is never public by omission):
///
/// ```compile_fail
/// #[boatramp_sdk::handler(route = "GET /x")]
/// fn x(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// ```compile_fail
/// #[boatramp_sdk::http]
/// fn all(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// A handler that receives DECLARED triggers is the host's `POST /` (a deploy registers each
/// trigger only when its config grants it); `"trigger"` admits only host-fired requests:
///
/// ```
/// #[boatramp_sdk::handler(route = "POST /", authorize = "trigger", triggers = [
///     cron("*/5 * * * *"), queue("jobs"), queue("bus:events", group = "billing"),
///     blob("uploads/"), webhook("boatramp:stripe-secret", tolerance_secs = 300),
/// ])]
/// fn on_event(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("ok")
/// }
/// ```
///
/// Triggers on any other route, an unknown kind or a malformed target do not compile:
///
/// ```compile_fail
/// #[boatramp_sdk::handler(route = "GET /tick", authorize = "trigger", triggers = [cron("* * * * *")])]
/// fn tick(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// ```compile_fail
/// #[boatramp_sdk::handler(route = "POST /", authorize = "trigger", triggers = [cron("every minute")])]
/// fn tick(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// ```compile_fail
/// #[boatramp_sdk::handler(route = "POST /", authorize = "trigger", triggers = [webhook("vault:x")])]
/// fn hook(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// Declaring triggers requires a trigger criterion — any other `authorize` would leave the trigger
/// route callable by ordinary requests too — while `"trigger(<kind>)"` is accepted:
///
/// ```
/// #[boatramp_sdk::handler(route = "POST /", authorize = "trigger(cron)", triggers = [cron("* * * * *")])]
/// fn tick(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// ```compile_fail
/// #[boatramp_sdk::handler(route = "POST /", authorize = "public", triggers = [cron("* * * * *")])]
/// fn tick(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// ```compile_fail
/// #[boatramp_sdk::handler(route = "POST /", authorize = "role(staff)", triggers = [queue("jobs")])]
/// fn on_job(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// A `"trigger(<kind>)"` must cover every kind the handler declares (the host's deliveries of the
/// others would be refused); plain `"trigger"` covers them all:
///
/// ```compile_fail
/// #[boatramp_sdk::handler(route = "POST /", authorize = "trigger(cron)", triggers = [
///     cron("* * * * *"), queue("jobs"),
/// ])]
/// fn tick(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// ```
/// #[boatramp_sdk::handler(route = "POST /", authorize = "trigger(queue)", triggers = [
///     queue("jobs"), queue("bus:events", group = "billing"),
/// ])]
/// fn on_job(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// ```compile_fail
/// #[boatramp_sdk::http(authorize = "authenticated", triggers = [cron("* * * * *")])]
/// fn all(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// ```compile_fail
/// #[boatramp_sdk::handler(route = "POST /", authorize = "trigger(ftp)")]
/// fn tick(_ctx: boatramp_sdk::Ctx) -> boatramp_sdk::Response {
///     boatramp_sdk::Response::text("x")
/// }
/// ```
///
/// ```compile_fail
/// // Not constructible by hand:
/// let _ = boatramp_sdk::HandlerDef { route: "/x", methods: &[], name: "x", caller:
///     boatramp_sdk::CallerRule::Optional, authorize: "public", entry: todo!(), catch_all: false,
///     file: "x.rs", line: 1 };
/// ```
#[derive(Clone, Copy)]
pub struct HandlerDef {
    route: &'static str,
    methods: &'static [&'static str],
    name: &'static str,
    caller: CallerRule,
    authorize: &'static str,
    entry: Entry,
    catch_all: bool,
    file: &'static str,
    line: u32,
}

impl HandlerDef {
    /// Built only by `#[handler]` / `#[http]` (through `__private::handler_def`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn new(
        route: &'static str,
        methods: &'static [&'static str],
        name: &'static str,
        caller: CallerRule,
        authorize: &'static str,
        entry: Entry,
        catch_all: bool,
        file: &'static str,
        line: u32,
    ) -> Self {
        Self {
            route,
            methods,
            name,
            caller,
            authorize,
            entry,
            catch_all,
            file,
            line,
        }
    }

    /// The route path pattern (`""` for `#[http]`, which receives every request).
    #[must_use]
    pub fn route(&self) -> &'static str {
        self.route
    }

    /// Allowed methods (empty = any).
    #[must_use]
    pub fn methods(&self) -> &'static [&'static str] {
        self.methods
    }

    /// `module::fn` of the handler.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The caller rule.
    #[must_use]
    pub fn caller(&self) -> CallerRule {
        self.caller
    }

    /// The `authorize` criterion (required on every route; `"public"` for an open one).
    #[must_use]
    pub fn authorize(&self) -> &'static str {
        self.authorize
    }

    /// `#[http]` (single-function component) rather than a routed `#[handler]`.
    #[must_use]
    pub fn is_catch_all(&self) -> bool {
        self.catch_all
    }

    /// Source file and line of the handler.
    #[must_use]
    pub fn location(&self) -> (&'static str, u32) {
        (self.file, self.line)
    }
}

inventory::collect!(HandlerDef);

/// Every registered handler, in a deterministic order (by name).
#[must_use]
pub fn registered() -> Vec<&'static HandlerDef> {
    let mut v: Vec<_> = inventory::iter::<HandlerDef>.into_iter().collect();
    v.sort_by_key(|d| (d.name, d.route));
    v
}

// ---- route matching (parity with boatramp_types::matcher::Pattern) ------------------------------

/// The longest request path (bytes) the router matches; longer is `414` before any matching.
pub const MAX_PATH_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Lit(char),
    Param(String),
    Star,
    Splat,
}

/// How specific a pattern is: more literal characters, then no `**`, then fewer variables.
pub(crate) type Specificity = (usize, bool, std::cmp::Reverse<usize>);

/// A compiled route pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    toks: Vec<Tok>,
}

/// The captures of a matched [`Pattern`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Captures {
    /// `:name` captures.
    pub params: BTreeMap<String, String>,
    /// The `**` capture.
    pub splat: Option<String>,
}

impl Pattern {
    /// Compile a route pattern. `Err` for a bad `:` placeholder, a second `**`, or `:splat`.
    pub fn compile(pattern: &str) -> Result<Self, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut toks = Vec::new();
        let mut splat = false;
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '*' if chars.get(i + 1) == Some(&'*') => {
                    if splat {
                        return Err(format!("{pattern}: at most one `**` allowed"));
                    }
                    splat = true;
                    toks.push(Tok::Splat);
                    i += 2;
                }
                '*' => {
                    toks.push(Tok::Star);
                    i += 1;
                }
                ':' => {
                    let start = i + 1;
                    let mut j = start;
                    while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                        j += 1;
                    }
                    if j == start {
                        return Err(format!("{pattern}: `:` must be followed by a name"));
                    }
                    let name: String = chars[start..j].iter().collect();
                    if name == "splat" {
                        return Err(format!("{pattern}: `:splat` is reserved; use `**`"));
                    }
                    toks.push(Tok::Param(name));
                    i = j;
                }
                c => {
                    toks.push(Tok::Lit(c));
                    i += 1;
                }
            }
        }
        Ok(Self { toks })
    }

    /// Match `path` (anchored), returning the captures.
    #[must_use]
    pub fn matches(&self, path: &str) -> Option<Captures> {
        self.match_counting(path).0
    }

    /// [`matches`](Self::matches), plus the number of elementary steps it took — bounded by
    /// `4 · (tokens + 1) · (chars + 1)` whatever the input (the adversarial-path tests assert it).
    ///
    /// The captures are the host's leftmost-first regex captures: at each variable token the
    /// LONGEST extent after which the rest of the pattern still matches. Instead of backtracking
    /// (exponential/polynomial on hostile paths), a backward pass first computes, for every token
    /// and position, whether the pattern's suffix can match the path's suffix (linear per token,
    /// with a "next reachable position" scan); the captures are then read off in one forward pass
    /// as index ranges and materialised once, on success.
    fn match_counting(&self, path: &str) -> (Option<Captures>, u64) {
        let p: Vec<char> = path.chars().collect();
        let n = p.len();
        let t = self.toks.len();
        let mut ops: u64 = 0;
        // seg_end[i]: the first `/` at or after i (n when none).
        let mut seg_end = vec![n; n + 1];
        for i in (0..n).rev() {
            ops += 1;
            seg_end[i] = if p[i] == '/' { i } else { seg_end[i + 1] };
        }
        // can[ti][pos]: toks[ti..] matches p[pos..].
        let mut can = vec![vec![false; n + 1]; t + 1];
        can[t][n] = true;
        let mut first_true = vec![n + 1; n + 2];
        for ti in (0..t).rev() {
            let (cur, next) = can.split_at_mut(ti + 1);
            let (cur, next) = (&mut cur[ti], &next[0]);
            match &self.toks[ti] {
                Tok::Lit(c) => {
                    for pos in 0..n {
                        ops += 1;
                        cur[pos] = p[pos] == *c && next[pos + 1];
                    }
                }
                tok => {
                    // first_true[k]: the smallest k' >= k with next[k'] (n + 1 when none).
                    first_true[n + 1] = n + 1;
                    for k in (0..=n).rev() {
                        ops += 1;
                        first_true[k] = if next[k] { k } else { first_true[k + 1] };
                    }
                    let min = usize::from(matches!(tok, Tok::Param(_)));
                    let splat = matches!(tok, Tok::Splat);
                    for pos in 0..=n {
                        ops += 1;
                        let end = if splat { n } else { seg_end[pos] };
                        cur[pos] = pos + min <= end && first_true[pos + min] <= end;
                    }
                }
            }
        }
        if !can[0][0] {
            return (None, ops);
        }
        // Forward pass: the longest extent at each variable token, as index ranges.
        let mut caps = Captures::default();
        let mut pos = 0;
        for (ti, tok) in self.toks.iter().enumerate() {
            if let Tok::Lit(_) = tok {
                pos += 1;
                continue;
            }
            let end = if matches!(tok, Tok::Splat) {
                n
            } else {
                seg_end[pos]
            };
            let min = usize::from(matches!(tok, Tok::Param(_)));
            let mut k = end;
            while !can[ti + 1][k] {
                ops += 1;
                k -= 1;
            }
            debug_assert!(k >= pos + min);
            match tok {
                Tok::Param(name) => {
                    caps.params.insert(name.clone(), p[pos..k].iter().collect());
                }
                Tok::Splat => caps.splat = Some(p[pos..k].iter().collect()),
                _ => {}
            }
            pos = k;
        }
        (Some(caps), ops)
    }

    /// Specificity for choosing among several matching routes: more literal characters first,
    /// then no `**`, then fewer variable tokens — the host's `route_specificity` order (pinned
    /// against it by the shared route matrix).
    #[must_use]
    pub fn specificity(&self) -> (usize, bool, std::cmp::Reverse<usize>) {
        let literals = self
            .toks
            .iter()
            .filter(|t| matches!(t, Tok::Lit(_)))
            .count();
        let splat = self.toks.iter().any(|t| matches!(t, Tok::Splat));
        let vars = self.toks.len() - literals;
        (literals, !splat, std::cmp::Reverse(vars))
    }
}

/// Whether `path` (raw, as the host received it) is canonical for routing: no `.` / `..` segment
/// — also spelled with `%2e` / `%2E` — and no backslash. The host refuses a non-canonical path to
/// a handler route `400` before dispatch, and so does the SDK: a path that a URL normaliser would
/// rewrite must never be routed differently by the host and the guest.
#[must_use]
pub fn path_is_canonical(path: &str) -> bool {
    !path.contains('\\')
        && path.split('/').all(|seg| {
            let mut dots = 0;
            let b = seg.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'.' {
                    i += 1;
                } else if b[i] == b'%'
                    && b.get(i + 1) == Some(&b'2')
                    && matches!(b.get(i + 2), Some(b'e' | b'E'))
                {
                    i += 3;
                } else {
                    return true;
                }
                dots += 1;
                if dots > 2 {
                    return true;
                }
            }
            dots == 0
        })
}

/// The host's canonical standard verbs (matched case-insensitively; others exactly).
const STANDARD_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// Whether `declared` methods answer `method` — the host's `route::method_matches` rules.
#[must_use]
pub fn method_matches(declared: &[&str], method: &str) -> bool {
    declared.is_empty()
        || declared.iter().any(|d| {
            *d == "*"
                || if STANDARD_METHODS.contains(d) {
                    d.eq_ignore_ascii_case(method)
                } else {
                    *d == method
                }
        })
}

// ---- dispatch -----------------------------------------------------------------------------------

/// What dispatch produced: a whole response for the caller to send, or a stream the handler
/// already wrote through the sink it was given.
pub(crate) enum Reply {
    Full(Response),
    Streamed,
}

fn text(status: u16, body: &str) -> Response {
    Response::text(format!("{body}\n")).with_status(status)
}

/// The compiled route table: every pattern compiled ONCE (not per request).
pub(crate) struct Table {
    catch_all: Vec<&'static HandlerDef>,
    routes: Vec<(&'static HandlerDef, Pattern)>,
    /// A routed handler whose pattern did not compile (the macro validates, so never in practice):
    /// the whole table fails closed rather than silently dropping a route.
    broken: bool,
}

impl Table {
    pub(crate) fn new(defs: &[&'static HandlerDef]) -> Self {
        let mut t = Self {
            catch_all: Vec::new(),
            routes: Vec::new(),
            broken: false,
        };
        for d in defs {
            if d.catch_all {
                t.catch_all.push(d);
            } else {
                match Pattern::compile(d.route) {
                    Ok(p) => t.routes.push((d, p)),
                    Err(_) => t.broken = true,
                }
            }
        }
        t
    }
}

/// The table of the registered handlers, compiled on first use.
pub(crate) fn table() -> &'static Table {
    static TABLE: std::sync::OnceLock<Table> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| Table::new(&registered()))
}

/// Dispatch one request through `table`. `stream` creates the sink for a streaming route (only
/// called when one is chosen).
pub(crate) fn dispatch(
    table: &Table,
    mut req: Request,
    stream: impl FnOnce() -> ResponseStream,
) -> Reply {
    let policy = match caller::active_policy() {
        Ok(p) => p,
        Err(why) => {
            crate::log::error(&format!("boatramp-sdk: {why}"));
            return Reply::Full(text(500, "internal error"));
        }
    };
    if table.broken {
        crate::log::error("boatramp-sdk: a registered route pattern does not compile");
        return Reply::Full(text(500, "internal error"));
    }
    let chosen: &'static HandlerDef = match (table.catch_all.as_slice(), table.routes.is_empty()) {
        ([one], true) => one,
        ([], false) => {
            let path = req.path().to_owned();
            // Bounded work before any matching: an over-long path is refused outright, and a path
            // a URL normaliser would rewrite (dot segments, backslashes) is never routed.
            if path.len() > MAX_PATH_BYTES {
                return Reply::Full(text(414, "uri too long"));
            }
            if !path_is_canonical(&path) {
                return Reply::Full(text(400, "non-canonical request path"));
            }
            let mut best: Option<(&'static HandlerDef, Captures, _)> = None;
            let mut tied = false;
            let mut allow: Vec<&str> = Vec::new();
            for (d, pat) in &table.routes {
                let Some(caps) = pat.matches(&path) else {
                    continue;
                };
                if !method_matches(d.methods, req.method()) {
                    allow.extend(d.methods.iter().copied());
                    continue;
                }
                let spec = pat.specificity();
                match &best {
                    Some((_, _, s)) if spec < *s => {}
                    Some((_, _, s)) if spec == *s => tied = true,
                    _ => {
                        best = Some((d, caps, spec));
                        tied = false;
                    }
                }
            }
            match best {
                // Two equally specific routes answer this request: never pick one silently (the
                // build check flags such overlaps; this is the runtime backstop).
                Some((d, _, _)) if tied => {
                    crate::log::error(&format!(
                        "boatramp-sdk: ambiguous routes for {} {path} (tied with {})",
                        req.method(),
                        d.name
                    ));
                    return Reply::Full(text(500, "internal error"));
                }
                Some((d, caps, _)) => {
                    req.params = caps.params;
                    req.splat = caps.splat;
                    d
                }
                None if !allow.is_empty() => {
                    allow.sort_unstable();
                    allow.dedup();
                    return Reply::Full(
                        text(405, "method not allowed").with_header("allow", allow.join(", ")),
                    );
                }
                None => return Reply::Full(text(404, "not found")),
            }
        }
        ([], true) => {
            crate::log::error("boatramp-sdk: no #[handler] / #[http] is registered");
            return Reply::Full(text(500, "internal error"));
        }
        _ => {
            crate::log::error(
                "boatramp-sdk: an #[http] component has exactly one handler and no #[handler] routes",
            );
            return Reply::Full(text(500, "internal error"));
        }
    };

    // Prologue: the verified caller and the declared authorization, before the handler body.
    let caller = caller::http_caller(&req);
    if chosen.caller == CallerRule::Required && caller.is_none() {
        return Reply::Full(text(401, "a verified caller is required"));
    }
    let allowed = match trigger_criterion(chosen.authorize) {
        // `trigger` / `trigger(<kind>)`: a host fact about THIS request, decided here (never by
        // the Policy): the host-delivered request carries the host's sealed trigger provenance.
        Some(kind) => caller::host_trigger(&req)
            .is_some_and(|t| TRIGGER_KINDS.contains(&t) && kind.is_none_or(|k| k == t)),
        None => caller::decide(policy, caller.as_ref(), chosen.authorize) == Decision::Allow,
    };
    if !allowed {
        return Reply::Full(if caller.is_none() {
            text(401, "unauthorized")
        } else {
            text(403, "forbidden")
        });
    }
    let ctx = Ctx::new(caller, policy, chosen.route, chosen.name);
    match chosen.entry {
        Entry::Plain(f) => Reply::Full(f(ctx, req)),
        Entry::Stream(f) => {
            let mut out = stream();
            let outcome = f(ctx, req, &mut out);
            out.finish(outcome);
            Reply::Streamed
        }
    }
}

/// Turn a handler's return value into a response (used by the macro-generated entry points).
#[doc(hidden)]
pub fn respond<R: IntoResponse>(r: R) -> Response {
    r.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::StreamSink;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn route_patterns_match_like_the_host() {
        // Parity with the host's own matcher over a spread of patterns and paths.
        let patterns = [
            "/",
            "/orders",
            "/orders/:id",
            "/orders/:id/lines/:line",
            "/assets/*",
            "/api/**",
            "**.js",
            "/a/*/c",
            "/x-:a-:b",
            "/files/**/raw",
            "/u/:id.json",
            "*",
            "**",
        ];
        let paths = [
            "/",
            "/orders",
            "/orders/",
            "/orders/7",
            "/orders/7/lines/3",
            "/orders/7/x",
            "/assets/app.css",
            "/assets/a/b.css",
            "/api",
            "/api/",
            "/api/v1/users",
            "/a/b/app.js",
            "/app.js",
            "/a/b/c",
            "/a//c",
            "/x-1-2-3",
            "/files/a/b/raw",
            "/files/raw",
            "/u/42.json",
            "/ü/ñ",
            "",
        ];
        for pat in patterns {
            let ours = Pattern::compile(pat).unwrap();
            let host = boatramp_types::matcher::Pattern::compile(pat).unwrap();
            for path in paths {
                let a = ours.matches(path);
                let b = host.match_path(path);
                assert_eq!(a.is_some(), b.is_some(), "{pat} vs {path}");
                if let (Some(a), Some(b)) = (a, b) {
                    assert_eq!(a.params, b.params, "{pat} vs {path} params");
                    assert_eq!(a.splat, b.splat, "{pat} vs {path} splat");
                }
            }
        }
        for bad in ["/:", "/**/**", "/:splat"] {
            assert!(Pattern::compile(bad).is_err(), "{bad}");
            assert!(boatramp_types::matcher::Pattern::compile(bad).is_err());
        }
        // The build check ranks routes with the same specificity the router does.
        for pat in patterns {
            assert_eq!(
                Some(Pattern::compile(pat).unwrap().specificity()),
                boatramp_types::route::route_specificity(pat),
                "{pat}"
            );
        }
    }

    #[test]
    fn methods_match_like_the_host() {
        assert!(method_matches(&[], "PROPFIND"));
        assert!(method_matches(&["*"], "DELETE"));
        assert!(method_matches(&["POST"], "post"));
        assert!(!method_matches(&["POST"], "GET"));
        assert!(method_matches(&["PROPFIND"], "PROPFIND"));
        assert!(!method_matches(&["PROPFIND"], "propfind"));
    }

    fn get(_: Ctx, req: Request) -> Response {
        Response::text(format!("get {}", req.param("id").unwrap_or("-")))
    }
    fn create(ctx: Ctx, _: Request) -> Response {
        Response::text(format!(
            "created by {}",
            ctx.caller().unwrap().sub().unwrap()
        ))
        .with_status(201)
    }
    fn list(_: Ctx, _: Request) -> Response {
        Response::text("list")
    }
    fn boom(_: Ctx, _: Request) -> Response {
        crate::Error::internal("secret detail").into_response()
    }
    fn watch(_: Ctx, req: Request, out: &mut ResponseStream) -> crate::Result<()> {
        out.append_header("content-type", "text/event-stream");
        out.send_event(Some("tick"), req.splat().unwrap_or(""))?;
        out.write_str("bye")
    }
    fn watch_fails(_: Ctx, _: Request, _: &mut ResponseStream) -> crate::Result<()> {
        Err(crate::Error::http(409, "nope"))
    }

    const fn def(
        route: &'static str,
        methods: &'static [&'static str],
        name: &'static str,
        caller: CallerRule,
        authorize: &'static str,
        entry: Entry,
    ) -> HandlerDef {
        HandlerDef::new(
            route, methods, name, caller, authorize, entry, false, "t.rs", 1,
        )
    }

    static GET: HandlerDef = def(
        "/orders/:id",
        &["GET"],
        "t::get",
        CallerRule::Optional,
        "public",
        Entry::Plain(get),
    );
    static LIST: HandlerDef = def(
        "/orders/latest",
        &["GET"],
        "t::list",
        CallerRule::Optional,
        "public",
        Entry::Plain(list),
    );
    static CREATE: HandlerDef = def(
        "/orders",
        &["POST"],
        "t::create",
        CallerRule::Required,
        "role(staff)",
        Entry::Plain(create),
    );
    static BOOM: HandlerDef = def(
        "/boom",
        &[],
        "t::boom",
        CallerRule::Optional,
        "public",
        Entry::Plain(boom),
    );
    static WATCH: HandlerDef = def(
        "/watch/**",
        &["GET"],
        "t::watch",
        CallerRule::Optional,
        "public",
        Entry::Stream(watch),
    );
    static WATCH_FAILS: HandlerDef = def(
        "/fails",
        &["GET"],
        "t::watch_fails",
        CallerRule::Optional,
        "public",
        Entry::Stream(watch_fails),
    );
    static CUSTOM: HandlerDef = def(
        "/custom",
        &[],
        "t::custom",
        CallerRule::Optional,
        "scope(orders:write)",
        Entry::Plain(list),
    );

    #[derive(Default)]
    struct Captured {
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
        finished: bool,
    }
    struct Sink(Rc<RefCell<Captured>>);
    impl StreamSink for Sink {
        fn start(&mut self, status: u16, headers: Vec<(String, Vec<u8>)>) -> std::io::Result<()> {
            let mut c = self.0.borrow_mut();
            c.status = status;
            c.headers = headers;
            Ok(())
        }
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
            self.0.borrow_mut().body.extend_from_slice(bytes);
            Ok(())
        }
        fn finish(&mut self) {
            self.0.borrow_mut().finished = true;
        }
    }

    fn run(req: Request) -> Response {
        let defs: Vec<&'static HandlerDef> =
            vec![&GET, &LIST, &CREATE, &BOOM, &WATCH, &WATCH_FAILS, &CUSTOM];
        let cap = Rc::new(RefCell::new(Captured::default()));
        let c2 = cap.clone();
        // As the host delivers it (the identity headers in these tests are host-written).
        match dispatch(&Table::new(&defs), req.delivered_by_host(), move || {
            ResponseStream::new(Box::new(Sink(c2)))
        }) {
            Reply::Full(r) => r,
            Reply::Streamed => {
                let c = cap.borrow();
                assert!(c.finished);
                let mut r = Response::new(c.status).with_body(c.body.clone());
                for (n, v) in &c.headers {
                    r = r.with_header(n, v.clone());
                }
                r
            }
        }
    }

    fn body(r: &Response) -> &str {
        std::str::from_utf8(r.body()).unwrap()
    }

    #[test]
    fn dispatch_routes_and_prologue() {
        let r = run(Request::new("GET", "/orders/7?x=1"));
        assert_eq!((r.status(), body(&r)), (200, "get 7"));
        // The literal route is more specific than the `:id` one.
        assert_eq!(body(&run(Request::new("GET", "/orders/latest"))), "list");
        assert_eq!(run(Request::new("GET", "/nope")).status(), 404);
        let r = run(Request::new("DELETE", "/orders/7"));
        assert_eq!((r.status(), r.header("allow")), (405, Some("GET")));
        // caller = required, before the handler runs.
        assert_eq!(run(Request::new("POST", "/orders")).status(), 401);
        let staff = r#"{"sub":"u1","role":"staff"}"#;
        let user = r#"{"sub":"u2","role":"user"}"#;
        // The host stamps the trust mode beside the claims: a role counts under single-issuer trust.
        let verified = |claims: &str| {
            Request::new("POST", "/orders")
                .with_header(caller::VERIFIED_CLAIMS_HEADER, claims)
                .with_header(caller::VERIFIED_ISSUER_TRUST_HEADER, "single")
        };
        let r = run(verified(staff));
        assert_eq!((r.status(), body(&r)), (201, "created by u1"));
        assert_eq!(run(verified(user)).status(), 403);
        // Under multi-issuer trust a bare role(staff) is ambiguous: denied (the default policy
        // names no role issuers).
        let r = run(Request::new("POST", "/orders")
            .with_header(caller::VERIFIED_CLAIMS_HEADER, staff)
            .with_header(caller::VERIFIED_ISSUER_TRUST_HEADER, "multi"));
        assert_eq!(r.status(), 403);
        // An unknown criterion fails closed, even for a verified caller.
        let r =
            run(Request::new("GET", "/custom").with_header(caller::VERIFIED_CLAIMS_HEADER, staff));
        assert_eq!(r.status(), 403);
        assert_eq!(run(Request::new("GET", "/custom")).status(), 401);
        // Errors are sanitized.
        let r = run(Request::new("GET", "/boom"));
        assert_eq!((r.status(), body(&r)), (500, "internal error\n"));
    }

    /// Declared triggers: `authorize = "trigger"` / `"trigger(<kind>)"` admit exactly the requests
    /// the HOST fired (its sealed provenance on a host-delivered request) — never an app-built
    /// request carrying the header, another kind, or a plain call; and no caller can stand in.
    #[test]
    fn trigger_criteria_admit_only_host_fired_requests() {
        static ANY: HandlerDef = HandlerDef::new(
            "/any",
            &[],
            "t::any",
            CallerRule::Optional,
            "trigger",
            Entry::Plain(list),
            false,
            "t.rs",
            1,
        );
        static CRON: HandlerDef = HandlerDef::new(
            "/cron",
            &[],
            "t::cron",
            CallerRule::Optional,
            "trigger(cron)",
            Entry::Plain(list),
            false,
            "t.rs",
            1,
        );
        let defs: Vec<&'static HandlerDef> = vec![&ANY, &CRON];
        let go = |req: Request| match dispatch(&Table::new(&defs), req, || unreachable!()) {
            Reply::Full(r) => r.status(),
            Reply::Streamed => unreachable!(),
        };
        let fired = |path: &str, kind: &str| {
            Request::new("POST", path)
                .with_header(caller::TRIGGER_HEADER, kind)
                .delivered_by_host()
        };
        assert_eq!(go(fired("/any", "queue")), 200);
        assert_eq!(go(fired("/cron", "cron")), 200);
        assert_eq!(go(fired("/cron", "queue")), 401, "another kind");
        assert_eq!(
            go(Request::new("POST", "/any").delivered_by_host()),
            401,
            "not fired"
        );
        let forged = Request::new("POST", "/any").with_header(caller::TRIGGER_HEADER, "cron");
        assert_eq!(go(forged), 401, "an app-built request carrying the header");
        let twice = Request::new("POST", "/any")
            .with_header(caller::TRIGGER_HEADER, "cron")
            .with_header(caller::TRIGGER_HEADER, "cron")
            .delivered_by_host();
        assert_eq!(go(twice), 401, "a repeated marker is no host fact");
        // A verified caller does not satisfy a trigger criterion.
        let staff = Request::new("POST", "/any")
            .with_header(
                caller::VERIFIED_CLAIMS_HEADER,
                r#"{"sub":"u","role":"staff"}"#,
            )
            .with_header(caller::VERIFIED_ISSUER_TRUST_HEADER, "single")
            .delivered_by_host();
        assert_eq!(go(staff), 403);
        // The host's other provenance (its subgraph introspection) is no declared trigger.
        assert_eq!(go(fired("/any", "subgraph-introspection")), 401);
        assert_eq!(trigger_criterion("trigger"), Some(None));
        assert_eq!(trigger_criterion("trigger(blob)"), Some(Some("blob")));
        assert_eq!(trigger_criterion("role(staff)"), None);
    }

    #[test]
    fn dispatch_streams() {
        let r = run(Request::new("GET", "/watch/a/b"));
        assert_eq!(r.status(), 200);
        assert_eq!(r.header("content-type"), Some("text/event-stream"));
        assert_eq!(body(&r), "event: tick\ndata: a/b\n\nbye");
        // An error before the first write becomes the whole response.
        let r = run(Request::new("GET", "/fails"));
        assert_eq!((r.status(), body(&r)), (409, "nope\n"));
    }

    #[test]
    fn catch_all_and_misconfiguration() {
        static ALL: HandlerDef = HandlerDef::new(
            "",
            &[],
            "t::all",
            CallerRule::Optional,
            "public",
            Entry::Plain(list),
            true,
            "t.rs",
            1,
        );
        let one: Vec<&'static HandlerDef> = vec![&ALL];
        let Reply::Full(r) = dispatch(
            &Table::new(&one),
            Request::new("PUT", "/anything/at/all"),
            || unreachable!(),
        ) else {
            panic!()
        };
        assert_eq!(body(&r), "list");
        let mixed: Vec<&'static HandlerDef> = vec![&ALL, &GET];
        let Reply::Full(r) = dispatch(
            &Table::new(&mixed),
            Request::new("GET", "/orders/1"),
            || unreachable!(),
        ) else {
            panic!()
        };
        assert_eq!(r.status(), 500);
        let none: Vec<&'static HandlerDef> = vec![];
        let Reply::Full(r) = dispatch(
            &Table::new(&none),
            Request::new("GET", "/"),
            || unreachable!(),
        ) else {
            panic!()
        };
        assert_eq!(r.status(), 500);
    }

    /// Adversarial paths are matched in bounded work: the step count stays within
    /// `4 · (tokens + 1) · (chars + 1)` (an operation bound, not a wall clock — load-robust),
    /// where the old backtracking matcher was quadratic/cubic, and the captures stay the host's.
    #[test]
    fn adversarial_paths_match_in_bounded_work() {
        let cases: Vec<(&str, String)> = vec![
            ("/x-:a-:b", format!("/x-{}", "-".repeat(600))),
            ("/x-:a-:b", format!("/x-{}y", "-".repeat(600))),
            ("/x-:a-:b-:c-:d", format!("/x-{}", "-a".repeat(4000))),
            ("/**/raw", format!("/{}", "a/".repeat(4000))),
            ("/*a*a*a*b", format!("/{}", "a".repeat(8000))),
            ("/:a/**/:b/*.json", format!("/{}", "a/".repeat(4000))),
        ];
        for (pat, path) in cases {
            let ours = Pattern::compile(pat).unwrap();
            let (got, ops) = ours.match_counting(&path);
            let t = ours.toks.len() as u64;
            let n = path.chars().count() as u64;
            assert!(
                ops <= 4 * (t + 1) * (n + 1),
                "{pat}: {ops} steps for {n} chars exceeds the linear bound"
            );
            let host = boatramp_types::matcher::Pattern::compile(pat)
                .unwrap()
                .match_path(&path);
            assert_eq!(got.is_some(), host.is_some(), "{pat}");
            if let (Some(a), Some(b)) = (got, host) {
                assert_eq!((a.params, a.splat), (b.params, b.splat), "{pat}");
            }
        }
    }

    #[test]
    fn over_long_and_non_canonical_paths_are_refused_before_matching() {
        let long = format!("/orders/{}", "a".repeat(MAX_PATH_BYTES));
        assert_eq!(run(Request::new("GET", &long)).status(), 414);
        let at_cap = format!("/orders/{}", "a".repeat(MAX_PATH_BYTES - "/orders/".len()));
        assert_eq!(run(Request::new("GET", &at_cap)).status(), 200);
        for bad in [
            "/orders/../boom",
            "/orders/%2e%2e/boom",
            "/orders/.%2E/boom",
            "/orders/./7",
            "/orders/%2E/7",
            "/orders\\7",
        ] {
            assert_eq!(run(Request::new("GET", bad)).status(), 400, "{bad}");
        }
        assert_eq!(run(Request::new("GET", "/orders/...")).status(), 200);
        assert_eq!(run(Request::new("GET", "/orders/a.b")).status(), 200);
    }

    #[test]
    fn path_canonicality_matches_the_host() {
        for path in [
            "/",
            "/a/b",
            "/a/../b",
            "/a/./b",
            "/a/%2e%2e/b",
            "/a/%2E./b",
            "/a/.%2e",
            "/..",
            "/.",
            "/a/...",
            "/a/.b",
            "/a/b.",
            "/a\\b",
            "/a/%2f..",
            "/a//b",
            "",
            "/%2e%2e%2e",
            "/a/%2e%2",
        ] {
            assert_eq!(
                path_is_canonical(path),
                boatramp_types::route::handler_path_is_canonical(path),
                "{path}"
            );
        }
    }

    fn tie_a(_: Ctx, _: Request) -> Response {
        Response::text("a")
    }
    fn tie_b(_: Ctx, _: Request) -> Response {
        Response::text("b")
    }

    /// Two routes of equal specificity that both answer a request: dispatch fails closed with a
    /// `500` instead of picking one by name (Rust) or registration order (JS).
    #[test]
    fn an_unresolved_tie_fails_closed() {
        static A: HandlerDef = def(
            "/a/:id",
            &["GET"],
            "t::a",
            CallerRule::Optional,
            "public",
            Entry::Plain(tie_a),
        );
        static B: HandlerDef = def(
            "/a/*",
            &["GET"],
            "t::b",
            CallerRule::Optional,
            "public",
            Entry::Plain(tie_b),
        );
        static C: HandlerDef = def(
            "/a/:x",
            &["POST"],
            "t::c",
            CallerRule::Optional,
            "public",
            Entry::Plain(tie_b),
        );
        let defs: Vec<&'static HandlerDef> = vec![&A, &B, &C];
        let call = |m: &str, p: &str| match dispatch(
            &Table::new(&defs),
            Request::new(m, p),
            || unreachable!(),
        ) {
            Reply::Full(r) => r,
            Reply::Streamed => unreachable!(),
        };
        assert_eq!(call("GET", "/a/1").status(), 500);
        // Disjoint methods are no tie.
        assert_eq!(body(&call("POST", "/a/1")), "b");
        // `*` also matches the empty segment, which `:id` does not: B alone.
        assert_eq!(body(&call("GET", "/a/")), "b");
    }
}
