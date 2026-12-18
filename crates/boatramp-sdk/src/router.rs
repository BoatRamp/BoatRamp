//! Handler registration and dispatch.
//!
//! `#[handler]` / `#[http]` register a [`HandlerDef`] through `inventory` (auto-collection, ratified
//! D4 amendment); the SDK's single `wasi:http/incoming-handler` export dispatches to it:
//!
//! 1. match the path with boatramp's route glob rules (the same as the host's `[[handlers]]`
//!    `route`: `:name` one segment, `*` within a segment, `**` anything incl. `/`), the most
//!    specific route winning; a path that matches with no method is `405` (with `allow`), no match
//!    is `404`;
//! 2. the prologue: `caller = required` with no verified caller is `401`; `authorize = "…"` is
//!    evaluated by the [`Policy`](crate::Policy) — denied is `401` (no caller) / `403` — all
//!    **before** the handler body runs;
//! 3. the handler; an `Err` becomes its [`Error::Http`](crate::Error::Http) status or a sanitized
//!    `500`.

use std::collections::BTreeMap;

use crate::caller::{self, Decision};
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

/// One registered handler (what `#[handler]` / `#[http]` submit). Not built by hand.
#[derive(Clone, Copy)]
pub struct HandlerDef {
    /// The route path pattern (`""` for `#[http]`, which receives every request).
    pub route: &'static str,
    /// Allowed methods (empty = any).
    pub methods: &'static [&'static str],
    /// `module::fn` of the handler.
    pub name: &'static str,
    /// The caller rule.
    pub caller: CallerRule,
    /// The `authorize` criterion.
    pub authorize: Option<&'static str>,
    /// The entry point.
    pub entry: Entry,
    /// `#[http]` (single-function component) rather than a routed `#[handler]`.
    pub catch_all: bool,
    /// Source file of the handler.
    pub file: &'static str,
    /// Source line of the handler.
    pub line: u32,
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Lit(char),
    Param(String),
    Star,
    Splat,
}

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
        let p: Vec<char> = path.chars().collect();
        let mut caps = Captures::default();
        Self::go(&self.toks, &p, 0, &mut caps).then_some(caps)
    }

    /// Backtracking, longest-first at each variable token — the same captures as the host's
    /// leftmost-first regex.
    fn go(toks: &[Tok], p: &[char], at: usize, caps: &mut Captures) -> bool {
        let Some((tok, rest)) = toks.split_first() else {
            return at == p.len();
        };
        match tok {
            Tok::Lit(c) => p.get(at) == Some(c) && Self::go(rest, p, at + 1, caps),
            Tok::Star | Tok::Param(_) | Tok::Splat => {
                let crosses = matches!(tok, Tok::Splat);
                let mut end = at;
                while end < p.len() && (crosses || p[end] != '/') {
                    end += 1;
                }
                let min = if matches!(tok, Tok::Param(_)) { 1 } else { 0 };
                let mut k = end;
                loop {
                    if k - at >= min {
                        let mut trial = caps.clone();
                        let text: String = p[at..k].iter().collect();
                        match tok {
                            Tok::Param(n) => {
                                trial.params.insert(n.clone(), text);
                            }
                            Tok::Splat => trial.splat = Some(text),
                            _ => {}
                        }
                        if Self::go(rest, p, k, &mut trial) {
                            *caps = trial;
                            return true;
                        }
                    }
                    if k == at {
                        return false;
                    }
                    k -= 1;
                }
            }
        }
    }

    /// Specificity for choosing among several matching routes: more literal characters first,
    /// then no `**`, then fewer variable tokens.
    fn specificity(&self) -> (usize, bool, std::cmp::Reverse<usize>) {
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

/// Dispatch one request to the registered handlers. `stream` creates the sink for a streaming
/// route (only called when one is chosen).
pub(crate) fn dispatch(
    defs: &[&'static HandlerDef],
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
    let catch_all: Vec<_> = defs.iter().filter(|d| d.catch_all).collect();
    let routed: Vec<_> = defs.iter().filter(|d| !d.catch_all).collect();
    let chosen: &'static HandlerDef = match (catch_all.as_slice(), routed.is_empty()) {
        ([one], true) => one,
        ([], false) => {
            let path = req.path().to_owned();
            let mut best: Option<(&'static HandlerDef, Captures, _)> = None;
            let mut allow: Vec<&str> = Vec::new();
            for d in &routed {
                let Ok(pat) = Pattern::compile(d.route) else {
                    continue;
                };
                let Some(caps) = pat.matches(&path) else {
                    continue;
                };
                if !method_matches(d.methods, req.method()) {
                    allow.extend(d.methods.iter().copied());
                    continue;
                }
                let spec = pat.specificity();
                if best.as_ref().is_none_or(|(_, _, s)| spec > *s) {
                    best = Some((d, caps, spec));
                }
            }
            match best {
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
    if let Some(criterion) = chosen.authorize
        && caller::decide(policy, caller.as_ref(), criterion) != Decision::Allow
    {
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
        authorize: Option<&'static str>,
        entry: Entry,
    ) -> HandlerDef {
        HandlerDef {
            route,
            methods,
            name,
            caller,
            authorize,
            entry,
            catch_all: false,
            file: "t.rs",
            line: 1,
        }
    }

    static GET: HandlerDef = def(
        "/orders/:id",
        &["GET"],
        "t::get",
        CallerRule::Optional,
        None,
        Entry::Plain(get),
    );
    static LIST: HandlerDef = def(
        "/orders/latest",
        &["GET"],
        "t::list",
        CallerRule::Optional,
        None,
        Entry::Plain(list),
    );
    static CREATE: HandlerDef = def(
        "/orders",
        &["POST"],
        "t::create",
        CallerRule::Required,
        Some("role(staff)"),
        Entry::Plain(create),
    );
    static BOOM: HandlerDef = def(
        "/boom",
        &[],
        "t::boom",
        CallerRule::Optional,
        Some("public"),
        Entry::Plain(boom),
    );
    static WATCH: HandlerDef = def(
        "/watch/**",
        &["GET"],
        "t::watch",
        CallerRule::Optional,
        None,
        Entry::Stream(watch),
    );
    static WATCH_FAILS: HandlerDef = def(
        "/fails",
        &["GET"],
        "t::watch_fails",
        CallerRule::Optional,
        None,
        Entry::Stream(watch_fails),
    );
    static CUSTOM: HandlerDef = def(
        "/custom",
        &[],
        "t::custom",
        CallerRule::Optional,
        Some("scope(orders:write)"),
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
        match dispatch(&defs, req, move || ResponseStream::new(Box::new(Sink(c2)))) {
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
        static ALL: HandlerDef = HandlerDef {
            catch_all: true,
            ..def(
                "",
                &[],
                "t::all",
                CallerRule::Optional,
                None,
                Entry::Plain(list),
            )
        };
        let one: Vec<&'static HandlerDef> = vec![&ALL];
        let Reply::Full(r) = dispatch(
            &one,
            Request::new("PUT", "/anything/at/all"),
            || unreachable!(),
        ) else {
            panic!()
        };
        assert_eq!(body(&r), "list");
        let mixed: Vec<&'static HandlerDef> = vec![&ALL, &GET];
        let Reply::Full(r) = dispatch(&mixed, Request::new("GET", "/orders/1"), || unreachable!())
        else {
            panic!()
        };
        assert_eq!(r.status(), 500);
        let none: Vec<&'static HandlerDef> = vec![];
        let Reply::Full(r) = dispatch(&none, Request::new("GET", "/"), || unreachable!()) else {
            panic!()
        };
        assert_eq!(r.status(), 500);
    }
}
