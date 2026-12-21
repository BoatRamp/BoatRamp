//! Inspect a built component: what it imports/exports, which SDK usage markers and handler
//! registrations survived the link, and what its `boatramp:function-manifest` declares — the
//! inputs of the `requires` derivation (PLAN-first-party-ergonomic-sdk §3.3, ratified D3), the
//! handler-registration completeness check (D4 amendment), and `boatramp function routes`.
//!
//! - **`requires` derivation.** A component's needs are read off what it *actually* uses: its
//!   imports at interface and function level (unused imports are dropped by the Rust toolchain —
//!   `SPIKES.md` (a)), its exports, and the value-level usage markers the SDK embeds
//!   (`"\0BRREQ:<token>\0"`, kept only when the code that emits the node is linked — (c)). Each is
//!   mapped through the single table [`boatramp_sdk::requires::TABLE`], and one
//!   `{"requires":[…],"derived":true}` line is **appended** as a new custom section (the host reads
//!   every section's lines as a union). Re-stamping first removes the previous derived section.
//! - **Completeness.** Each `#[handler]`/`#[http]` emits a manifest line (always kept — a `#[used]`
//!   link-section static) and a registration marker (`"\0BRHANDLER:<fn>\0"`) referenced *only* from
//!   the handler's dispatch entry, which only the `inventory` registration reaches. A declared
//!   handler without its marker is one the router would never dispatch to.

use std::collections::{BTreeMap, BTreeSet};

use boatramp_sdk::manifest::{self, HandlerInfo, ManifestLine};
use boatramp_sdk::requires::{
    HANDLER_MARKER_PREFIX, MARKER_PREFIX, POLICY_MARKER_PREFIX, Source, TABLE,
};

/// What a component carries.
#[derive(Debug, Default)]
pub(crate) struct Inspection {
    /// Imported interfaces, unversioned (`boatramp:handlers/sql-query`).
    pub imports: BTreeSet<String>,
    /// Imported functions, `(interface, function)`.
    pub functions: BTreeSet<(String, String)>,
    /// Exported interfaces, unversioned.
    pub exports: BTreeSet<String>,
    /// Value-level usage-marker tokens.
    pub markers: BTreeSet<String>,
    /// Handler registration markers (`module::fn`).
    pub registered: BTreeSet<String>,
    /// Policy registration markers (`module::NAME`).
    pub policies: BTreeSet<String>,
    /// Every manifest line (from every section, component- and module-level).
    pub lines: Vec<ManifestLine>,
    /// The (non-HTTP) triggers the component declares — what a deploy must grant.
    pub declared_triggers: Vec<boatramp_core::declared_trigger::DeclaredTrigger>,
}

fn unversioned(id: &str) -> String {
    id.split('@').next().unwrap_or(id).to_string()
}

/// Every `\0<prefix><text>\0` occurrence's `<text>` in `bytes`.
fn scan_markers(bytes: &[u8], prefix: &str) -> BTreeSet<String> {
    let p = prefix.as_bytes();
    let mut out = BTreeSet::new();
    let mut i = 0;
    while let Some(off) = bytes[i..].windows(p.len()).position(|w| w == p) {
        let start = i + off + p.len();
        let Some(len) = bytes[start..].iter().take(512).position(|&b| b == 0) else {
            i = start;
            continue;
        };
        if let Ok(s) = std::str::from_utf8(&bytes[start..start + len])
            && !s.is_empty()
        {
            out.insert(s.to_string());
        }
        i = start + len;
    }
    out
}

/// Every `boatramp:function-manifest` section payload, component- and module-level.
fn manifest_payloads(bytes: &[u8]) -> Vec<Vec<u8>> {
    use wasmparser::{Parser, Payload};
    let mut out = Vec::new();
    for payload in Parser::new(0).parse_all(bytes) {
        match payload {
            Ok(Payload::CustomSection(r)) if r.name() == manifest::SECTION => {
                out.push(r.data().to_vec());
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    out
}

/// Parse lines tolerantly (like the host): a line that is not a manifest object is skipped.
fn parse_tolerant(payload: &[u8]) -> Vec<ManifestLine> {
    payload
        .split(|&b| b == b'\n')
        .filter(|l| !l.iter().all(u8::is_ascii_whitespace))
        .filter_map(|l| serde_json::from_slice(l).ok())
        .collect()
}

/// Inspect a built component (`Err` when it is not a decodable component).
pub(crate) fn inspect(bytes: &[u8]) -> Result<Inspection, String> {
    use wit_component::{DecodedWasm, decode};
    use wit_parser::WorldItem;
    let decoded = decode(bytes).map_err(|e| format!("not a WebAssembly component: {e:#}"))?;
    let DecodedWasm::Component(resolve, world) = decoded else {
        return Err("a WIT package, not a component".into());
    };
    let mut out = Inspection::default();
    let w = &resolve.worlds[world];
    for item in w.imports.values() {
        if let WorldItem::Interface { id, .. } = item
            && let Some(name) = resolve.id_of(*id)
        {
            let iface = unversioned(&name);
            for f in resolve.interfaces[*id].functions.keys() {
                out.functions.insert((iface.clone(), f.clone()));
            }
            out.imports.insert(iface);
        }
    }
    for item in w.exports.values() {
        if let WorldItem::Interface { id, .. } = item
            && let Some(name) = resolve.id_of(*id)
        {
            out.exports.insert(unversioned(&name));
        }
    }
    out.markers = scan_markers(bytes, MARKER_PREFIX);
    out.registered = scan_markers(bytes, HANDLER_MARKER_PREFIX);
    out.policies = scan_markers(bytes, POLICY_MARKER_PREFIX);
    let payloads = manifest_payloads(bytes);
    out.lines = payloads.iter().flat_map(|p| parse_tolerant(p)).collect();
    out.declared_triggers = boatramp_core::declared_trigger::parse_declared(&payloads)?.0;
    Ok(out)
}

impl Inspection {
    /// The `requires` tokens derived from what the component uses (sorted, deduped).
    pub(crate) fn derived_requires(&self) -> Vec<String> {
        let mut t: BTreeSet<&str> = BTreeSet::new();
        for e in TABLE {
            let hit = match e.source {
                Source::Import(i) => self.imports.contains(i),
                Source::Function {
                    interface,
                    function,
                } => self
                    .functions
                    .contains(&(interface.to_string(), function.to_string())),
                Source::Export(i) => self.exports.contains(i),
                Source::Marker => self.markers.contains(e.token),
                _ => false,
            };
            if hit {
                t.insert(e.token);
            }
        }
        t.into_iter().map(str::to_string).collect()
    }

    /// The `requires` a previous build stamped (`None` when the component is unstamped).
    pub(crate) fn stamped_requires(&self) -> Option<Vec<String>> {
        let mut found = false;
        let mut t = BTreeSet::new();
        for l in self.lines.iter().filter(|l| l.derived) {
            found = true;
            t.extend(l.requires.iter().cloned());
        }
        found.then(|| t.into_iter().collect())
    }

    /// The handlers the manifest declares, with their lines.
    /// The deploy `imports` tokens this component needs granted (sorted, unique): what its
    /// handler / consumer entry in the project config must list — `sync` refuses an entry that
    /// does not (`handler_validate`).
    pub(crate) fn grant_tokens(&self) -> Vec<String> {
        let tokens: BTreeSet<&str> = self
            .imports
            .iter()
            .filter_map(|i| crate::handler_validate::import_token(i))
            .collect();
        tokens.into_iter().map(str::to_string).collect()
    }

    pub(crate) fn declared(&self) -> Vec<(&HandlerInfo, &ManifestLine)> {
        self.lines
            .iter()
            .filter_map(|l| l.handler.as_ref().map(|h| (h, l)))
            .collect()
    }

    /// The completeness check: declared vs registered handlers.
    pub(crate) fn completeness(&self) -> Completeness {
        let declared: BTreeMap<&str, &HandlerInfo> = self
            .declared()
            .into_iter()
            .map(|(h, _)| (h.function.as_str(), h))
            .collect();
        let missing: Vec<HandlerInfo> = declared
            .iter()
            .filter(|(f, _)| !self.registered.contains(**f))
            .map(|(_, h)| (*h).clone())
            .collect();
        let undeclared: Vec<String> = self
            .registered
            .iter()
            .filter(|r| !declared.contains_key(r.as_str()))
            .cloned()
            .collect();
        let http = declared.values().filter(|h| h.http).count();
        let mut problems = Vec::new();
        let is_route = |h: &&&HandlerInfo| !h.http && h.consumer.is_none() && !h.session && !h.tcp;
        let routed = declared.values().filter(is_route).count();
        for (what, n) in [
            (
                "#[session]",
                declared.values().filter(|h| h.session).count(),
            ),
            (
                "#[tcp_connection]",
                declared.values().filter(|h| h.tcp).count(),
            ),
        ] {
            if n > 1 {
                problems.push(format!(
                    "{n} {what} handlers: a component has at most one (which would serve is undecidable)"
                ));
            }
        }
        if http > 1 {
            problems.push(format!(
                "{http} #[http] handlers: a single-function component has exactly one"
            ));
        }
        if http == 1 && routed > 0 {
            problems.push(
                "#[http] (receives every request) is mixed with #[handler] routes: use only \
                 #[handler(route = …)] in a routed component"
                    .to_string(),
            );
        }
        // Two equally specific routes that can both answer one request (some path matches both,
        // and their methods overlap): which one serves it is decided by nothing the author wrote —
        // the SDK routers refuse it at runtime (`500`), so the build refuses it first.
        let routes: Vec<&HandlerInfo> = declared.values().filter(is_route).copied().collect();
        for (i, a) in routes.iter().enumerate() {
            for b in &routes[i + 1..] {
                let (Some(ra), Some(rb)) = (&a.route, &b.route) else {
                    continue;
                };
                let any = |m: &[String]| m.is_empty() || m.iter().any(|x| x == "*");
                let overlap = any(&a.methods)
                    || any(&b.methods)
                    || a.methods
                        .iter()
                        .any(|m| b.methods.iter().any(|n| n.eq_ignore_ascii_case(m)));
                if overlap
                    && boatramp_core::route::route_specificity(ra)
                        == boatramp_core::route::route_specificity(rb)
                    && boatramp_core::route::route_patterns_overlap(ra, rb)
                {
                    problems.push(format!(
                        "ambiguous routes: {} ({ra}) and {} ({rb}) match the same requests — \
                         make one more specific or give them disjoint methods",
                        a.function, b.function
                    ));
                }
            }
        }
        // Consumers: at most one catch-all, and no two equally specific topic patterns that can
        // both claim one topic (the SDK refuses such a delivery at runtime — redelivered, then
        // dead-lettered — so the build refuses it first).
        let consumers: Vec<&HandlerInfo> = declared
            .values()
            .filter(|h| h.consumer.is_some())
            .copied()
            .collect();
        let catch_all: Vec<&str> = consumers
            .iter()
            .filter(|h| h.consumer.as_deref() == Some(""))
            .map(|h| h.function.as_str())
            .collect();
        if catch_all.len() > 1 {
            problems.push(format!(
                "{} #[consumer]s without a topic ({}): at most one receives what no pattern claims",
                catch_all.len(),
                catch_all.join(", ")
            ));
        }
        let patterns: Vec<(&HandlerInfo, &str)> = consumers
            .iter()
            .filter_map(|h| {
                h.consumer
                    .as_deref()
                    .filter(|t| !t.is_empty())
                    .map(|t| (*h, t))
            })
            .collect();
        for (i, (a, ta)) in patterns.iter().enumerate() {
            for (b, tb) in &patterns[i + 1..] {
                // The host's route-glob predicates take a path: a topic is compared as `/<topic>`.
                let (pa, pb) = (format!("/{ta}"), format!("/{tb}"));
                if boatramp_core::route::route_specificity(&pa)
                    == boatramp_core::route::route_specificity(&pb)
                    && boatramp_core::route::route_patterns_overlap(&pa, &pb)
                {
                    problems.push(format!(
                        "ambiguous consumers: {} ({ta}) and {} ({tb}) claim the same topics — \
                         make one more specific",
                        a.function, b.function
                    ));
                }
            }
        }
        // A policy whose registration was not linked would silently fall back to DefaultPolicy.
        let policies: BTreeSet<&str> = self
            .lines
            .iter()
            .filter_map(|l| l.policy.as_deref())
            .collect();
        for p in &policies {
            if !self.policies.contains(*p) {
                problems.push(format!(
                    "policy {p} is declared (register_policy!) but its registration was not \
                     linked — authorization would fall back to DefaultPolicy; register it in the \
                     component's own crate"
                ));
            }
        }
        if policies.len() > 1 {
            problems.push(format!(
                "{} policies are registered; a component has at most one",
                policies.len()
            ));
        }
        Completeness {
            missing,
            undeclared,
            problems,
        }
    }
}

/// The result of the completeness check.
#[derive(Debug)]
pub(crate) struct Completeness {
    /// Declared in the manifest, but the registration marker is gone (never dispatched to).
    pub missing: Vec<HandlerInfo>,
    /// A registration marker without a manifest declaration.
    pub undeclared: Vec<String>,
    /// Other configuration problems.
    pub problems: Vec<String>,
}

impl Completeness {
    pub(crate) fn ok(&self) -> bool {
        self.missing.is_empty() && self.undeclared.is_empty() && self.problems.is_empty()
    }

    /// The human explanation of a failed check.
    pub(crate) fn message(&self) -> String {
        let mut m = String::from("handler registration check failed:\n");
        if !self.missing.is_empty() {
            m.push_str(
                "  declared but NOT registered — the #[handler] is in the manifest, but its \
                 dispatch entry was not linked into the component, so the router would never \
                 call it:\n",
            );
            for h in &self.missing {
                m.push_str(&format!("    - {} ({}:{})", h.function, h.file, h.line));
                if let Some(r) = &h.route {
                    m.push_str(&format!("  {} {r}", method_list(&h.methods)));
                }
                m.push('\n');
            }
            m.push_str(
                "    (a handler must live in the component's own cdylib crate — a #[handler] in a \
                 dependency crate the linker never pulls in is dropped)\n",
            );
        }
        if !self.undeclared.is_empty() {
            m.push_str(
                "  registered but NOT declared — a dispatch entry with no manifest line (the \
                 manifest section was stripped or hand-edited):\n",
            );
            for f in &self.undeclared {
                m.push_str(&format!("    - {f}\n"));
            }
        }
        for p in &self.problems {
            m.push_str(&format!("  {p}\n"));
        }
        m
    }
}

pub(crate) fn method_list(methods: &[String]) -> String {
    if methods.is_empty() {
        "*".to_string()
    } else {
        methods.join(",")
    }
}

/// Byte length of `n` as an unsigned LEB128.
fn leb_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

/// `bytes` without its top-level derived `boatramp:function-manifest` sections (every line
/// `derived: true`) — what a previous stamp appended.
fn strip_derived(bytes: &[u8]) -> Vec<u8> {
    use wasmparser::{Parser, Payload};
    let mut cut: Vec<std::ops::Range<usize>> = Vec::new();
    let mut depth = 0usize;
    for payload in Parser::new(0).parse_all(bytes) {
        match payload {
            Ok(Payload::Version { .. }) => depth += 1,
            Ok(Payload::End(_)) => depth = depth.saturating_sub(1),
            Ok(Payload::CustomSection(r)) if depth == 1 && r.name() == manifest::SECTION => {
                let lines = parse_tolerant(r.data());
                if !lines.is_empty() && lines.iter().all(|l| l.derived) {
                    let body = r.range();
                    let start = body.start - 1 - leb_len(body.len());
                    if bytes.get(start) == Some(&0) {
                        cut.push(start..body.end);
                    }
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    for r in cut {
        out.extend_from_slice(&bytes[at..r.start]);
        at = r.end;
    }
    out.extend_from_slice(&bytes[at..]);
    out
}

/// The stamped component and its derived `requires`: any previous derived section is replaced by
/// one fresh `{"requires":[…],"derived":true}` section, appended.
pub(crate) fn stamp(bytes: &[u8]) -> Result<(Vec<u8>, Vec<String>), String> {
    let mut base = strip_derived(bytes);
    let tokens = inspect(&base)?.derived_requires();
    base.extend_from_slice(&manifest::custom_section(&[ManifestLine::requires(
        tokens.iter().cloned(),
    )
    .with_derived(true)]));
    // The stamped output must still be a valid component.
    inspect(&base)?;
    Ok((base, tokens))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_are_scanned_between_nuls() {
        let mut data = b"xx\0BRREQ:orm-subquery\0yy\0BRREQ:streaming\0\0BRREQ:\0".to_vec();
        data.extend_from_slice(b"\0BRHANDLER:a::b\0");
        assert_eq!(
            scan_markers(&data, MARKER_PREFIX),
            BTreeSet::from(["orm-subquery".to_string(), "streaming".to_string()])
        );
        assert_eq!(
            scan_markers(&data, HANDLER_MARKER_PREFIX),
            BTreeSet::from(["a::b".to_string()])
        );
    }

    const ORDERS: &[u8] = include_bytes!("../../../boatramp-handlers/tests/fixtures/orders.wasm");
    const SQL_COUNTER: &[u8] =
        include_bytes!("../../../boatramp-handlers/tests/fixtures/sql-counter.wasm");
    const EVENT_CONSUMER: &[u8] =
        include_bytes!("../../../boatramp-handlers/tests/fixtures/event-consumer.wasm");
    const SESSION_ECHO_SDK: &[u8] =
        include_bytes!("../../../boatramp-handlers/tests/fixtures/session-echo-sdk.wasm");
    const TCP_ECHO_SDK: &[u8] =
        include_bytes!("../../../boatramp-handlers/tests/fixtures/tcp-echo-sdk.wasm");
    const RUN_EMITTER: &[u8] =
        include_bytes!("../../../boatramp-handlers/tests/fixtures/run-emitter.wasm");

    /// Entry points follow use (SPIKES.md (h)): the SDK defines every entry point's core
    /// functions, but an HTTP-only component exposes ONLY the HTTP handler and a consumer-only
    /// component ONLY the messaging handler — a toolchain change that re-exposed an undeclared entry
    /// point fails here.
    #[test]
    fn components_expose_only_the_entry_points_they_declare() {
        for http in [ORDERS, SQL_COUNTER] {
            assert_eq!(
                inspect(http).unwrap().exports,
                BTreeSet::from(["wasi:http/incoming-handler".to_string()])
            );
        }
        let consumer = inspect(EVENT_CONSUMER).unwrap();
        assert_eq!(
            consumer.exports,
            BTreeSet::from(["boatramp:handlers/messaging-handler".to_string()])
        );
        let declared = consumer.declared();
        assert_eq!(declared.len(), 1);
        assert_eq!(
            declared[0].0.consumer.as_deref(),
            Some(""),
            "the topic-less consumer"
        );
        assert!(
            consumer.completeness().ok(),
            "{}",
            consumer.completeness().message()
        );
        // P3: a session / TCP-connection component exposes only that entry point (and declares
        // exactly one handler, which is not an HTTP route); a run emitter is an HTTP component.
        for (component, export, session) in [
            (SESSION_ECHO_SDK, "boatramp:handlers/session-handler", true),
            (
                TCP_ECHO_SDK,
                "boatramp:handlers/tcp-connection-handler",
                false,
            ),
        ] {
            let insp = inspect(component).unwrap();
            assert_eq!(insp.exports, BTreeSet::from([export.to_string()]));
            let declared = insp.declared();
            assert_eq!(declared.len(), 1);
            assert_eq!(declared[0].0.session, session);
            assert_eq!(declared[0].0.tcp, !session);
            assert!(
                insp.completeness().ok(),
                "{}",
                insp.completeness().message()
            );
        }
        assert_eq!(
            inspect(RUN_EMITTER).unwrap().exports,
            BTreeSet::from(["wasi:http/incoming-handler".to_string()])
        );
    }

    /// Two topic-less consumers, or two equally specific patterns that can claim one topic (a
    /// `*` pattern included), fail the check.
    #[test]
    fn ambiguous_consumers_are_flagged() {
        let with = |topics: &[&str]| {
            let mut insp = inspect(EVENT_CONSUMER).unwrap();
            let base = insp
                .lines
                .iter()
                .find(|l| l.handler.is_some())
                .cloned()
                .unwrap();
            for (i, t) in topics.iter().enumerate() {
                let mut line = base.clone();
                let mut h = line.handler.take().unwrap();
                h.function = format!("app::c{i}");
                h.consumer = Some((*t).to_string());
                line.handler = Some(h);
                insp.lines.push(line);
                insp.registered.insert(format!("app::c{i}"));
            }
            insp.completeness().problems
        };
        assert!(with(&["orders/*"]).is_empty());
        assert!(with(&[""]).iter().any(|p| p.contains("without a topic")));
        assert!(
            with(&["*", ":kind"])
                .iter()
                .any(|p| p.contains("ambiguous consumers"))
        );
        assert!(
            with(&["orders/*", "orders/:id"])
                .iter()
                .any(|p| p.contains("ambiguous consumers"))
        );
        assert!(
            with(&["orders/*", "orders/created"]).is_empty(),
            "more specific wins"
        );
    }

    /// Replace every occurrence of `from` with `to` (same length) — a surgical mutation of a
    /// built component that keeps it decodable.
    fn mutate(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        assert_eq!(from.len(), to.len());
        let mut out = bytes.to_vec();
        let mut hits = 0;
        let mut i = 0;
        while let Some(off) = out[i..].windows(from.len()).position(|w| w == from) {
            out[i + off..i + off + to.len()].copy_from_slice(to);
            i += off + to.len();
            hits += 1;
        }
        assert!(hits > 0, "mutation target not found");
        out
    }

    /// The derivation reads what the SDK-built components actually use: the orders example uses a
    /// correlated roll-up, `own_first`, and a streaming route; the counter uses none of them.
    #[test]
    fn requires_are_derived_from_actual_use() {
        let orders = inspect(ORDERS).unwrap();
        assert_eq!(
            orders.derived_requires(),
            ["orm-own-pref", "orm-subquery", "streaming"]
        );
        assert!(orders.imports.contains("boatramp:handlers/orm"));
        assert!(
            !orders.imports.contains("boatramp:handlers/run"),
            "unused imports are dropped"
        );
        let counter = inspect(SQL_COUNTER).unwrap();
        assert!(counter.derived_requires().is_empty());
        assert!(counter.imports.contains("boatramp:handlers/sql-query"));
        assert!(!counter.imports.contains("boatramp:handlers/orm"));
        // The grant lint: the deploy `imports` tokens the components need (what sync enforces).
        #[cfg(feature = "handlers")]
        {
            assert_eq!(counter.grant_tokens(), ["sql"]);
            assert!(
                orders.grant_tokens().contains(&"sql".to_string()),
                "{:?}",
                orders.grant_tokens()
            );
            assert!(
                !orders
                    .grant_tokens()
                    .iter()
                    .any(|t| t.starts_with("wasi:http"))
            );
        }
        // The committed fixtures were built with `function build`: stamped, and in sync.
        assert_eq!(
            orders.stamped_requires(),
            Some(orders.derived_requires()),
            "re-run `just build-fixtures`"
        );
        assert_eq!(counter.stamped_requires(), Some(vec![]));
    }

    /// Stamping replaces (never accumulates) the derived line, and an unstamped component gets one.
    #[test]
    fn stamping_is_idempotent() {
        let (once, tokens) = stamp(ORDERS).unwrap();
        let (twice, _) = stamp(&once).unwrap();
        assert_eq!(once, twice);
        assert_eq!(tokens, ["orm-own-pref", "orm-subquery", "streaming"]);
        let derived = inspect(&once)
            .unwrap()
            .lines
            .iter()
            .filter(|l| l.derived)
            .count();
        assert_eq!(derived, 1);
        let bare = strip_derived(ORDERS);
        assert!(bare.len() < ORDERS.len());
        assert_eq!(inspect(&bare).unwrap().stamped_requires(), None);
        let (restamped, _) = stamp(&bare).unwrap();
        assert_eq!(
            inspect(&restamped).unwrap().stamped_requires().unwrap(),
            ["orm-own-pref", "orm-subquery", "streaming"]
        );
    }

    /// The completeness check passes on a real component and fails — naming the handler — when a
    /// declared handler's registration is missing (mutation-verified: the marker is the only
    /// change).
    #[test]
    fn completeness_flags_a_declared_but_unregistered_handler() {
        let ok = inspect(ORDERS).unwrap().completeness();
        assert!(ok.ok(), "{}", ok.message());
        assert_eq!(inspect(ORDERS).unwrap().declared().len(), 7);

        // The `pay` handler's dispatch entry "was not linked": its marker is gone.
        let dropped = mutate(
            ORDERS,
            b"\0BRHANDLER:boatramp_example_orders::pay\0",
            b"\0XXXXXXXXX:boatramp_example_orders::pay\0",
        );
        let check = inspect(&dropped).unwrap().completeness();
        assert!(!check.ok());
        assert_eq!(check.missing.len(), 1);
        assert_eq!(check.missing[0].function, "boatramp_example_orders::pay");
        let msg = check.message();
        assert!(msg.contains("declared but NOT registered"), "{msg}");
        assert!(msg.contains("boatramp_example_orders::pay"), "{msg}");
        assert!(msg.contains("POST /orders/:id/pay"), "{msg}");

        // A registration with no manifest declaration (the line names a different function).
        let renamed = mutate(
            ORDERS,
            b"\"boatramp_example_orders::get\"",
            b"\"boatramp_example_orders::gex\"",
        );
        let check = inspect(&renamed).unwrap().completeness();
        assert_eq!(check.undeclared, ["boatramp_example_orders::get"]);
        assert_eq!(check.missing[0].function, "boatramp_example_orders::gex");
    }

    /// Two handlers that can answer the same request (some path matches both, equal specificity,
    /// overlapping methods) fail the check — not only same-shape routes: `/orders/:id` vs
    /// `/orders/*` and `/orders/:id` vs `/:any/orders` are ambiguous too. Disjoint routes and a more
    /// specific route are not.
    #[test]
    fn ambiguous_routes_are_flagged() {
        let with_route = |route: &str| {
            let mut insp = inspect(ORDERS).unwrap();
            assert!(insp.completeness().problems.is_empty());
            let mut clone = insp
                .lines
                .iter()
                .find(|l| {
                    l.handler
                        .as_ref()
                        .is_some_and(|h| h.function.ends_with("::get"))
                })
                .cloned()
                .unwrap();
            let mut h = clone.handler.take().unwrap();
            h.function = "boatramp_example_orders::get_again".into();
            h.route = Some(route.into());
            clone.handler = Some(h);
            insp.lines.push(clone);
            insp.registered
                .insert("boatramp_example_orders::get_again".into());
            insp.completeness()
                .problems
                .iter()
                .any(|p| p.contains("ambiguous routes"))
        };
        // `get` is GET /orders/:id.
        assert!(with_route("/orders/:order"), "same shape");
        assert!(
            with_route("/orders/*"),
            "`*` vs `:id`: equal specificity, shared paths"
        );
        assert!(
            with_route("/:any/orders"),
            "crossing literals: `/orders/orders` matches both"
        );
        assert!(!with_route("/receipts/:id"), "disjoint");
        assert!(
            !with_route("/orderz/:id"),
            "equally specific but disjoint: no request reaches both"
        );
        assert!(
            !with_route("/orders/latest"),
            "more specific: the router picks it"
        );
        assert!(
            !with_route("/orders/**"),
            "less specific: the router picks `:id`"
        );
    }

    /// A declared policy whose registration marker is missing fails the check.
    #[test]
    fn a_dropped_policy_registration_is_flagged() {
        let mut insp = inspect(ORDERS).unwrap();
        let mut line = ManifestLine::new();
        line.policy = Some("app::POLICY".into());
        insp.lines.push(line);
        let problems = insp.completeness().problems;
        assert!(
            problems.iter().any(|p| p.contains("policy app::POLICY")),
            "{problems:?}"
        );
        insp.policies.insert("app::POLICY".into());
        assert!(insp.completeness().problems.is_empty());
    }

    #[test]
    fn leb_lengths() {
        assert_eq!(leb_len(0), 1);
        assert_eq!(leb_len(127), 1);
        assert_eq!(leb_len(128), 2);
        assert_eq!(leb_len(16_383), 2);
        assert_eq!(leb_len(16_384), 3);
    }
}
