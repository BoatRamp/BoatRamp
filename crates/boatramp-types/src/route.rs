//! Request routing: turn a request path + [`DeployConfig`] + the manifest's file
//! set into an [`Outcome`]. Pure and synchronous so it is easy to unit-test; the
//! server turns the outcome into an HTTP response (conditional/range/headers).
//!
//! Order (Vercel-style, files win over rewrites):
//! 1. trailing-slash normalization → redirect
//! 2. explicit redirects (first match)
//! 3. resolve the request path to a file (clean-URLs + directory index)
//! 4. rewrites as a fallback for unmatched paths (proxy if absolute, else
//!    serve the rewritten internal path — this is how SPA fallback works)
//! 5. not found (with optional custom error document)

use std::collections::BTreeMap;

use crate::config::{DeployConfig, TrailingSlash};
use crate::file::FileEntry;
use crate::matcher::Pattern;
use crate::predicate::{EvalEnv, RequestContext};

/// What to do with a request, before HTTP concerns (conditional/range/headers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Redirect to `location` with `status`.
    Redirect {
        /// `Location` header value.
        location: String,
        /// 3xx status.
        status: u16,
    },
    /// Serve a resolved file (status 200).
    File {
        /// Resolved manifest key (for MIME overrides by extension).
        path: String,
        /// The manifest entry to stream.
        entry: FileEntry,
    },
    /// Reverse-proxy to an absolute URL.
    Proxy {
        /// Upstream URL.
        url: String,
    },
    /// Not found; `error` is the resolved custom error document, if configured.
    NotFound {
        /// Custom 404 document (resolved key + entry) to serve with status 404.
        error: Option<(String, FileEntry)>,
    },
}

/// An [`Outcome`] plus the response `Vary` header names any conditional rule the
/// resolver evaluated depends on (so a per-language / per-cookie redirect is not
/// cached across visitors). `vary` is empty for a purely path-based resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveResult {
    /// What to do with the request.
    pub outcome: Outcome,
    /// Deduplicated `Vary` header names (lower-cased) — see the type doc.
    pub vary: Vec<String>,
}

/// Resolve a request path to an [`Outcome`], ignoring conditional (`when`) rules
/// that need request context — a convenience for path-only callers/tests. Prefer
/// [`resolve_ctx`] on the request path so `when` predicates evaluate.
pub fn resolve(
    config: &DeployConfig,
    files: &BTreeMap<String, FileEntry>,
    request_path: &str,
) -> Outcome {
    resolve_ctx(config, files, request_path, &RequestContext::default()).outcome
}

/// Resolve a request to an [`Outcome`], evaluating each redirect/rewrite's
/// optional `when` predicate against `ctx`. A rule applies only when its path
/// pattern matches **and** its condition (if any) is true; the returned `vary`
/// carries the request dimensions those conditions read.
pub fn resolve_ctx(
    config: &DeployConfig,
    files: &BTreeMap<String, FileEntry>,
    request_path: &str,
    ctx: &RequestContext,
) -> ResolveResult {
    let path = if request_path.starts_with('/') {
        request_path.to_string()
    } else {
        format!("/{request_path}")
    };
    // Collapse `.`/`..`/`//` segments before any routing/lookup so a request
    // can't reach a manifest key via a non-canonical path, and `..` can never
    // climb above the deploy root (path hardening / audit).
    let path = normalize_dot_segments(&path);

    let mut vary: Vec<String> = Vec::new();
    // `file_exists(p)` mirrors real serving (clean-URLs + directory index), so a
    // predicate asks "would this path serve a file in *this* deploy?".
    let file_exists = |p: &str| resolve_file(config, files, p).is_some();

    let finish = |outcome: Outcome, mut vary: Vec<String>| {
        vary.sort();
        vary.dedup();
        ResolveResult { outcome, vary }
    };

    if let Some(location) = normalize_trailing_slash(config, &path) {
        return finish(
            Outcome::Redirect {
                location,
                status: 308,
            },
            vary,
        );
    }

    for redirect in &config.redirects {
        let Some(m) = Pattern::compile_with(&redirect.from, config.case_insensitive)
            .ok()
            .and_then(|p| p.match_path(&path))
        else {
            continue;
        };
        if !eval_when(&redirect.when, ctx, &path, &file_exists, &mut vary) {
            continue; // path matched but the condition is false — keep looking
        }
        let to = interpolate_to(&redirect.to, ctx, &path, &file_exists, &mut vary);
        return finish(
            Outcome::Redirect {
                location: m.expand(&to),
                status: redirect.status,
            },
            vary,
        );
    }

    if let Some((path, entry)) = resolve_file(config, files, &path) {
        return finish(Outcome::File { path, entry }, vary);
    }

    for rewrite in &config.rewrites {
        let Some(m) = Pattern::compile_with(&rewrite.from, config.case_insensitive)
            .ok()
            .and_then(|p| p.match_path(&path))
        else {
            continue;
        };
        if !eval_when(&rewrite.when, ctx, &path, &file_exists, &mut vary) {
            continue;
        }
        let to = interpolate_to(&rewrite.to, ctx, &path, &file_exists, &mut vary);
        let target = m.expand(&to);
        if is_absolute_url(&target) {
            return finish(Outcome::Proxy { url: target }, vary);
        }
        if let Some((path, entry)) = resolve_file(config, files, &target) {
            return finish(Outcome::File { path, entry }, vary);
        }
    }

    let error = config.error_documents.get(&404).and_then(|doc| {
        let key = doc.trim_start_matches('/').to_string();
        files.get(&key).map(|entry| (key, entry.clone()))
    });
    finish(Outcome::NotFound { error }, vary)
}

/// Evaluate a rule's optional `when` predicate against the request. Returns
/// whether the rule fires (a rule with no `when` always does), accumulating the
/// predicate's `Vary` dimensions into `vary` when the path already matched — the
/// outcome depended on them regardless of the result. A predicate that fails to
/// compile (impossible after `validate` accepted the deploy) fails closed: the
/// rule is skipped.
fn eval_when(
    when: &Option<String>,
    ctx: &RequestContext,
    path: &str,
    file_exists: &dyn Fn(&str) -> bool,
    vary: &mut Vec<String>,
) -> bool {
    let Some(src) = when else { return true };
    match crate::predicate::compile_cached(src) {
        Ok(pred) => {
            vary.extend(pred.vary_headers().iter().cloned());
            pred.eval(&EvalEnv {
                ctx,
                path,
                file_exists,
            })
        }
        Err(_) => false,
    }
}

/// Interpolate a destination's `${…}` request expressions against `ctx`, before
/// the router applies `:name`/`:splat` capture expansion. A destination with no
/// `${…}` is returned unchanged (the common, allocation-free case). Accumulates
/// the interpolated expressions' `Vary` dimensions. A template that fails to
/// compile (impossible after `validate`) is used verbatim.
fn interpolate_to(
    to: &str,
    ctx: &RequestContext,
    path: &str,
    file_exists: &dyn Fn(&str) -> bool,
    vary: &mut Vec<String>,
) -> String {
    if !crate::predicate::Template::is_template(to) {
        return to.to_string();
    }
    match crate::predicate::compile_template_cached(to) {
        Ok(t) => {
            vary.extend(t.vary_headers().iter().cloned());
            t.expand(&EvalEnv {
                ctx,
                path,
                file_exists,
            })
        }
        Err(_) => to.to_string(),
    }
}

/// Find the WebAssembly handler whose route and methods match this request, if
/// any (declaration order wins). Handlers sit **after redirects but before
/// rewrites/static** in the pipeline: the server consults
/// this only when [`resolve`] did not produce a redirect, and dispatches the
/// match in preference to any file/rewrite outcome.
///
/// Method matching is delegated to [`method_matches`]: an empty `methods` list
/// matches every method; a `*` entry is the explicit per-route catch-all; a standard
/// verb matches case-insensitively; an extension verb (e.g. `PROPFIND`) matches
/// case-sensitively.
pub fn match_handler<'a>(
    handlers: &'a [crate::config::HandlerConfig],
    method: &str,
    request_path: &str,
) -> Option<&'a crate::config::HandlerConfig> {
    let path = if request_path.starts_with('/') {
        std::borrow::Cow::Borrowed(request_path)
    } else {
        std::borrow::Cow::Owned(format!("/{request_path}"))
    };
    handlers.iter().find(|handler| {
        method_matches(&handler.methods, method)
            && Pattern::compile(&handler.route)
                .map(|pattern| pattern.is_match(&path))
                .unwrap_or(false)
    })
}

/// Whether a raw request `path` is canonical for HANDLER routing: no `.` / `..` path segment —
/// also when spelled with `%2e` / `%2E` (`.%2e`, `%2E%2E`, …) — and no backslash. A URL normaliser
/// (the WHATWG `URL` a JavaScript guest parses its request with) rewrites exactly these, so a
/// non-canonical path could be matched to one handler route by the host and dispatched to a
/// different route inside the guest; the host refuses such a request to a handler (`400`) before
/// dispatch. The SDKs (`boatramp_sdk::path_is_canonical`, `pathIsCanonical`) apply the same rule.
#[must_use]
pub fn handler_path_is_canonical(path: &str) -> bool {
    !path.contains('\\') && path.split('/').all(|seg| !is_dot_segment(seg))
}

/// One element of a route glob for the overlap check: `:name` is one non-`/` char then
/// [`GlobElem::StarNoSlash`]; `*` is [`GlobElem::StarNoSlash`]; `**` is [`GlobElem::StarAny`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobElem {
    Char(char),
    OneNoSlash,
    StarNoSlash,
    StarAny,
}

/// The route glob grammar (`:name`, `*`, `**`, else literal) as [`GlobElem`]s, or `None` for a
/// pattern the host matcher refuses.
fn glob_elems(pattern: &str) -> Option<Vec<GlobElem>> {
    crate::matcher::Pattern::compile(pattern).ok()?;
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                out.push(GlobElem::StarAny);
                i += 2;
            }
            '*' => {
                out.push(GlobElem::StarNoSlash);
                i += 1;
            }
            ':' => {
                i += 1;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                out.push(GlobElem::OneNoSlash);
                out.push(GlobElem::StarNoSlash);
            }
            c => {
                out.push(GlobElem::Char(c));
                i += 1;
            }
        }
    }
    Some(out)
}

/// Whether some request path (`/…`) matches BOTH route globs `a` and `b` — the emptiness test
/// of their intersection, by reachability over the product of the two globs (`O(|a|·|b|)`).
/// `false` when either pattern is invalid. The SDK build check uses it to flag two equally
/// specific routes that can answer the same request.
#[must_use]
pub fn route_patterns_overlap(a: &str, b: &str) -> bool {
    let (Some(a), Some(b)) = (glob_elems(a), glob_elems(b)) else {
        return false;
    };
    let (la, lb) = (a.len(), b.len());
    // State: positions in `a` and `b`, and `first` = no char consumed yet (every request path
    // starts with `/`, so the first consumed char must be `/`).
    let mut seen = vec![false; (la + 1) * (lb + 1)];
    let mut seen_first = vec![false; (la + 1) * (lb + 1)];
    let mut stack = vec![(0usize, 0usize, true)];
    let looping = |e: GlobElem| matches!(e, GlobElem::StarNoSlash | GlobElem::StarAny);
    let accepts = |e: GlobElem, c: Option<char>| match (e, c) {
        (GlobElem::Char(x), Some(c)) => x == c,
        (GlobElem::Char(x), None) => x != '/',
        (GlobElem::OneNoSlash | GlobElem::StarNoSlash, Some(c)) => c != '/',
        (GlobElem::OneNoSlash | GlobElem::StarNoSlash, None) => true,
        (GlobElem::StarAny, _) => true,
    };
    while let Some((i, j, first)) = stack.pop() {
        let slot = i * (lb + 1) + j;
        let mark = if first { &mut seen_first } else { &mut seen };
        if mark[slot] {
            continue;
        }
        mark[slot] = true;
        if i == la && j == lb && !first {
            return true;
        }
        // Skip a loop element (zero repetitions).
        if i < la && looping(a[i]) {
            stack.push((i + 1, j, first));
        }
        if j < lb && looping(b[j]) {
            stack.push((i, j + 1, first));
        }
        if i == la || j == lb {
            continue;
        }
        // Consume one char both elements accept: a concrete char when either is a literal, else
        // any non-`/` char (or, both `**`, anything). The first char is always `/`.
        let witness = match (a[i], b[j]) {
            (GlobElem::Char(c), _) | (_, GlobElem::Char(c)) => Some(c),
            _ => None,
        };
        let witness = if first { Some('/') } else { witness };
        let ok = match witness {
            Some(c) => accepts(a[i], Some(c)) && accepts(b[j], Some(c)),
            None => accepts(a[i], None) && accepts(b[j], None),
        };
        if ok {
            let ni = if looping(a[i]) { i } else { i + 1 };
            let nj = if looping(b[j]) { j } else { j + 1 };
            stack.push((ni, nj, false));
        }
    }
    false
}

/// A route's specificity, as the SDK routers rank matching routes: more literal characters, then
/// no `**`, then fewer variable tokens (`:name` / `*` / `**`) — compared lexicographically.
/// `None` for an invalid pattern.
#[must_use]
pub fn route_specificity(pattern: &str) -> Option<(usize, bool, std::cmp::Reverse<usize>)> {
    let elems = glob_elems(pattern)?;
    let literals = elems
        .iter()
        .filter(|e| matches!(e, GlobElem::Char(_)))
        .count();
    let splat = elems.iter().any(|e| matches!(e, GlobElem::StarAny));
    // `:name` lowers to two elements; count it once.
    let vars = elems
        .iter()
        .filter(|e| matches!(e, GlobElem::StarNoSlash | GlobElem::StarAny))
        .count();
    Some((literals, !splat, std::cmp::Reverse(vars)))
}

/// `.` / `..`, each dot possibly percent-encoded as `%2e` / `%2E`.
fn is_dot_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "." | "%2e" | ".." | ".%2e" | "%2e." | "%2e%2e"
    )
}

/// Whether a handler's declared `methods` answer a request `method`. This is the SINGLE
/// method-matching predicate [`match_handler`] enforces, so the tested predicate is the
/// enforced predicate.
///
/// - An empty list answers every method (the historical default).
/// - A `*` entry ([`crate::config::METHOD_WILDCARD`]) is the explicit, opt-in per-route
///   catch-all and answers every method. It never broadens any other route.
/// - A standard verb ([`crate::config::STANDARD_METHODS`], canonical uppercase) matches
///   **case-insensitively** — a wire `post` still answers a declared `POST` (unchanged
///   behavior).
/// - Any other token is an **extension verb** (PROPFIND, MKCALENDAR, REPORT, …) and
///   matches **case-sensitively**. HTTP methods are case-sensitive and WebDAV verbs are
///   canonically uppercase, so an exact match avoids silently folding a mixed-case verb
///   onto a declared one.
///
/// A matched extension method reaches the guest unchanged, carried as the `wasi-http`
/// `method.other("<TOKEN>")` case (the host never canonicalizes an unknown verb).
pub fn method_matches(methods: &[String], method: &str) -> bool {
    if methods.is_empty() {
        return true;
    }
    // Read once; in a shipped build this is a dead `None` (see `extmethod_gate_mutation`).
    let mutation = crate::config::extmethod_gate_mutation();
    methods.iter().any(|declared| {
        if declared.as_str() == crate::config::METHOD_WILDCARD {
            // Anti-hollow hook: `drop_wildcard` neuters the catch-all so the CI gate goes RED.
            return mutation.as_deref() != Some("drop_wildcard");
        }
        if crate::config::STANDARD_METHODS.contains(&declared.as_str()) {
            return declared.eq_ignore_ascii_case(method);
        }
        // Extension verb: exact, case-sensitive match. `drop_ext_match` neuters it for the gate.
        if mutation.as_deref() == Some("drop_ext_match") {
            return false;
        }
        declared.as_str() == method
    })
}

/// Resolve a path to a file, applying clean-URLs and the directory index.
fn resolve_file(
    config: &DeployConfig,
    files: &BTreeMap<String, FileEntry>,
    path: &str,
) -> Option<(String, FileEntry)> {
    let key = path.trim_start_matches('/');
    let ci = config.case_insensitive;

    if let Some(hit) = lookup(files, key, ci) {
        return Some(hit);
    }

    if config.clean_urls && !key.is_empty() && !last_segment(key).contains('.') {
        let html = format!("{key}.html");
        if let Some(hit) = lookup(files, &html, ci) {
            return Some(hit);
        }
    }

    let base = key.trim_end_matches('/');
    for index in &config.index {
        let candidate = if base.is_empty() {
            index.clone()
        } else {
            format!("{base}/{index}")
        };
        if let Some(hit) = lookup(files, &candidate, ci) {
            return Some(hit);
        }
    }

    None
}

/// Look up a manifest key — exact, or (when `case_insensitive`) the first key
/// that matches ignoring ASCII case. The stored key's original case is returned
/// (the served path preserves the deploy's casing).
fn lookup(
    files: &BTreeMap<String, FileEntry>,
    key: &str,
    case_insensitive: bool,
) -> Option<(String, FileEntry)> {
    if let Some(entry) = files.get(key) {
        return Some((key.to_string(), entry.clone()));
    }
    if case_insensitive
        && let Some((k, entry)) = files.iter().find(|(k, _)| k.eq_ignore_ascii_case(key))
    {
        return Some((k.clone(), entry.clone()));
    }
    None
}

/// Compute a redirect target enforcing the trailing-slash policy, or `None`.
fn normalize_trailing_slash(config: &DeployConfig, path: &str) -> Option<String> {
    match config.trailing_slash {
        TrailingSlash::Preserve => None,
        TrailingSlash::Always => {
            if path != "/" && !path.ends_with('/') && !last_segment(path).contains('.') {
                Some(format!("{path}/"))
            } else {
                None
            }
        }
        TrailingSlash::Never => {
            if path != "/" && path.ends_with('/') {
                Some(path.trim_end_matches('/').to_string())
            } else {
                None
            }
        }
    }
}

/// Collapse `.` and `..` segments (and empty segments from `//`) in an
/// absolute path, RFC 3986-style. `..` never climbs above the root, so the
/// result is always a clean absolute path rooted at `/` — it cannot reference
/// anything outside the deploy. A trailing `/` (or trailing `.`/`..`) is
/// preserved as a trailing slash so the directory-index / trailing-slash policy
/// still applies.
fn normalize_dot_segments(path: &str) -> String {
    let trailing = path.ends_with('/')
        || path.ends_with("/.")
        || path.ends_with("/..")
        || path == "."
        || path == "..";
    let mut out: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {} // skip empty (`//`) and current-dir segments
            ".." => {
                out.pop(); // climb one level; popping past root is a no-op
            }
            other => out.push(other),
        }
    }
    let mut normalized = format!("/{}", out.join("/"));
    if trailing && !normalized.ends_with('/') {
        normalized.push('/');
    }
    normalized
}

fn last_segment(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

fn is_absolute_url(target: &str) -> bool {
    target.starts_with("http://") || target.starts_with("https://")
}

/// Canonicalize a configured [`DeployConfig::base_path`](crate::config::DeployConfig::base_path)
/// sub-path mount to the form the strip/prefix helpers compare against: a
/// leading-slash, dot-segment-collapsed path with **no** trailing slash. An empty,
/// whitespace-only, or bare-root (`/`) mount canonicalizes to the empty string —
/// "no mount" (serve at root). Runs on every based request and, defense-in-depth,
/// tolerates a value [`validate_base_path`](crate::config) would have rejected,
/// always reducing it to a safe canonical form.
pub fn normalize_base_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let rooted = if trimmed.starts_with('/') {
        std::borrow::Cow::Borrowed(trimmed)
    } else {
        std::borrow::Cow::Owned(format!("/{trimmed}"))
    };
    normalize_dot_segments(&rooted)
        .trim_end_matches('/')
        .to_string()
}

/// Strip a `base_path` mount prefix from an incoming request path, returning the
/// app-relative remainder (always rooted at `/`), or `None` when the request is
/// **not under the mount** — the caller must then refuse (`404`, fail-closed).
/// With an empty `base_path` the path is returned unchanged (identity — no mount).
///
/// Security — the two prefix-confusion / traversal defenses:
/// 1. the request path is **dot-segment-normalized before** the comparison, so a
///    `/myapp/../other` request collapses to `/other` and is rejected — it can
///    never climb out of the mount to a sibling;
/// 2. the match is on a **segment boundary**: the normalized path must equal the
///    base or begin with `base + '/'`, so a prefix-only sibling (`/myappX`,
///    `/myapp-evil`) is rejected, never served as if under the mount.
pub fn strip_base_path(base_path: &str, request_path: &str) -> Option<String> {
    let base = normalize_base_path(base_path);
    if base.is_empty() {
        return Some(request_path.to_string());
    }
    let rooted = if request_path.starts_with('/') {
        std::borrow::Cow::Borrowed(request_path)
    } else {
        std::borrow::Cow::Owned(format!("/{request_path}"))
    };
    let normalized = normalize_dot_segments(&rooted);
    if normalized == base {
        return Some("/".to_string());
    }
    let prefix = format!("{base}/");
    normalized
        .strip_prefix(&prefix)
        .map(|rest| format!("/{rest}"))
}

/// Re-add a `base_path` mount prefix to a **server-generated** redirect
/// `location`, so an app-internal redirect resolves behind the mount (an app
/// mounted at `/myapp` whose config redirects `/old` → `/new` sends the browser to
/// `/myapp/new`). Only an app-internal, root-relative location is re-rooted; an
/// absolute URL (`scheme://…`), a scheme-relative (`//host/…`) location, and any
/// non-root-relative value are returned untouched. With an empty `base_path` the
/// location is returned unchanged (identity).
pub fn prefix_base_path(base_path: &str, location: &str) -> String {
    let base = normalize_base_path(base_path);
    if base.is_empty() {
        return location.to_string();
    }
    if location.starts_with('/') && !location.starts_with("//") && !is_absolute_url(location) {
        format!("{base}{location}")
    } else {
        location.to_string()
    }
}

/// A smart default `Cache-Control` for a served file, applied only
/// when the deploy config sets no blanket `cache.default` — explicit config and
/// header rules always win. Two heuristics:
///
/// * **fingerprinted assets** — a content-hashed filename (`app.4f3a2b2c.js`,
///   `index-a1b2c3d4.css`) never changes under that name, so it is safe to cache
///   forever: `public, max-age=31536000, immutable`.
/// * **HTML** — the entry documents that reference those assets must be
///   re-fetched to pick up a new deploy: `public, max-age=0, must-revalidate`.
///
/// Anything else returns `None` (no default imposed).
pub fn cache_control_default(
    served_path: &str,
    content_type: Option<&str>,
) -> Option<&'static str> {
    if is_fingerprinted(served_path) {
        Some("public, max-age=31536000, immutable")
    } else if is_html(served_path, content_type) {
        Some("public, max-age=0, must-revalidate")
    } else {
        None
    }
}

/// Whether a served filename carries a content-hash fingerprint, e.g.
/// `app.4f3a2b2c.js` or `index-a1b2c3d4.css`. Conservative: the token before the
/// extension must be ≥ 8 chars of `[0-9a-zA-Z_-]` and contain **both** a letter
/// and a digit — so plain words (`application.js`) and bare dates
/// (`report-20240115.pdf`) aren't mistaken for hashes and cached for a year.
fn is_fingerprinted(path: &str) -> bool {
    let name = last_segment(path);
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || ext.is_empty() {
        return false;
    }
    // The fingerprint is the last `.`/`-`-delimited token of the stem.
    let token = stem.rsplit(['.', '-']).next().unwrap_or("");
    token.len() >= 8
        && token.bytes().any(|b| b.is_ascii_alphabetic())
        && token.bytes().any(|b| b.is_ascii_digit())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Whether the response is HTML, by content type (preferred) or `.htm(l)` name.
fn is_html(path: &str, content_type: Option<&str>) -> bool {
    if let Some(ct) = content_type
        && ct.split(';').next().map(str::trim) == Some("text/html")
    {
        return true;
    }
    let name = last_segment(path);
    name.ends_with(".html") || name.ends_with(".htm")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handler_paths_with_dot_segments_or_backslashes_are_not_canonical() {
        for ok in [
            "/",
            "/a/b",
            "/a/...",
            "/a/.b",
            "/a/b.",
            "/a//b",
            "/a/%2f..",
            "/%2e%2e%2e",
            "",
        ] {
            assert!(handler_path_is_canonical(ok), "{ok}");
        }
        for bad in [
            "/a/../b",
            "/a/./b",
            "/a/%2e%2e/b",
            "/a/%2E./b",
            "/a/.%2e",
            "/..",
            "/.",
            "/a\\b",
            "/a/%2E",
        ] {
            assert!(!handler_path_is_canonical(bad), "{bad}");
        }
    }

    /// Every path a pattern matches when each variable is instantiated from a small filler set
    /// (`:name` non-empty without `/`, `*` without `/`, `**` anything) — the witnesses for the
    /// brute-force overlap check below.
    fn instantiations(pattern: &str) -> Vec<String> {
        const FILL: [&str; 12] = [
            "", "a", "b", "1", "x", "raw", "x.js", "a/b", "b/raw", "a/x.js", "/a", "/",
        ];
        let mut out = vec![String::new()];
        for e in glob_elems(pattern).unwrap() {
            let opts: Vec<String> = match e {
                GlobElem::Char(c) => vec![c.to_string()],
                // `:name` lowered to OneNoSlash + StarNoSlash: the pair yields a non-empty segment.
                GlobElem::OneNoSlash => vec![String::new()],
                GlobElem::StarNoSlash => FILL
                    .iter()
                    .filter(|f| !f.contains('/'))
                    .map(|f| (*f).to_string())
                    .collect(),
                GlobElem::StarAny => FILL.iter().map(|f| (*f).to_string()).collect(),
            };
            out = out
                .iter()
                .flat_map(|p| opts.iter().map(move |o| format!("{p}{o}")))
                .collect();
        }
        out
    }

    /// The overlap test agrees with brute force over a spread of patterns: two globs overlap iff
    /// some instantiation of either one matches both.
    #[test]
    fn route_overlap_is_exactly_a_shared_match() {
        let patterns = [
            "/a/:id",
            "/a/*",
            "/a/:x",
            "/:y/b",
            "/a/b",
            "/a/**",
            "/**",
            "/a/*/c",
            "/x-:a",
            "/x-*",
            "/files/**/raw",
            "/files/:f/raw",
            "**.js",
            "/app.js",
            "/a",
            "/b/:id",
            "*",
            "/a/:id.js",
        ];
        for a in patterns {
            for b in patterns {
                let pa = crate::matcher::Pattern::compile(a).unwrap();
                let pb = crate::matcher::Pattern::compile(b).unwrap();
                let witnessed = instantiations(a)
                    .iter()
                    .chain(instantiations(b).iter())
                    .any(|p| p.starts_with('/') && pa.is_match(p) && pb.is_match(p));
                assert_eq!(route_patterns_overlap(a, b), witnessed, "{a} vs {b}");
            }
        }
        assert!(
            !route_patterns_overlap("/:", "/a"),
            "an invalid pattern overlaps nothing"
        );
    }

    #[test]
    fn route_specificity_ranks_like_the_sdk_routers() {
        let s = |p| route_specificity(p).unwrap();
        assert!(s("/orders/latest") > s("/orders/:id"));
        assert!(s("/a/:id") == s("/a/*") || s("/a/:id").0 == s("/a/*").0);
        assert_eq!(s("/a/:id"), s("/a/*"));
        assert_eq!(s("/a/:x"), s("/:y/a"));
        assert!(s("/a/*") > s("/a/**"));
    }

    #[test]
    fn dot_segments_are_collapsed_and_cannot_escape_root() {
        assert_eq!(normalize_dot_segments("/a/./b"), "/a/b");
        assert_eq!(normalize_dot_segments("/a//b"), "/a/b");
        assert_eq!(normalize_dot_segments("/a/../b"), "/b");
        // `..` past the root is a no-op — no escaping the deploy.
        assert_eq!(normalize_dot_segments("/../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_dot_segments("/a/../../b"), "/b");
        // Trailing-slash intent is preserved (for the directory-index policy).
        assert_eq!(normalize_dot_segments("/a/b/"), "/a/b/");
        assert_eq!(normalize_dot_segments("/a/.."), "/");
        assert_eq!(normalize_dot_segments("/"), "/");
    }

    #[test]
    fn base_path_normalizes_to_canonical_form() {
        // Roots, collapses dot-segments, strips a trailing slash.
        assert_eq!(normalize_base_path("/myapp"), "/myapp");
        assert_eq!(normalize_base_path("/myapp/"), "/myapp");
        assert_eq!(normalize_base_path("myapp"), "/myapp");
        assert_eq!(normalize_base_path("  /myapp  "), "/myapp");
        assert_eq!(normalize_base_path("/a//b/./c"), "/a/b/c");
        // Empty / whitespace / bare-root all mean "no mount".
        assert_eq!(normalize_base_path(""), "");
        assert_eq!(normalize_base_path("   "), "");
        assert_eq!(normalize_base_path("/"), "");
    }

    #[test]
    fn strip_base_path_is_identity_without_a_mount() {
        // Empty base_path => the serving path is byte-for-byte the request path.
        assert_eq!(
            strip_base_path("", "/foo/bar"),
            Some("/foo/bar".to_string())
        );
        assert_eq!(strip_base_path("", "/"), Some("/".to_string()));
        assert_eq!(strip_base_path("/", "/foo"), Some("/foo".to_string()));
    }

    #[test]
    fn strip_base_path_serves_under_the_mount() {
        // The base itself (with or without a trailing slash) maps to the app root.
        assert_eq!(strip_base_path("/myapp", "/myapp"), Some("/".to_string()));
        assert_eq!(strip_base_path("/myapp", "/myapp/"), Some("/".to_string()));
        // A path under the mount maps to the app-relative remainder.
        assert_eq!(
            strip_base_path("/myapp", "/myapp/foo"),
            Some("/foo".to_string())
        );
        assert_eq!(
            strip_base_path("/myapp", "/myapp/assets/app.js"),
            Some("/assets/app.js".to_string())
        );
        // A trailing-slash request under the mount keeps its trailing slash (so the
        // directory-index / trailing-slash policy still applies after stripping).
        assert_eq!(
            strip_base_path("/myapp", "/myapp/dir/"),
            Some("/dir/".to_string())
        );
    }

    #[test]
    fn strip_base_path_rejects_prefix_confusion_and_traversal() {
        // Prefix-only siblings are NOT under the mount — they must be refused, never
        // served as if `/foo` under the mount.
        assert_eq!(strip_base_path("/myapp", "/myappX"), None);
        assert_eq!(strip_base_path("/myapp", "/myapp-evil"), None);
        assert_eq!(strip_base_path("/myapp", "/myappX/foo"), None);
        // An unrelated path is not under the mount.
        assert_eq!(strip_base_path("/myapp", "/other"), None);
        assert_eq!(strip_base_path("/myapp", "/"), None);
        // A `..`-traversal that climbs OUT of the mount collapses first, then fails
        // the under-mount check — it can never reach a sibling.
        assert_eq!(strip_base_path("/myapp", "/myapp/../secret"), None);
        assert_eq!(strip_base_path("/myapp", "/myapp/../../etc/passwd"), None);
        // …but a `..` that stays within the mount is fine (and still can't escape).
        assert_eq!(
            strip_base_path("/myapp", "/myapp/sub/../foo"),
            Some("/foo".to_string())
        );
        assert_eq!(
            strip_base_path("/myapp", "/myapp/./foo"),
            Some("/foo".to_string())
        );
    }

    #[test]
    fn prefix_base_path_re_roots_only_internal_locations() {
        // No mount => unchanged.
        assert_eq!(prefix_base_path("", "/new"), "/new");
        // An app-internal, root-relative location is re-rooted behind the mount.
        assert_eq!(prefix_base_path("/myapp", "/new"), "/myapp/new");
        assert_eq!(prefix_base_path("/myapp", "/"), "/myapp/");
        assert_eq!(prefix_base_path("/myapp", "/blog/"), "/myapp/blog/");
        // An absolute or scheme-relative URL escapes the mount deliberately — leave it.
        assert_eq!(
            prefix_base_path("/myapp", "https://example.com/x"),
            "https://example.com/x"
        );
        assert_eq!(
            prefix_base_path("/myapp", "//evil.example/x"),
            "//evil.example/x"
        );
        // A non-root-relative value is left alone.
        assert_eq!(prefix_base_path("/myapp", "mailto:a@b.c"), "mailto:a@b.c");
    }

    #[test]
    fn resolve_serves_through_dot_segments() {
        let cfg = DeployConfig::default();
        let f = files(&["dir/page.html"]);
        // `/dir/sub/../page.html` collapses to `/dir/page.html` and serves it.
        match resolve(&cfg, &f, "/dir/sub/../page.html") {
            Outcome::File { path, .. } => assert_eq!(path, "dir/page.html"),
            other => panic!("expected file, got {other:?}"),
        }
    }

    #[test]
    fn cache_default_immutable_for_fingerprinted_assets() {
        let immutable = Some("public, max-age=31536000, immutable");
        // Common bundler fingerprint shapes.
        assert_eq!(
            cache_control_default("assets/app.4f3a2b2c.js", None),
            immutable
        );
        assert_eq!(cache_control_default("index-a1b2c3d4.css", None), immutable);
        assert_eq!(
            cache_control_default("main.abcdef12.woff2", None),
            immutable
        );
        assert_eq!(
            cache_control_default("vendor.3f8a9c2e1b7d.js", None),
            immutable
        );
    }

    #[test]
    fn cache_default_skips_non_fingerprinted() {
        // No digit (a word), too short, and a bare date — none are hashes.
        assert_eq!(cache_control_default("application.js", None), None);
        assert_eq!(cache_control_default("app.js", None), None);
        assert_eq!(cache_control_default("report-20240115.pdf", None), None);
        assert_eq!(cache_control_default("style.min.css", None), None);
    }

    #[test]
    fn cache_default_revalidate_for_html() {
        let revalidate = Some("public, max-age=0, must-revalidate");
        assert_eq!(cache_control_default("index.html", None), revalidate);
        assert_eq!(cache_control_default("about.htm", None), revalidate);
        // By content type even when the path has no extension (clean URL).
        assert_eq!(
            cache_control_default("/blog/post", Some("text/html; charset=utf-8")),
            revalidate
        );
    }

    fn entry() -> FileEntry {
        FileEntry {
            hash: "h".into(),
            size: 1,
            content_type: None,
            variants: Default::default(),
        }
    }

    fn files(paths: &[&str]) -> BTreeMap<String, FileEntry> {
        paths.iter().map(|p| (p.to_string(), entry())).collect()
    }

    #[test]
    fn serves_exact_and_index() {
        let files = files(&["index.html", "blog/index.html", "app.js"]);
        let cfg = DeployConfig::default();
        assert!(matches!(
            resolve(&cfg, &files, "/index.html"),
            Outcome::File { .. }
        ));
        assert!(
            matches!(resolve(&cfg, &files, "/"), Outcome::File { path, .. } if path == "index.html")
        );
        assert!(
            matches!(resolve(&cfg, &files, "/blog"), Outcome::File { path, .. } if path == "blog/index.html")
        );
        assert!(matches!(
            resolve(&cfg, &files, "/app.js"),
            Outcome::File { .. }
        ));
    }

    #[test]
    fn clean_urls() {
        let files = files(&["about.html"]);
        let off = DeployConfig::default();
        assert!(matches!(
            resolve(&off, &files, "/about"),
            Outcome::NotFound { .. }
        ));
        let on = DeployConfig {
            clean_urls: true,
            ..Default::default()
        };
        assert!(
            matches!(resolve(&on, &files, "/about"), Outcome::File { path, .. } if path == "about.html")
        );
    }

    #[test]
    fn redirect_with_placeholder() {
        let mut cfg = DeployConfig::default();
        cfg.redirects.push(crate::config::Redirect {
            from: "/old/:slug".into(),
            to: "/new/:slug".into(),
            status: 301,
            when: None,
        });
        assert_eq!(
            resolve(&cfg, &BTreeMap::new(), "/old/hi"),
            Outcome::Redirect {
                location: "/new/hi".into(),
                status: 301
            }
        );
    }

    #[test]
    fn conditional_redirect_honors_when_and_reports_vary() {
        let mut cfg = DeployConfig::default();
        // Send the root to the French tree only when the visitor prefers French.
        cfg.redirects.push(crate::config::Redirect {
            from: "/".into(),
            to: "/fr/".into(),
            status: 302,
            when: Some("prefers_language(['fr','en']) == 'fr'".into()),
        });
        let files = files(&["index.html"]);

        // French visitor → redirected; the outcome varies on Accept-Language.
        let fr = RequestContext {
            accept_languages: vec!["fr".into()],
            ..Default::default()
        };
        let r = resolve_ctx(&cfg, &files, "/", &fr);
        assert_eq!(
            r.outcome,
            Outcome::Redirect {
                location: "/fr/".into(),
                status: 302
            }
        );
        assert_eq!(r.vary, vec!["accept-language".to_string()]);

        // English visitor → NOT redirected (falls through to index.html), but the
        // response still varies on Accept-Language (a French visitor differs).
        let en = RequestContext {
            accept_languages: vec!["en".into()],
            ..Default::default()
        };
        let r = resolve_ctx(&cfg, &files, "/", &en);
        assert!(matches!(r.outcome, Outcome::File { path, .. } if path == "index.html"));
        assert_eq!(r.vary, vec!["accept-language".to_string()]);
    }

    #[test]
    fn conditional_redirect_on_missing_file() {
        let mut cfg = DeployConfig::default();
        // No French translation of this path → send to the English one.
        cfg.redirects.push(crate::config::Redirect {
            from: "/fr/only.html".into(),
            to: "/en/only.html".into(),
            status: 302,
            when: Some("!file_exists(path)".into()),
        });
        let ctx = RequestContext::default();

        // Missing localized file → the redirect fires.
        let missing = files(&["en/only.html"]);
        assert_eq!(
            resolve_ctx(&cfg, &missing, "/fr/only.html", &ctx).outcome,
            Outcome::Redirect {
                location: "/en/only.html".into(),
                status: 302
            }
        );
        // Present localized file → served, no redirect. A file check varies on
        // nothing (it reads only the URL + deploy content).
        let present = files(&["fr/only.html", "en/only.html"]);
        let r = resolve_ctx(&cfg, &present, "/fr/only.html", &ctx);
        assert!(matches!(r.outcome, Outcome::File { path, .. } if path == "fr/only.html"));
        assert!(r.vary.is_empty());
    }

    #[test]
    fn conditional_redirect_to_negotiated_locale_in_one_rule() {
        let mut cfg = DeployConfig::default();
        // A single rule: root → the visitor's preferred locale, via `${…}`
        // interpolation, gated so it only fires for a supported locale.
        cfg.redirects.push(crate::config::Redirect {
            from: "/".into(),
            to: "/${prefers_language(['fr','en','de'])}/".into(),
            status: 302,
            when: Some("prefers_language(['fr','en','de']) != ''".into()),
        });
        let files = files(&["index.html"]);

        let de = RequestContext {
            accept_languages: vec!["de".into()],
            ..Default::default()
        };
        let r = resolve_ctx(&cfg, &files, "/", &de);
        assert_eq!(
            r.outcome,
            Outcome::Redirect {
                location: "/de/".into(),
                status: 302
            }
        );
        assert_eq!(r.vary, vec!["accept-language".to_string()]);

        // A visitor who accepts no supported locale → no redirect (when is false).
        let xx = RequestContext {
            accept_languages: vec!["xx".into()],
            ..Default::default()
        };
        let r = resolve_ctx(&cfg, &files, "/", &xx);
        assert!(matches!(r.outcome, Outcome::File { path, .. } if path == "index.html"));
    }

    #[test]
    fn spa_fallback_via_rewrite() {
        let files = files(&["index.html", "assets/app.js"]);
        let mut cfg = DeployConfig::default();
        cfg.rewrites.push(crate::config::Rewrite {
            from: "/**".into(),
            to: "/index.html".into(),
            status: 200,
            when: None,
        });
        // Real file still wins.
        assert!(
            matches!(resolve(&cfg, &files, "/assets/app.js"), Outcome::File { path, .. } if path == "assets/app.js")
        );
        // Unknown route falls back to index.html.
        assert!(
            matches!(resolve(&cfg, &files, "/deep/route"), Outcome::File { path, .. } if path == "index.html")
        );
    }

    #[test]
    fn case_insensitive_serves_static_redirects_and_misses_when_off() {
        let files = files(&["assets/App.js", "About.html"]);
        // Off (default): exact case only.
        let off = DeployConfig::default();
        assert!(matches!(
            resolve(&off, &files, "/assets/app.js"),
            Outcome::NotFound { .. }
        ));
        // On: case-folded static lookup serves the stored (original-case) key.
        let mut on = DeployConfig {
            case_insensitive: true,
            ..Default::default()
        };
        assert!(
            matches!(resolve(&on, &files, "/assets/app.js"), Outcome::File { path, .. } if path == "assets/App.js")
        );
        // …and redirect rules match case-insensitively.
        on.redirects.push(crate::config::Redirect {
            from: "/Old/:slug".into(),
            to: "/new/:slug".into(),
            status: 301,
            when: None,
        });
        assert_eq!(
            resolve(&on, &files, "/old/hi"),
            Outcome::Redirect {
                location: "/new/hi".into(),
                status: 301
            }
        );
    }

    #[test]
    fn proxy_rewrite() {
        let mut cfg = DeployConfig::default();
        cfg.rewrites.push(crate::config::Rewrite {
            from: "/api/**".into(),
            to: "https://backend/:splat".into(),
            status: 200,
            when: None,
        });
        assert_eq!(
            resolve(&cfg, &BTreeMap::new(), "/api/users/1"),
            Outcome::Proxy {
                url: "https://backend/users/1".into()
            }
        );
    }

    #[test]
    fn custom_404() {
        let files = files(&["404.html"]);
        let mut cfg = DeployConfig::default();
        cfg.error_documents.insert(404, "/404.html".into());
        assert!(matches!(
            resolve(&cfg, &files, "/missing"),
            Outcome::NotFound { error: Some(_) }
        ));
    }

    #[test]
    fn trailing_slash_never_redirects() {
        let cfg = DeployConfig {
            trailing_slash: TrailingSlash::Never,
            ..Default::default()
        };
        assert_eq!(
            resolve(&cfg, &BTreeMap::new(), "/blog/"),
            Outcome::Redirect {
                location: "/blog".into(),
                status: 308
            }
        );
    }

    #[test]
    fn handler_matching_respects_route_and_methods() {
        use crate::config::HandlerConfig;
        let handler = |route: &str, methods: &[&str]| HandlerConfig {
            verify_caller: None,
            tenancy: None,
            token_claims: None,
            no_secrets: false,
            route: route.into(),
            methods: methods
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            component: "h.wasm".into(),
            imports: Vec::new(),
            streaming: false,
            limits: None,
            env: BTreeMap::new(),
            secrets: Vec::new(),
            invoke_targets: Vec::new(),
            stats_topics: Vec::new(),
            tenant_secret_names: Vec::new(),
            upload_containers: Vec::new(),
            blobstore_containers: Vec::new(),
            egress_allowlist: Vec::new(),
            dynamic_egress_hosts: Vec::new(),
            dns_publish_zones: Vec::new(),
            dynamic_dns_zones: Vec::new(),
            dns_publish_ns_targets: Vec::new(),
        };
        let handlers = vec![
            handler("/api/orders/*", &["GET", "POST"]),
            handler("/hooks/*", &[]),
        ];

        // Route + method match.
        assert_eq!(
            match_handler(&handlers, "post", "/api/orders/42").map(|h| h.route.as_str()),
            Some("/api/orders/*")
        );
        // Method not in the list -> no match.
        assert!(match_handler(&handlers, "DELETE", "/api/orders/42").is_none());
        // Empty methods matches any method.
        assert!(match_handler(&handlers, "PUT", "/hooks/x").is_some());
        // No route matches.
        assert!(match_handler(&handlers, "GET", "/static/page").is_none());
    }

    /// Build a minimal handler bound to `route` answering `methods`.
    fn mk_handler(route: &str, methods: &[&str]) -> crate::config::HandlerConfig {
        crate::config::HandlerConfig {
            verify_caller: None,
            tenancy: None,
            token_claims: None,
            no_secrets: false,
            route: route.into(),
            methods: methods
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            component: "h.wasm".into(),
            imports: Vec::new(),
            streaming: false,
            limits: None,
            env: BTreeMap::new(),
            secrets: Vec::new(),
            invoke_targets: Vec::new(),
            stats_topics: Vec::new(),
            tenant_secret_names: Vec::new(),
            upload_containers: Vec::new(),
            blobstore_containers: Vec::new(),
            egress_allowlist: Vec::new(),
            dynamic_egress_hosts: Vec::new(),
            dns_publish_zones: Vec::new(),
            dynamic_dns_zones: Vec::new(),
            dns_publish_ns_targets: Vec::new(),
        }
    }

    #[test]
    fn handler_matching_extension_and_wildcard_methods() {
        // A route declaring an extension verb routes that verb (case-sensitive, exact).
        let dav = vec![mk_handler("/dav/*", &["PROPFIND", "REPORT"])];
        assert!(match_handler(&dav, "PROPFIND", "/dav/cal").is_some());
        assert!(match_handler(&dav, "REPORT", "/dav/cal").is_some());
        // A different verb (even a standard one) does NOT match a PROPFIND/REPORT-only route.
        assert!(match_handler(&dav, "GET", "/dav/cal").is_none());
        // Extension verbs match case-sensitively: a mixed-case `PropFind` is NOT folded onto
        // a declared `PROPFIND`.
        assert!(match_handler(&dav, "PropFind", "/dav/cal").is_none());

        // Standard verbs stay case-insensitive (unchanged behavior).
        let post = vec![mk_handler("/o", &["POST"])];
        assert!(match_handler(&post, "post", "/o").is_some());
        assert!(match_handler(&post, "POST", "/o").is_some());

        // The explicit `*` catch-all answers an arbitrary method, but only on its own route.
        let any = vec![mk_handler("/any/*", &["*"])];
        assert!(match_handler(&any, "MKCALENDAR", "/any/z").is_some());
        assert!(match_handler(&any, "GET", "/any/z").is_some());
        assert!(match_handler(&any, "WHATEVER", "/any/z").is_some());
        // `*` is per-route: it does not broaden the PROPFIND-only route above.
        assert!(match_handler(&dav, "MKCALENDAR", "/dav/cal").is_none());
    }

    // #4 (mailroom) EXT-METHOD ROUTING anti-hollow gate. Drives the REAL enforced surfaces —
    // `match_handler` (→ `method_matches`) for routing and `DeployConfig::from_ron` (→
    // `check_http_method`) for validation, so TESTED == ENFORCED — and prints `EXT-METHOD ROUTING OK`
    // so the merge gate can assert it RAN. MUTATION-VERIFIED (the #503 convention): re-run under each
    // `BOATRAMP_EXTMETHOD_MUTATION` — `drop_ext_match` (a declared PROPFIND stops routing),
    // `drop_wildcard` (the `*` catch-all stops matching), `admit_nontoken` (validation accepts a
    // garbage method) — and each MUST fail this test (a PASS-under-mutation = a hollow gate).
    #[test]
    fn ext_method_routing_gate() {
        // (i) A route declaring PROPFIND routes a PROPFIND request. `drop_ext_match` flips this.
        let dav = vec![mk_handler("/dav/*", &["PROPFIND"])];
        assert!(
            match_handler(&dav, "PROPFIND", "/dav/x").is_some(),
            "a PROPFIND route must route a PROPFIND request"
        );
        // A PROPFIND-only route must NOT answer an unrelated method.
        assert!(
            match_handler(&dav, "GET", "/dav/x").is_none(),
            "a PROPFIND-only route must not answer GET"
        );

        // (ii) The `*` catch-all matches an arbitrary method. `drop_wildcard` flips this.
        let any = vec![mk_handler("/any/*", &["*"])];
        assert!(
            match_handler(&any, "MKCALENDAR", "/any/z").is_some(),
            "the `*` catch-all must match an arbitrary method"
        );

        // (iii) Validation ACCEPTS `PROPFIND` and `*`, REJECTS a non-token garbage method.
        // `admit_nontoken` flips the rejection.
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/d", component: "d.wasm", methods: ["PROPFIND"] ) ] )"#
            )
            .is_ok(),
            "`methods: [\"PROPFIND\"]` must validate"
        );
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/d", component: "d.wasm", methods: ["*"] ) ] )"#
            )
            .is_ok(),
            "`methods: [\"*\"]` must validate"
        );
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/d", component: "d.wasm", methods: ["GET THING"] ) ] )"#
            )
            .is_err(),
            "a non-token method must be rejected by validation"
        );
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/d", component: "d.wasm", methods: ["GE/T"] ) ] )"#
            )
            .is_err(),
            "a method with a separator must be rejected by validation"
        );

        println!("EXT-METHOD ROUTING OK");
    }
}
