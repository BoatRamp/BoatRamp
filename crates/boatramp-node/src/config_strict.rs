//! Strict decoding of an operator config file (`boatramp.cfg`): **every unknown key is refused**,
//! named with the section it sits in, and ALL of them are reported in one go (not just the first).
//!
//! Two mechanisms, one result:
//!
//! - Structs that carry `#[serde(deny_unknown_fields)]` refuse an unknown key themselves. The
//!   refusal is located with `serde_path_to_error`, recorded, and **spliced out of the document**
//!   (the RON text, or the JSON tree) so decoding continues and later unknown keys are found too.
//! - Every other struct in the tree (including the shared types the config embeds from other
//!   crates, which must stay lenient for their wire/stored uses) would silently DROP an unknown key.
//!   `serde_ignored` sees each dropped key, so those are reported as well.
//!
//! A map field (`BTreeMap<String, _>`) consumes every key by design, so a map key is never
//! "unknown". The decoded value is only returned when no key at all was unknown.

use std::fmt;

use serde::de::DeserializeOwned;

/// One key the config schema does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownKey {
    /// The section the key sits in, as a dotted path (`serve`, `serve.listeners.web`,
    /// `handlers.bindings.sql`); empty for the top level.
    pub section: String,
    /// The unknown key itself.
    pub key: String,
    /// The closest known key in that section, when one is close enough to be a likely typo.
    pub suggestion: Option<String>,
}

impl fmt::Display for UnknownKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown key {:?} ", self.key)?;
        if self.section.is_empty() {
            f.write_str("at the top level")?;
        } else {
            write!(f, "in [{}]", self.section)?;
        }
        if let Some(s) = &self.suggestion {
            write!(f, " (did you mean {s:?}?)")?;
        }
        Ok(())
    }
}

/// Why a strict decode failed.
#[derive(Debug)]
pub(crate) enum StrictError<E> {
    /// The document is otherwise well-formed but names keys the schema does not know (all of
    /// them), possibly alongside a later, unrelated decode error.
    Unknown {
        keys: Vec<UnknownKey>,
        other: Option<E>,
    },
    /// A decode error with no unknown key involved (syntax, type mismatch, missing field…).
    Other(E),
}

/// Each decode round re-reads the whole document, so a key a lenient struct dropped is seen again
/// on every round: keep the first sighting of each (section, key).
fn dedup(keys: Vec<UnknownKey>) -> Vec<UnknownKey> {
    let mut seen = std::collections::BTreeSet::new();
    keys.into_iter()
        .filter(|k| seen.insert((k.section.clone(), k.key.clone())))
        .collect()
}

/// Upper bound on splice-and-retry rounds (one per `deny_unknown_fields` refusal). A config with
/// more unknown keys than this still reports the first `MAX_ROUNDS`.
const MAX_ROUNDS: usize = 256;

/// Did-you-mean: the known key closest to `found`, if it is a plausible typo.
fn suggest(found: &str, expected: &[&str]) -> Option<String> {
    expected
        .iter()
        .map(|k| (strsim::jaro_winkler(found, k), *k))
        .filter(|(score, _)| *score >= 0.8)
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, k)| k.to_string())
}

/// The `serde_path_to_error` segments of the SECTION holding the refused key `found` (the
/// tracked path ends with the key itself; it is dropped).
fn section_segments<'p>(
    path: &'p serde_path_to_error::Path,
    found: &str,
) -> Vec<&'p serde_path_to_error::Segment> {
    let mut segs: Vec<_> = path.iter().collect();
    if matches!(segs.last(), Some(serde_path_to_error::Segment::Map { key }) if key == found) {
        segs.pop();
    }
    segs
}

/// Render `serde_path_to_error` segments as a dotted section path.
fn section_of(segs: &[&serde_path_to_error::Segment]) -> String {
    let mut out = String::new();
    for seg in segs.iter().copied() {
        match seg {
            serde_path_to_error::Segment::Seq { index } => out.push_str(&format!("[{index}]")),
            serde_path_to_error::Segment::Map { key } => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(key);
            }
            serde_path_to_error::Segment::Enum { variant } => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(variant);
            }
            serde_path_to_error::Segment::Unknown => {}
        }
    }
    out
}

/// Render a `serde_ignored` path, split into (section, key).
fn split_ignored(path: &serde_ignored::Path<'_>) -> (String, String) {
    fn walk(path: &serde_ignored::Path<'_>, out: &mut Vec<String>) {
        match path {
            serde_ignored::Path::Root => {}
            serde_ignored::Path::Seq { parent, index } => {
                walk(parent, out);
                match out.last_mut() {
                    Some(last) => last.push_str(&format!("[{index}]")),
                    None => out.push(format!("[{index}]")),
                }
            }
            serde_ignored::Path::Map { parent, key } => {
                walk(parent, out);
                out.push(key.clone());
            }
            serde_ignored::Path::Some { parent }
            | serde_ignored::Path::NewtypeStruct { parent }
            | serde_ignored::Path::NewtypeVariant { parent } => walk(parent, out),
        }
    }
    let mut segs = Vec::new();
    walk(path, &mut segs);
    let key = segs.pop().unwrap_or_default();
    (segs.join("."), key)
}

// --- RON ---------------------------------------------------------------------------------------

/// One decode pass over RON text.
enum RonPass<T> {
    Done(T, Vec<UnknownKey>),
    /// A `deny_unknown_fields` refusal, with the byte range of the `key: value,` to splice out
    /// (`None` when the key's extent could not be located safely).
    Denied(UnknownKey, Option<(usize, usize)>, Vec<UnknownKey>),
    Failed(ron::error::SpannedError, Vec<UnknownKey>),
}

fn ron_pass<T: DeserializeOwned>(text: &str, options: &ron::Options) -> RonPass<T> {
    let mut de = match ron::Deserializer::from_str_with_options(text, options) {
        Ok(de) => de,
        Err(e) => return RonPass::Failed(e, Vec::new()),
    };
    let mut track = serde_path_to_error::Track::new();
    let mut ignored = Vec::new();
    let res: Result<T, ron::Error> = {
        let pd = serde_path_to_error::Deserializer::new(&mut de, &mut track);
        serde_ignored::deserialize(pd, |p| {
            let (section, key) = split_ignored(&p);
            ignored.push(UnknownKey {
                section,
                key,
                suggestion: None,
            });
        })
    };
    match res {
        Ok(v) => match de.end() {
            Ok(()) => RonPass::Done(v, ignored),
            Err(e) => RonPass::Failed(de.span_error(e), ignored),
        },
        Err(ron::Error::NoSuchStructField {
            expected, found, ..
        }) => {
            let offset = text.len() - de.remainder().len();
            let key = UnknownKey {
                section: section_of(&section_segments(&track.path(), &found)),
                suggestion: suggest(&found, expected),
                key: found.clone(),
            };
            let span = ron_entry_span(text, offset, &found);
            RonPass::Denied(key, span, ignored)
        }
        Err(e) => RonPass::Failed(de.span_error(e), ignored),
    }
}

/// Skip whitespace and RON comments from `i`.
fn ron_skip_ws(b: &[u8], mut i: usize) -> usize {
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b[i..].starts_with(b"//") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i..].starts_with(b"/*") {
            let mut depth = 0usize;
            while i < b.len() {
                if b[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if b[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else {
            return i;
        }
    }
}

/// Skip one RON value starting at `i` (strings, raw strings, chars, comments and nested
/// brackets aware); returns the index just past it, or `None` on anything unexpected.
fn ron_skip_value(b: &[u8], mut i: usize) -> Option<usize> {
    let mut depth = 0usize;
    let start = i;
    while i < b.len() {
        match b[i] {
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'r' if b.get(i + 1).is_some_and(|c| *c == b'#' || *c == b'"')
                && (i == start || !is_ident_byte(b[i - 1])) =>
            {
                let mut j = i + 1;
                let mut hashes = 0usize;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) != Some(&b'"') {
                    // `r#ident` raw identifier.
                    i = j;
                    continue;
                }
                j += 1;
                let close: Vec<u8> = std::iter::once(b'"')
                    .chain(std::iter::repeat_n(b'#', hashes))
                    .collect();
                while j < b.len() && !b[j..].starts_with(&close) {
                    j += 1;
                }
                i = j + close.len();
            }
            b'\'' => {
                i += 1;
                while i < b.len() && b[i] != b'\'' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'/' if b[i..].starts_with(b"//") || b[i..].starts_with(b"/*") => {
                i = ron_skip_ws(b, i);
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                i += 1;
            }
            b')' | b']' | b'}' => {
                if depth == 0 {
                    return (i > start).then_some(i);
                }
                depth -= 1;
                i += 1;
            }
            b',' if depth == 0 => return (i > start).then_some(i),
            _ => i += 1,
        }
    }
    (depth == 0 && i > start).then_some(i)
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// The byte range of the `found: value,` entry whose identifier ends at (or just before) `offset`.
/// Verified against `found`, so a mislocated span is never spliced.
fn ron_entry_span(text: &str, offset: usize, found: &str) -> Option<(usize, usize)> {
    let b = text.as_bytes();
    // The parser stands just past the identifier (possibly past trailing whitespace).
    let mut end = offset.min(b.len());
    while end > 0 && b[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && (is_ident_byte(b[start - 1]) || b[start - 1] == b'#') {
        start -= 1;
    }
    let ident = text.get(start..end)?;
    if ident.trim_start_matches("r#") != found {
        return None;
    }
    let mut i = ron_skip_ws(b, end);
    if b.get(i) != Some(&b':') {
        return None;
    }
    i = ron_skip_ws(b, i + 1);
    let mut stop = ron_skip_value(b, i)?;
    let after = ron_skip_ws(b, stop);
    if b.get(after) == Some(&b',') {
        stop = after + 1;
    }
    Some((start, stop))
}

/// Decode RON text strictly (see the module docs).
pub(crate) fn decode_ron<T: DeserializeOwned>(
    text: &str,
    options: &ron::Options,
) -> Result<T, StrictError<ron::error::SpannedError>> {
    let mut doc = text.to_string();
    let mut unknown: Vec<UnknownKey> = Vec::new();
    for _ in 0..MAX_ROUNDS {
        match ron_pass::<T>(&doc, options) {
            RonPass::Done(v, ignored) => {
                unknown.extend(ignored);
                return if unknown.is_empty() {
                    Ok(v)
                } else {
                    Err(StrictError::Unknown {
                        keys: dedup(unknown),
                        other: None,
                    })
                };
            }
            RonPass::Denied(key, span, ignored) => {
                unknown.extend(ignored);
                unknown.push(key);
                match span {
                    Some((s, e)) => doc.replace_range(s..e, ""),
                    None => {
                        return Err(StrictError::Unknown {
                            keys: dedup(unknown),
                            other: None,
                        });
                    }
                }
            }
            RonPass::Failed(e, ignored) => {
                unknown.extend(ignored);
                return Err(if unknown.is_empty() {
                    StrictError::Other(e)
                } else {
                    StrictError::Unknown {
                        keys: dedup(unknown),
                        other: Some(e),
                    }
                });
            }
        }
    }
    Err(StrictError::Unknown {
        keys: dedup(unknown),
        other: None,
    })
}

// --- JSON --------------------------------------------------------------------------------------

/// Parse serde_json's `unknown field` message: `unknown field `x`, expected one of `a`, `b``
/// (or `expected `a``, or `there are no fields`).
fn parse_json_unknown(msg: &str) -> Option<(String, Vec<String>)> {
    let rest = msg.strip_prefix("unknown field `")?;
    let (found, tail) = rest.split_once('`')?;
    let expected = tail
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect();
    Some((found.to_string(), expected))
}

/// Remove `key` from the object at `path` inside `root`.
fn json_remove(
    root: &mut serde_json::Value,
    section: &[&serde_path_to_error::Segment],
    key: &str,
) -> bool {
    let mut cur = root;
    for seg in section.iter().copied() {
        cur = match (seg, cur) {
            (serde_path_to_error::Segment::Seq { index }, serde_json::Value::Array(a)) => {
                match a.get_mut(*index) {
                    Some(v) => v,
                    None => return false,
                }
            }
            (
                serde_path_to_error::Segment::Map { key: k }
                | serde_path_to_error::Segment::Enum { variant: k },
                serde_json::Value::Object(o),
            ) => match o.get_mut(k) {
                Some(v) => v,
                None => return false,
            },
            _ => return false,
        };
    }
    match cur {
        serde_json::Value::Object(o) => o.remove(key).is_some(),
        _ => false,
    }
}

/// Decode JSON text strictly (see the module docs).
pub(crate) fn decode_json<T: DeserializeOwned>(
    text: &str,
) -> Result<T, StrictError<serde_json::Error>> {
    let mut doc: serde_json::Value = serde_json::from_str(text).map_err(StrictError::Other)?;
    let mut unknown: Vec<UnknownKey> = Vec::new();
    for _ in 0..MAX_ROUNDS {
        let mut track = serde_path_to_error::Track::new();
        let mut ignored = Vec::new();
        let res: Result<T, serde_json::Error> = {
            let pd = serde_path_to_error::Deserializer::new(&doc, &mut track);
            serde_ignored::deserialize(pd, |p| {
                let (section, key) = split_ignored(&p);
                ignored.push(UnknownKey {
                    section,
                    key,
                    suggestion: None,
                });
            })
        };
        unknown.extend(ignored);
        match res {
            Ok(v) => {
                return if unknown.is_empty() {
                    Ok(v)
                } else {
                    Err(StrictError::Unknown {
                        keys: dedup(unknown),
                        other: None,
                    })
                };
            }
            Err(e) => {
                let path = track.path();
                let Some((found, expected)) = parse_json_unknown(&e.to_string()) else {
                    return Err(if unknown.is_empty() {
                        StrictError::Other(e)
                    } else {
                        StrictError::Unknown {
                            keys: dedup(unknown),
                            other: Some(e),
                        }
                    });
                };
                let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
                let section = section_segments(&path, &found);
                unknown.push(UnknownKey {
                    section: section_of(&section),
                    suggestion: suggest(&found, &expected),
                    key: found.clone(),
                });
                if !json_remove(&mut doc, &section, &found) {
                    return Err(StrictError::Unknown {
                        keys: dedup(unknown),
                        other: None,
                    });
                }
            }
        }
    }
    Err(StrictError::Unknown {
        keys: dedup(unknown),
        other: None,
    })
}

#[cfg(test)]
mod tests {
    use crate::config::{ConfigError, ConfigFormat, ServerConfig};
    use serde_json::{Value, json};

    fn ron_err(text: &str) -> ConfigError {
        ServerConfig::parse_with_format(text, ConfigFormat::Ron).expect_err("refused")
    }

    fn json_err(v: &Value) -> ConfigError {
        ServerConfig::parse_with_format(&v.to_string(), ConfigFormat::Json).expect_err("refused")
    }

    fn keys(e: &ConfigError) -> Vec<(String, String)> {
        e.unknown_keys()
            .iter()
            .map(|k| (k.section.clone(), k.key.clone()))
            .collect()
    }

    /// One unknown key per SECTION, at every depth (top level, a deny_unknown_fields section, a
    /// struct reached through a keyed map, a lenient shared type embedded from another crate, an
    /// `Option` sub-struct, a vec element): each is refused and named with its section — in RON
    /// AND in JSON.
    #[test]
    fn an_unknown_key_is_refused_with_its_section_everywhere() {
        let cases: &[(&str, &str, &str)] = &[
            (r#"(bogus: 1)"#, "", "bogus"),
            (
                r#"(serve: (control_lisen: None))"#,
                "serve",
                "control_lisen",
            ),
            (
                r#"(serve: (kv: (slatedb: (gc_intervl: 3))))"#,
                "serve.kv.slatedb",
                "gc_intervl",
            ),
            (
                r#"(serve: (listeners: {"web": (bind: "0.0.0.0:1", component: "c.wasm", projecct: "p")}))"#,
                "serve.listeners.web",
                "projecct",
            ),
            (
                r#"(serve: (alerts: (enabledd: true)))"#,
                "serve.alerts",
                "enabledd",
            ),
            (
                r#"(serve: (s3_ingress_cloud: (zzz: 1)))"#,
                "serve.s3_ingress_cloud",
                "zzz",
            ),
            (r#"(serve: (console: (zzz: 1)))"#, "serve.console", "zzz"),
            (
                r#"(handlers: (serve_concurrensy: 2))"#,
                "handlers",
                "serve_concurrensy",
            ),
            (
                r#"(handlers: (bindings: (sql: (zzz: 1))))"#,
                "handlers.bindings.sql",
                "zzz",
            ),
            (
                r#"(handlers: (bindings: (sql: (databases: {"main": (kind: "sqlite", url_envv: "X")}))))"#,
                "handlers.bindings.sql.databases.main",
                "url_envv",
            ),
            (
                r#"(cluster: (listen: "127.0.0.1:7000", zzz: 1))"#,
                "cluster",
                "zzz",
            ),
            (r#"(compute: (zzz: 1))"#, "compute", "zzz"),
            (r#"(security: (zzz: 1))"#, "security", "zzz"),
            (r#"(secrets: (zzz: 1))"#, "secrets", "zzz"),
            (r#"(overlay: (zzz: 1))"#, "overlay", "zzz"),
        ];
        for (text, section, key) in cases {
            let e = ron_err(text);
            assert_eq!(
                keys(&e),
                vec![(section.to_string(), key.to_string())],
                "RON {text}: {e}"
            );
            let msg = e.to_string();
            assert!(msg.contains(&format!("unknown key {key:?}")), "{msg}");
            if section.is_empty() {
                assert!(msg.contains("at the top level"), "{msg}");
            } else {
                assert!(msg.contains(&format!("in [{section}]")), "{msg}");
            }
            // The same document as JSON (via the lenient RON reader → JSON, then the unknown key
            // re-inserted at its section).
            let mut v = json!({});
            let mut cur = &mut v;
            for seg in section.split('.').filter(|s| !s.is_empty()) {
                cur = cur
                    .as_object_mut()
                    .unwrap()
                    .entry(seg.to_string())
                    .or_insert(json!({}));
            }
            cur.as_object_mut()
                .unwrap()
                .insert((*key).to_string(), json!(1));
            if *section == "cluster" {
                v["cluster"]["listen"] = json!("127.0.0.1:7000");
            }
            if *section == "serve.listeners.web" {
                v["serve"]["listeners"]["web"]["bind"] = json!("0.0.0.0:1");
                v["serve"]["listeners"]["web"]["component"] = json!("c.wasm");
            }
            if *section == "handlers.bindings.sql.databases.main" {
                v["handlers"]["bindings"]["sql"]["databases"]["main"]["kind"] = json!("sqlite");
            }
            let e = json_err(&v);
            assert_eq!(
                keys(&e),
                vec![(section.to_string(), key.to_string())],
                "JSON {v}: {e}"
            );
        }
    }

    /// EVERY unknown key is reported in one go — across strict and lenient sections — not just
    /// the first; a typo close to a known key gets a did-you-mean.
    #[test]
    fn every_unknown_key_is_reported_with_a_suggestion() {
        let text = r#"(
            bogus: 1,
            serve: (
                addr: "0.0.0.0:80",
                control_lisen: None,
                kv: (slatedb: (gc_intervl: 3)),
            ),
            handlers: (serve_concurrensy: 2, bindings: (sql: (databases: {"main": (kind: "sqlite", url_envv: "X")}))),
            security: (zzz: 1),
        )"#;
        let e = ron_err(text);
        let mut got = keys(&e);
        got.sort();
        let mut want: Vec<(String, String)> = [
            ("", "bogus"),
            ("serve", "control_lisen"),
            ("serve.kv.slatedb", "gc_intervl"),
            ("handlers", "serve_concurrensy"),
            ("handlers.bindings.sql.databases.main", "url_envv"),
            ("security", "zzz"),
        ]
        .iter()
        .map(|(s, k)| (s.to_string(), k.to_string()))
        .collect();
        want.sort();
        assert_eq!(got, want, "{e}");
        let msg = e.to_string();
        assert!(msg.starts_with("6 unknown keys:"), "{msg}");
        for (key, sugg) in [
            ("control_lisen", "control_listen"),
            ("gc_intervl", "gc_interval"),
            ("serve_concurrensy", "serve_concurrency"),
        ] {
            assert!(
                msg.contains(&format!("unknown key {key:?}"))
                    && msg.contains(&format!("did you mean {sugg:?}")),
                "{msg}"
            );
        }
    }

    /// A syntax or type error AFTER an unknown key is still reported, beside the unknown keys;
    /// with no unknown key the plain decode error is unchanged.
    #[test]
    fn other_decode_errors_are_kept() {
        let e = ron_err(r#"(serve: (zzz: 1, addr: "not-an-addr"))"#);
        assert_eq!(keys(&e), vec![("serve".into(), "zzz".into())]);
        assert!(e.to_string().contains("also:"), "{e}");
        let e = ron_err(r#"(serve: (addr: "not-an-addr"))"#);
        assert!(e.unknown_keys().is_empty());
        assert!(matches!(e, ConfigError::Ron(_)), "{e:?}");
    }

    /// A typo'd field in a repo-scoped registry credential is refused (the untagged decode used to
    /// drop it and fall back to a HOST-WIDE credential).
    #[test]
    fn a_typo_in_a_scoped_registry_credential_is_refused() {
        let ok = r#"(compute: (registry_auth: {"r.example": (secret: "s", repos: ["org/a-"])}))"#;
        ServerConfig::parse_with_format(ok, ConfigFormat::Ron).expect("valid");
        let bad = r#"(compute: (registry_auth: {"r.example": (secret: "s", repo: ["org/a-"])}))"#;
        ServerConfig::parse_with_format(bad, ConfigFormat::Ron).expect_err("typo refused");
    }

    /// Every KNOWN key is still accepted: a config with every section present at its defaults
    /// (each struct serializes all of its non-optional keys) round-trips through the strict
    /// decoder in RON and JSON.
    #[test]
    fn a_maximal_config_round_trips() {
        fn dv<T: Default + serde::Serialize>() -> Value {
            serde_json::to_value(T::default()).unwrap()
        }
        use crate::config::*;
        let mut v = json!({
            "serve": dv::<ServeConfig>(),
            "handlers": dv::<HandlersConfig>(),
            "compute": dv::<ComputeConfig>(),
            "security": dv::<boatramp_core::security::SecurityConfig>(),
            "secrets": dv::<SecretsConfig>(),
            "overlay": dv::<OverlayServeConfig>(),
            "cluster": { "listen": "127.0.0.1:7000", "mesh": dv::<MeshConfig>() },
        });
        v["serve"]["kv"] = json!({ "slatedb": dv::<SlatedbKvConfig>() });
        v["serve"]["alerts"] = dv::<boatramp_core::health_alert::AlertsConfig>();
        v["serve"]["on_demand_tls"] = dv::<OnDemandTlsConfig>();
        v["serve"]["console"] = dv::<ConsoleConfig>();
        v["serve"]["s3_ingress_cloud"] = dv::<S3IngressCloud>();
        v["serve"]["dns_publish"] = dv::<DnsPublishServeConfig>();
        v["secrets"]["vault"] = dv::<VaultSecretsConfig>();
        v["handlers"]["bindings"]["sql"] = dv::<SqlBindingConfig>();
        v["handlers"]["bindings"]["sql"]["databases"] =
            json!({ "main": dv::<ExternalDatabaseConfig>() });
        let text = v.to_string();
        let cfg = crate::config::decode_server_config_for_test(&text, ConfigFormat::Json)
            .unwrap_or_else(|e| panic!("maximal JSON refused: {e}"));
        // And back out as RON, through the strict RON decoder.
        let ron = crate::config::ron_options()
            .to_string_pretty(&cfg, ron::ser::PrettyConfig::new())
            .unwrap();
        let again = crate::config::decode_server_config_for_test(&ron, ConfigFormat::Ron)
            .unwrap_or_else(|e| panic!("maximal RON refused: {e}\n{ron}"));
        assert_eq!(
            serde_json::to_value(&cfg).unwrap(),
            serde_json::to_value(&again).unwrap()
        );
    }
}
