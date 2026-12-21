//! Route-matching parity across THREE implementations — the host's own matcher
//! (`boatramp_types::matcher::Pattern` + `route::handler_path_is_canonical`), this crate's router,
//! and the TypeScript SDK's — through one shared contract: `packages/sdk/test/fixtures/
//! route-matrix.json`. The `@boatramp/sdk` vitest suite asserts the TypeScript router against it;
//! here both the HOST and the Rust SDK are asserted against it, so the three can only agree.
//!
//! The matrix carries `cases` (pattern × path → captures), `canonical` (path → whether the host
//! and the SDKs route it at all: dot segments, `%2e`-encoded dot segments and backslashes are
//! refused `400` before matching), `bad` patterns and `methods`.
//!
//! Regenerate the `cases` / `canonical` sections from the host after changing the pattern or path
//! spread: `BOATRAMP_BLESS_ROUTE_MATRIX=1 cargo test -p boatramp-sdk --test route_matrix`.

use std::collections::BTreeSet;

use serde_json::{Value, json};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packages/sdk/test/fixtures/route-matrix.json"
);

/// Paths added to the spread for the URL-normalisation class (dot segments, encoded dot segments,
/// backslashes): every implementation matches them RAW, and none routes them (non-canonical).
const NORMALISATION_PATHS: &[&str] = &[
    "/orders/../admin",
    "/orders/%2e%2e/admin",
    "/orders/%2E%2E/admin",
    "/orders/.%2e/admin",
    "/orders/./7",
    "/orders/%2e/7",
    "/orders\\7",
    "/api/..\\count",
    "/assets/..",
    "/orders/...",
    "/orders/.7",
    "/orders/7.",
    "/api/v1/%2f..",
    // Raw forms a WHATWG serializer would percent-encode but the http crate accepts: canonical,
    // matched raw by all three.
    "/orders/{x}",
    "/orders/\"q\"",
    "/orders/a}b",
];

/// Patterns (beyond the matched ones) whose specificity the matrix pins — topic-shaped ones too, since
/// the build-time consumer check compares topics with the host's predicate and the SDK routers
/// dispatch them with their own.
const EXTRA_SPECIFICITY_PATTERNS: &[&str] = &[
    "/*",
    "/:kind",
    "/orders/*",
    "/orders/:id",
    "/orders/created",
    "/orders/**",
    "/**",
    "/a*b/:c/**",
];

fn host_match(pattern: &str, path: &str) -> Value {
    match boatramp_types::matcher::Pattern::compile(pattern)
        .unwrap()
        .match_path(path)
    {
        Some(m) => json!({ "params": m.params, "splat": m.splat }),
        None => Value::Null,
    }
}

fn sdk_match(pattern: &str, path: &str) -> Value {
    match boatramp_sdk::Pattern::compile(pattern)
        .unwrap()
        .matches(path)
    {
        Some(m) => json!({ "params": m.params, "splat": m.splat }),
        None => Value::Null,
    }
}

#[test]
fn host_and_rust_sdk_agree_with_the_shared_route_matrix() {
    let text = std::fs::read_to_string(PATH).unwrap_or_else(|e| panic!("read {PATH}: {e}"));
    let mut matrix: Value = serde_json::from_str(&text).expect("route-matrix.json");

    if std::env::var_os("BOATRAMP_BLESS_ROUTE_MATRIX").is_some() {
        let cases = matrix["cases"].as_array().unwrap();
        let patterns: Vec<String> = cases
            .iter()
            .map(|c| c["pattern"].as_str().unwrap().to_string())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut paths: Vec<String> = Vec::new();
        for c in cases {
            let p = c["path"].as_str().unwrap().to_string();
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
        for p in NORMALISATION_PATHS {
            if !paths.contains(&(*p).to_string()) {
                paths.push((*p).to_string());
            }
        }
        let mut new_cases = Vec::new();
        for pat in &patterns {
            for path in &paths {
                new_cases.push(json!({
                    "pattern": pat,
                    "path": path,
                    "match": host_match(pat, path),
                }));
            }
        }
        matrix["cases"] = Value::Array(new_cases);
        matrix["specificity"] = Value::Array(
            patterns
                .iter()
                .map(String::as_str)
                .chain(EXTRA_SPECIFICITY_PATTERNS.iter().copied())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .map(|p| {
                    let (literals, no_splat, std::cmp::Reverse(vars)) =
                        boatramp_types::route::route_specificity(p).expect("a valid pattern");
                    json!({ "pattern": p, "specificity": [literals, no_splat, vars] })
                })
                .collect(),
        );
        matrix["canonical"] = Value::Array(
            paths
                .iter()
                .map(|p| {
                    json!({
                        "path": p,
                        "canonical": boatramp_types::route::handler_path_is_canonical(p),
                    })
                })
                .collect(),
        );
        let mut out = serde_json::to_string_pretty(&matrix).unwrap();
        out.push('\n');
        std::fs::write(PATH, out).unwrap();
    }

    let cases = matrix["cases"].as_array().expect("cases");
    let paths: BTreeSet<&str> = cases.iter().map(|c| c["path"].as_str().unwrap()).collect();
    for p in NORMALISATION_PATHS {
        assert!(
            paths.contains(p),
            "{p} is missing from the matrix (re-bless)"
        );
    }
    for c in cases {
        let (pat, path) = (c["pattern"].as_str().unwrap(), c["path"].as_str().unwrap());
        assert_eq!(host_match(pat, path), c["match"], "HOST: {pat} vs {path}");
        assert_eq!(
            sdk_match(pat, path),
            c["match"],
            "RUST SDK: {pat} vs {path}"
        );
    }
    let canonical = matrix["canonical"].as_array().expect("canonical");
    assert_eq!(canonical.len(), paths.len(), "one canonical row per path");
    for row in canonical {
        let (path, want) = (
            row["path"].as_str().unwrap(),
            row["canonical"].as_bool().unwrap(),
        );
        assert_eq!(
            boatramp_types::route::handler_path_is_canonical(path),
            want,
            "HOST canonical: {path}"
        );
        assert_eq!(
            boatramp_sdk::path_is_canonical(path),
            want,
            "RUST SDK canonical: {path}"
        );
    }
    // ONE specificity order: the host's `route_specificity` (the build-time check) and the Rust
    // SDK's runtime `Pattern::specificity` agree on every pattern (the TS router is asserted against
    // the same rows by vitest).
    let spec = matrix["specificity"]
        .as_array()
        .expect("specificity (re-bless)");
    assert!(spec.len() >= EXTRA_SPECIFICITY_PATTERNS.len());
    for row in spec {
        let p = row["pattern"].as_str().unwrap();
        let want = &row["specificity"];
        let (literals, no_splat, std::cmp::Reverse(vars)) =
            boatramp_types::route::route_specificity(p).unwrap();
        assert_eq!(
            json!([literals, no_splat, vars]),
            *want,
            "HOST specificity: {p}"
        );
        let (literals, no_splat, std::cmp::Reverse(vars)) =
            boatramp_sdk::Pattern::compile(p).unwrap().specificity();
        assert_eq!(
            json!([literals, no_splat, vars]),
            *want,
            "RUST SDK specificity: {p}"
        );
    }
    for b in matrix["bad"].as_array().unwrap() {
        let pat = b["pattern"].as_str().unwrap();
        assert!(
            boatramp_types::matcher::Pattern::compile(pat).is_err(),
            "{pat}"
        );
        assert!(boatramp_sdk::Pattern::compile(pat).is_err(), "{pat}");
    }
    for m in matrix["methods"].as_array().unwrap() {
        let declared: Vec<&str> = m["declared"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let method = m["method"].as_str().unwrap();
        assert_eq!(
            boatramp_sdk::method_matches(&declared, method),
            m["matches"].as_bool().unwrap(),
            "{declared:?} vs {method}"
        );
    }
}
