//! (d) Guard: every RON decode in the workspace's production code goes through the tenancy-aware
//! RON entry points (`boatramp_types::tenancy::ron_from_str` / `decoding_ron`).
//!
//! `de_opt_tenancy` cannot tell a RON bare identifier from a JSON `null` on its own; the FORMAT is
//! decided by the call site, which scopes a RON decode with `decoding_ron`. A RON decode that
//! bypasses it would apply the JSON rules to RON input — reading `namespace: idpa` as "not set".
//! This test scans every line of `crates/*/src` — test-only items (`#[cfg(test)]` /
//! `#[cfg(all(test, …))]`, wherever they sit in the file) excluded — for a RON decode call and
//! fails unless the line directly above it carries a `// RON-ENTRY:` justification (a call that
//! already runs inside the scope). Every other decode must call `ron_from_str`, which these
//! patterns do not match.

use std::path::{Path, PathBuf};

const PATTERNS: &[&str] = &[
    ".from_str(",
    ".from_str::<",
    "ron::from_str",
    "ron::from_bytes",
    "ron::from_reader",
    "ron::de::from",
    "ron::Deserializer::from",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "tests") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs")
            && p.file_name().is_some_and(|n| n != "tests.rs")
        {
            out.push(p);
        }
    }
}

/// Whether an attribute (the text between `#[` and its `]`) compiles the item only under test.
fn is_test_only_cfg(attr: &str) -> bool {
    let a: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    a == "cfg(test)" || a.starts_with("cfg(all(test,")
}

/// Byte ranges of `src` that are test-only items: each `#[cfg(test)]` / `#[cfg(all(test, …))]`
/// attribute and the item it applies to (up to its matching `}`, or its `;`). Strings, raw
/// strings, char literals and comments are skipped while matching braces.
fn test_only_ranges(src: &str) -> Vec<(usize, usize)> {
    let b = src.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0;
    while let Some(off) = src[i..].find("#[") {
        let start = i + off;
        let Some(close) = src[start..].find(']') else {
            break;
        };
        let attr = &src[start + 2..start + close];
        i = start + close + 1;
        if !is_test_only_cfg(attr) {
            continue;
        }
        // Walk the item: until a `;` at depth 0 before any `{`, or the `}` closing the first `{`.
        let mut depth = 0usize;
        let mut j = i;
        let end = loop {
            if j >= b.len() {
                break b.len();
            }
            match b[j] {
                b'/' if b.get(j + 1) == Some(&b'/') => {
                    j = src[j..].find('\n').map_or(b.len(), |n| j + n);
                    continue;
                }
                b'/' if b.get(j + 1) == Some(&b'*') => {
                    j = src[j + 2..].find("*/").map_or(b.len(), |n| j + 2 + n + 2);
                    continue;
                }
                b'r' if matches!(b.get(j + 1), Some(b'"') | Some(b'#'))
                    && (j == 0 || !(b[j - 1].is_ascii_alphanumeric() || b[j - 1] == b'_')) =>
                {
                    let hashes = b[j + 1..].iter().take_while(|&&c| c == b'#').count();
                    if b.get(j + 1 + hashes) == Some(&b'"') {
                        let terminator = format!("\"{}", "#".repeat(hashes));
                        let body = j + 2 + hashes;
                        j = src[body..]
                            .find(&terminator)
                            .map_or(b.len(), |n| body + n + terminator.len());
                        continue;
                    }
                }
                b'"' => {
                    j += 1;
                    while j < b.len() && b[j] != b'"' {
                        j += if b[j] == b'\\' { 2 } else { 1 };
                    }
                    j += 1;
                    continue;
                }
                b'\'' => {
                    // A char literal (`'x'`, `'\n'`, `'\u{..}'`), not a lifetime.
                    if b.get(j + 1) == Some(&b'\\') {
                        j = src[j + 2..].find('\'').map_or(b.len(), |n| j + 2 + n + 1);
                        continue;
                    }
                    if let Some(c) = src[j + 1..].chars().next()
                        && src[j + 1 + c.len_utf8()..].starts_with('\'')
                    {
                        j += 1 + c.len_utf8() + 1;
                        continue;
                    }
                }
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break j + 1;
                    }
                }
                b';' if depth == 0 => break j + 1,
                _ => {}
            }
            j += 1;
        };
        ranges.push((start, end));
        i = end;
    }
    ranges
}

/// The offending `path:line` of every unjustified RON decode under `crates_dir`.
fn unjustified_ron_decodes(crates_dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    for c in std::fs::read_dir(crates_dir).expect("crates dir").flatten() {
        rust_files(&c.path().join("src"), &mut files);
    }
    let mut bad = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        // Production code only: every test-only item is blanked out (its line structure kept),
        // wherever it sits in the file.
        let mut prod = text.clone().into_bytes();
        for (s, e) in test_only_ranges(&text) {
            for c in &mut prod[s..e] {
                if *c != b'\n' {
                    *c = b' ';
                }
            }
        }
        let prod = String::from_utf8_lossy(&prod).into_owned();
        let lines: Vec<&str> = prod.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if !PATTERNS.iter().any(|p| line.contains(p)) {
                continue;
            }
            let justified = i > 0 && lines[i - 1].trim_start().starts_with("// RON-ENTRY:");
            if !justified {
                bad.push(format!("{}:{}: {}", f.display(), i + 1, t));
            }
        }
    }
    bad
}

#[test]
fn every_production_ron_decode_goes_through_the_tenancy_aware_entry_point() {
    let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let bad = unjustified_ron_decodes(&crates_dir);
    assert!(
        bad.is_empty(),
        "RON decodes that bypass `tenancy::ron_from_str` / `decoding_ron` (a tenancy field inside \
         would be read with JSON rules): {bad:#?}"
    );
}

/// The scanner itself catches a bypass (so the guard above cannot pass vacuously) — including one
/// AFTER a test module (the whole file is scanned) — while test-only items anywhere are skipped,
/// braces inside their strings, raw strings and char literals notwithstanding.
#[test]
fn the_scanner_flags_a_bypass() {
    let dir = std::env::temp_dir().join(format!("ron-entry-scan-{}", std::process::id()));
    let src = dir.join("fake").join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("lib.rs"),
        concat!(
            "fn f(o: &ron::Options, t: &str) -> X { o.from_str(t).unwrap() }\n",
            "fn g(t: &str) -> X { ron::from_str(t).unwrap() }\n",
            "fn ok(o: &ron::Options, t: &str) -> X {\n    // RON-ENTRY: test\n    o.from_str(t).unwrap()\n}\n",
            "#[cfg(test)]\nmod tests {\n    fn h() { ron::from_str::<u8>(\"}\").unwrap(); let _ = '}'; }\n",
            "    const R: &str = r#\"} }\"#;\n    fn i() { ron::from_str::<u8>(\"1\").unwrap(); }\n}\n",
            "#[cfg(all(test, feature = \"x\"))]\nfn j() { ron::from_str::<u8>(\"1\").unwrap(); }\n",
            "#[cfg(test)]\nuse ron::from_str as _t;\n",
            "fn after_the_tests(t: &str) -> X { ron::from_str(t).unwrap() }\n",
            "#[cfg(any(test, feature = \"y\"))]\nfn feature_code(t: &str) -> X { ron::from_str(t).unwrap() }\n",
        ),
    )
    .unwrap();
    let bad = unjustified_ron_decodes(&dir);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(bad.len(), 4, "{bad:#?}");
    assert!(
        bad.iter().any(|b| b.contains("after_the_tests")),
        "{bad:#?}"
    );
    assert!(bad.iter().any(|b| b.contains("feature_code")), "{bad:#?}");
}
