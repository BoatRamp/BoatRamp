//! (d) Guard: every RON decode in the workspace's production code goes through the tenancy-aware
//! RON entry points (`boatramp_types::tenancy::ron_from_str` / `decoding_ron`).
//!
//! `de_opt_tenancy` cannot tell a RON bare identifier from a JSON `null` on its own; the FORMAT is
//! decided by the call site, which scopes a RON decode with `decoding_ron`. A RON decode that
//! bypasses it would apply the JSON rules to RON input — reading `namespace: idpa` as "not set".
//! This test scans `crates/*/src` (test modules excluded) for a RON decode call and fails unless
//! the line directly above it carries a `// RON-ENTRY:` justification (a call that already runs
//! inside the scope). Every other decode must call `ron_from_str`, which these patterns do not
//! match.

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

/// The offending `path:line` of every unjustified RON decode under `crates_dir`.
fn unjustified_ron_decodes(crates_dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    for c in std::fs::read_dir(crates_dir).expect("crates dir").flatten() {
        rust_files(&c.path().join("src"), &mut files);
    }
    let mut bad = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        // Production code only: the conventional trailing test module is cut off.
        let prod = match text.find("#[cfg(test)]\nmod ") {
            Some(i) => &text[..i],
            None => &text[..],
        };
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

/// The scanner itself catches a bypass (so the guard above cannot pass vacuously).
#[test]
fn the_scanner_flags_a_bypass() {
    let dir = std::env::temp_dir().join(format!("ron-entry-scan-{}", std::process::id()));
    let src = dir.join("fake").join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("lib.rs"),
        "fn f(o: &ron::Options, t: &str) -> X { o.from_str(t).unwrap() }\n\
         fn g(t: &str) -> X { ron::from_str(t).unwrap() }\n\
         fn ok(o: &ron::Options, t: &str) -> X {\n    // RON-ENTRY: test\n    o.from_str(t).unwrap()\n}\n\
         #[cfg(test)]\nmod tests { fn h() { ron::from_str::<u8>(\"1\").unwrap(); } }\n",
    )
    .unwrap();
    let bad = unjustified_ron_decodes(&dir);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(bad.len(), 2, "{bad:#?}");
}
