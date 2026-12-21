//! Live gate: `boatramp function init` scaffolds an SDK project — Rust (`boatramp-sdk`) or
//! TypeScript (`@boatramp/sdk`) — that builds, deploys and SERVES on a real boatramp node
//! (PLAN-first-party-ergonomic-sdk §6 P5: the `function-roundtrip` / `function-roundtrip-js`
//! recipes, which used to stop at the `\0asm` header).
//!
//! End to end, every step through the REAL `boatramp` binary (no in-process shortcut):
//!   1. `boatramp function init <name> --lang rust|js --sdk-path <this checkout>` — the shipped
//!      template, depending on the in-repo SDK (a release scaffolds against the published one);
//!   2. (JS) `npm install --package-lock-only` then `npm ci` from that lock (the committed-lockfile
//!      workflow the template documents); `boatramp function build` — the SDK build: the handler-registration
//!      check, the derived `requires` and the grant line;
//!   3. `boatramp serve` — a throwaway node; `boatramp function deploy` — then
//!      `POST /api/functions/<name>/invoke` must answer the template's greeting;
//!   4. the same component as a site route (`sync`): `GET /_sites/<site>/hello/ada` must answer
//!      the template's JSON greeting through the SDK router (a second route, captures, JSON).
//!
//! The first request cold-compiles the component (a JS one is ~12 MB), so every wait is generous
//! and event-driven: a slow, contended runner makes this gate slower, never red.
//!
//! `#[ignore]`d in-tree (needs the wasm32-wasip2 target / Node + network for `npm install`, and
//! boots a real node); CI's `live gate (function-roundtrip)` job runs both with
//! `--include-ignored` and greps the pass count and the `FUNCTION ROUNDTRIP LIVE OK [<lang>]`
//! markers, so a silent skip fails the merge.
//!   just function-roundtrip      # Rust
//!   just function-roundtrip-js   # TypeScript

#![cfg(feature = "handlers")]

#[path = "common/live_node.rs"]
mod live_node;
#[path = "common/npm_ci.rs"]
mod npm_ci;

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use live_node::{Node, boatramp, repo, run_ok};

const COLD: Duration = Duration::from_secs(900);
const WARM: Duration = Duration::from_secs(300);

/// Scaffold + build `lang`'s template; the built component.
fn scaffold_and_build(lang: &str, name: &str, root: &std::path::Path) -> PathBuf {
    let checkout = std::fs::canonicalize(repo()).unwrap();
    run_ok(
        boatramp()
            .args(["function", "init", name, "--lang", lang, "--dir"])
            .arg(root)
            .arg("--sdk-path")
            .arg(&checkout)
            .current_dir(root),
        &format!("function init --lang {lang}"),
    );
    let proj = root.join(name);
    if lang == "js" {
        // The template depends on the checkout's `@boatramp/sdk` (`file:`): build it first.
        npm_ci::ensure_npm_ci(
            &checkout.join("packages/sdk"),
            &[&["run", "stage-wit"], &["run", "build"]],
        );
        // The workflow the template documents: the first install writes `package-lock.json`
        // (the template cannot ship one — it would pin the integrity of an `@boatramp/sdk`
        // version that is published only with the release, or a local `--sdk-path` link), the
        // project commits it, and every later install (CI) is `npm ci` from that lock.
        run_ok(
            Command::new("npm")
                .args(["install", "--package-lock-only", "--no-audit", "--no-fund"])
                .current_dir(&proj),
            "npm install --package-lock-only (template)",
        );
        assert!(
            proj.join("package-lock.json").is_file(),
            "the first install writes the lockfile the project commits"
        );
        run_ok(
            Command::new("npm")
                .args(["ci", "--no-audit", "--no-fund"])
                .current_dir(&proj),
            "npm ci (template, from its lockfile)",
        );
    }
    let started = Instant::now();
    let out = run_ok(
        boatramp()
            .args(["function", "build", "--dir"])
            .arg(&proj)
            .current_dir(&proj)
            // The template's own target dir: an ambient one (CI's) is for the host build.
            .env_remove("CARGO_TARGET_DIR"),
        &format!("function build ({lang})"),
    );
    println!("built the {lang} template in {:?}", started.elapsed());
    assert!(
        out.contains("handlers: 2 registered"),
        "the template registers its two routes:\n{out}"
    );
    assert!(out.contains("requires: (none)"), "{out}");
    let wasm = if lang == "js" {
        proj.join(format!("{name}.wasm"))
    } else {
        proj.join(format!(
            "target/wasm32-wasip2/release/{}.wasm",
            name.replace('-', "_")
        ))
    };
    assert!(wasm.is_file(), "expected a component at {}", wasm.display());
    wasm
}

fn roundtrip(lang: &str) {
    let name = format!("roundtrip-{lang}");
    let root = std::env::temp_dir().join(format!("br-roundtrip-{lang}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let wasm = scaffold_and_build(lang, &name, &root);
    let node = Node::start(&format!("roundtrip-{lang}"), &[]);

    // (1) A top-level function: deploy + invoke (the invoke lane hands the guest `/`).
    run_ok(
        boatramp()
            .args(["function", "deploy", &name, "--component"])
            .arg(&wasm)
            .args(["--server", &node.server()]),
        "function deploy",
    );
    let invoke = format!("/api/functions/{name}/invoke");
    let started = Instant::now();
    let (s, body) = node.http("POST", &invoke, &[], b"", COLD);
    let cold = started.elapsed();
    assert_eq!(s, 200, "invoke: {body}\n{}", node.log_tail());
    assert!(
        body.contains("hello from your boatramp function (/)"),
        "invoke body {body:?}\n{}",
        node.log_tail()
    );
    let (s, _) = node.http("POST", &invoke, &[], b"", WARM);
    assert_eq!(s, 200, "warm invoke");

    // (2) The same component as a site route: the second route, through the SDK router.
    let (ok, out) = node.deploy_site(
        "app",
        &wasm,
        "sql",
        "        ( route: \"/**\", component: \"app.wasm\", imports: [], tenancy: (mode: \"disabled\") ),",
    );
    assert!(ok, "sync:\n{out}\n{}", node.log_tail());
    let (s, body) = node.http("GET", "/_sites/app/hello/ada", &[], b"", COLD);
    assert_eq!(s, 200, "{body}\n{}", node.log_tail());
    assert_eq!(body.trim(), r#"{"greeting":"hello, ada!"}"#);
    let (s, _) = node.http("GET", "/_sites/app/no/such/route", &[], b"", WARM);
    assert_eq!(s, 404, "an unknown route is the SDK router's 404");

    drop(node);
    let _ = std::fs::remove_dir_all(&root);
    println!(
        "FUNCTION ROUNDTRIP LIVE OK [{lang}]: function init → build → deploy + invoke (cold {cold:?}) \
         → site route GET /hello/ada served by the scaffolded SDK template"
    );
}

#[test]
#[ignore = "live gate: builds a wasm32-wasip2 component and boots a real node; run via `just function-roundtrip` or CI's live-gate-function-roundtrip"]
fn rust_template_builds_deploys_and_serves() {
    roundtrip("rust");
}

#[test]
#[ignore = "live gate: needs Node + network (npm install) and boots a real node; run via `just function-roundtrip-js` or CI's live-gate-function-roundtrip"]
fn js_template_builds_deploys_and_serves() {
    roundtrip("js");
}
