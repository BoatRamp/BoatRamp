//! Live gate: a dot-segment path never reaches a JavaScript component's router, on any lane that
//! carries a request path to a guest — run on the REAL StarlingMonkey runtime.
//!
//! A JS component re-parses its request URL (WHATWG `URL`), which collapses `..` / `%2e%2e` /
//! `\`; the host matches routes and authorizes on the RAW path. So the host refuses a non-canonical
//! path before any guest runs, on both lanes that forward a path:
//!
//! - the SITE ROUTE lane (`serve_pipeline`'s canonical-path guard): `GET /_sites/direct/partner/../admin/x`
//!   to a `/partner/**` route is `400`, the component never runs;
//! - the INTERNAL INVOKE lane (`build_internal_request`, also the stream lane's guest authorizer):
//!   the `invoke-caller` fixture forwards an `x-invoke-path` to the top-level function `greeter`
//!   (the `route-probe-js` example), and a dot-segment path fails the invoke — the callee never runs.
//!
//! (The external `POST /api/functions/<name>/invoke` lane and stored async invocations hand the
//! guest the fixed path `/`, so they carry no client path.) A canonical path is served on both
//! lanes, and the probe reports the `req.url` StarlingMonkey handed the component (marker line).
//!
//! `#[ignore]`d in-tree (needs Node + network for `npm ci`, boots a real node).
//!   cargo test -p boatramp --no-default-features --features fs,slatedb,handlers \
//!     --test js_route_probe_live -- --include-ignored --nocapture

#![cfg(feature = "handlers")]

#[path = "common/npm_ci.rs"]
mod npm_ci;

use std::path::PathBuf;
use std::time::Duration;

#[path = "common/live_node.rs"]
mod live_node;
use live_node::{Node, boatramp, repo, run_ok};

const COLD: Duration = Duration::from_secs(900);
const WARM: Duration = Duration::from_secs(300);

/// `npm ci` + stage + build the SDK, then `npm ci` + `boatramp function build` the probe.
fn build_probe() -> PathBuf {
    let sdk = repo().join("packages/sdk");
    npm_ci::ensure_npm_ci(&sdk, &[&["run", "stage-wit"], &["run", "build"]]);
    let dir = repo().join("examples/handlers/route-probe-js");
    npm_ci::ensure_npm_ci(&dir, &[]);
    let out = run_ok(
        boatramp()
            .args(["function", "build", "--dir"])
            .arg(&dir)
            .current_dir(&dir),
        "function build (route-probe-js)",
    );
    assert!(
        out.contains("handlers: 2 registered"),
        "route-probe-js registers its two routes:\n{out}"
    );
    dir.join("route-probe-js.wasm")
}

const BAD: &[&str] = &[
    "/partner/../admin/x",
    "/partner/%2e%2e/admin/x",
    "/partner/.%2E/admin/x",
    "/partner/./x",
    "/partner/%2E/x",
];

#[test]
#[ignore = "live gate: needs Node + network (npm ci) and boots a real node; run with --include-ignored"]
fn a_dot_segment_path_never_reaches_a_js_component() {
    let probe = build_probe();
    let node = Node::start("probe", &[]);

    // (1) Site route lane: the probe serves `/partner/**` and `/admin/**` on site `direct`.
    let routes = [
        "        ( route: \"/partner/**\", component: \"app.wasm\", imports: [], tenancy: (mode: \"disabled\") ),",
        "        ( route: \"/admin/**\", component: \"app.wasm\", imports: [], tenancy: (mode: \"disabled\") ),",
    ]
    .join("\n");
    let (ok, out) = node.deploy_site("direct", &probe, "sql", &routes);
    assert!(ok, "sync direct:\n{out}\n{}", node.log_tail());
    let (s, site_body) = node.http("GET", "/_sites/direct/partner/x", &[], b"", COLD);
    assert_eq!(s, 200, "{site_body}\n{}", node.log_tail());
    assert!(site_body.starts_with("partner url="), "{site_body}");
    for bad in BAD {
        let (s, body) = node.http("GET", &format!("/_sites/direct{bad}"), &[], b"", WARM);
        assert_eq!(s, 400, "site lane {bad}: {body}");
        assert!(
            !body.contains("url="),
            "the component ran for {bad}: {body}"
        );
    }

    // (2) Internal invoke lane: `invoke-caller` (site `caller`) forwards `x-invoke-path` to the
    // top-level function `greeter` = the same probe.
    run_ok(
        boatramp()
            .args(["function", "deploy", "greeter", "--component"])
            .arg(&probe)
            .args(["--server", &node.server()]),
        "function deploy greeter",
    );
    let caller = repo().join("crates/boatramp-handlers/tests/fixtures/invoke-caller.wasm");
    let (ok, out) = node.deploy_site(
        "caller",
        &caller,
        "invoke",
        "        ( route: \"/call\", component: \"app.wasm\", imports: [\"invoke\"], invoke_targets: [\"greeter\"], tenancy: (mode: \"disabled\") ),",
    );
    assert!(ok, "sync caller:\n{out}\n{}", node.log_tail());
    let call = |path: &str, timeout| {
        node.http(
            "GET",
            "/_sites/caller/call",
            &[("x-invoke-path", path)],
            b"",
            timeout,
        )
    };
    let (s, invoke_body) = call("/partner/x", COLD);
    assert_eq!(s, 200, "{invoke_body}\n{}", node.log_tail());
    assert!(
        invoke_body.starts_with("greeter said (200): partner url="),
        "{invoke_body}"
    );
    for bad in BAD {
        let (s, body) = call(bad, WARM);
        assert_eq!(s, 500, "invoke lane {bad}: {body}");
        assert!(body.contains("non-canonical invoke path"), "{bad}: {body}");
        assert!(!body.contains("url="), "the callee ran for {bad}: {body}");
    }
    println!(
        "JS ROUTE PROBE LIVE OK: dot-segment paths refused before StarlingMonkey on the site and \
         invoke lanes; canonical req.url seen: site={:?} invoke={:?}",
        site_body.trim(),
        invoke_body.trim()
    );
}
