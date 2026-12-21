//! Live gates: the JavaScript/TypeScript handler SDK (`@boatramp/sdk`, PLAN-first-party-ergonomic-
//! sdk P1) end to end through the REAL `boatramp` binary — the JS acceptance of P1.
//!
//! Both in-repo JS SDK examples are built with `boatramp function build` (the SDK pipeline:
//! esbuild bundle → completeness check → derived world → `jco componentize -d stdio` → `requires`
//! stamp), deployed with `boatramp handlers enable` + `boatramp sync` as SITE ROUTE HANDLERS on a
//! throwaway local node (`boatramp serve`), and called over HTTP:
//!
//! - `examples/handlers/sql-counter-js` — SQL through the SDK (`sql.open`/`execute`/`queryOne`,
//!   a row decoded by column name): `rows=1`, then `rows=2` (the transaction committed).
//! - `examples/handlers/orders-js` — its DERIVED `requires` names `orm-subquery` (a correlated
//!   `relatedCount` roll-up), `orm-own-pref` (`ownFirst`) and `streaming` (an SSE route):
//!   * on a host built WITHOUT the `orm-subquery` cargo feature, its site activation is REFUSED
//!     naming the token — while `sql-counter-js` (which uses no optional feature) is accepted and
//!     served on that same host (the D3 negative/positive gate);
//!   * on a host WITH it (and `oidc`, for `verify_caller`), the whole service serves: multi-route
//!     dispatch, `verify_caller` + `caller: "required"` + `authorize: "role(staff)"` (401/403
//!     before the handler body), the typed table (insert / select with the roll-up / update), a 400
//!     for a malformed body, and a streamed server-sent-events route — the same assertions as the
//!     Rust example's `sdk_orders_example_serves_end_to_end`.
//!
//! The first request cold-compiles a ~12 MB StarlingMonkey component, so every wait is generous and
//! event-driven: a contended runner makes this gate slower, never red.
//!
//! `#[ignore]`d in-tree (needs Node + network for `npm ci`, boots a real node). NOT optional
//! evidence: CI's `live gate (js-sdk-examples)` runs it with `--include-ignored` in BOTH host
//! builds and greps the pass counts + markers, so a silent skip fails the merge.
//!   cargo test -p boatramp --no-default-features --features fs,slatedb,handlers \
//!     --test js_sdk_examples_live -- --include-ignored --nocapture
//!   cargo test -p boatramp --no-default-features --features fs,slatedb,handlers,orm-subquery,oidc \
//!     --test js_sdk_examples_live -- --include-ignored --nocapture

#![cfg(feature = "handlers")]

#[path = "common/npm_ci.rs"]
mod npm_ci;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[path = "common/live_node.rs"]
mod live_node;
use live_node::{Node, boatramp, repo, run, run_ok};

fn built() -> &'static (PathBuf, PathBuf, String, String) {
    static BUILT: OnceLock<(PathBuf, PathBuf, String, String)> = OnceLock::new();
    BUILT.get_or_init(|| {
        let sdk = repo().join("packages/sdk");
        npm_ci::ensure_npm_ci(&sdk, &[&["run", "stage-wit"], &["run", "build"]]);
        let mut outs = Vec::new();
        for name in ["sql-counter-js", "orders-js"] {
            let dir = repo().join("examples/handlers").join(name);
            npm_ci::ensure_npm_ci(&dir, &[]);
            let started = Instant::now();
            let out = run_ok(
                boatramp()
                    .args(["function", "build", "--dir"])
                    .arg(&dir)
                    .current_dir(&dir),
                &format!("function build ({name})"),
            );
            println!(
                "--- function build {name} ({:?})\n{}",
                started.elapsed(),
                out.trim()
            );
            assert!(
                !out.contains("Falling back to componentize-js"),
                "jco fell back to an old componentize-js:\n{out}"
            );
            let wasm = dir.join(format!("{name}.wasm"));
            assert!(
                std::fs::metadata(&wasm).is_ok_and(|m| m.len() > 4 * 1024 * 1024),
                "expected a StarlingMonkey component at {}",
                wasm.display()
            );
            outs.push((wasm, out));
        }
        let (orders, orders_out) = outs.pop().unwrap();
        let (counter, counter_out) = outs.pop().unwrap();
        // The derived `requires` the build stamped (from usage, not declared by hand).
        assert!(
            counter_out.contains("requires: (none)"),
            "sql-counter-js uses no optional host feature:\n{counter_out}"
        );
        assert!(
            orders_out.contains("requires: orm-own-pref, orm-subquery, streaming"),
            "orders-js derives orm-subquery (relatedCount), orm-own-pref (ownFirst), streaming:\n{orders_out}"
        );
        assert!(
            orders_out.contains("handlers: 7 registered — every declared handler is present"),
            "{orders_out}"
        );
        (counter, orders, counter_out, orders_out)
    })
}

/// A handler route entry for `project.cfg`.
fn route(route: &str, methods: &[&str], extra: &str) -> String {
    let methods: Vec<String> = methods.iter().map(|m| format!("\"{m}\"")).collect();
    format!(
        "        ( route: \"{route}\", component: \"app.wasm\", methods: [{}], imports: [\"sql\"], tenancy: (mode: \"disabled\"){extra} ),",
        methods.join(", ")
    )
}

const COLD: Duration = Duration::from_secs(900);
const WARM: Duration = Duration::from_secs(300);

/// sql-counter-js deploys + serves SQL through the SDK; orders-js is admitted exactly when the
/// host implements what its DERIVED `requires` names.
#[test]
#[ignore = "live gate: needs Node + network (npm ci) and boots a real node; run via ci.yml live-gate-js-sdk-examples or with --include-ignored"]
fn js_sdk_sql_counter_serves_and_orders_admission_follows_derived_requires() {
    let (counter, orders, _, _) = built();
    let node = Node::start("admission", &[]);

    // sql-counter-js: no optional feature ⇒ accepted on any host; SQL through the SDK, committed.
    let (ok, out) = node.deploy_site("counter", counter, "sql", &route("/count", &["GET"], ""));
    assert!(ok, "sync counter:\n{out}\nnode log:\n{}", node.log_tail());
    let (s, body) = node.http("GET", "/_sites/counter/count", &[], b"", COLD);
    assert_eq!(
        (s, body.as_str()),
        (200, "rows=1\n"),
        "node log:\n{}",
        node.log_tail()
    );
    let (s, body) = node.http("GET", "/_sites/counter/count", &[], b"", WARM);
    assert_eq!((s, body.as_str()), (200, "rows=2\n"));

    // orders-js: its derived requires names orm-subquery.
    let routes = [
        route("/orders", &["GET"], ""),
        route("/orders/*", &["GET"], ""),
    ]
    .join("\n");
    let (ok, out) = node.deploy_site("shop", orders, "sql", &routes);
    let refused = "requires capabilities this host does not implement: orm-subquery";
    if cfg!(feature = "orm-subquery") {
        assert!(
            ok,
            "orders-js must be admitted on an orm-subquery host:\n{out}\n{}",
            node.log_tail()
        );
    } else {
        assert!(
            !ok,
            "orders-js must be REFUSED on a host without orm-subquery:\n{out}"
        );
        assert!(
            node.log_text().contains(refused),
            "activation refusal must name orm-subquery; node log:\n{}",
            node.log_tail()
        );
    }
    // The top-level function lane admits by the same derived `requires`: sql-counter-js deploys
    // there on any host; orders-js is refused on `function deploy` (naming the token) by a host
    // without orm-subquery, and accepted by one with it.
    let function_deploy = |name: &str, component: &Path| {
        run(
            boatramp()
                .args(["function", "deploy", name, "--component"])
                .arg(component)
                .args(["--server", &node.server()]),
            &format!("function deploy {name}"),
        )
    };
    let (ok, out) = function_deploy("jscounter", counter);
    assert!(ok, "{out}");
    let (ok, out) = function_deploy("jsorders", orders);
    if cfg!(feature = "orm-subquery") {
        assert!(
            ok,
            "orders-js must deploy as a function on an orm-subquery host:\n{out}"
        );
    } else {
        assert!(
            !ok,
            "orders-js must be REFUSED on `function deploy` by a host without orm-subquery:\n{out}"
        );
        assert!(
            out.contains(refused),
            "the function-deploy refusal must name orm-subquery:\n{out}"
        );
    }
    println!(
        "JS SDK ADMISSION LIVE OK: sql-counter-js served rows=1,rows=2; orders-js {} (orm-subquery={})",
        if cfg!(feature = "orm-subquery") {
            "admitted"
        } else {
            "refused naming orm-subquery"
        },
        cfg!(feature = "orm-subquery")
    );
}

/// Mint an Ed25519 JWKS + two EdDSA tokens (alice: customer, sam: staff) with Node's crypto.
fn mint(issuer: &str) -> (String, String, String) {
    let script = r#"
const { generateKeyPairSync, sign } = require("node:crypto");
const iss = process.argv[1];
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const jwk = publicKey.export({ format: "jwk" });
const b64 = (b) => Buffer.from(b).toString("base64url");
const token = (sub, role) => {
  const head = b64(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: "app" }));
  const body = b64(JSON.stringify({ iss, exp: 4102444800, sub, role }));
  return `${head}.${body}.${b64(sign(null, Buffer.from(`${head}.${body}`), privateKey))}`;
};
process.stdout.write(JSON.stringify({
  jwks: JSON.stringify({ keys: [{ ...jwk, kid: "app" }] }),
  alice: token("alice", "customer"),
  staff: token("sam", "staff"),
}));
"#;
    let out = run_ok(
        Command::new("node").args(["-e", script, issuer]),
        "mint JWKS + tokens",
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    (
        v["jwks"].as_str().unwrap().to_string(),
        v["alice"].as_str().unwrap().to_string(),
        v["staff"].as_str().unwrap().to_string(),
    )
}

/// The orders-js service end to end on a host that implements its derived requires.
#[cfg(all(feature = "orm-subquery", feature = "oidc"))]
#[test]
#[ignore = "live gate: needs Node + network (npm ci) and boots a real node; run via ci.yml live-gate-js-sdk-examples or with --include-ignored"]
fn js_sdk_orders_example_serves_end_to_end() {
    const ISS: &str = "https://idp.test";
    let (_, orders, _, _) = built();
    let (jwks, alice, staff) = mint(ISS);
    let node = Node::start("orders", &[("ORDERS_JWKS", &jwks)]);
    let verify = format!(", verify_caller: (issuer: \"{ISS}\", jwks_env: \"ORDERS_JWKS\")");
    let routes = [
        route("/orders", &["GET"], ""),
        route("/orders", &["POST"], &verify),
        route("/orders/*", &["GET"], ""),
        route("/orders/*/lines", &["POST"], ""),
        route("/orders/*/pay", &["POST"], &verify),
        route("/orders/*/events", &["GET"], ", streaming: true"),
    ]
    .join("\n");
    let (ok, out) = node.deploy_site("shop", orders, "sql", &routes);
    assert!(ok, "sync shop:\n{out}\nnode log:\n{}", node.log_tail());

    let bearer = |t: &str| format!("Bearer {t}");
    let json = |s: &str| {
        serde_json::from_str::<serde_json::Value>(s).unwrap_or_else(|e| panic!("{e}: {s}"))
    };
    let p = |path: &str| format!("/_sites/shop{path}");

    // `caller: "required"` on a verify_caller route: no bearer is refused by the host (401) before
    // the guest runs; a verified caller creates an order it owns.
    let (s, _) = node.http("POST", &p("/orders"), &[], br#"{"total": 12.5}"#, COLD);
    assert_eq!(s, 401);
    let a = bearer(&alice);
    let (s, body) = node.http(
        "POST",
        &p("/orders"),
        &[("authorization", &a)],
        br#"{"total": 12.5}"#,
        COLD,
    );
    assert_eq!(s, 201, "{body}\n{}", node.log_tail());
    let order = json(&body);
    assert_eq!(order["customer"], "alice");
    assert_eq!(order["status"], "open");
    assert_eq!(order["total"], 12.5);
    let id = order["id"].as_i64().unwrap();
    // A malformed body is the handler's 400, not a 500.
    let (s, _) = node.http(
        "POST",
        &p("/orders"),
        &[("authorization", &a)],
        b"not json",
        WARM,
    );
    assert_eq!(s, 400);

    // Multi-route dispatch inside the one component.
    for sku in ["A-1", "B-2"] {
        let (s, body) = node.http(
            "POST",
            &p(&format!("/orders/{id}/lines")),
            &[],
            format!(r#"{{"sku": "{sku}"}}"#).as_bytes(),
            WARM,
        );
        assert_eq!(s, 204, "{body}");
    }
    let (s, body) = node.http("GET", &p(&format!("/orders/{id}")), &[], b"", WARM);
    assert_eq!(s, 200, "{body}");
    assert_eq!(json(&body)["id"], id);
    let (s, _) = node.http("GET", &p("/orders/9999"), &[], b"", WARM);
    assert_eq!(s, 404);
    // The typed select with the correlated roll-up (`orm-subquery`).
    let (s, body) = node.http("GET", &p("/orders"), &[], b"", WARM);
    assert_eq!(s, 200, "{body}");
    assert_eq!(json(&body)[0]["lines"], 2, "{body}");

    // `authorize: "role(staff)"`: a verified non-staff caller is 403 before the handler body (the
    // order stays open); staff pays it.
    let (s, _) = node.http(
        "POST",
        &p(&format!("/orders/{id}/pay")),
        &[("authorization", &a)],
        b"",
        WARM,
    );
    assert_eq!(s, 403);
    let (_, body) = node.http("GET", &p(&format!("/orders/{id}")), &[], b"", WARM);
    assert_eq!(json(&body)["status"], "open", "{body}");
    let st = bearer(&staff);
    let (s, body) = node.http(
        "POST",
        &p(&format!("/orders/{id}/pay")),
        &[("authorization", &st)],
        b"",
        WARM,
    );
    assert_eq!(
        (s, body.as_str()),
        (200, format!("order {id} paid\n").as_str())
    );
    let (_, body) = node.http("GET", &p("/orders?status=paid"), &[], b"", WARM);
    assert_eq!(json(&body)[0]["status"], "paid", "{body}");

    // The streamed route: server-sent events written by the handler.
    let (s, body) = node.http("GET", &p(&format!("/orders/{id}/events")), &[], b"", WARM);
    assert_eq!(s, 200, "{body}");
    assert_eq!(
        body,
        "event: status\ndata: paid\n\nevent: line\ndata: A-1\n\nevent: line\ndata: B-2\n\n\
         event: end\ndata: \n\n"
    );
    println!(
        "JS SDK ORDERS LIVE OK: orders-js served end to end (verify_caller, authorize, typed orm + roll-up, SSE)"
    );
}
