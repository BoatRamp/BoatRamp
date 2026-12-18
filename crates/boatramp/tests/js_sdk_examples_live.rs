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

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn boatramp() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_boatramp"));
    c.env_remove("BOATRAMP_TOKEN")
        .env_remove("BOATRAMP_SERVER")
        .env_remove("BOATRAMP_PROJECT")
        .env_remove("BOATRAMP_SITE")
        .env_remove("BOATRAMP_LOG_FORMAT")
        .env("NO_COLOR", "1");
    c
}

fn run(cmd: &mut Command, what: &str) -> (bool, String) {
    let out = cmd.output().unwrap_or_else(|e| panic!("spawn {what}: {e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

fn run_ok(cmd: &mut Command, what: &str) -> String {
    let (ok, text) = run(cmd, what);
    assert!(ok, "{what} failed:\n{text}");
    text
}

/// `npm ci` + stage + build the SDK once, then `npm ci` + `boatramp function build` each example.
/// Returns the built components `(sql-counter-js, orders-js)` and the build outputs.
fn built() -> &'static (PathBuf, PathBuf, String, String) {
    static BUILT: OnceLock<(PathBuf, PathBuf, String, String)> = OnceLock::new();
    BUILT.get_or_init(|| {
        let sdk = repo().join("packages/sdk");
        let npm = |dir: &Path, args: &[&str]| {
            run_ok(
                Command::new("npm").args(args).current_dir(dir),
                &format!("npm {} in {}", args.join(" "), dir.display()),
            )
        };
        npm(&sdk, &["ci", "--no-audit", "--no-fund"]);
        npm(&sdk, &["run", "stage-wit"]);
        npm(&sdk, &["run", "build"]);
        let mut outs = Vec::new();
        for name in ["sql-counter-js", "orders-js"] {
            let dir = repo().join("examples/handlers").join(name);
            npm(&dir, &["ci", "--no-audit", "--no-fund"]);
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

/// Kills the node on drop, so a failing assertion never leaks a server process.
struct Node {
    child: Child,
    log: PathBuf,
    addr: String,
    root: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Node {
    fn start(tag: &str, env: &[(&str, &str)]) -> Self {
        let root = std::env::temp_dir().join(format!("br-js-sdk-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr = format!("127.0.0.1:{port}");
        let log = root.join("serve.log");
        let mut cmd = boatramp();
        cmd.args(["serve", "--tls", "off", "--addr", &addr, "--data-dir"])
            .arg(root.join("data"))
            .env(
                "RUST_LOG",
                "boatramp=info,boatramp_handlers=info,boatramp_server=info",
            )
            .current_dir(&root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let child = cmd.spawn().expect("spawn `boatramp serve`");
        let mut node = Self {
            child,
            log,
            addr,
            root,
        };
        node.wait_healthy(Duration::from_secs(300));
        node
    }

    fn server(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn log_tail(&self) -> String {
        let s = self.log_text();
        let lines: Vec<&str> = s.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }

    fn wait_healthy(&mut self, deadline: Duration) {
        let start = Instant::now();
        while start.elapsed() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!(
                    "`boatramp serve` exited early ({status}):\n{}",
                    self.log_tail()
                );
            }
            if TcpStream::connect(&self.addr).is_ok()
                && self
                    .http("GET", "/healthz", &[], b"", Duration::from_secs(30))
                    .0
                    == 200
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        panic!("node never became healthy:\n{}", self.log_tail());
    }

    /// One HTTP/1.1 request (`Connection: close`); (status, headers, body). Reads to EOF.
    fn http(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        timeout: Duration,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(&self.addr).unwrap();
        s.set_read_timeout(Some(timeout)).unwrap();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.addr,
            body.len()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw)
            .unwrap_or_else(|e| panic!("read response to {method} {path}: {e}"));
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or_else(|| panic!("unparseable response to {method} {path}: {text:?}"));
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let body = if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            dechunk(body)
        } else {
            body.to_string()
        };
        (status, body)
    }

    /// Write a site project (`project.cfg` + the component), enable handlers with the `sql`
    /// grant, and `sync` it. Returns (sync succeeded, its output).
    fn deploy_site(&self, site: &str, component: &Path, handlers_ron: &str) -> (bool, String) {
        let proj = self.root.join(format!("site-{site}"));
        std::fs::create_dir_all(proj.join("site")).unwrap();
        std::fs::copy(component, proj.join("site/app.wasm")).unwrap();
        std::fs::write(
            proj.join("project.cfg"),
            format!(
                "(\n    publish: ( server: \"{}\", site: \"{site}\" ),\n    routing: ( handlers: [\n{handlers_ron}\n    ] ),\n)\n",
                self.server()
            ),
        )
        .unwrap();
        run_ok(
            boatramp()
                .args([
                    "handlers", "enable", "--site", site, "--allow", "sql", "--server",
                ])
                .arg(self.server())
                .current_dir(&proj),
            "handlers enable",
        );
        run(
            boatramp().args(["sync", "./site"]).current_dir(&proj),
            &format!("sync {site}"),
        )
    }
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.push_str(&tail[..n.min(tail.len())]);
        rest = tail.get(n + 2..).unwrap_or("");
    }
    out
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
    let (ok, out) = node.deploy_site("counter", counter, &route("/count", &["GET"], ""));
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
    let (ok, out) = node.deploy_site("shop", orders, &routes);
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
    let (ok, out) = node.deploy_site("shop", orders, &routes);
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
