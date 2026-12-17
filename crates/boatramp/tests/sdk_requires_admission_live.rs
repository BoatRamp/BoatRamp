//! Live gate: a component's `requires` is **derived from what it uses** and a host built without a
//! feature **refuses** the component that uses it (PLAN-first-party-ergonomic-sdk D3, P1
//! acceptance) — end to end through the REAL `boatramp` binary, from source:
//!
//!   1. `boatramp function build` the SDK examples `orders` (uses a correlated `related_count` →
//!      `orm-subquery`) and `sql-counter` (uses no optional feature) — the derivation reads the
//!      freshly built components and the handler-registration check runs;
//!   2. `boatramp function routes` lists all seven `orders` handlers as registered;
//!   3. `boatramp serve` — a throwaway node, built (in CI) **without** the `orm-subquery` feature
//!      (`--no-default-features --features fs,slatedb,handlers`);
//!   4. `boatramp function deploy orders` is **refused** by the node's admission, naming
//!      `orm-subquery`; the same refusal for a bare-`cargo build` (unstamped) `orders`, which
//!      `function deploy` stamps before upload;
//!   5. `boatramp function deploy counter` (sql-counter) is **accepted** on that same node.
//!
//! On a host that HAS the feature (the default batteries-included build) step 4 inverts: `orders`
//! is accepted — the gate asserts whichever the binary under test was built with.
//!
//! `#[ignore]`d because it compiles wasm guests (needs the `wasm32-wasip2` target + crates.io) and
//! boots a real node. It is NOT optional evidence: the CI job `live gate (sdk-requires-admission)`
//! runs it with `--include-ignored` and greps the pass count + the [`MARKER`].
//!   `cargo test -p boatramp --no-default-features --features fs,slatedb,handlers \
//!      --test sdk_requires_admission_live -- --include-ignored --nocapture`

#![cfg(feature = "handlers")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const MARKER: &str = "SDK REQUIRES ADMISSION LIVE OK";

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn boatramp() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_boatramp"));
    c.env_remove("BOATRAMP_TOKEN")
        .env_remove("BOATRAMP_SERVER")
        .env_remove("BOATRAMP_PROJECT")
        .env_remove("BOATRAMP_LOG_FORMAT")
        .env_remove("BOATRAMP_OUTPUT_FORMAT");
    c
}

fn run(cmd: &mut Command, what: &str) -> Output {
    cmd.output().unwrap_or_else(|e| panic!("spawn {what}: {e}"))
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn run_ok(cmd: &mut Command, what: &str) -> String {
    let out = run(cmd, what);
    assert!(
        out.status.success(),
        "{what} failed ({}):\n{}",
        out.status,
        text(&out)
    );
    text(&out)
}

struct Node {
    child: Child,
    log: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Node {
    fn log_tail(&self) -> String {
        let s = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = s.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("local addr")
        .port()
}

fn http_get(addr: &str, path: &str) -> Option<u16> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).ok()?;
    String::from_utf8_lossy(&raw)
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Wait (event-driven, generously — a contended runner may be slow, never red) for `/healthz`.
fn wait_healthy(node: &mut Node, addr: &str, deadline: Duration) {
    let start = Instant::now();
    while start.elapsed() < deadline {
        if let Ok(Some(status)) = node.child.try_wait() {
            panic!(
                "`boatramp serve` exited early ({status}):\n{}",
                node.log_tail()
            );
        }
        if http_get(addr, "/healthz") == Some(200) {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!(
        "node never became healthy within {deadline:?}:\n{}",
        node.log_tail()
    );
}

/// `function build` an example into `target_dir`; returns the build result (JSON) and its log.
fn function_build(example: &str, target_dir: &Path) -> (serde_json::Value, String) {
    let dir = repo().join("examples/handlers").join(example);
    let out = run(
        boatramp()
            .args(["--output-format", "json", "function", "build", "--dir"])
            .arg(&dir)
            .env("CARGO_TARGET_DIR", target_dir),
        &format!("function build {example}"),
    );
    assert!(
        out.status.success(),
        "function build {example}:\n{}",
        text(&out)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("parse build output: {e}\n{}", text(&out)));
    (v, text(&out))
}

#[test]
#[ignore = "live gate: compiles the SDK example guests (wasm32-wasip2 + crates.io) and boots a real node; run via ci.yml live-gate-sdk-requires-admission or with --include-ignored"]
fn derived_requires_gate_deploy_on_a_real_node() {
    let host_has_subquery = cfg!(feature = "orm-subquery");
    let root = std::env::temp_dir().join(format!("br-sdk-requires-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let target = root.join("target");

    // 1. Build from source: the derivation + the completeness check run on the fresh components.
    let (built, log) = function_build("orders", &target);
    println!("{built}");
    assert_eq!(built["handlers"], 7, "{log}");
    assert_eq!(
        built["requires"],
        serde_json::json!(["orm-own-pref", "orm-subquery", "streaming"]),
        "orders derives exactly what it uses: {log}"
    );
    let orders = PathBuf::from(built["component"].as_str().unwrap());
    let (built, log) = function_build("sql-counter", &target);
    println!("{built}");
    assert_eq!(
        built["requires"],
        serde_json::json!([]),
        "sql-counter derives nothing optional: {log}"
    );
    let counter = PathBuf::from(built["component"].as_str().unwrap());

    // 2. The route table: all seven handlers registered, requires stamped.
    let routes = run_ok(
        boatramp().args(["function", "routes"]).arg(&orders),
        "function routes",
    );
    println!("{routes}");
    assert!(
        routes.contains("✓ every declared handler is registered (7/7)"),
        "{routes}"
    );
    assert!(
        routes.contains("requires (stamped): orm-own-pref, orm-subquery, streaming"),
        "{routes}"
    );

    // A bare `cargo build` of the same source: no derived `requires` stamped yet.
    let bare_target = root.join("bare-target");
    run_ok(
        Command::new("cargo")
            .args(["build", "--release", "--target", "wasm32-wasip2"])
            .current_dir(repo().join("examples/handlers/orders"))
            .env("CARGO_TARGET_DIR", &bare_target),
        "cargo build (bare) orders",
    );
    let bare = bare_target.join("wasm32-wasip2/release/boatramp_example_orders.wasm");
    let bare_routes = run_ok(
        boatramp().args(["function", "routes"]).arg(&bare),
        "function routes (bare)",
    );
    assert!(bare_routes.contains("not stamped"), "{bare_routes}");

    // 3. A real node.
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let server = format!("http://{addr}");
    let log = root.join("serve.log");
    let child = boatramp()
        .args(["serve", "--tls", "off", "--addr", &addr, "--data-dir"])
        .arg(root.join("data"))
        .env("RUST_LOG", "boatramp=info")
        .env("NO_COLOR", "1")
        .current_dir(&root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .expect("spawn `boatramp serve`");
    let mut node = Node { child, log };
    wait_healthy(&mut node, &addr, Duration::from_secs(300));

    let deploy = |name: &str, component: &Path| {
        run(
            boatramp()
                .args(["function", "deploy", name, "--component"])
                .arg(component)
                .args(["--server", &server])
                .current_dir(&root),
            &format!("function deploy {name}"),
        )
    };

    // 4. `orders` needs orm-subquery: refused by a host without it (stamped or bare), accepted by
    //    one with it.
    for (name, component) in [
        ("orders", orders.as_path()),
        ("orders-bare", bare.as_path()),
    ] {
        let out = deploy(name, component);
        let t = text(&out);
        println!("deploy {name}: {}", t.trim());
        if host_has_subquery {
            assert!(out.status.success(), "{name} must deploy on this host: {t}");
        } else {
            assert!(
                !out.status.success(),
                "{name} must be refused on a host without orm-subquery: {t}\n{}",
                node.log_tail()
            );
            assert!(
                t.contains("orm-subquery"),
                "the refusal names the token: {t}"
            );
            assert!(t.contains("422"), "{t}");
        }
    }

    // 5. `sql-counter` uses no optional feature: accepted on the same host.
    let out = deploy("counter", &counter);
    assert!(
        out.status.success(),
        "counter must deploy: {}\n{}",
        text(&out),
        node.log_tail()
    );

    drop(node);
    let _ = std::fs::remove_dir_all(&root);
    println!(
        "{MARKER}: host orm-subquery={host_has_subquery}; orders (derived orm-subquery) {}; \
         sql-counter (derived none) accepted",
        if host_has_subquery {
            "accepted"
        } else {
            "REFUSED"
        }
    );
}
