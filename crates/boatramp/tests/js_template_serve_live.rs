//! Live gate: the scaffolded **JavaScript** function template builds to a StarlingMonkey component
//! (ComponentizeJS via `jco`, ~12 MB) and that component is **deployed to and served by a real
//! boatramp node** (PLAN-first-party-ergonomic-sdk §6 P0, closing the §2.2 gap: before this gate
//! nothing proved a JS component instantiates and serves on boatramp's engine — the only JS test
//! checked the `\0asm` header of the build output).
//!
//! End to end, every step through the REAL `boatramp` binary (no in-process shortcut):
//!   1. `boatramp function init jsgate --lang js` — scaffold the shipped template;
//!   2. `boatramp function build` — componentize it (`npx @bytecodealliance/jco@<pinned>`);
//!   3. `boatramp serve` — a throwaway local node (loopback, plaintext, fresh data dir);
//!   4. `boatramp function deploy` — upload + register the component on that node;
//!   5. a raw HTTP/1.1 `POST /api/functions/jsgate/invoke` — asserts `200` and the template's body.
//!
//! The first invoke cold-compiles the ~12 MB component (≈45 s on a debug host build), so every wait
//! is generous and event-driven (poll until ready / read until the response completes): a slow,
//! contended runner may make this gate slower, never red.
//!
//! `#[ignore]`d because it needs Node + network (jco is fetched by `npx`) and boots a real node.
//! It is NOT optional evidence: the CI `live gate (js-component-serve)` job runs it with
//! `--include-ignored` and greps the pass count + the [`MARKER`], so a silent skip fails the merge.
//!   `cargo test -p boatramp --test js_template_serve_live -- --include-ignored --nocapture`

#![cfg(feature = "handlers")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const MARKER: &str = "JS COMPONENT SERVE LIVE OK";
const NAME: &str = "jsgate";
const EXPECTED_BODY: &str = "hello from your boatramp function (js)";

fn boatramp() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_boatramp"));
    c.env_remove("BOATRAMP_TOKEN")
        .env_remove("BOATRAMP_SERVER")
        .env_remove("BOATRAMP_PROJECT")
        .env_remove("BOATRAMP_LOG_FORMAT");
    c
}

fn run_ok(cmd: &mut Command, what: &str) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("spawn {what}: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "{what} failed ({}):\n--- stdout\n{stdout}\n--- stderr\n{stderr}",
        out.status
    );
    format!("{stdout}{stderr}")
}

/// Kills the node on drop, so a failing assertion never leaks a server process.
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

/// One HTTP/1.1 request with `Connection: close`; returns (status code, body). Reads until EOF.
fn http(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    read_timeout: Duration,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    s.set_read_timeout(Some(read_timeout)).unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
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
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn wait_healthy(node: &mut Node, addr: &str, deadline: Duration) {
    let start = Instant::now();
    while start.elapsed() < deadline {
        if let Ok(Some(status)) = node.child.try_wait() {
            panic!(
                "`boatramp serve` exited early ({status}):\n{}",
                node.log_tail()
            );
        }
        if TcpStream::connect(addr).is_ok() {
            let (code, _) = http(addr, "GET", "/healthz", b"", Duration::from_secs(30));
            if code == 200 {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!(
        "node never became healthy within {deadline:?}:\n{}",
        node.log_tail()
    );
}

fn component_path(proj: &Path) -> PathBuf {
    proj.join(format!("{NAME}.wasm"))
}

#[test]
#[ignore = "live gate: needs Node + network (npx jco) and boots a real node; run via ci.yml live-gate-js-component-serve or with --include-ignored"]
fn js_template_component_deploys_and_serves_on_a_real_node() {
    let root = std::env::temp_dir().join(format!("br-js-serve-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // 1. Scaffold the shipped JS template.
    run_ok(
        boatramp()
            .args(["function", "init", NAME, "--lang", "js", "--dir"])
            .arg(&root)
            .current_dir(&root),
        "function init --lang js",
    );
    let proj = root.join(NAME);
    assert!(proj.join("handler.js").is_file(), "template scaffolded");

    // 2. Componentize it with the pinned jco.
    let started = Instant::now();
    let build_out = run_ok(
        boatramp()
            .args(["function", "build", "--dir"])
            .arg(&proj)
            .current_dir(&proj),
        "function build (jco componentize)",
    );
    // The template's WASI (0.2.10) is what the CURRENT componentize-js bakes in: jco must build
    // with it, never fall back to componentize-js 0.19.3 (its path for `wasi:http` < 0.2.10).
    assert!(
        !build_out.contains("Falling back to componentize-js"),
        "jco fell back to an old componentize-js — the template's WASI version regressed:\n{build_out}"
    );
    let wasm = component_path(&proj);
    let size = std::fs::metadata(&wasm)
        .unwrap_or_else(|e| panic!("expected a component at {}: {e}", wasm.display()))
        .len();
    println!(
        "built {} ({size} bytes) in {:?}",
        wasm.display(),
        started.elapsed()
    );
    // A StarlingMonkey component embeds the JS engine: anything small is not what we mean to test.
    assert!(
        size > 4 * 1024 * 1024,
        "expected a StarlingMonkey-sized component, got {size} bytes"
    );

    // 3. A real node on loopback.
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let server = format!("http://{addr}");
    let data = root.join("data");
    let log = root.join("serve.log");
    let log_file = std::fs::File::create(&log).unwrap();
    let child = boatramp()
        .args(["serve", "--tls", "off", "--addr", &addr, "--data-dir"])
        .arg(&data)
        .env("RUST_LOG", "boatramp=info,boatramp_handlers=info")
        .env("NO_COLOR", "1")
        .current_dir(&root) // never pick up a stray repo config
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log_file)
        .spawn()
        .expect("spawn `boatramp serve`");
    let mut node = Node { child, log };
    wait_healthy(&mut node, &addr, Duration::from_secs(300));

    // 4. Deploy through the CLI (blob upload + version registration).
    let out = run_ok(
        boatramp()
            .args(["function", "deploy", NAME, "--component"])
            .arg(&wasm)
            .args(["--server", &server])
            .current_dir(&root),
        "function deploy",
    );
    println!("{}", out.trim());

    // 5. Serve: the first invoke cold-compiles the component — wait as long as it takes.
    let started = Instant::now();
    let (code, body) = http(
        &addr,
        "POST",
        &format!("/api/functions/{NAME}/invoke"),
        b"",
        Duration::from_secs(900),
    );
    let cold = started.elapsed();
    assert_eq!(
        code,
        200,
        "invoke status (body {body:?}); node log:\n{}",
        node.log_tail()
    );
    assert!(
        body.contains(EXPECTED_BODY),
        "invoke body {body:?} lacks {EXPECTED_BODY:?}; node log:\n{}",
        node.log_tail()
    );
    // A second (warm) request through the same path.
    let (code2, body2) = http(
        &addr,
        "POST",
        &format!("/api/functions/{NAME}/invoke"),
        b"",
        Duration::from_secs(300),
    );
    assert_eq!(code2, 200, "warm invoke status (body {body2:?})");
    assert!(body2.contains(EXPECTED_BODY));

    // Surface the engine's own compile/invocation records for the run log.
    let full = std::fs::read_to_string(&node.log).unwrap_or_default();
    for line in BufReader::new(full.as_bytes())
        .lines()
        .map_while(Result::ok)
    {
        if line.contains("cold-compiled") || line.contains("handler invocation") {
            println!("node: {line}");
        }
    }

    drop(node);
    let _ = std::fs::remove_dir_all(&root);
    println!(
        "{MARKER}: {size}-byte StarlingMonkey component deployed + served (cold {cold:?}) -> 200 {EXPECTED_BODY:?}"
    );
}
