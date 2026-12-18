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

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
        let root = std::env::temp_dir().join(format!("br-js-probe-{tag}-{}", std::process::id()));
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

    /// Write a site project (`project.cfg` + the component), enable handlers with the `allow`
    /// grant, and `sync` it. Returns (sync succeeded, its output).
    fn deploy_site(
        &self,
        site: &str,
        component: &Path,
        allow: &str,
        handlers_ron: &str,
    ) -> (bool, String) {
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
                    "handlers", "enable", "--site", site, "--allow", allow, "--server",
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

const COLD: Duration = Duration::from_secs(900);
const WARM: Duration = Duration::from_secs(300);

/// `npm ci` + stage + build the SDK, then `npm ci` + `boatramp function build` the probe.
fn build_probe() -> PathBuf {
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
    let dir = repo().join("examples/handlers/route-probe-js");
    npm(&dir, &["ci", "--no-audit", "--no-fund"]);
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
