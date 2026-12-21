//! Shared by the live gates that drive the REAL `boatramp` binary: run the CLI, boot a throwaway
//! node (`boatramp serve`, loopback, plaintext, fresh data dir), speak raw HTTP/1.1 to it, and
//! deploy a component as a site route. One copy (it used to be pasted into each gate).
//!
//! Every wait is event-driven and generous (poll until healthy, read a response to EOF with a
//! long timeout): a slow, contended runner makes a gate slower, never red.

#![allow(dead_code)] // each gate uses its own subset

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The repository root.
pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The `boatramp` binary under test, with no ambient server / token / project.
pub fn boatramp() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_boatramp"));
    c.env_remove("BOATRAMP_TOKEN")
        .env_remove("BOATRAMP_SERVER")
        .env_remove("BOATRAMP_PROJECT")
        .env_remove("BOATRAMP_SITE")
        .env_remove("BOATRAMP_LOG_FORMAT")
        .env("NO_COLOR", "1");
    c
}

/// Run `cmd`; (succeeded, stdout + stderr).
pub fn run(cmd: &mut Command, what: &str) -> (bool, String) {
    let out = cmd.output().unwrap_or_else(|e| panic!("spawn {what}: {e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

/// Run `cmd`, which must succeed; its output.
pub fn run_ok(cmd: &mut Command, what: &str) -> String {
    let (ok, text) = run(cmd, what);
    assert!(ok, "{what} failed:\n{text}");
    text
}

/// A throwaway node; killed (and its directory removed) on drop, so a failing assertion never
/// leaks a server process.
pub struct Node {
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
    /// Boot a node (extra environment `env`) and wait until it is healthy.
    pub fn start(tag: &str, env: &[(&str, &str)]) -> Self {
        let root = std::env::temp_dir().join(format!("br-live-{tag}-{}", std::process::id()));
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
            .current_dir(&root) // never pick up a stray repo config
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

    /// The node's scratch directory (removed with the node).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `http://<addr>`.
    pub fn server(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The node's log.
    pub fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// The last 40 log lines (for assertion messages).
    pub fn log_tail(&self) -> String {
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

    /// One HTTP/1.1 request (`Connection: close`); (status, body — de-chunked). Reads to EOF.
    pub fn http(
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

    /// Write a site project (`project.cfg` + the component as `site/app.wasm`), enable handlers
    /// granting `allow`, and `sync` it. Returns (sync succeeded, its output).
    pub fn deploy_site(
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

/// Decode a chunked HTTP/1.1 body.
pub fn dechunk(body: &str) -> String {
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
