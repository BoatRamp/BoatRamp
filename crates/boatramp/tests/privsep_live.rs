//! Live end-to-end gate for the privsep Phase-1 2-instance composition (WS-C).
//!
//! Proves the WHOLE runtime wiring against the real kernel: the root (`boatramp __root`) resolves
//! the `[privsep]` topology, runs the fail-closed screens + lints, creates a `socketpair(2)` link,
//! binds the privileged public listener, and `fork`+`exec`s two feature-instances — a `listen.*`
//! FRONTEND and a backend+crown-jewel CORE. Each instance installs its per-capability
//! seccomp/Landlock profile and REFUSES to serve unless it reports `Enforced` (fail-closed). The
//! frontend accepts a client TCP connection on its inherited listener fd and splices the accepted
//! client fd to the core over the local link (`SCM_RIGHTS`); the core receives it and serves the
//! request with the hand-rolled HTTP stack. An HTTP client then gets a real `200` response —
//! bytes flowing client → frontend listener fd → SCM_RIGHTS splice → core → HTTP → client, with
//! BOTH instances sandboxed.
//!
//! `#[ignore]`d because it forks the real binary + installs a per-instance sandbox against the live
//! kernel — Linux + the `sandbox` feature only (on any other platform/build the instances
//! fail-closed at the sandbox install, the root exits, and the node never serves). The CI
//! `live gate (privsep)` job runs it with `--include-ignored` and greps the `PRIVSEP LIVE OK`
//! marker + the pass count, so a silent skip / compile-out fails the merge.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use boatramp_core::envelope::KeyEnvelope;
use boatramp_server::envelope::LocalKek;

/// Grab a currently-free loopback port (bind :0, read it back, release it). A small race (the port is
/// released between the pick and the forked root's re-bind) — tolerated by
/// [`fork_root_tolerating_port_race`], which retries a lost rebind.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind an ephemeral port")
        .local_addr()
        .expect("local_addr")
        .port()
}

/// Fork `boatramp __root` on `cfg_path`, ELIMINATING the [`free_port`] pick-then-rebind race entirely:
/// rewrite `serve.addr` to `"127.0.0.1:0"` so the ROOT binds an OS-assigned ephemeral port ATOMICALLY —
/// the kernel hands out a guaranteed-free port with NO gap a concurrent gate / job / leaked listener
/// could win, so `binding 127.0.0.1:<port> …: Address in use (os error 98)` cannot happen, under ANY
/// contention. The actually-bound port is read back from the root's own
/// `bound public listener for instance … at 127.0.0.1:<port>` log line. `picked_port` is ONLY the
/// serve.addr token to rewrite (the caller's `free_port()` value); its specific value is never bound.
///
/// This is the reliability-under-shared-stress rule taken to its conclusion: rather than TOLERATE the
/// race with retries (which still lose under severe contention and churn the port space), REMOVE it.
///
/// Returns the stood-up child + the port it ACTUALLY bound — build `127.0.0.1:{port}` from the RETURN.
/// "Stood up" is the POSITIVE signal that serve.addr is bound + listening (a loopback `connect`
/// succeeds); the root's stderr is captured to `stderr_path` for the caller's assertions / failure dump.
/// A root that exits early for a NON-port reason (a sandbox EPERM, a bad composition, …) is returned
/// AS-IS with port 0, so the caller's own early-exit `try_wait` check surfaces the real fault with its
/// gate-specific message. The serve.addr rewrite targets the QUOTED token `"127.0.0.1:<picked_port>"`,
/// so an upstream target like `"http://127.0.0.1:<upstream>/"` (the gateway gate) is never touched.
fn fork_root_tolerating_port_race(
    bin: &str,
    cfg_path: &std::path::Path,
    stderr_path: &std::path::Path,
    rust_log: &str,
    picked_port: u16,
) -> (std::process::Child, u16) {
    // Rewrite the serve.addr token to the OS-ephemeral :0 (quoted token only — an upstream target has a
    // different port and the `http://` prefix, so it is untouched).
    let old_tok = format!("\"127.0.0.1:{picked_port}\"");
    let cfg = std::fs::read_to_string(cfg_path).expect("re-read the privsep config");
    assert!(
        cfg.contains(&old_tok),
        "the privsep config has no serve.addr token {old_tok} to rewrite to the OS-ephemeral :0"
    );
    std::fs::write(cfg_path, cfg.replace(&old_tok, "\"127.0.0.1:0\""))
        .expect("rewrite serve.addr to the OS-ephemeral :0");
    let stderr_file = std::fs::File::create(stderr_path).expect("create the root stderr log");
    let mut root = Command::new(bin)
        .arg("__root")
        .arg("--config")
        .arg(cfg_path)
        .env("RUST_LOG", rust_log)
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn `boatramp __root`");
    // Read the OS-assigned port back from the root's `bound public listener … at 127.0.0.1:<port>` log,
    // then confirm it is accepting (a loopback connect to a not-yet-bound port is refused INSTANTLY).
    let standup = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(Some(_status)) = root.try_wait() {
            // A REAL early exit — hand the dead child back for the caller's gate-specific panic.
            return (root, 0);
        }
        if let Some(bound) =
            parse_bound_public_port(&std::fs::read_to_string(stderr_path).unwrap_or_default())
        {
            if std::net::TcpStream::connect(("127.0.0.1", bound)).is_ok() {
                return (root, bound);
            }
        }
        if Instant::now() > standup {
            // Slow standup under load — hand it back with whatever port was logged (0 if none); the
            // caller's serve loop + early-exit check bound it.
            let p =
                parse_bound_public_port(&std::fs::read_to_string(stderr_path).unwrap_or_default())
                    .unwrap_or(0);
            return (root, p);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Parse the OS-assigned port from the root's
/// `bound public listener for instance … at 127.0.0.1:<port>` log line. These gates compose exactly one
/// public-listen instance (serve.addr), so the first such line is authoritative.
fn parse_bound_public_port(log: &str) -> Option<u16> {
    for line in log.lines() {
        if !line.contains("bound public listener") {
            continue;
        }
        if let Some(idx) = line.rfind("127.0.0.1:") {
            let digits: String = line[idx + "127.0.0.1:".len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(p) = digits.parse::<u16>() {
                return Some(p);
            }
        }
    }
    None
}

#[test]
#[ignore = "live: forks boatramp __root + installs the per-instance sandbox + serves end-to-end \
            over a socketpair SCM_RIGHTS splice (Linux + `sandbox` feature); run via \
            --include-ignored in the `live gate (privsep)` job"]
fn privsep_two_instance_composition_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    // Root the node dirs under cargo's integration-test temp (`target/tmp`), NOT the system
    // temp (`/tmp`): a real deployment keeps data_dir on persistent storage, never under a
    // world-writable temp dir — and `derive_profile` fail-closed-refuses a data_dir placed under
    // a `shared_temp` entry (/tmp, /var/tmp, $TMPDIR). `CARGO_TARGET_TMPDIR` is under the repo's
    // target dir, outside those, so the composition stands up as it would in production.
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("boatramp-privsep-live-{}", std::process::id()));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // A minimal, VALID 4-instance composition (passes the closure lint: union == ALL; no crown
    // jewel co-resident with a listener/exec/control surface; grants disjoint; WS-D Finding-2
    // (widened): no public listener co-resides exec.compute / control.admin-api / backend.*):
    //   - `edge`  = the public parse surface (`listen.public-tls` + `listen.http-parse`) — the
    //               FRONTEND (binds serve.addr, splices client fds inward); NO spawn, NO KV;
    //   - `aux`   = the other listeners + `exec.wasmtime` + `acme.dns-control` (neither a Finding-2
    //               forbidden partner; no keys, no backends) — parks;
    //   - `ops`   = `exec.compute` + `control.admin-api` (off every public listener, WS-D Finding-2
    //               widened; no keys, no backends, no listeners) — parks;
    //   - `core`  = every crown jewel + every backend (group A ∪ B; a crown jewel may co-reside
    //               only with A ∪ B) — the serving BACKEND.
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local) }},
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(20);
    let response = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the privsep node did not serve a response within 20s");
        }
        // Fail-closed: if the root exited, the composition failed to stand up (a sandbox that
        // could not reach `Enforced`, a bad composition, …) — don't keep polling a dead node.
        if let Ok(Some(status)) = root.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the 2-instance composition failed to \
                 stand up (sandbox not Enforced? link/listener wiring?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    // HIGH-1 (final privsep Security re-review) — while the node is STILL serving, probe the
    // cross-instance `/proc/<pid>/mem` wall against the REAL crown-jewel `core` instance: a capless
    // same-uid sibling must be DENIED reading its memory (`PR_SET_DUMPABLE(0)` ⇒ root-owned +
    // `ptrace_may_access`-gated). Capture the verdict NOW (node alive) but assert AFTER teardown so a
    // failure doesn't leak the node. Linux+`sandbox` only — the probe uses `libc::fork` + the sandbox
    // capability primitives, so it is cfg-gated (this test otherwise compiles on every platform).
    #[cfg(all(target_os = "linux", feature = "sandbox"))]
    let proc_mem_verdict = probe_cross_instance_proc_mem_wall(&cfg_path);

    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        response.contains("200"),
        "expected a 200 status line from the backend instance, got:\n{response}"
    );
    assert!(
        response.contains("boatramp privsep backend"),
        "expected the backend instance's body marker (proving the SCM_RIGHTS splice reached a \
         sandboxed serving backend), got:\n{response}"
    );

    // HIGH-1 cross-instance `/proc/<pid>/mem` wall: assert the capless sibling was DENIED and emit the
    // `PRIVSEP PROC-MEM WALL OK` marker (mutation-verified — see `assert_proc_mem_wall`). A hard gate:
    // a wall-down verdict, or a probe that could not run (target gone / capdrop failed), FAILS here.
    #[cfg(all(target_os = "linux", feature = "sandbox"))]
    assert_proc_mem_wall(proc_mem_verdict);

    // The marker the CI gate greps — only reached after a real 200 came back over the full path.
    println!("PRIVSEP LIVE OK");
}

/// Live end-to-end gate for the privsep **signer-key unlock** (the "KEK-file now" owner decision):
/// a `token.signer` instance obtains its sealed signing key by asking a SEPARATE `secrets.sealer`
/// instance to unseal it over the feature-link, under a root-wired per-link allowlist the sealer
/// enforces fail-closed. Proves the WHOLE unlock path against the real kernel:
///
/// - a 4-instance composition stands up: `edge` (frontend) + `core` (backends) + `sealer`
///   (`secrets.sealer`, holding the `[secrets]` KEK) + `signer` (`token.signer`, its key NOT on its
///   own disk), with a `to-signer` link between the sealer and the signer;
/// - the root resolves the topology, runs the sealed-signer composition-closure lint, wires the
///   sealer's unseal allowlist (`to-signer` → the configured `key_ref`), and fork+execs all four,
///   each installing its per-capability `Enforced` sandbox;
/// - the signer asks the sealer over the link to unseal its key; the sealer (enforcing the
///   allowlist) reads the KEK-sealed key FILE behind its OWN Landlock grant, unwraps it with the
///   `[secrets]` KEK, and returns the plaintext; the signer loads it and runs a sign+verify
///   self-test — if ANY of that fails it exits and, under `FailNodeClosed`, the ROOT tears the whole
///   node down. So the node serving a real `200` over the independent `edge`→`core` path PROVES the
///   signer unlocked + verified its key end-to-end (a failed unlock would have killed the node).
///
/// `#[ignore]`d like the composition gate above (forks + sandboxes against the live kernel); the CI
/// `live gate (privsep)` job runs it with `--include-ignored` and greps the `PRIVSEP SIGNER UNSEAL
/// LIVE OK` marker + the signer's own `PRIVSEP SIGNER UNSEAL OK`.
#[test]
#[ignore = "live: forks boatramp __root for a 4-instance sealer+signer composition; the signer \
            unseals its key over the feature-link + self-tests it, then the node serves end-to-end \
            (Linux + `sandbox`); run via --include-ignored in the `live gate (privsep)` job"]
fn privsep_sealer_signer_unseal_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("boatramp-privsep-unseal-{}", std::process::id()));
    let data_dir = tmp.join("data");
    let secrets_dir = data_dir.join("secrets");
    std::fs::create_dir_all(&secrets_dir).expect("create the node data + secrets dirs");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // Pre-seal the signer key exactly as the running sealer will read it: a `[secrets]` local KEK
    // file + the signer key spec sealed (KEK-wrapped) to a blob file. Any 32 bytes is a valid
    // ed25519 seed, so a fixed spec is a real, loadable key. (A real deploy would seal via the
    // `[secrets]` tooling; here the test is the producer so it is self-contained.)
    let kek_file = secrets_dir.join("kek");
    let sealed_file = secrets_dir.join("signer.sealed");
    let signer_spec = format!("ed25519:{}", "11".repeat(32)); // 32-byte seed in hex
    {
        // `load_or_generate` creates the KEK file `0600` (the SAME file the sealer loads at boot).
        let kek = LocalKek::load_or_generate(&kek_file).expect("create the [secrets] KEK file");
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime to drive the async wrap");
        let sealed = rt
            .block_on(kek.wrap(signer_spec.as_bytes()))
            .expect("seal the signer key with the KEK");
        std::fs::write(&sealed_file, &sealed).expect("write the sealed signer-key blob");
    }

    // A VALID 6-instance composition (passes the closure lint + the sealed-signer closure lint;
    // WS-D Finding-2 widened: no public listener co-resides exec.compute / control / backend.*):
    //   - `edge`   = the public parse surface (`listen.public-tls` + `listen.http-parse`) — FRONTEND;
    //   - `aux`    = the other listeners + `exec.wasmtime` + `acme.dns-control` (parks);
    //   - `ops`    = `exec.compute` + `control.admin-api` (off every public listener; parks);
    //   - `core`   = the four backends (B) — the serving BACKEND (edge splices client fds here);
    //   - `sealer` = secrets.sealer + the OTHER crown jewels (A∖{token.signer}) — holds the KEK,
    //                serves unseal on `to-signer`;
    //   - `signer` = token.signer alone (A) — asks the sealer to unseal its key over `to-signer`.
    let cfg = format!(
        r#"(
    serve: (
        addr: "127.0.0.1:{port}",
        data_dir: "{data_dir}",
        signer: Sealed(key_ref: "path:{sealed}"),
    ),
    secrets: ( envelope: "local", kek_file: "{kek}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: ["backend.kv", "backend.sql", "backend.blob", "backend.messaging"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "sealer": (
                capabilities: [
                    "secrets.sealer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                ],
                sandbox: Derived,
                links: ["to-signer"],
            ),
            "signer": (
                capabilities: ["token.signer"],
                sandbox: Derived,
                links: ["to-signer"],
            ),
        }},
        links: {{
            "to-core":   (from: "edge",   to: "core",   transport: Local),
            "to-signer": (from: "sealer", to: "signer", transport: Local),
        }},
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        sealed = sealed_file.display(),
        kek = kek_file.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    let response = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the privsep sealer+signer node did not serve a response within 25s");
        }
        // Fail-closed: if the root exited, the composition failed to stand up — most tellingly, the
        // signer failed to unseal/verify its key (FailNodeClosed tears the node down).
        if let Ok(Some(status)) = root.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the sealer+signer composition failed \
                 to stand up (signer could not unseal/verify its key? sandbox not Enforced?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        response.contains("200"),
        "expected a 200 status line (the node stood up ⇒ the signer unlocked its key), got:\n{response}"
    );
    assert!(
        response.contains("boatramp privsep backend"),
        "expected the backend body marker, got:\n{response}"
    );

    // The marker the CI gate greps — reached only after a real 200 came back, which under
    // FailNodeClosed requires the signer to have unsealed + verified its key over the link.
    println!("PRIVSEP SIGNER UNSEAL LIVE OK");
}

/// Live end-to-end gate for the privsep **frontend authority-inversion** composition (Phase-3 —
/// "the most-exposed holds the least"). Unlike the mechanism-proof `edge` demo (which piles every
/// listener + both exec + both control onto one instance), the `frontend` here holds ONLY the
/// most-exposed parsers it must — `listen.public-tls` + `listen.http-parse` + `exec.wasmtime` — with
/// NO keys, NO backend creds, NO control surface, NO `exec.compute`: a parser RCE on the inverted
/// frontend reaches none of those. It relays inward over the `local` splice to a `core` holding the
/// crown jewels + backends; the other listeners + `exec.compute` + control live on a separate `aux`.
///
/// This is the composition the whole program exists for, and it also exercises the Phase-3
/// operator-selectable SUBSTRATE field: `frontend` is pinned to `substrate: OsProcess` (the wired
/// default backend) explicitly, proving the new config vocabulary parses + stands up end-to-end.
///
/// Proves (against the live kernel, all four instances sandboxed `Enforced`): a client `GET /`
/// flows client → frontend listener fd → SCM_RIGHTS splice → core → hand-rolled HTTP → a real 200.
///
/// `#[ignore]`d like the gates above (forks + sandboxes against the live kernel); the CI
/// `live gate (privsep)` job runs it via `--include-ignored` and greps the
/// `PRIVSEP FRONTEND INVERSION LIVE OK` marker + the pass count.
#[test]
#[ignore = "live: forks boatramp __root for the frontend-inversion composition (frontend holds only \
            public-tls + http-parse + exec.wasmtime, substrate OsProcess; relays inward to a crown+backend \
            core) + serves end-to-end (Linux + `sandbox`); run via --include-ignored in the \
            `live gate (privsep)` job"]
fn privsep_frontend_inversion_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("boatramp-privsep-frontend-{}", std::process::id()));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The frontend-inversion composition (union == ALL; no crown co-resident with a listener/exec/
    // control surface; grants disjoint; no F8 warning):
    //   - `frontend` = ONLY listen.public-tls + listen.http-parse + exec.wasmtime (no keys, no
    //                  backends, no control, no exec.compute) — the INVERTED frontend. Pinned to the
    //                  OsProcess substrate explicitly. Binds serve.addr, splices client fds to core.
    //   - `aux`      = the OTHER listeners + acme.dns-control (C∖{public-tls,http-parse} ∪ acme) —
    //                  no keys, no backends. Parks (Phase 1 binds only the public listener).
    //   - `ops`      = exec.compute + control.admin-api (off every public listener, WS-D Finding-2
    //                  widened) — no keys, no backends, no listeners. Parks; closes the union.
    //   - `core`     = every crown jewel + every backend (A ∪ B) — the serving BACKEND.
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "frontend": (
                capabilities: ["listen.public-tls", "listen.http-parse", "exec.wasmtime"],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay", "listen.s3ingress",
                    "listen.inbound-tcp", "listen.gateway",
                    "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "frontend", to: "core", transport: Local, purpose: Relay) }},
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(20);
    let response = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the frontend-inversion node did not serve a response within 20s");
        }
        if let Ok(Some(status)) = root.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the frontend-inversion composition \
                 failed to stand up (sandbox not Enforced? link/listener wiring? substrate?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        response.contains("200"),
        "expected a 200 from the core backend over the inverted-frontend splice, got:\n{response}"
    );
    assert!(
        response.contains("boatramp privsep backend"),
        "expected the backend body marker (the SCM_RIGHTS splice reached the sandboxed core), got:\n{response}"
    );

    // The marker the CI gate greps — only reached after a real 200 came back over the full inverted path.
    println!("PRIVSEP FRONTEND INVERSION LIVE OK");
}

/// Live end-to-end gate for the privsep **per-tenant wasm instantiation** (Phase-4 WS-C + WS-D): a
/// `[privsep]` composition with a `lifecycle: PerTenantTemplate` instance actually SERVES — one
/// isolated `{exec.wasmtime}` OS process per project (tenant), instantiated on demand by the
/// non-public per-tenant SUPERVISOR and wired to it over a lazily-created `socketpair`.
///
/// Composition (WS-D Finding-2 split): `parser` (listen.public-tls + listen.http-parse ONLY — the
/// public parse surface, NO spawn/KV) forwards client fds + the peeked Host inward; `supervisor`
/// (backend.kv + exec.compute — non-public, binds no listener, the sole KV opener) re-resolves
/// Host→project + instantiates + relays per tenant; `tenant-wasm` (the per-tenant template, NOT
/// boot-forked); `core` (crown jewels + the other backends); `aux` (the other listeners + control).
/// The test PRE-SEEDS the control-plane KV with TWO `domain/<host>` → `(project, site)` mappings,
/// then CLOSES it before the node opens it as the sole writer.
///
/// Drives TWO hosts (`tenant-a.test` → project `acme`, `tenant-b.test` → project `globex`): the
/// parser peeks each Host (Stage-0, MSG_PEEK — consuming nothing) and forwards the client fd inward;
/// the supervisor re-resolves the Host, instantiates that tenant's `exec.wasmtime` instance (lazy
/// socketpair + fork via the root's OWN primitive, scope wired via `BOATRAMP_PRIVSEP_TENANT_SCOPE`,
/// NO secret inherited), and relays the client fd. Each per-tenant
/// backend establishes its UNFORGEABLE wired identity (fail-closed) and serves a body keyed by its
/// scope — so the TWO hosts return TWO DISTINCT bodies (`project=acme` vs `project=globex`), proving
/// two distinct per-tenant instances. Greps the `PRIVSEP PER-TENANT OK` marker.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`: it forks the real binary +
/// installs per-instance sandboxes against the live kernel, so it compiles + runs ONLY on Linux with
/// the `sandbox` feature. The CI `live gate (privsep)` job runs it via `--include-ignored` and greps
/// the marker + the pass count.
///
/// NOTE (WS-D): the non-public SUPERVISOR (`exec.compute`) forks the per-tenant children, so its
/// derived seccomp/Landlock profile permits `fork`/`execve` of its OWN binary (execute-pinned,
/// never the writable `kv-slate` — `sandbox::derive_seccomp_allowlist` + the Landlock execute-pin
/// grant `exec.compute` holders this; the public `parser` holds no `exec.compute`, so its `execve`
/// stays seccomp-killed — the Finding-2 wall). The SUPERVISOR holds `backend.kv` (its `kv-slate`
/// grant), NOT the parser.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a per-tenant template composition; the parser peeks two \
            Hosts + forwards inward, the supervisor instantiates two per-tenant exec.wasmtime \
            instances (lazy socketpair + root fork+exec, scope-wired) + serves two distinct scoped \
            bodies (Linux + `sandbox`); run via --include-ignored in the `live gate (privsep)` job"]
fn privsep_per_tenant_serves_end_to_end() {
    use boatramp_core::kv::KvOpenPolicy;
    use boatramp_core::project::DomainOwner;
    use boatramp_node::backends::{KvBackend, build_kv};

    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-per-tenant-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // PRE-SEED the control-plane KV with two host→(project, site) domain mappings, exactly as the
    // running supervisor will read them (`domain/<canon-host>` → DomainOwner JSON), then CLOSE it so
    // the node opens the SAME SlateDB store as its sole writer (no concurrent open — the supervisor
    // is the only `backend.kv` holder). Done in a dedicated current-thread runtime, mirroring the
    // unseal gate's pre-seal.
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime to seed the control-plane KV");
        rt.block_on(async {
            let kv = build_kv(
                KvBackend::Slatedb,
                &data_dir,
                None,
                KvOpenPolicy::SelfHeal,
                None,
            )
            .await
            .expect("open the control-plane KV to seed domains");
            kv.put(
                "domain/tenant-a.test",
                DomainOwner::new("acme", "shop").to_bytes(),
            )
            .await
            .expect("seed tenant-a → acme");
            kv.put(
                "domain/tenant-b.test",
                DomainOwner::new("globex", "shop").to_bytes(),
            )
            .await
            .expect("seed tenant-b → globex");
            // Flush + close so the store's lock is released before the node opens it.
            kv.close().await.expect("close the seeded control-plane KV");
        });
    }

    // The per-tenant composition (union == ALL; no crown co-resident with a listener/exec/control;
    // exec.wasmtime lives ONLY on the per-tenant template), with the public parser DE-COUPLED from
    // spawn + KV (WS-D Finding-2):
    //   - `parser`     = listen.public-tls + listen.http-parse ONLY — the public parse surface, holds
    //                    NO backend.kv / exec.compute; it peeks Host + forwards client fds inward;
    //   - `supervisor` = backend.kv + exec.compute + control.admin-api (non-public, binds no
    //                    listener) — RE-resolves Host→project (sole KV opener), instantiates + relays
    //                    per tenant, and holds the control-plane mutation surface off every public
    //                    listener (WS-D Finding-2 widened);
    //   - `tenant-wasm` = ONLY exec.wasmtime, `lifecycle: PerTenantTemplate` — NOT boot-forked;
    //   - `core`        = every crown jewel + the other backends (A ∪ B∖{kv});
    //   - `aux`         = the other listeners + acme (closes the union).
    //   - `parser-sup`  = the parser→supervisor Relay link (client fds + peeked Host ride inward);
    //   - `to-tenant`   = the supervisor↔template Relay link (socketpaired per tenant at instantiation).
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "parser": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["parser-sup"],
            ),
            "supervisor": (
                capabilities: ["backend.kv", "backend.blob", "backend.messaging", "exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: ["parser-sup", "to-tenant"],
            ),
            "tenant-wasm": (
                capabilities: ["exec.wasmtime"],
                lifecycle: PerTenantTemplate,
                sandbox: Derived,
                links: ["to-tenant"],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.sql",
                ],
                sandbox: Derived,
                links: [],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay", "listen.s3ingress",
                    "listen.inbound-tcp", "listen.gateway",
                    "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
        }},
        links: {{
            "parser-sup": (from: "parser", to: "supervisor", transport: Local, purpose: Relay),
            "to-tenant": (from: "supervisor", to: "tenant-wasm", transport: Local, purpose: Relay),
        }},
        per_tenant: ( idle_eviction_secs: 300, max_instances: 64 ),
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    // Drive the TWO hosts; each must return a body naming ITS OWN project (two distinct instances).
    let want = [
        ("tenant-a.test", "project=acme"),
        ("tenant-b.test", "project=globex"),
    ];
    let mut got: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
    loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the per-tenant node did not serve both tenants within 25s; got: {got:?}");
        }
        if let Ok(Some(status)) = root.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the per-tenant composition failed to \
                 stand up (sandbox not Enforced? the supervisor could not open the KV or fork a \
                 per-tenant instance? the parser↔supervisor / supervisor↔template link wiring?)"
            );
        }
        for (host, marker) in want {
            if got.contains_key(host) {
                continue;
            }
            if let Ok(resp) = try_http_get_host(&addr, host)
                && resp.contains("200")
                && resp.contains(marker)
            {
                got.insert(host, resp);
            }
        }
        if got.len() == want.len() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    // Two DISTINCT per-tenant bodies ⇒ two DISTINCT per-tenant instances, each scoped by its own
    // unforgeable wired identity (artifact #2). Spoof-proof: the project came from the routed Host,
    // never a guest field.
    let a = &got["tenant-a.test"];
    let b = &got["tenant-b.test"];
    assert!(
        a.contains("project=acme") && b.contains("project=globex"),
        "each Host must route to its OWN tenant's scoped instance; a={a}\nb={b}"
    );
    assert!(
        a.contains("boatramp privsep per-tenant backend")
            && b.contains("boatramp privsep per-tenant backend"),
        "both responses must come from the per-tenant backend handler"
    );

    // The marker the CI gate greps — only reached after BOTH tenants served a distinct scoped body,
    // which under fail-closed semantics requires two per-tenant instances to have established their
    // wired identities and served scope-keyed.
    println!("PRIVSEP PER-TENANT OK");
}

/// Live gate for the Phase-3 **`substrate: container`** spawn backend — now WIRED on the SIMPLE model
/// (design-note Option C, owner-approved; see `crates/boatramp/DESIGN-privsep-phase3-container.md`).
/// Forks `boatramp __root` against the known-valid frontend-inversion topology (union == `all`, grants
/// disjoint, no crown co-resident with a listener/exec/control surface) whose serving `core` is pinned
/// `substrate: container`. The root does the SAME fork+exec the OsProcess path does, with the `core`
/// child additionally `unshare`ing the mount/ipc/uts/cgroup namespaces in its `pre_exec` (no
/// `pivot_root`, no new net namespace — the per-capability Landlock profile stays the FS wall).
///
/// Proves end-to-end, against the live kernel: a client `GET /` flows client → `frontend` listener fd
/// → SCM_RIGHTS splice → the NAMESPACE/CGROUP-CONFINED `core` → hand-rolled HTTP → a real 200. Under
/// `FailNodeClosed` + the confined instance's OWN fail-closed self-check
/// (`verify_container_namespaces_unshared` — the container instance refuses to serve unless it
/// confirms it entered fresh mount/ipc/uts/cgroup namespaces distinct from the root supervisor's), a
/// 200 coming back PROVES: `core` forked+exec'd the own binary INTO the unshared namespaces, installed
/// its nested per-capability sandbox `Enforced`, and served its slice — a sibling reached it over the
/// cross-namespace socketpair (which works because an `AF_UNIX` socketpair end is a plain open fd on
/// the one shared kernel — design §2a). Exactly the shape of the signer-unseal gate: the 200 is the
/// proof because a failure at any step would have torn the node down.
///
/// **Root required.** The simple model unshares WITHOUT a user namespace, so the root supervisor needs
/// `CAP_SYS_ADMIN` (the normal privsep posture — it binds privileged listeners). This gate runs the
/// NODE under `sudo -n` when the harness itself is unprivileged (CI `runner`, lighthouse `jwk` — both
/// have passwordless sudo), keeping the test harness unprivileged; it talks to the node only over
/// loopback HTTP. If the root cannot unshare (no `CAP_SYS_ADMIN`, or a kernel without namespaces) the
/// spawn fails and the node fail-closes — never a silent downgrade to an unconfined OS process.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]` like the other live gates.
/// The CI `live gate (privsep)` job runs it via `--include-ignored` and greps the
/// `PRIVSEP CONTAINER SUBSTRATE OK` marker + the pass count, so a silent skip / compile-out — or a
/// regression that drops the namespace wall — fails the merge.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root (as root, via sudo -n, for CAP_SYS_ADMIN) for a composition \
            whose serving core is pinned `substrate: container`; the core unshares NS/IPC/UTS/\
            CGROUP, self-confirms the namespaces, installs its Enforced sandbox, and serves end-to-end \
            over the cross-namespace splice (Linux + `sandbox`); run via --include-ignored in the \
            `live gate (privsep)` job"]
fn privsep_container_substrate_serves_end_to_end() {
    let src_bin = env!("CARGO_BIN_EXE_boatramp");
    let as_root = process_is_root();

    // The node + EVERY instance now runs with ZERO capabilities (Finding 2), and the container
    // substrate requires the node to be root. A capless root process is subject to normal DAC and
    // holds no CAP_DAC_READ_SEARCH, so it cannot traverse an unprivileged user's `0700` home — which
    // is exactly where this harness's build tree (and `CARGO_TARGET_TMPDIR`) lives on a dev box. In
    // PRODUCTION a root node owns a world-traversable data dir (e.g. under `/var/lib`), so this is a
    // gate artifact. Mirror production: stage the node tree (config, data dir, and a hardlink of the
    // binary) under a world-traversable, root-owned base so the capless-root instances can reach it
    // WITHOUT crossing the owner's home. (NOT under /tmp|/var/tmp|$TMPDIR — `derive_profile` refuses a
    // data dir there.) The hardlink shares the built binary's inode (no multi-GB copy) and gives the
    // instances a reachable `current_exe()` for the Landlock execute-pin + any re-exec.
    let base = std::path::PathBuf::from(format!(
        "/var/lib/boatramp-privsep-container-{}",
        std::process::id()
    ));
    let node_bin = base.join("boatramp");
    let data_dir = base.join("data");
    let cfg_path = base.join("boatramp.cfg");
    let tmp = base.clone();
    stage_root_reachable_gate(src_bin, &base, &data_dir, &node_bin, as_root);
    let bin = node_bin.to_str().expect("node bin path is utf-8");
    let port = free_port();

    // The known-valid frontend-inversion topology (union == ALL; grants disjoint; no crown co-resident
    // with a listener/exec/control surface — so it clears every pre-supervise gate), with the one
    // change under test: the serving `core` is pinned to the now-WIRED `substrate: container`. `core`
    // holds the backends + crown jewels and serves the 200; `frontend` (OsProcess) binds the listener
    // and splices the accepted client fd to `core` over the `local` socketpair that crosses `core`'s
    // namespace boundary.
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "frontend": (
                capabilities: ["listen.public-tls", "listen.http-parse", "exec.wasmtime"],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay", "listen.s3ingress",
                    "listen.inbound-tcp", "listen.gateway",
                    "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: Container,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "frontend", to: "core", transport: Local, purpose: Relay) }},
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the privsep config");

    // The container substrate unshares WITHOUT a user namespace ⇒ the node needs CAP_SYS_ADMIN. Run it
    // as root: directly if the harness is already root, else under passwordless `sudo -n` (keeping the
    // harness itself unprivileged). The node's unique config path is the teardown token.
    let mut cmd = if as_root {
        Command::new(bin)
    } else {
        // `sudo -n` (non-interactive, passwordless): fail rather than block if no sudo. We do NOT ask
        // sudo to preserve env (strict sudoers can refuse `--preserve-env`), so the node logs at its
        // default level — enough for a failure to surface on the inherited stderr; the gate asserts on
        // the HTTP 200, not on logs.
        let mut c = Command::new("sudo");
        c.arg("-n").arg(bin);
        c
    };
    let mut root = cmd
        .arg("__root")
        .arg("--config")
        .arg(&cfg_path)
        .env("RUST_LOG", "boatramp=info")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn `boatramp __root` (via sudo -n when unprivileged)");

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    let response = loop {
        if Instant::now() > deadline {
            teardown_container_gate(&cfg_path, &mut root, &tmp, as_root);
            panic!(
                "the container-substrate node did not serve a response within 25s (unshare refused \
                 for lack of CAP_SYS_ADMIN? the namespace self-check fail-closed? sudo -n unavailable?)"
            );
        }
        // Fail-closed: if the node exited, the composition failed to stand up — most tellingly here,
        // the `unshare` failed (no CAP_SYS_ADMIN) or the container instance's namespace self-check
        // refused (FailNodeClosed). Don't keep polling a dead node.
        if let Ok(Some(status)) = root.try_wait() {
            teardown_container_gate(&cfg_path, &mut root, &tmp, as_root);
            panic!(
                "`boatramp __root` exited early ({status}) — the container-substrate composition \
                 failed to stand up (unshare refused for lack of CAP_SYS_ADMIN? namespace self-check \
                 fail-closed? sandbox not Enforced? link/listener wiring?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    // Finding 2 PROBE: while the node is still alive, read the container core's capability sets from
    // /proc to confirm the pre_exec capability drop took effect — a served instance must hold ZERO
    // capabilities (⇒ definitely no CAP_SYS_ADMIN), closing the retained-root metadata-tamper / kill
    // primitives. The core runs as root (the node is root), so the probe reads /proc as root.
    let core_caps = read_container_core_caps(&cfg_path, as_root);

    teardown_container_gate(&cfg_path, &mut root, &tmp, as_root);

    assert!(
        response.contains("200"),
        "expected a 200 from the namespace/cgroup-confined core over the splice, got:\n{response}"
    );
    assert!(
        response.contains("boatramp privsep backend"),
        "expected the backend body marker (proving the SCM_RIGHTS splice reached the CONFINED core, \
         which under its namespace self-check + FailNodeClosed means it served from inside the \
         unshared namespaces), got:\n{response}"
    );

    // Finding 2 assertion: the served container core holds ZERO capabilities (CapEff/CapPrm/CapBnd
    // all 0). Zero effective/permitted caps ⇒ no CAP_SYS_ADMIN and none of the retained-root
    // primitives; a clean bounding set means no execve can regain one.
    assert!(
        core_caps.contains("PID="),
        "could not locate the container `core` process to probe its capabilities (Finding 2); \
         got:\n{core_caps}"
    );
    for field in ["CapEff:", "CapPrm:", "CapBnd:"] {
        let val = core_caps
            .lines()
            .find(|l| l.starts_with(field))
            .and_then(|l| l.split_whitespace().last())
            .unwrap_or("<missing>");
        assert_eq!(
            val, "0000000000000000",
            "served container core must hold ZERO {field} capabilities (Finding 2 cap drop) — a \
             non-zero value means it retained uid-0 caps (metadata-tamper / kill primitives); \
             got:\n{core_caps}"
        );
    }

    // The marker the CI gate greps — reached only after a real 200 came back over the full path to a
    // container-substrate instance that self-confirmed its fresh namespaces (else FailNodeClosed)
    // AND was probed to hold zero capabilities.
    println!("PRIVSEP CONTAINER SUBSTRATE OK");
}

/// Read the container `core` instance's capability sets (CapEff/CapPrm/CapBnd) from `/proc`, for the
/// Finding-2 zero-caps probe. Finds the process whose cmdline is `... __instance core --config
/// <cfg_path>` (unique to this gate's node) and prints its `PID=` + `Cap*:` lines. The node runs as
/// root, so the scan runs as root (directly when the harness is root, else via `sudo -n`).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn read_container_core_caps(cfg_path: &std::path::Path, as_root: bool) -> String {
    let token = format!("__instance core --config {}", cfg_path.display());
    // Scan /proc, NUL-translate each cmdline, match our unique token, emit PID + Cap* lines.
    let script = format!(
        "for p in /proc/[0-9]*; do c=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); \
         case \"$c\" in *'{token}'*) echo \"PID=${{p##*/}}\"; \
         grep -E '^Cap(Inh|Prm|Eff|Bnd):' \"$p/status\" 2>/dev/null; break;; esac; done"
    );
    let mut cmd = if as_root {
        Command::new("sh")
    } else {
        let mut c = Command::new("sudo");
        c.arg("-n").arg("sh");
        c
    };
    cmd.arg("-c").arg(&script);
    match cmd.output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(e) => format!("(capability probe failed to run: {e})"),
    }
}

/// Whether THIS test process is running with effective uid 0 (read from `/proc/self/status`, so no
/// `libc` dependency). Used by the container-substrate gate to decide whether the node must be
/// launched under `sudo -n` to obtain the `CAP_SYS_ADMIN` the simple-model `unshare` needs.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn process_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                // `Uid:` line is `Uid:\t<real>\t<effective>\t<saved>\t<fs>`; the effective uid is 2nd.
                .and_then(|l| l.split_whitespace().nth(2).map(|u| u == "0"))
        })
        .unwrap_or(false)
}

/// Stage the container-gate node tree under a world-traversable, root-owned base so the
/// capless-root instances (Finding 2 drops ALL caps) can reach the config/data/binary WITHOUT
/// crossing the owner's `0700` home (where `CARGO_TARGET_TMPDIR` lives). Creates `<base>` +
/// `<base>/data` mode 0777 (root-owned so the harness can still drop the config in and the
/// capless-root node can create its state), and HARDLINKS the built binary to `<node_bin>` (same
/// inode — no multi-GB copy; falls back to a copy across filesystems). Runs as root (directly when
/// the harness is already root, else via `sudo -n`). Panics with the command output on failure — the
/// gate cannot run without it. `/var/lib` is deliberately NOT under /tmp|/var/tmp|$TMPDIR (which
/// `derive_profile` refuses for a data dir) and its ancestors are world-traversable.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn stage_root_reachable_gate(
    src_bin: &str,
    base: &std::path::Path,
    data_dir: &std::path::Path,
    node_bin: &std::path::Path,
    as_root: bool,
) {
    let script = format!(
        "set -e; install -d -m 0777 '{base}' '{data}'; \
         (ln '{src}' '{node}' 2>/dev/null || cp '{src}' '{node}'); chmod 0755 '{node}'",
        base = base.display(),
        data = data_dir.display(),
        src = src_bin,
        node = node_bin.display(),
    );
    let mut cmd = if as_root {
        Command::new("sh")
    } else {
        let mut c = Command::new("sudo");
        c.arg("-n").arg("sh");
        c
    };
    let out = cmd
        .arg("-c")
        .arg(&script)
        .output()
        .expect("run the container-gate staging command");
    assert!(
        out.status.success(),
        "failed to stage the root-reachable container-gate base {} (is passwordless sudo + /var/lib \
         available?):\nstdout: {}\nstderr: {}",
        base.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Tear down the container-substrate node tree (root supervisor + every `__instance`) and remove its
/// scratch dir. SIGKILL-ing the direct child would orphan a `sudo`-launched node (SIGKILL cannot be
/// forwarded), so FIRST `pkill -TERM` the whole tree by its unique config path (as root when the node
/// was sudo-launched, so it can signal the root-owned processes); the SIGTERM tears the node down
/// (FailNodeClosed), then reap the direct child and remove the (possibly root-owned) scratch dir.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn teardown_container_gate(
    cfg_path: &std::path::Path,
    child: &mut std::process::Child,
    tmp: &std::path::Path,
    as_root: bool,
) {
    let token = cfg_path.display().to_string();
    let mut pk = if as_root {
        Command::new("pkill")
    } else {
        let mut c = Command::new("sudo");
        c.arg("-n").arg("pkill");
        c
    };
    let _ = pk.arg("-TERM").arg("-f").arg(&token).status();
    // Give the SIGTERM a moment to tear the tree down (FailNodeClosed), then reap the direct child.
    std::thread::sleep(Duration::from_millis(200));
    let _ = child.kill();
    let _ = child.wait();
    if std::fs::remove_dir_all(tmp).is_err() && !as_root {
        let _ = Command::new("sudo")
            .arg("-n")
            .arg("rm")
            .arg("-rf")
            .arg(tmp)
            .status();
    }
}

/// One blocking HTTP/1.1 `GET /` to `addr` with an explicit `Host`, returning the raw response text
/// (the router routes on this Host).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn try_http_get_host(addr: &str, host: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(
        format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// One blocking HTTP/1.1 `GET <path>` with `Connection: close`, returning the raw response text.
/// Used by the P5-4 node-own-function gate to drive an UNAUTHENTICATED `GET /_node/fn/..` request (the
/// default-deny negative — no end-principal credential).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn try_http_get_path(addr: &str, path: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: node.local\r\nConnection: close\r\n\r\n").as_bytes(),
    )?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// One blocking HTTP/1.1 `GET <path>` carrying the end-principal credential HEADERS the node's own
/// authenticated `/_node/fn/*` serve path now requires (design §4 item 6): `authorization: Bearer
/// <token>` + `boatramp-privsep-nonce` + `boatramp-privsep-pop`. The transport Host is `node.local`
/// (what the PoP binds). Returns the raw response text.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn try_http_get_path_authed(
    addr: &str,
    path: &str,
    token: &str,
    nonce: u128,
    pop: &str,
) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(
        format!(
            "GET {path} HTTP/1.1\r\nHost: node.local\r\nauthorization: Bearer {token}\r\n\
             boatramp-privsep-nonce: {nonce}\r\nboatramp-privsep-pop: {pop}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// One blocking HTTP/1.1 `GET /` with `Connection: close`, returning the raw response text.
fn try_http_get(addr: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// One blocking HTTP/1.1 `PUT /` (a mutating method, empty body) with `Connection: close`, returning
/// the raw response text. Used by the P5-3 write-plane gate to drive a control-plane MUTATION request
/// through the node app router (which decomposes it into its authorize + write sub-ops).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn try_http_put(addr: &str, host: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(
        format!("PUT / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// One blocking HTTP/1.1 `PUT <path>` carrying the end-principal credential HEADERS the node's own
/// `/api/*` serve path requires (P5-3-serve): `authorization: Bearer <token>`, the per-call
/// `boatramp-privsep-nonce`, and the per-call `boatramp-privsep-pop`. A `None` for a header OMITS it
/// (the missing-PoP negative). `host` is the transport Host (what the PoP binds). Returns the raw
/// response text.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn try_http_put_authed(
    addr: &str,
    path: &str,
    host: &str,
    token: &str,
    nonce: u128,
    pop: Option<&str>,
) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let pop_line = match pop {
        Some(p) => format!("boatramp-privsep-pop: {p}\r\n"),
        None => String::new(),
    };
    stream.write_all(
        format!(
            "PUT {path} HTTP/1.1\r\nHost: {host}\r\nauthorization: Bearer {token}\r\n\
             boatramp-privsep-nonce: {nonce}\r\n{pop_line}Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

// =============================================================================
// MED-1 LIVE GATE — the VM relay's EMPTY-NETWORK-NAMESPACE egress containment.
// =============================================================================
//
// The F1/F2 Security review found that F1 (the relay's Landlock `AccessNet` deny-all-TCP wall) governs
// only TCP: UDP egress (`socket(AF_INET, SOCK_DGRAM)` + `sendto`) stayed open, and the relay's seccomp
// legitimately KEEPS `socket`/`sendto` (name-only filtering). MED-1's fix runs the netless relay in a
// FRESH, EMPTY (loopback-only) network namespace, which has no route anywhere — closing UDP (and TCP,
// raw, abstract-UDS) egress — while the pathname AF_UNIX vsock UDS still dials and the inherited
// root-netns TCP listener still `accept`s (a socket keeps its creation netns).
//
// This gate PROVES all of that against the REAL kernel, using the SAME production primitives the relay
// uses (`sandbox::enter_empty_netns` + `sandbox::drop_all_capabilities` + `derive_relay_profile`), and
// MUTATION-verifies it: a grandchild WITH the netns must find UDP egress DENIED; a grandchild WITHOUT
// it must find the SAME UDP egress SUCCEEDS (so the netns is demonstrably the thing that contains it).
//
// `unshare(CLONE_NEWNET)` needs CAP_SYS_ADMIN, which the relay inherits from the privileged root but a
// unit-test harness lacks. So, exactly like `privsep_container_substrate_serves_end_to_end`, the gate
// gains root via passwordless `sudo -n`: when it is NOT already root it re-execs THIS test under
// `sudo -n` and asserts on the marker the root run prints; when it IS root (the re-exec, or a harness
// already run under sudo on lighthouse) it runs the fork-probe inline. The CI `live gate (privsep)`
// job greps the `PRIVSEP VM RELAY NETNS OK` marker on the outer log.

/// The success marker the CI gate greps (printed on the OUTER process's stdout).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
const NETNS_MARKER: &str = "PRIVSEP VM RELAY NETNS OK";

/// Grandchild probe verdicts (reported via `_exit` code, like `sandbox_live.rs`'s probes).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
mod netns_probe_codes {
    pub const CONTAINED: i32 = 70; // netns ON: UDP egress DENIED, accept+AF_UNIX OK, TCP F1-denied
    pub const UDP_ESCAPED: i32 = 71; // UDP egress SUCCEEDED (the mutation signal / a containment hole)
    pub const UNIX_BLOCKED: i32 = 72; // AF_UNIX dial blocked — the vsock-dial shape would break
    pub const ACCEPT_BLOCKED: i32 = 73; // accept() on the inherited root-netns listener failed
    pub const TCP_ESCAPED: i32 = 74; // TCP egress SUCCEEDED (an F1 hole)
    pub const SETUP_FAILED: i32 = 75; // socket/plumbing failure (not a verdict)
    pub const INSTALL_FAILED: i32 = 76; // the relay profile did not install Enforced
    pub const UNSHARE_FAILED: i32 = 77; // unshare(CLONE_NEWNET) failed (no CAP_SYS_ADMIN?)
    pub const CAPDROP_FAILED: i32 = 78; // drop_all_capabilities failed (load-bearing SECBIT)
}

/// Fork ONE grandchild that stands in for the contained relay: optionally enter the empty netns, drop
/// ALL capabilities, install the relay's Enforced profile, then exercise the relay's four network
/// shapes against the real kernel and `_exit` a [`netns_probe_codes`] verdict. Returns the exit code.
/// The profile is derived in the PARENT (minimising post-fork allocation, as `probe_relay_net` does).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn fork_netns_grandchild(
    netns: bool,
    listener_fd: i32,
    uds_c: &std::ffi::CStr,
    exe: &std::path::Path,
    tcp_port: u16,
) -> i32 {
    use netns_probe_codes as code;

    let uds = std::path::PathBuf::from(uds_c.to_str().expect("utf-8 uds path"));
    let profile = boatramp_server::sandbox::derive_relay_profile(exe, &uds);

    // SAFETY: a single selected test ⇒ no concurrent harness thread allocating at the fork instant
    // (the malloc-after-fork hazard) — the SAME assumption `sandbox_live.rs`'s fork-probes rely on.
    let pid = unsafe { libc::fork() };
    assert!(
        pid >= 0,
        "fork() failed: {}",
        std::io::Error::last_os_error()
    );
    if pid == 0 {
        // ---- the grandchild: set up the relay's containment, then probe egress ----
        // (1) MED-1: enter the empty netns (the production primitive) when this is the ON arm.
        if netns && boatramp_server::sandbox::enter_empty_netns().is_err() {
            unsafe { libc::_exit(code::UNSHARE_FAILED) };
        }
        // (2) INFO: drop ALL capabilities (incl CAP_NET_RAW) — the production primitives, both arms:
        //     the prctl bounding/securebits drop THEN the in-process capset effective-cap clear (the
        //     relay never execs, so the effective set must be cleared here, exactly as the relay does).
        if boatramp_server::sandbox::drop_all_capabilities().is_err()
            || boatramp_server::sandbox::clear_current_capabilities().is_err()
        {
            unsafe { libc::_exit(code::CAPDROP_FAILED) };
        }
        // (3) F1 + the rest: install the relay's Enforced profile (both arms — so the ONLY difference
        //     between ON and OFF is the netns, isolating it as the UDP-egress container).
        match boatramp_server::sandbox::linux::install_derived(&profile) {
            Ok(boatramp_server::sandbox::SandboxStatus::Enforced) => {}
            _ => unsafe { libc::_exit(code::INSTALL_FAILED) },
        }

        // (a) accept() the connection the parent queued on the INHERITED (root-netns) listener fd —
        //     proves a socket keeps its creation netns (the inherited-listener-accept correctness point).
        let afd = unsafe { libc::accept(listener_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if afd < 0 {
            unsafe { libc::_exit(code::ACCEPT_BLOCKED) };
        }
        unsafe { libc::close(afd) };

        // (b) AF_UNIX connect() to the pathname vsock-UDS shape — must work from inside the netns.
        let ufd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if ufd < 0 {
            unsafe { libc::_exit(code::SETUP_FAILED) };
        }
        // SAFETY: a zeroed sockaddr_un filled with the NUL-terminated pathname.
        let mut uaddr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        uaddr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = uds_c.to_bytes_with_nul();
        if bytes.len() > uaddr.sun_path.len() {
            unsafe { libc::_exit(code::SETUP_FAILED) };
        }
        for (dst, &b) in uaddr.sun_path.iter_mut().zip(bytes.iter()) {
            *dst = b as libc::c_char;
        }
        let urc = unsafe {
            libc::connect(
                ufd,
                &uaddr as *const libc::sockaddr_un as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        unsafe { libc::close(ufd) };
        if urc != 0 {
            unsafe { libc::_exit(code::UNIX_BLOCKED) };
        }

        // (c) UDP egress to loopback (the MED-1 pivot): ON ⇒ the empty netns has no route, so sendto
        //     must FAIL (ENETUNREACH); OFF ⇒ the SAME sendto reaches loopback and SUCCEEDS.
        let udp_egressed = {
            let dfd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
            if dfd < 0 {
                unsafe { libc::_exit(code::SETUP_FAILED) };
            }
            // SAFETY: a zeroed sockaddr_in for 127.0.0.1:9 (the discard port) in network byte order.
            let mut daddr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            daddr.sin_family = libc::AF_INET as libc::sa_family_t;
            daddr.sin_port = 9u16.to_be();
            daddr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            let payload = b"x";
            let n = unsafe {
                libc::sendto(
                    dfd,
                    payload.as_ptr() as *const libc::c_void,
                    payload.len(),
                    0,
                    &daddr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            unsafe { libc::close(dfd) };
            n >= 0
        };

        // (d) TCP egress to the live loopback listener — F1 (Landlock AccessNet) must DENY it in BOTH
        //     arms (the profile is installed in both), so a SUCCESS here is an F1 hole.
        let tcp_egressed = {
            let tfd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            if tfd < 0 {
                unsafe { libc::_exit(code::SETUP_FAILED) };
            }
            // SAFETY: a zeroed sockaddr_in for 127.0.0.1:tcp_port in network byte order.
            let mut taddr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            taddr.sin_family = libc::AF_INET as libc::sa_family_t;
            taddr.sin_port = tcp_port.to_be();
            taddr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            let rc = unsafe {
                libc::connect(
                    tfd,
                    &taddr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            unsafe { libc::close(tfd) };
            rc == 0
        };

        if tcp_egressed {
            unsafe { libc::_exit(code::TCP_ESCAPED) };
        }
        if udp_egressed {
            unsafe { libc::_exit(code::UDP_ESCAPED) };
        }
        unsafe { libc::_exit(code::CONTAINED) };
    }
    // ---- the parent: reap the grandchild + decode its exit code ----
    let mut status: libc::c_int = 0;
    let r = unsafe { libc::waitpid(pid, &mut status as *mut libc::c_int, 0) };
    assert_eq!(
        r,
        pid,
        "waitpid() failed: {}",
        std::io::Error::last_os_error()
    );
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}

/// Run the MED-1 fork-probe (we already hold CAP_SYS_ADMIN here) and print the marker on success.
/// Mutation-verified: the netns-ON arm must be CONTAINED (UDP denied) and the netns-OFF arm must be
/// UDP_ESCAPED (UDP succeeds) — so the netns is demonstrably the thing containing UDP egress.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn run_relay_netns_probe_and_report() {
    use netns_probe_codes as code;
    use std::os::fd::AsRawFd;

    // The relay's REAL sequence is netns → drop ALL caps → install_derived, so the profile's Landlock
    // PathFd grants are opened by a CAPLESS uid-0 process. In production the binary + the vsock-UDS
    // runtime dir live under world-traversable roots (/usr, /nix/store, the runtime temp dir), so a
    // capless root can O_PATH-open them. This harness, though, lives under a `0700` home that a capless
    // root (no CAP_DAC_READ_SEARCH) cannot traverse — the SAME constraint the container gate handles by
    // staging under world-traversable `/var/lib`. So we give the test's relay profile world-traversable
    // `/tmp` FS grants (a stand-in exe + the real probe UDS); the probe never execs the exe, so any file
    // suffices. This keeps the faithful capdrop-BEFORE-install order while letting the capless grandchild
    // open its grants.
    let exe = std::path::PathBuf::from(format!("/tmp/br-relay-netns-exe-{}", std::process::id()));
    let _ = std::fs::write(&exe, b"stand-in exe for the relay execute-pin grant\n");
    // Root-netns setup, held for the whole probe: a live loopback TCP listener (the inherited-listener
    // shape) + a pathname AF_UNIX listener (the vsock-UDS dial shape).
    let tcp = TcpListener::bind("127.0.0.1:0").expect("bind loopback TCP listener (root netns)");
    let tcp_port = tcp.local_addr().expect("listener addr").port();
    let uds_path =
        std::path::PathBuf::from(format!("/tmp/br-relay-netns-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&uds_path);
    let _uds =
        std::os::unix::net::UnixListener::bind(&uds_path).expect("bind AF_UNIX probe listener");
    let uds_c = std::ffi::CString::new(uds_path.to_str().expect("utf-8 uds path")).expect("no NUL");

    // ON arm: queue a connection for its accept(), then probe WITH the empty netns.
    let client_on = TcpStream::connect(("127.0.0.1", tcp_port)).expect("queue a conn (ON)");
    let code_on = fork_netns_grandchild(true, tcp.as_raw_fd(), &uds_c, &exe, tcp_port);
    drop(client_on);
    // OFF arm (mutation): queue another connection, probe WITHOUT the netns.
    let client_off = TcpStream::connect(("127.0.0.1", tcp_port)).expect("queue a conn (OFF)");
    let code_off = fork_netns_grandchild(false, tcp.as_raw_fd(), &uds_c, &exe, tcp_port);
    drop(client_off);

    let _ = std::fs::remove_file(&uds_path);
    let _ = std::fs::remove_file(&exe);

    assert_eq!(
        code_on,
        code::CONTAINED,
        "with the empty netns, the relay stand-in must find UDP egress DENIED (ENETUNREACH) while \
         accept()ing the inherited root-netns listener and dialing the AF_UNIX vsock-UDS shape, with \
         TCP still F1-denied; grandchild exit was {code_on} ({}=UDP escaped the netns, {}=AF_UNIX dial \
         blocked, {}=inherited-listener accept blocked, {}=TCP escaped F1, {}=setup, {}=profile not \
         Enforced, {}=unshare failed (CAP_SYS_ADMIN?), {}=capdrop failed)",
        code::UDP_ESCAPED,
        code::UNIX_BLOCKED,
        code::ACCEPT_BLOCKED,
        code::TCP_ESCAPED,
        code::SETUP_FAILED,
        code::INSTALL_FAILED,
        code::UNSHARE_FAILED,
        code::CAPDROP_FAILED,
    );
    assert_eq!(
        code_off,
        code::UDP_ESCAPED,
        "MUTATION: WITHOUT the empty-netns step, the SAME UDP sendto to loopback must SUCCEED \
         (F1/Landlock AccessNet governs only TCP, not UDP) — proving the netns is the thing that \
         contains UDP egress, not a broken harness; grandchild exit was {code_off} ({}=still contained \
         without the netns, so the mutation is NOT exercising the real difference)",
        code::CONTAINED,
    );
    println!(
        "{NETNS_MARKER}: the netless VM relay stand-in, inside a FRESH EMPTY (loopback-only) network \
         namespace with ALL capabilities dropped (incl CAP_NET_RAW) and its Enforced least-authority \
         profile installed, DENIED UDP egress to loopback (ENETUNREACH) and kept TCP F1-denied, while \
         still accept()ing the inherited root-netns listener fd and dialing the AF_UNIX vsock-UDS \
         shape; WITHOUT the netns step the SAME UDP egress SUCCEEDED (mutation-verified on the real \
         kernel)."
    );
}

/// MED-1 live gate: the VM relay's empty-network-namespace egress containment (UDP closed, TCP/F1
/// closed, raw/packet closed) while the inherited listener + the AF_UNIX vsock dial still work —
/// mutation-verified (remove the netns ⇒ UDP egress reopens). Self-elevates via `sudo -n` for the
/// CAP_SYS_ADMIN `unshare(CLONE_NEWNET)` needs (the SAME passwordless-sudo pattern the container gate
/// uses); on a box without passwordless sudo it SKIPS with a clear note rather than failing.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live/privileged: proves the VM relay's empty-netns UDP-egress containment against the \
            real kernel (MED-1), mutation-verified; self-elevates via `sudo -n` for CAP_SYS_ADMIN; run \
            via --include-ignored in the `live gate (privsep)` job"]
fn relay_empty_netns_contains_udp_egress() {
    // Already privileged (the sudo re-exec below, or a harness run under sudo on lighthouse): run it.
    if process_is_root() {
        run_relay_netns_probe_and_report();
        return;
    }
    // Unprivileged: re-exec THIS one test under passwordless `sudo -n` to gain CAP_SYS_ADMIN. We do
    // NOT pass env through sudo (strict sudoers scrub it) — the root re-exec detects its own euid.
    let exe = std::env::current_exe().expect("resolve the test binary path for the sudo re-exec");
    let out = match Command::new("sudo")
        .arg("-n")
        .arg(&exe)
        .arg("--ignored")
        .arg("--exact")
        .arg("relay_empty_netns_contains_udp_egress")
        .arg("--nocapture")
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!(
                "PRIVSEP VM RELAY NETNS SKIPPED: could not invoke `sudo -n` to gain CAP_SYS_ADMIN for \
                 the empty-netns probe ({e}); on CI/lighthouse (passwordless sudo) this runs for real."
            );
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // No passwordless sudoers rule ⇒ a clear SKIP, not a failure (a dev box without it shouldn't red
    // the suite; CI runners + lighthouse DO have it and run the real probe).
    if !stdout.contains(NETNS_MARKER)
        && (stderr.contains("a password is required")
            || stderr.contains("a terminal is required")
            || stderr.contains("sudo: "))
    {
        eprintln!(
            "PRIVSEP VM RELAY NETNS SKIPPED: `sudo -n` could not elevate (no passwordless sudoers?). \
             stderr: {stderr}"
        );
        return;
    }
    assert!(
        stdout.contains(NETNS_MARKER),
        "the root (sudo -n) re-exec of the empty-netns probe did not report success.\nexit: {:?}\n\
         --- child stdout ---\n{stdout}\n--- child stderr ---\n{stderr}",
        out.status.code(),
    );
    // Surface the marker on THIS (outer) process's stdout so the CI gate greps it on the outer log.
    println!(
        "{NETNS_MARKER} (via sudo -n re-exec; see the child's probe detail above if captured)"
    );
}

// =============================================================================
// VM RELAY — PATHNAME-AF_UNIX egress containment (INFO-1), a FRESH-EMPTY-netns + MINIMAL mount-ns
// pivot_root. Scoped privsep VM substrate, S1 follow-up from the F1/F2 Security review (2026-11-18).
// =============================================================================
//
// The F1/F2 Security review left one open question: the empty netns (MED-1) closes all IP egress and
// every ABSTRACT-namespace AF_UNIX socket, but a **pathname** AF_UNIX socket is NOT netns-scoped, and
// Landlock's `AccessFs` does not mediate `connect(2)` to a UDS (the relay's dir-grant governs the
// install's O_PATH opens, not the kernel's `unix_find_other` path walk). So: does the relay's narrow
// Landlock FS view (own binary + the one vsock dir) ALSO block an out-of-view pathname-UDS `connect()`
// (e.g. to `/run/docker.sock`, a dbus/systemd/postgres socket) for a local pivot — or is that pivot
// OPEN?
//
// This gate SETTLES it empirically against the real kernel AND proves the fix, in ONE mutation-verified
// probe. BOTH arms hold the netns + the dropped caps + the Enforced relay profile CONSTANT; the ONLY
// difference is the minimal mount-ns (`sandbox::enter_minimal_mount_ns`):
//   • arm A (mount-ns ON  — the production relay's full containment): the out-of-view host UDS must be
//     UNREACHABLE (`connect` DENIED, ENOENT — the pivot_root minimal root holds no host UDS path),
//     while the IN-view vsock dial + the inherited-listener accept still work.
//   • arm B (mount-ns OFF — the MUTATION, = netns + caps + Landlock dir-view ALONE): the SAME out-of-
//     view `connect` must SUCCEED. This is the empirical answer to the open question — the pivot IS
//     open under the Landlock dir-view alone — AND it proves the mount-ns is the load-bearing wall that
//     closes it (not a broken harness).
//
// Reuses the SAME production primitives the relay uses (`enter_empty_netns` + `enter_minimal_mount_ns`
// + `drop_all_capabilities`/`clear_current_capabilities` + `derive_relay_profile`), so the gate and the
// production path can never drift. Self-elevates via passwordless `sudo -n` (the CAP_SYS_ADMIN the
// unshares need); the CI `live gate (privsep)` job greps the `PRIVSEP VM RELAY PATHUDS OK` marker.

/// The success marker the CI gate greps (printed on the OUTER process's stdout).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
const PATHUDS_MARKER: &str = "PRIVSEP VM RELAY PATHUDS OK";

/// Grandchild probe verdicts for the pathname-UDS gate (reported via `_exit`, like the netns gate).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
mod pathuds_probe_codes {
    pub const CONTAINED: i32 = 80; // out-of-view pathname-UDS connect DENIED (the mount-ns closed it)
    pub const ESCAPED: i32 = 81; // out-of-view connect SUCCEEDED (pivot open / the mutation signal)
    pub const UNIX_BLOCKED: i32 = 82; // the IN-view vsock dial failed (the mount-ns broke the legit dial)
    pub const ACCEPT_BLOCKED: i32 = 83; // accept() on the inherited root-netns listener failed
    pub const SETUP_FAILED: i32 = 84; // socket/plumbing failure (not a verdict)
    pub const INSTALL_FAILED: i32 = 85; // the relay profile did not install Enforced
    pub const UNSHARE_FAILED: i32 = 86; // enter_empty_netns failed (no CAP_SYS_ADMIN?)
    pub const MOUNTNS_FAILED: i32 = 87; // enter_minimal_mount_ns failed (the pivot_root wall)
    pub const CAPDROP_FAILED: i32 = 88; // drop/clear capabilities failed
}

/// `connect(2)` a pathname `AF_UNIX` socket; returns whether the connect SUCCEEDED. Shared by the
/// in-view vsock dial and the out-of-view pivot probe (no post-fork allocation — a stack `sockaddr_un`).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn try_connect_pathname_uds(path_c: &std::ffi::CStr) -> bool {
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return false;
    }
    // SAFETY: a zeroed sockaddr_un filled with the NUL-terminated pathname (bounds-checked).
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path_c.to_bytes_with_nul();
    if bytes.len() > addr.sun_path.len() {
        unsafe { libc::close(fd) };
        return false;
    }
    for (dst, &b) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = b as libc::c_char;
    }
    let rc = unsafe {
        libc::connect(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    unsafe { libc::close(fd) };
    rc == 0
}

/// Fork ONE grandchild standing in for the contained relay: enter the empty netns, OPTIONALLY enter the
/// minimal mount-ns (`mount_ns`), drop ALL caps, install the Enforced relay profile, then (a) dial the
/// IN-view vsock UDS, (b) accept() the inherited listener, (c) attempt the OUT-of-view pathname-UDS
/// `connect()` — `_exit`ing a [`pathuds_probe_codes`] verdict. The profile is derived in the PARENT.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn fork_pathuds_grandchild(
    mount_ns: bool,
    listener_fd: i32,
    uds: &std::path::Path,
    exe: &std::path::Path,
    out_of_view_c: &std::ffi::CStr,
) -> i32 {
    use pathuds_probe_codes as code;

    let profile = boatramp_server::sandbox::derive_relay_profile(exe, uds);
    let vsock_dir = uds
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| uds.to_path_buf());
    let uds_c = match std::ffi::CString::new(uds.to_str().expect("utf-8 uds path")) {
        Ok(c) => c,
        Err(_) => return code::SETUP_FAILED,
    };

    // SAFETY: a single selected test ⇒ no concurrent harness thread allocating at the fork instant (the
    // SAME assumption the netns gate + `sandbox_live.rs`'s fork-probes rely on).
    let pid = unsafe { libc::fork() };
    assert!(
        pid >= 0,
        "fork() failed: {}",
        std::io::Error::last_os_error()
    );
    if pid == 0 {
        // (1) MED-1 egress wall — the empty netns (the production primitive), in BOTH arms.
        if boatramp_server::sandbox::enter_empty_netns().is_err() {
            unsafe { libc::_exit(code::UNSHARE_FAILED) };
        }
        // (2) INFO-1 — the minimal mount-ns pivot_root, ONLY in arm A (the sole difference between arms).
        if mount_ns && boatramp_server::sandbox::enter_minimal_mount_ns(exe, &vsock_dir).is_err() {
            unsafe { libc::_exit(code::MOUNTNS_FAILED) };
        }
        // (3) INFO — drop ALL capabilities (prctl bounding/securebits THEN the in-process capset clear).
        if boatramp_server::sandbox::drop_all_capabilities().is_err()
            || boatramp_server::sandbox::clear_current_capabilities().is_err()
        {
            unsafe { libc::_exit(code::CAPDROP_FAILED) };
        }
        // (4) Install the relay's Enforced profile (both arms — so the ONLY difference is the mount-ns).
        match boatramp_server::sandbox::linux::install_derived(&profile) {
            Ok(boatramp_server::sandbox::SandboxStatus::Enforced) => {}
            _ => unsafe { libc::_exit(code::INSTALL_FAILED) },
        }

        // (a) IN-view vsock dial — must still work in BOTH arms (arm A binds the vsock dir into the
        //     minimal root). A failure here means the mount-ns broke the legitimate guest dial.
        if !try_connect_pathname_uds(&uds_c) {
            unsafe { libc::_exit(code::UNIX_BLOCKED) };
        }
        // (b) inherited root-netns listener accept() — a socket keeps its creation netns + is fd-based,
        //     so it survives both the netns and the pivot_root.
        let afd = unsafe { libc::accept(listener_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if afd < 0 {
            unsafe { libc::_exit(code::ACCEPT_BLOCKED) };
        }
        unsafe { libc::close(afd) };

        // (c) THE PROBE: `connect()` an OUT-of-view host pathname-UDS. arm A (mount-ns) ⇒ the path does
        //     not resolve in the minimal root ⇒ DENIED (CONTAINED). arm B (no mount-ns) ⇒ it resolves on
        //     the host tree + is DAC-reachable (root owner) and Landlock does not mediate UDS connect ⇒
        //     SUCCEEDS (ESCAPED) — the empirical "pivot is open under the dir-view alone" signal.
        if try_connect_pathname_uds(out_of_view_c) {
            unsafe { libc::_exit(code::ESCAPED) };
        }
        unsafe { libc::_exit(code::CONTAINED) };
    }
    // ---- the parent: reap the grandchild + decode its exit code ----
    let mut status: libc::c_int = 0;
    let r = unsafe { libc::waitpid(pid, &mut status as *mut libc::c_int, 0) };
    assert_eq!(
        r,
        pid,
        "waitpid() failed: {}",
        std::io::Error::last_os_error()
    );
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}

/// Run the INFO-1 fork-probe (we already hold CAP_SYS_ADMIN here) and print the marker on success.
/// Mutation-verified: arm A (mount-ns ON) must be CONTAINED (out-of-view UDS connect DENIED) and arm B
/// (mount-ns OFF) must be ESCAPED (the SAME connect SUCCEEDS) — settling that the pathname-UDS pivot is
/// open under the Landlock dir-view alone, and that the minimal mount-ns is the wall that closes it.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn run_relay_pathuds_probe_and_report() {
    use pathuds_probe_codes as code;
    use std::os::fd::AsRawFd;

    // Stage under root-owned `/run` (a 0755 tmpfs): the capless uid-0 grandchild traverses it as OWNER
    // (no CAP_DAC_READ_SEARCH needed), so the relay profile's PathFd grants (the stand-in exe + the
    // vsock dir) O_PATH-open, mirroring production (`/run/boatramp-vm`, root-owned 0700). A dedicated
    // per-run gate dir holds the exe + the IN-view vsock dir; the OUT-of-view pivot UDS sits directly
    // under `/run` (the realistic `/run/docker.sock`-style host-daemon socket location).
    let gate_dir = std::path::PathBuf::from(format!("/run/br-pathuds-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&gate_dir);
    std::fs::create_dir_all(&gate_dir).expect("create the pathuds gate dir under /run");
    let exe = gate_dir.join("exe");
    std::fs::write(&exe, b"stand-in exe for the relay execute-pin grant\n")
        .expect("write stand-in exe");
    let vsock_dir = gate_dir.join("vsk");
    std::fs::create_dir_all(&vsock_dir).expect("create the in-view vsock dir");
    let uds_path = vsock_dir.join("vsock.sock");
    let _ = std::fs::remove_file(&uds_path);

    // Root-netns setup, held for the whole probe: a live loopback TCP listener (the inherited-listener
    // shape), the IN-view AF_UNIX vsock listener, and the OUT-of-view pivot AF_UNIX listener.
    let tcp = TcpListener::bind("127.0.0.1:0").expect("bind loopback TCP listener (root netns)");
    let tcp_port = tcp.local_addr().expect("listener addr").port();
    let _in_view =
        std::os::unix::net::UnixListener::bind(&uds_path).expect("bind in-view vsock listener");

    let out_of_view =
        std::path::PathBuf::from(format!("/run/br-pathuds-pivot-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&out_of_view);
    let _pivot = std::os::unix::net::UnixListener::bind(&out_of_view)
        .expect("bind the out-of-view pivot UDS (a /run host-socket stand-in)");
    let out_of_view_c =
        std::ffi::CString::new(out_of_view.to_str().expect("utf-8 pivot path")).expect("no NUL");

    // arm A (mount-ns ON): queue a connection for the inherited accept(), then probe WITH the mount-ns.
    let client_on = TcpStream::connect(("127.0.0.1", tcp_port)).expect("queue a conn (arm A)");
    let code_on = fork_pathuds_grandchild(true, tcp.as_raw_fd(), &uds_path, &exe, &out_of_view_c);
    drop(client_on);
    // arm B (mount-ns OFF — the MUTATION): queue another connection, probe WITHOUT the mount-ns.
    let client_off = TcpStream::connect(("127.0.0.1", tcp_port)).expect("queue a conn (arm B)");
    let code_off = fork_pathuds_grandchild(false, tcp.as_raw_fd(), &uds_path, &exe, &out_of_view_c);
    drop(client_off);

    let _ = std::fs::remove_dir_all(&gate_dir);
    let _ = std::fs::remove_file(&out_of_view);

    assert_eq!(
        code_on,
        code::CONTAINED,
        "with the minimal mount-ns, the relay stand-in must find the OUT-of-view host pathname-UDS \
         connect DENIED (the pivot_root minimal root holds no host UDS path) while still dialing the \
         IN-view vsock UDS + accept()ing the inherited listener; grandchild exit was {code_on} \
         ({}=pivot ESCAPED the mount-ns, {}=in-view vsock dial blocked, {}=inherited accept blocked, \
         {}=setup, {}=profile not Enforced, {}=netns unshare failed, {}=mount-ns pivot_root failed, \
         {}=capdrop failed)",
        code::ESCAPED,
        code::UNIX_BLOCKED,
        code::ACCEPT_BLOCKED,
        code::SETUP_FAILED,
        code::INSTALL_FAILED,
        code::UNSHARE_FAILED,
        code::MOUNTNS_FAILED,
        code::CAPDROP_FAILED,
    );
    assert_eq!(
        code_off,
        code::ESCAPED,
        "MUTATION / empirical settlement: WITHOUT the minimal mount-ns step (netns + dropped caps + the \
         Enforced Landlock dir-view ALONE), the SAME out-of-view host pathname-UDS connect must SUCCEED \
         — proving (1) the pathname-UDS pivot IS open under the Landlock dir-view alone (AccessFs does \
         not mediate UDS connect, and pathname UDS are not netns-scoped) and (2) the mount-ns is the \
         thing that closes it, not a broken harness; grandchild exit was {code_off} ({}=still contained \
         without the mount-ns, so the mutation is NOT exercising the real difference)",
        code::CONTAINED,
    );
    println!(
        "{PATHUDS_MARKER}: the netless VM relay stand-in, inside the empty netns with ALL capabilities \
         dropped and its Enforced least-authority profile installed, had its OUT-of-view host pathname-\
         AF_UNIX `connect()` DENIED by the minimal mount-ns pivot_root root (which holds only the own \
         binary + the one vsock dir) while still dialing the IN-view vsock UDS + accept()ing the \
         inherited listener; WITHOUT the mount-ns the SAME connect SUCCEEDED (so the Landlock dir-view \
         alone does NOT close the pathname-UDS pivot — mutation-verified on the real kernel)."
    );
}

/// INFO-1 live gate: the VM relay's minimal mount-ns `pivot_root` closes the PATHNAME-AF_UNIX local-
/// pivot surface (connect to an out-of-view host UDS DENIED) that the empty netns + the Landlock dir-
/// view do NOT — mutation-verified (remove the mount-ns ⇒ the out-of-view connect reopens), which also
/// empirically SETTLES that the pivot is open under the dir-view alone. Self-elevates via `sudo -n` for
/// the CAP_SYS_ADMIN the unshares need; on a box without passwordless sudo it SKIPS with a clear note.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live/privileged: proves the VM relay's minimal mount-ns pathname-UDS-pivot containment \
            against the real kernel (INFO-1), mutation-verified; self-elevates via `sudo -n` for \
            CAP_SYS_ADMIN; run via --include-ignored in the `live gate (privsep)` job"]
fn relay_mount_ns_contains_pathname_uds_pivot() {
    // Already privileged (the sudo re-exec below, or a harness run under sudo on lighthouse): run it.
    if process_is_root() {
        run_relay_pathuds_probe_and_report();
        return;
    }
    // Unprivileged: re-exec THIS one test under passwordless `sudo -n` to gain CAP_SYS_ADMIN.
    let exe = std::env::current_exe().expect("resolve the test binary path for the sudo re-exec");
    let out = match Command::new("sudo")
        .arg("-n")
        .arg(&exe)
        .arg("--ignored")
        .arg("--exact")
        .arg("relay_mount_ns_contains_pathname_uds_pivot")
        .arg("--nocapture")
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!(
                "PRIVSEP VM RELAY PATHUDS SKIPPED: could not invoke `sudo -n` to gain CAP_SYS_ADMIN for \
                 the mount-ns probe ({e}); on CI/lighthouse (passwordless sudo) this runs for real."
            );
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stdout.contains(PATHUDS_MARKER)
        && (stderr.contains("a password is required")
            || stderr.contains("a terminal is required")
            || stderr.contains("sudo: "))
    {
        eprintln!(
            "PRIVSEP VM RELAY PATHUDS SKIPPED: `sudo -n` could not elevate (no passwordless sudoers?). \
             stderr: {stderr}"
        );
        return;
    }
    assert!(
        stdout.contains(PATHUDS_MARKER),
        "the root (sudo -n) re-exec of the mount-ns pathname-UDS probe did not report success.\nexit: \
         {:?}\n--- child stdout ---\n{stdout}\n--- child stderr ---\n{stderr}",
        out.status.code(),
    );
    // Surface the marker on THIS (outer) process's stdout so the CI gate greps it on the outer log.
    println!(
        "{PATHUDS_MARKER} (via sudo -n re-exec; see the child's probe detail above if captured)"
    );
}

// =============================================================================
// PHASE-5 P5-2 — node SELF-HOSTING read plane: WIRED LIVE on the lightweight substrates,
//                VM data-holder still REFUSED.
// =============================================================================
//
// Phase-5 ("self-hosting") makes the node serve its OWN serve path UNDER the privsep composition, not
// only guest workloads. P5-2 — the READ-PLANE increment — wires the authority-scoped node app router
// LIVE on the backend serve path: under `node_serve = node-self-host` a `backend.*` data-holder
// instance on a LIGHTWEIGHT, shared-net substrate (`os-process` / `container`) serves the node's own
// READ data plane (classify → authority-scoped route → a real control-plane KV read), replacing the
// Phase-1 `MinimalHandler` stub. The VM data-holder stays REFUSED (design §3a): a `backend.*` on
// `substrate: vm` is refused fail-closed (the structural S2 scope lint `VmInstanceOutsideApprovedScope`
// at `plan_root`, plus the P5-2 defence-in-depth `NodeSelfHostVmDataHolder` gate).
//
// Two gates below, both `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]` and run
// by the CI `live gate (privsep)` job via `--include-ignored`:
//   (A) `privsep_node_self_host_vm_data_holder_refused_end_to_end` (marker
//       `PRIVSEP NODE SELF-HOST VM DATA-HOLDER REFUSED OK`): a node-self-host composition that puts a
//       `backend.*` data-holder on `vm` is REFUSED fail-closed before any spawn, never served.
//   (B) `privsep_node_self_host_read_plane_serves_end_to_end` (marker
//       `PRIVSEP NODE SELF-HOST READ-PLANE OK`): a node-self-host composition with the data-holder on
//       `os-process` serves a REAL read-plane response (the authority-scoped router ran live — the body
//       is the node read-plane result, NOT the `Phase 1 minimal serve` stub).
//   (C) `privsep_node_self_host_write_plane_serves_end_to_end` (marker
//       `PRIVSEP NODE SELF-HOST WRITE-PLANE OK`, P5-3): the node stands up + serves only after `core`'s
//       boot WRITE-plane self-validation mutated the control-plane store (durable put + checkpoint + GC
//       + read-back + delete) under Landlock with NO EACCES; then a client PUT fail-closes `503` via
//       the INFO-2 decomposition (the backend.kv write sub-op is held, the control.admin-api authorize
//       sub-op is unreachable → the WHOLE request fails closed).
//   (D) `privsep_node_self_host_control_mutation_serves_end_to_end` (marker
//       `PRIVSEP NODE SELF-HOST CONTROL-MUTATION OK`, P5-3-serve): a node-self-host composition whose
//       `core` holds BOTH control.admin-api AND backend.kv SERVES an AUTHORIZED client control-plane
//       mutation (a trust-root-signed cnf-bound `publisher@acme/blog` role token + a per-call PoP bound
//       to the mutation) — 200, with the deploy/routing write LANDING under core's backend.kv Landlock
//       profile (a read-plane `GET Host: served.example` then resolves) — while a FORGED principal
//       (token not trust-root-signed) and a MISSING-PoP mutation are BOTH refused fail-closed 503. The
//       client→control-plane-write authz chain (end-principal verification + PoP + default-deny RBAC),
//       the highest-stakes privsep delta — the positive AND the negative.
//
// LIVE-GATE PROVENANCE: these were authored + compile-checked (musl clippy, `-D warnings`) on the
// authoring host; the `backend.kv` control-plane store opening + reading (P5-2, gate B) AND mutating
// (P5-3, gate C) under the derived per-capability Landlock profile is the biggest self-host unknown
// (design §5) and MUST be validated on lighthouse (Linux + `sandbox`) before any cut — a write/
// compaction/GC `EPERM` would FailNodeClosed (gate C's "exited early" panic), which is exactly what the
// live gate exists to surface. Gate C was lighthouse-validated (kernel 6.12.67, Landlock active):
// `instance=core status=Enforced seccomp_allow=193 ro=12 rw=8`, then "control-plane write plane
// self-validated under the backend.kv Landlock/seccomp profile (durable put + checkpoint + GC +
// read-back + delete, no fail-closed EACCES)", then the marker — `test result: ok. 1 passed`.

/// The VM-data-holder refusal marker (mirrors `privsep::NODE_SELF_HOST_VM_DATA_HOLDER_MARKER`; a
/// literal here so a drift in the const is caught by the gate).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
const NODE_SELF_HOST_VM_DATA_HOLDER_MARKER: &str = "PRIVSEP_NODE_SELF_HOST_VM_DATA_HOLDER_REFUSED";

/// (A) Live fail-closed gate for the **P5-2 VM data-holder refusal**: a `node_serve: node-self-host`
/// composition that places a `backend.*` DATA-HOLDER on `substrate: vm` must be REFUSED by the root
/// fail-closed, before any instance is spawned and before anything serves (design §3a — the VM
/// data-holder's egress/secret-blindness problem is the owner-gated P5-5 question). Proves it
/// end-to-end: `boatramp __root` resolves the topology, runs its screens + lints, refuses (the
/// structural S2 scope lint `VmInstanceOutsideApprovedScope` fires at `plan_root` step 2b-vm, ahead of
/// the P5-2 defence-in-depth gate at 2d), and EXITS non-zero, never binding the listener.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]` like the other live gates;
/// the CI `live gate (privsep)` job greps `PRIVSEP NODE SELF-HOST VM DATA-HOLDER REFUSED OK`, so a
/// regression that let a VM data-holder stand up — or a silent skip / compile-out — fails the merge.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition that puts a backend.* \
            data-holder on `substrate: vm`; the root must refuse fail-closed (the VM data-holder is \
            not a P5-2 shape) and exit non-zero, never serving; run via --include-ignored in the \
            `live gate (privsep)` job"]
fn privsep_node_self_host_vm_data_holder_refused_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-vm-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // A valid union==ALL composition (no forbidden co-residency), node-self-host, with the `backend.*`
    // authorities split onto their OWN `data` instance pinned to `substrate: vm` — the ONE thing to
    // refuse. `core` holds the crown jewels only (a valid P1 bundle); `data` holds the backends and is
    // a key-free non-listener VM instance → outside the approved VM scope (refused fail-closed).
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-data"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                ],
                sandbox: Derived,
                links: [],
            ),
            "data": (
                capabilities: [
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: Vm,
                links: ["to-data"],
            ),
        }},
        links: {{ "to-data": (from: "edge", to: "data", transport: Local) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the vm-data-holder privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    // The root must REFUSE and exit promptly — it never binds the listener, so a GET never connects.
    // Poll for the exit; past the deadline (or on any served 200) fail LOUD.
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Ok(Some(status)) = root.try_wait() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` did not refuse a VM `backend.*` data-holder within 20s — the P5-2 \
                 / S2 VM scope gate regressed (the node must fail closed, not stand up a VM data-holder)"
            );
        }
        if try_http_get(&format!("127.0.0.1:{port}"))
            .map(|r| r.contains("200"))
            .unwrap_or(false)
        {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "a node-self-host composition with a VM `backend.*` data-holder served a 200 — the VM \
                 data-holder MUST be refused fail-closed, never served"
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    };

    let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        !status.success(),
        "the root must EXIT NON-ZERO refusing a VM data-holder (it must not stand the node up), \
         got a success exit.\n--- root stderr ---\n{stderr}"
    );
    // The refusal fires at the structural S2 scope lint (which names the offending VM instance) OR the
    // P5-2 defence-in-depth gate (which carries the marker); accept EITHER, since both are fail-closed
    // refusals of the SAME unsafe VM data-holder shape — what matters is no spawn, no serve.
    assert!(
        stderr.contains("data")
            && (stderr.contains("VM instance")
                || stderr.contains(NODE_SELF_HOST_VM_DATA_HOLDER_MARKER)),
        "the refusal must name the offending VM data-holder (`data`) via the S2 scope lint or the \
         P5-2 {NODE_SELF_HOST_VM_DATA_HOLDER_MARKER} marker, got exit {:?}:\n--- root stderr ---\n{stderr}",
        status.code(),
    );

    // The marker the CI gate greps — reached only after the root refused the VM data-holder fail-closed.
    println!("PRIVSEP NODE SELF-HOST VM DATA-HOLDER REFUSED OK");
}

/// (B) Live SERVE gate for the **P5-2 read plane** on the lightweight `os-process` substrate: a
/// `node_serve: node-self-host` composition whose serving `core` holds `backend.kv` + is on
/// `substrate: os-process` serves a REAL read-plane response. `boatramp __root` stands up the
/// composition (sandbox Enforced in every instance), the `edge` frontend splices the accepted client fd
/// to `core`, and `core`'s authority-scoped node app router CLASSIFIES the GET → `backend.kv` read
/// surface → `Local` → opens + reads the control-plane KV and answers from the READ PLANE (not the
/// Phase-1 stub). The node's KV is empty, so a GET resolves to a `404` from the read plane — which is a
/// REAL read (not a canned 200), proving the router + read serve ran live under the sandbox.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST READ-PLANE OK`. NB the control-plane KV opening under the derived
/// Landlock profile is the biggest live-gated P5-2 unknown (design §5): an `EPERM` here FailNodeCloses
/// (the "exited early" panic below), which is exactly what this gate exists to surface.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition with a backend.kv \
            data-holder on os-process; the backend's authority-scoped router serves a REAL read-plane \
            response (not the Phase-1 stub) over the splice; run via --include-ignored in the \
            `live gate (privsep)` job"]
fn privsep_node_self_host_read_plane_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-serve-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The SAME known-valid 4-instance composition the 2-instance serve gate uses (edge/aux/ops/core:
    // union == ALL, no forbidden co-residency), with `node_serve: node-self-host` — so `core` (holding
    // backend.kv on the default os-process) serves the node's OWN read plane instead of the stub.
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host serve privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    let response = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host read-plane node did not serve a response within 25s");
        }
        // Fail-closed: if the root exited, the composition failed to stand up — most tellingly here, the
        // control-plane KV would not open under `core`'s Landlock grant (the live-gated P5-2 unknown).
        if let Ok(Some(status)) = root.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host read-plane composition \
                 failed to stand up (the backend.kv control-plane KV would not open under the derived \
                 Landlock profile? sandbox not Enforced? link/listener wiring?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    // The authority-scoped node app router ran LIVE: the body is the node READ-PLANE result (a real KV
    // read), NOT the Phase-1 `MinimalHandler` stub. An empty node KV ⇒ a 404 from the read plane.
    assert!(
        response.contains("node-self-host read plane"),
        "expected the node read-plane body (the authority-scoped router served a real read), got:\n{response}"
    );
    assert!(
        !response.contains("Phase 1 minimal serve"),
        "the node-self-host backend must NOT serve the guest-workloads stub body (the router must run \
         live), got:\n{response}"
    );
    assert!(
        response.contains("404") || response.contains("200"),
        "expected a real read-plane status (404 for an empty KV, or 200 if seeded), got:\n{response}"
    );

    // The marker the CI gate greps — only reached after a real read-plane response came back over the
    // full composed, sandboxed path.
    println!("PRIVSEP NODE SELF-HOST READ-PLANE OK");
}

/// (C) Live gate for the **P5-3 control-plane WRITE plane** on the lightweight `os-process` substrate:
/// a `node_serve: node-self-host` composition whose serving `core` holds `backend.kv` STANDS UP AND
/// SERVES — which it can do only after `core`'s boot WRITE-PLANE self-validation
/// (`NodeDataPlane::validate_write_plane`) completed its REAL control-plane store MUTATION round-trip
/// (durable put ×2 + checkpoint + maintenance GC + read-back + durable delete) UNDER `core`'s per-
/// capability Landlock+seccomp profile. **This is the decisive P5-3 proof** the task demands: the
/// write/flush/compaction/GC/manifest object-store paths a READ never touches (P5-2's gate B) complete
/// with NO fail-closed EACCES under real Landlock (kernel 6.12 / ABI V5 on lighthouse). If the sandbox
/// denied a write, `build_self_host_backend_handler` returns `Err` → `core` exits → `FailNodeClosed`
/// tears `__root` down → the "exited early" panic below fires (exactly what this gate surfaces).
///
/// It ALSO proves the serve-seam INFO-2 decomposition: a client `PUT` (a mutation) decomposes into its
/// `{control.admin-api authorize, backend.kv write}` sub-ops; on `core` the `backend.kv` write sub-op
/// is HELD (`Local`) but the `control.admin-api` authorize sub-op is NEITHER held NOR reachable over
/// `core`'s single `to-core` link (it reaches only the key-free `edge` frontend) → the WHOLE request
/// fails closed `503` (never a partial serve of the held write half). The SERVED, authorized mutation
/// (end-principal re-validation + the control.admin-api→crown-jewel relay) is the remaining P5-3 work.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST WRITE-PLANE OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition with a backend.kv \
            data-holder on os-process; the node stands up only after the boot write-plane self-\
            validation mutates the control-plane store under Landlock, then a client PUT fails closed \
            via the INFO-2 decomposition; run via --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_write_plane_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-write-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The SAME known-valid 4-instance composition the read-plane gate uses (edge/aux/ops/core: union ==
    // ALL, no forbidden co-residency), with `node_serve: node-self-host` — so `core` (holding backend.kv
    // on os-process) runs the boot WRITE-plane self-validation at stand-up and serves the node's own
    // data plane. (`control.admin-api` stays on `ops`, NOT co-located with `core`'s crown jewels — the
    // crown-jewel-exclusion lint forbids that co-residency — which is exactly why a PUT's authorize
    // sub-op is unreachable from `core` and the whole mutation fails closed.)
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host write privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    // Poll a GET until the node serves. The node serves ONLY after `core` built its self-host handler,
    // which runs the boot write-plane self-validation FIRST — so a served response PROVES the real
    // control-plane store MUTATION completed under `core`'s Landlock+seccomp profile with no EACCES.
    let read_resp = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host write-plane node did not serve within 25s");
        }
        // Fail-closed: if the root exited, the composition failed to stand up — the load-bearing P5-3
        // case being that the control-plane store MUTATION self-validation hit a fail-closed EACCES
        // under `core`'s derived Landlock profile (a `backend.kv` rw-grant/path mismatch), so
        // `build_self_host_backend_handler` returned `Err` → `core` exited → FailNodeClosed.
        if let Ok(Some(status)) = root.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host WRITE-plane composition \
                 failed to stand up (the backend.kv control-plane store MUTATION self-validation would \
                 not complete under the derived Landlock profile? a write/compaction/GC EACCES? sandbox \
                 not Enforced?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    // The node is up (the boot write-plane mutation passed under Landlock) and its read plane answers a
    // real read (an empty KV ⇒ 404 from the read plane, NOT the Phase-1 stub).
    assert!(
        read_resp.contains("node-self-host read plane"),
        "expected the node read-plane body (the node stood up after the boot write-plane validation), \
         got:\n{read_resp}"
    );

    // A client control-plane MUTATION (PUT) decomposes into {control.admin-api authorize, backend.kv
    // write} (INFO-2). On `core` the write sub-op is HELD but the authorize sub-op is unreachable → the
    // WHOLE request fails closed 503, never a partial serve of the held write half.
    let put_resp = try_http_put(&addr, "node.local").expect("issue a control-plane PUT");
    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        put_resp.starts_with("HTTP/1.1 503"),
        "a client control-plane mutation must fail closed (503), got:\n{put_resp}"
    );
    assert!(
        put_resp.contains("control-plane mutation refused")
            && put_resp.contains("authorization")
            && put_resp.contains("control.admin-api"),
        "the 503 must name the unsatisfiable authorization sub-op (INFO-2 decomposition), got:\n{put_resp}"
    );
    assert!(
        !put_resp.contains("Phase 1 minimal serve"),
        "the node-self-host backend must NOT serve the guest-workloads stub, got:\n{put_resp}"
    );

    // The marker the CI gate greps — reached only after the node stood up (its boot write-plane
    // mutation completed under Landlock) AND a client mutation fail-closed via the INFO-2 decomposition.
    println!("PRIVSEP NODE SELF-HOST WRITE-PLANE OK");
}

/// (C-SQL) Live gate for the **Phase-5 `backend.sql` SELF-HOST — the SQL DATA PLANE on the lightweight
/// `os-process` substrate**: a `node_serve: node-self-host` composition whose serving `core` holds
/// `backend.sql` AND has a handler SQL data plane configured (`[handlers.bindings.sql]`, libsql local)
/// STANDS UP AND SERVES — which it can do only after `core`'s boot SQL data-plane self-validation
/// (`run_node_sql_plane_self_validation` → `validate_node_sql_plane`) OPENED the node's already-CONFIGURED
/// SQL data plane (DSN-serve) and ran an **RLS-preserving** connect + `SELECT 1` + rollback UNDER `core`'s
/// per-capability Landlock+seccomp profile. This is the SQL counterpart of the `backend.kv` write-plane
/// gate (C) and the `exec.wasmtime` engine gate: it proves the libsql open under the `backend.sql`
/// Landlock grant (`<data_dir>/handlers-sql`) + the SQLite syscalls (mmap/fsync/fcntl-lock) survive the
/// derived seccomp profile — a read/write/stub serve never exercises them. If the sandbox denied the SQL
/// open/query, `run_node_sql_plane_self_validation` returns `Err` → `core` exits → `FailNodeClosed` tears
/// `__root` down → the "exited early" panic below fires (exactly what this gate surfaces).
///
/// **DSN-serve ONLY.** The self-host `backend.sql` holder opens the node's already-configured DEFAULT SQL
/// connection; it does NOT provision, mint a role, or hold a superuser (managed-DB phase 3), and the
/// SERVED guest→backend.sql SQL relay is the surfaced remaining work. **RLS/tenant-fencing preserved:**
/// the probe reaches SQL only through the tenant-scoping `SqlBackends::database(project, site, …)` seam +
/// `SqlBackend::begin_with_gucs` (the `app.tenant_id` GUC injector for a Postgres backend), authenticated
/// by construction (a reserved probe project/site/tenant, never a client's data).
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST SQL-PLANE OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition with a backend.sql data-holder \
            (handler SQL configured) on os-process; the node stands up only after the boot SQL data-plane \
            self-validation opens the configured libsql store under the backend.sql Landlock grant and \
            runs an RLS-preserving connect + SELECT 1 + rollback; run via --include-ignored in the \
            `live gate (privsep)` job"]
fn privsep_node_self_host_sql_plane_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-sql-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let handlers_sql_dir = data_dir.join("handlers-sql");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The SAME known-valid 4-instance composition the read/write-plane gates use (edge/aux/ops/core:
    // union == ALL, no forbidden co-residency), with `node_serve: node-self-host` AND a handler SQL data
    // plane configured (`handlers.bindings.sql`, libsql single-node at `<data_dir>/handlers-sql` — which
    // is exactly the `backend.sql` Landlock grant). So `core` (holding backend.sql on os-process) runs the
    // boot SQL data-plane self-validation at stand-up: open the configured SQL under the sandbox + an
    // RLS-preserving `SELECT 1`. (`config.handlers.is_some()` is what arms the self-validation — the
    // read/write-plane gates omit the handlers section, so they are unaffected.)
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    handlers: ( bindings: ( sql: ( dir: "{handlers_sql_dir}" ) ) ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        handlers_sql_dir = handlers_sql_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host SQL privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    // Poll a GET until the node serves. The node serves ONLY after `core` ran its boot SQL data-plane
    // self-validation (gated on `config.handlers.is_some()`), which OPENED the configured libsql store
    // under `core`'s Landlock grant and ran a connect + RLS-preserving `SELECT 1` + rollback — so a
    // served response PROVES the SQL data plane stood up under `core`'s Landlock+seccomp profile.
    let read_resp = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host SQL-plane node did not serve within 25s");
        }
        // Fail-closed: if the root exited, the composition failed to stand up — the load-bearing case
        // here being that the SQL data-plane self-validation hit a fail-closed EACCES / killed syscall
        // opening the libsql store under `core`'s derived Landlock+seccomp profile (a `backend.sql`
        // rw-grant/path mismatch, or a SQLite syscall the profile kills), so
        // `run_node_sql_plane_self_validation` returned `Err` → `core` exited → FailNodeClosed.
        if let Ok(Some(status)) = root.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host SQL-plane composition \
                 failed to stand up (the backend.sql data plane would not open / answer SELECT 1 under \
                 the derived Landlock profile? a `handlers-sql` grant/path mismatch EACCES? a killed \
                 SQLite syscall? sandbox not Enforced?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    let _ = root.kill();
    let _ = root.wait();

    // The node is up — which it could only be AFTER `core`'s SQL data-plane self-validation passed under
    // Landlock — and its read plane answers a real read (an empty KV ⇒ 404 from the read plane, NOT the
    // Phase-1 stub). The read-plane body is `core`'s backend.kv surface; the SQL plane proof is the
    // stand-up itself (fail-closed before serving a byte).
    assert!(
        read_resp.contains("node-self-host read plane"),
        "expected the node read-plane body (the node stood up after the boot SQL-plane self-validation), \
         got:\n{read_resp}"
    );
    assert!(
        !read_resp.contains("Phase 1 minimal serve"),
        "the node-self-host backend must NOT serve the guest-workloads stub (the router must run live), \
         got:\n{read_resp}"
    );

    // Belt-and-braces: the self-validation created its reserved probe database under the `backend.sql`
    // grant (`<data_dir>/handlers-sql`), proving the libsql open landed inside the granted subtree (not a
    // sibling path a Landlock mismatch would have forced).
    assert!(
        handlers_sql_dir.exists(),
        "expected the libsql store directory (the backend.sql grant `{}`) to exist after the SQL \
         self-validation opened the configured store under the sandbox",
        handlers_sql_dir.display()
    );

    let _ = std::fs::remove_dir_all(&tmp);

    // The marker the CI gate greps — reached only after the node stood up (its boot SQL data-plane
    // self-validation opened the configured SQL under Landlock and ran an RLS-preserving SELECT 1) AND
    // served a real read-plane response over the full composed, sandboxed path.
    println!("PRIVSEP NODE SELF-HOST SQL-PLANE OK");
}

/// One blocking HTTP/1.1 `POST <path>` carrying a request `body` (the served SQL data-plane op carries
/// its guest statement in the body). `host` is the transport Host (the tenant the node resolves the
/// request against). Returns the raw response text.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn try_http_post_body(addr: &str, path: &str, host: &str, body: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}",
            len = body.len()
        )
        .as_bytes(),
    )?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// One blocking HTTP/1.1 `POST <path>` carrying the end-principal credential HEADERS the node's own
/// authenticated `/_node/*` serve paths require (the data plane — design §4 item 6):
/// `authorization: Bearer <token>`, the per-call `boatramp-privsep-nonce`, and the per-call
/// `boatramp-privsep-pop`. `host` is the transport Host (what the PoP binds). Returns the raw response.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[allow(clippy::too_many_arguments)]
fn try_http_post_body_authed(
    addr: &str,
    path: &str,
    host: &str,
    body: &str,
    token: &str,
    nonce: u128,
    pop: &str,
) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nauthorization: Bearer {token}\r\n\
             boatramp-privsep-nonce: {nonce}\r\nboatramp-privsep-pop: {pop}\r\n\
             Content-Length: {len}\r\nConnection: close\r\n\r\n{body}",
            len = body.len()
        )
        .as_bytes(),
    )?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// (C-SQL-DATAPLANE) Live gate for the **Phase-5 SERVED guest SQL DATA-PLANE relay UNDER the sandbox**:
/// a `node_serve: node-self-host` composition in which `backend.sql` is SPLIT onto its OWN data-holder
/// instance (`sqlholder`), reached by a relaying `relayer` (holds `backend.kv` to resolve the tenant,
/// NOT `backend.sql`) over a dedicated `BackendDataPlaneServe` link — the MEDIATED-LINK invariant. A
/// guest SQL request (`POST /_node/sql/read/t`, the statement in the body) that the public `edge`
/// parser splices inward is CLASSIFIED by `relayer`, which resolves the request's VERIFIED tenant from
/// its held `backend.kv` control plane (host→owner, the per-domain tenant tag), relays a TYPED call over
/// the dedicated link, and `sqlholder` SERVES it under that tenant (tenant-qualified `SqlBackends::database`
/// + RLS GUC + AST tenant-predicate injection) and returns ONLY that tenant's rows.
///
/// **TWO-TENANT fixture + ZERO foreign-tenant bytes (the tenancy gate).** The test PRE-SEEDS a SHARED
/// SQL keyspace — ONE table (project `shop`, site `main`) with rows for tenant `A` (`secretA`) AND tenant
/// `B` (`secretB`), distinguished only by the reserved tenant column — AND two `domain/<host>` → owner
/// mappings carrying DISTINCT per-domain tenant tags (`tenant-a.test` → tag `A`, `tenant-b.test` → tag
/// `B`), then CLOSES both stores so the forked node opens them as the sole writer. A request to
/// `tenant-a.test` must return `secretA` and NEVER `secretB`; a request to `tenant-b.test` the mirror —
/// a single-tenant fixture would be BLIND to a leak (memory: tenancy-gate-needs-a-multi-tenant-fixture).
/// The node can serve either only AFTER `sqlholder`'s boot SQL self-validation opened the configured SQL
/// under its `backend.sql` Landlock/seccomp profile — so a served, tenant-confined response PROVES the
/// SQL data plane serves end-to-end UNDER the sandbox.
///
/// **INTERNAL-ONLY + END-PRINCIPAL-AUTHENTICATED (design §4 item 6).** The `/_node/sql/*` surface is
/// reachable from the public listener, so it is DEFAULT-DENY: every served read carries a trust-root-
/// signed, cnf-bound end-principal credential (bearer context token + per-call nonce + PoP), re-validated
/// by the relayer (the SAME `authorize_local` chain as the control-plane mutation — `cose::verify` + the
/// per-call PoP bound to the request HOST + the tightened freshness bound + anti-replay + revocation + a
/// `rights_for` DEFAULT-DENY decision requiring `Site·Read` on the control-plane-resolved `shop/main`).
/// The served tenant is thus bound to the VERIFIED credential — the host it resolves from is sealed into
/// the PoP, so a compromised relayer can no longer name a foreign tenant. The gate ALSO asserts an
/// UNAUTHENTICATED request is REFUSED fail-closed (503, default-deny — never a served row). The test
/// holds the PRIVATE trust root; the node's relayer gets the PUBLIC half via `serve.auth_root_public_key`.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST SQL DATA-PLANE OK` + `PRIVSEP NODE SELF-HOST SQL DATA-PLANE AUTH OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition that SPLITS backend.sql onto \
            its own holder reached over a dedicated BackendDataPlaneServe link; pre-seeds a shared \
            two-tenant SQL table + two per-domain tenant tags, then serves a guest SQL read for each \
            tenant and asserts ZERO foreign-tenant bytes (Linux + `sandbox`); run via --include-ignored \
            in the `live gate (privsep)` job"]
fn privsep_node_self_host_sql_data_plane_serves_end_to_end() {
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{
        AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg, mint_authority_pop,
        mint_delegatable,
    };
    use boatramp_core::kv::KvOpenPolicy;
    use boatramp_core::project::DomainOwner;
    use boatramp_node::backends::{KvBackend, build_kv};
    use boatramp_server::privsep_authority::{CONTROL_MUTATION_POP_OP, control_mutation_pop_bytes};

    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-sql-dataplane-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let handlers_sql_dir = data_dir.join("handlers-sql");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The control-plane trust root (the test holds the PRIVATE half; the node's relayer gets the PUBLIC
    // half via `serve.auth_root_public_key` to re-validate the end principal) + the end principal's
    // holder key (a frontend relay never holds it). The `/_node/sql/*` surface is now INTERNAL-ONLY +
    // END-PRINCIPAL-AUTHENTICATED (design §4 item 6): a served tenant is bound to a re-validated
    // credential, NOT the `Host` header alone. A small current-thread runtime drives the async mints.
    let mint_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread runtime for the credential mints");
    let root = LocalSigner::generate(TokenAlg::Es256);
    let holder = LocalSigner::generate(TokenAlg::Es256);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Mint a cnf-bound `publisher@shop/main` role token + a per-call PoP bound to a `POST
    // /_node/sql/read/t` for `host` (the PoP seals the host, so a compromised relayer cannot name a
    // foreign tenant). `publisher` grants `Site·Read` on its target, so the resolved shop/main tenant is
    // authorized. A fresh nonce per call keeps a startup-transient retry from tripping anti-replay.
    let mint = |nonce: u128, host: &str| -> (String, String) {
        mint_rt.block_on(async {
            let claims = Claims {
                roles: vec![GrantedRole::scoped("publisher", "shop/main")],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), &root)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes("POST", "/_node/sql/read/t", host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, &holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        })
    };

    // PRE-SEED both stores on disk, then CLOSE them so the node opens them as the sole writer:
    //   (1) the control-plane KV — two `domain/<host>` → owner mappings with DISTINCT per-domain tenant
    //       tags (the verified tenant the relayer resolves host→owner); and
    //   (2) the SHARED SQL keyspace — one `shop/main` table with rows for BOTH tenants, keyed by the
    //       reserved tenant column (the AST injector confines a read to the caller's tag).
    // `build_default_sql_backends(None, &data_dir, …)` opens `<data_dir>/handlers-sql` — the SAME store
    // the node's `handlers.bindings.sql.dir` names below.
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime to pre-seed the control-plane + SQL stores");
        rt.block_on(async {
            let kv = build_kv(
                KvBackend::Slatedb,
                &data_dir,
                None,
                KvOpenPolicy::SelfHeal,
                None,
            )
            .await
            .expect("open the control-plane KV to seed domain tenant tags");
            kv.put(
                "domain/tenant-a.test",
                DomainOwner::new("shop", "main")
                    .with_context("A")
                    .to_bytes(),
            )
            .await
            .expect("seed tenant-a.test → shop/main tag A");
            kv.put(
                "domain/tenant-b.test",
                DomainOwner::new("shop", "main")
                    .with_context("B")
                    .to_bytes(),
            )
            .await
            .expect("seed tenant-b.test → shop/main tag B");
            kv.close().await.expect("close the seeded control-plane KV");

            let backends = boatramp_node::handlers::build_default_sql_backends(
                None,
                &data_dir,
                &boatramp_core::env::SystemEnv,
            )
            .await
            .expect("open the libsql SQL backends to seed the two-tenant table");
            let backend = backends
                .database("shop", "main", "")
                .await
                .expect("open shop/main");
            backend
                .run_script(
                    "CREATE TABLE t (tenant TEXT NOT NULL, v TEXT NOT NULL); \
                     INSERT INTO t (tenant, v) VALUES ('A', 'secretA'); \
                     INSERT INTO t (tenant, v) VALUES ('B', 'secretB');",
                )
                .await
                .expect("seed the shared two-tenant table");
            // Drop closes the libsql connections before the node opens the same store.
            drop(backend);
            drop(backends);
        });
    }

    // The composition: `edge` (public parser) splices inward to `relayer` (holds backend.kv+blob+
    // messaging — the co-resident data trio, resolves the tenant, NOT backend.sql) over `to-relayer`;
    // `relayer` relays the guest SQL op to `sqlholder` (holds backend.sql ONLY) over the dedicated
    // `to-sql` BackendDataPlaneServe link. `jewels` holds the 6 crown jewels; `aux`/`ops` close the
    // union. Union == ALL; no crown co-resident with a listener/exec/control; backend.sql is NOT held by
    // the relayer (the mediated-link invariant). A handler SQL data plane is configured (so both the SQL
    // self-validation AND the served relay use `<data_dir>/handlers-sql`).
    let cfg = format!(
        r#"(
    serve: (
        addr: "127.0.0.1:{port}",
        data_dir: "{data_dir}",
        auth_root_public_key: "{root_pub}",
    ),
    handlers: ( bindings: ( sql: ( dir: "{handlers_sql_dir}" ) ) ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-relayer"],
            ),
            "relayer": (
                capabilities: ["backend.kv", "backend.blob", "backend.messaging"],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-relayer", "to-sql"],
            ),
            "sqlholder": (
                capabilities: ["backend.sql"],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-sql"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "jewels": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                ],
                sandbox: Derived,
                links: [],
            ),
        }},
        links: {{
            "to-relayer": (from: "edge", to: "relayer", transport: Local, purpose: Relay),
            "to-sql": (from: "relayer", to: "sqlholder", transport: Local, purpose: BackendDataPlaneServe),
        }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        handlers_sql_dir = handlers_sql_dir.display(),
        root_pub = root.public_key().to_hex(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host SQL data-plane privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root_proc, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    // Serve each tenant's SQL read AUTHENTICATED. A fresh nonce per attempt keeps a startup-transient
    // retry (the relayer up but `sqlholder` still standing up ⇒ a relay 503 AFTER the credential verified
    // + recorded its nonce) from tripping anti-replay on the next attempt. The node serves only AFTER
    // `relayer`'s boot write-plane self-validation AND `sqlholder`'s boot SQL self-validation passed
    // under their Landlock profiles, so a served response proves the composed, sandboxed path stood up.
    let mut nonce: u128 = 0;
    let mut serve = |host: &str| -> Option<String> {
        nonce += 1;
        let (token, pop) = mint(nonce, host);
        try_http_post_body_authed(
            &addr,
            "/_node/sql/read/t",
            host,
            "SELECT v FROM t",
            &token,
            nonce,
            &pop,
        )
        .ok()
    };
    let resp_a = loop {
        if Instant::now() > deadline {
            let _ = root_proc.kill();
            let _ = root_proc.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host SQL data-plane node did not serve within 25s");
        }
        if let Ok(Some(status)) = root_proc.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host SQL data-plane \
                 composition failed to stand up (the relayer's end-principal verifier could not resolve \
                 the trust root? a backend.sql Landlock EACCES? a data-plane-serve link fd-map drift? \
                 sandbox not Enforced?)"
            );
        }
        match serve("tenant-a.test") {
            Some(resp) if resp.starts_with("HTTP/1.1 200") => break resp,
            // A transient pre-serve 503/empty while instances stand up — retry until the deadline.
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };
    let resp_b = serve("tenant-b.test").expect("serve tenant-b.test once the node is up");

    // (a) DEFAULT-DENY: an UNAUTHENTICATED `/_node/sql/*` request — no end-principal credential — is
    // REFUSED fail-closed (the surface is INTERNAL-ONLY; an attacker reaching the listener cannot run SQL
    // by merely naming a host). Sent once the node is up (the two authenticated serves above succeeded).
    let unauth = try_http_post_body(
        &addr,
        "/_node/sql/read/t",
        "tenant-a.test",
        "SELECT v FROM t",
    )
    .expect("issue the unauthenticated SQL data-plane POST");

    let _ = root_proc.kill();
    let _ = root_proc.wait();

    // ZERO foreign-tenant bytes: tenant A sees ONLY secretA, tenant B ONLY secretB — each served under
    // the request's RE-VALIDATED end principal + the tenant resolved from its PoP-bound host, across the
    // mediated link, under the sandbox. The verified-credential tenant keyed the AST fence.
    assert!(
        resp_a.contains("secretA") && !resp_a.contains("secretB"),
        "tenant-a.test must receive ONLY tenant A's rows (zero foreign-tenant bytes), got:\n{resp_a}"
    );
    assert!(
        resp_b.starts_with("HTTP/1.1 200")
            && resp_b.contains("secretB")
            && !resp_b.contains("secretA"),
        "tenant-b.test must receive ONLY tenant B's rows (zero foreign-tenant bytes), got:\n{resp_b}"
    );
    // (a) the unauthenticated request was refused fail-closed (default-deny) — never served a row.
    assert!(
        unauth.starts_with("HTTP/1.1 503")
            && unauth.contains("no end-principal credential")
            && !unauth.contains("secretA")
            && !unauth.contains("secretB"),
        "an UNAUTHENTICATED /_node/sql/* request must be REFUSED fail-closed (503, default-deny — \
         internal-only), never served any tenant's rows, got:\n{unauth}"
    );

    let _ = std::fs::remove_dir_all(&tmp);

    // The AUTH marker the CI gate greps — reached only after an UNAUTHENTICATED `/_node/sql/*` request
    // was REFUSED fail-closed (default-deny) AND an AUTHENTICATED, end-principal-authorized read served.
    // (Proves the `/_node/*` namespace is INTERNAL-ONLY + end-principal-authenticated, design §4 item 6.)
    println!("PRIVSEP NODE SELF-HOST SQL DATA-PLANE AUTH OK");
    // The marker the CI gate greps — reached only after the node stood up (both boot data-plane
    // self-validations passed under Landlock), an UNAUTHENTICATED request was REFUSED fail-closed, AND an
    // AUTHENTICATED, end-principal-authorized SQL read served a TENANT-CONFINED result for each of two
    // tenants over the full composed, sandboxed, mediated-link relay path with zero cross-tenant leakage.
    println!("PRIVSEP NODE SELF-HOST SQL DATA-PLANE OK");
}

// =====================================================================================================
// Phase-5 SERVED guest BLOB + MESSAGING DATA-PLANE (fork resolved — HELD → LOCAL serve). The storage
// grouping forces `backend.kv`+`backend.blob`+`backend.messaging` co-resident on the single `backend.kv`
// holder, so they are ALWAYS held → served LOCALLY in-process by that data-holder (exactly what the P5-2
// read plane / P5-3 control mutation already do on the `backend.kv` holder — the isolation boundary is
// *untrusted edge parser ↛ data-holder*, and a data-holder serving its OWN held backends is NOT a
// frontend). Only a SPLIT backend (`backend.sql` on its own instance) relays — the SQL DATA-PLANE gate
// above proves that path + the generalized multi-authority relay. The two gates below prove the LOCAL
// serve path for blob + messaging end-to-end under the sandbox.
// =====================================================================================================

/// (C-BLOB-DATAPLANE) Live gate for the **Phase-5 SERVED guest BLOB DATA-PLANE under the sandbox (HELD →
/// LOCAL serve)**: a `node_serve: node-self-host` composition whose `core` HOLDS `backend.kv` +
/// `backend.blob` (co-resident, as the storage grouping forces) SERVES `/_node/blob/{write,read}/<key>`
/// IN-PROCESS — the data-holder serving its OWN held backend (like the P5-2 read plane), NOT a relay. A
/// guest blob op the public `edge` parser splices inward is classified by `core`, which resolves the
/// request's VERIFIED tenant from its held `backend.kv` control plane (host→owner, the per-domain tenant
/// tag) and serves it under that tenant through the per-project `BlobBackends` resolver + a scoped key
/// prefix (`nodedp-blob/<project>/<site>/<tenant>/<key>`) — ZERO cross-tenant reach.
///
/// **TWO-TENANT fixture + ZERO foreign-tenant bytes.** Two `domain/<host>` → owner mappings carry
/// DISTINCT per-domain tenant tags (`tenant-a.test`→`A`, `tenant-b.test`→`B`, both `shop/main`). Each
/// tenant WRITES then READS the SAME object key `doc`; `tenant-a.test` must read back ONLY its own bytes
/// (`blobA`) and NEVER `blobB`, and the mirror for `tenant-b.test` — a single-tenant fixture would be
/// blind to a leak (memory `tenancy-gate-needs-a-multi-tenant-fixture`). The node serves only AFTER
/// `core`'s boot object-storage self-validation opened the configured fs store under its `backend.blob`
/// Landlock/seccomp profile, so a served, tenant-confined response PROVES the blob data plane serves
/// end-to-end UNDER the sandbox.
///
/// **INTERNAL-ONLY + END-PRINCIPAL-AUTHENTICATED (design §4 item 6).** Every served op carries a
/// trust-root-signed, cnf-bound end-principal credential (bearer context token + per-call nonce + PoP),
/// re-validated by the SAME `authorize_local` chain as the control-plane mutation + the SQL data plane
/// (`cose::verify` + the per-call PoP bound to the request HOST + method + path + the tightened freshness
/// bound + anti-replay + revocation + a `rights_for` DEFAULT-DENY `Site·{Read,Write}` decision on the
/// control-plane-resolved `shop/main`). The gate ALSO asserts an UNAUTHENTICATED request is REFUSED
/// fail-closed (503, default-deny). The test holds the PRIVATE trust root; `core` gets the PUBLIC half
/// via `serve.auth_root_public_key`.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST BLOB DATA-PLANE OK` + `PRIVSEP NODE SELF-HOST BLOB DATA-PLANE AUTH OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition whose core HOLDS \
            backend.kv+backend.blob and LOCAL-serves /_node/blob/{write,read}; pre-seeds two per-domain \
            tenant tags, writes+reads an object per tenant and asserts ZERO foreign-tenant bytes + an \
            unauthenticated request refused (Linux + `sandbox`); run via --include-ignored in the \
            `live gate (privsep)` job"]
fn privsep_node_self_host_blob_data_plane_serves_end_to_end() {
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{
        AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg, mint_authority_pop,
        mint_delegatable,
    };
    use boatramp_core::kv::KvOpenPolicy;
    use boatramp_core::project::DomainOwner;
    use boatramp_node::backends::{KvBackend, build_kv};
    use boatramp_server::privsep_authority::{CONTROL_MUTATION_POP_OP, control_mutation_pop_bytes};

    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-blob-dataplane-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let handlers_sql_dir = data_dir.join("handlers-sql");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The control-plane trust root (test holds the PRIVATE half; core gets the PUBLIC half via
    // `serve.auth_root_public_key`) + the end principal's holder key. A current-thread runtime drives the
    // async mints. `mint(nonce, path, host)` binds the PoP to the EXACT (POST, path, host).
    let mint_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread runtime for the credential mints");
    let root = LocalSigner::generate(TokenAlg::Es256);
    let holder = LocalSigner::generate(TokenAlg::Es256);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mint = |nonce: u128, path: &str, host: &str| -> (String, String) {
        mint_rt.block_on(async {
            let claims = Claims {
                roles: vec![GrantedRole::scoped("publisher", "shop/main")],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), &root)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes("POST", path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, &holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        })
    };

    // Pre-seed the control-plane KV with two `domain/<host>` → owner mappings carrying DISTINCT per-domain
    // tenant tags, then CLOSE it so the forked node opens it as the sole writer.
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime to pre-seed the control-plane KV");
        rt.block_on(async {
            let kv = build_kv(
                KvBackend::Slatedb,
                &data_dir,
                None,
                KvOpenPolicy::SelfHeal,
                None,
            )
            .await
            .expect("open the control-plane KV to seed domain tenant tags");
            kv.put(
                "domain/tenant-a.test",
                DomainOwner::new("shop", "main")
                    .with_context("A")
                    .to_bytes(),
            )
            .await
            .expect("seed tenant-a.test → shop/main tag A");
            kv.put(
                "domain/tenant-b.test",
                DomainOwner::new("shop", "main")
                    .with_context("B")
                    .to_bytes(),
            )
            .await
            .expect("seed tenant-b.test → shop/main tag B");
            kv.close().await.expect("close the seeded control-plane KV");
        });
    }

    // The SAME known-valid composition the blob/messaging self-validation gates use (`core` holds the 6
    // crowns + the 4 backends; `edge` parses; `aux`/`ops` close the union), with `[handlers]` armed +
    // `auth_root_public_key` for the end-principal verifier. `core` HOLDS backend.blob ⇒ it LOCAL-serves
    // `/_node/blob/*` (held → local; it also runs the boot blob self-validation under the sandbox).
    let cfg = format!(
        r#"(
    serve: (
        addr: "127.0.0.1:{port}",
        data_dir: "{data_dir}",
        auth_root_public_key: "{root_pub}",
    ),
    handlers: ( bindings: ( sql: ( dir: "{handlers_sql_dir}" ) ) ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        handlers_sql_dir = handlers_sql_dir.display(),
        root_pub = root.public_key().to_hex(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host blob data-plane privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root_proc, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut nonce: u128 = 0;
    // One AUTHENTICATED data-plane POST (a fresh nonce per attempt so a startup-transient retry does not
    // trip anti-replay). The classifier keys the read/write class on the reserved path, not the method,
    // so POST serves a read too (empty body). The PoP binds the request PATH only (the server's
    // `cred.path = req.uri().path()`, query EXCLUDED), so SIGN the path WITHOUT the `?query` but SEND the
    // full path+query — a blob LIST's `?limit=&after=` pagination rides the query without breaking the PoP.
    let mut serve = |path: &str, host: &str, body: &str| -> Option<String> {
        nonce += 1;
        let sign_path = path.split('?').next().unwrap_or(path);
        let (token, pop) = mint(nonce, sign_path, host);
        try_http_post_body_authed(&addr, path, host, body, &token, nonce, &pop).ok()
    };
    // Write tenant-a's object (loop until the node is up — it serves only after core's boot blob
    // self-validation passed under Landlock).
    loop {
        if Instant::now() > deadline {
            let _ = root_proc.kill();
            let _ = root_proc.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host blob data-plane node did not serve within 25s");
        }
        if let Ok(Some(status)) = root_proc.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host blob data-plane \
                 composition failed to stand up (core's end-principal verifier could not resolve the \
                 trust root? a backend.blob Landlock EACCES? sandbox not Enforced?)"
            );
        }
        match serve("/_node/blob/write/doc", "tenant-a.test", "blobA") {
            Some(resp) if resp.starts_with("HTTP/1.1 200") => break,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }
    let read_a = serve("/_node/blob/read/doc", "tenant-a.test", "")
        .expect("read tenant-a's object once the node is up");
    let _ =
        serve("/_node/blob/write/doc", "tenant-b.test", "blobB").expect("write tenant-b's object");
    let read_b =
        serve("/_node/blob/read/doc", "tenant-b.test", "").expect("read tenant-b's object");
    // OP-COMPLETENESS (monolith `Storage` parity): HEAD + LIST (read-class) + DELETE (write-class), all
    // under the SAME end-principal auth + tenant confinement. Seed a 2nd key per tenant so LIST is a
    // known set AND a cross-tenant enumeration leak would show (tenant-a must NEVER list tenant-b's
    // `dir/b2`). All issued while the node is up (before the kill below); asserted after.
    let _ = serve("/_node/blob/write/dir/a2", "tenant-a.test", "A2")
        .expect("write tenant-a's 2nd object");
    let _ = serve("/_node/blob/write/dir/b2", "tenant-b.test", "B2")
        .expect("write tenant-b's 2nd object");
    let head_a =
        serve("/_node/blob/head/doc", "tenant-a.test", "").expect("head tenant-a's object");
    let list_a = serve("/_node/blob/list/", "tenant-a.test", "").expect("list tenant-a's objects");
    // BOUNDED/paginated LIST (monolith list_page parity): a limit-1 page (tenant-a has doc + dir/a2) must
    // return ONE key + a resume cursor — proving the paginated serve path works under the sandbox (NOT an
    // unbounded whole-keyspace drain). `?limit=1` rides the query; the PoP binds only the path.
    let list_page1 = serve("/_node/blob/list/?limit=1", "tenant-a.test", "")
        .expect("paginated (limit=1) list of tenant-a's objects");
    let delete_a =
        serve("/_node/blob/delete/doc", "tenant-a.test", "").expect("delete tenant-a's object");
    let read_a_gone = serve("/_node/blob/read/doc", "tenant-a.test", "")
        .expect("re-read tenant-a's deleted object");
    let read_b_after = serve("/_node/blob/read/doc", "tenant-b.test", "")
        .expect("re-read tenant-b's object after tenant-a's delete");
    // DEFAULT-DENY: an UNAUTHENTICATED read is REFUSED fail-closed (never a served object).
    let unauth = try_http_post_body(&addr, "/_node/blob/read/doc", "tenant-a.test", "")
        .expect("issue the unauthenticated blob read");

    let _ = root_proc.kill();
    let _ = root_proc.wait();

    // ZERO foreign-tenant bytes: tenant-a reads ONLY blobA, tenant-b ONLY blobB — each served locally
    // in-process under the request's RE-VALIDATED end principal + the tenant resolved from its PoP-bound
    // host, under the sandbox. The verified-credential tenant keyed the scoped-key fence.
    assert!(
        read_a.starts_with("HTTP/1.1 200") && read_a.contains("blobA") && !read_a.contains("blobB"),
        "tenant-a.test must read back ONLY blobA (zero foreign-tenant bytes), got:\n{read_a}"
    );
    assert!(
        read_b.starts_with("HTTP/1.1 200") && read_b.contains("blobB") && !read_b.contains("blobA"),
        "tenant-b.test must read back ONLY blobB (zero foreign-tenant bytes), got:\n{read_b}"
    );
    assert!(
        unauth.starts_with("HTTP/1.1 503")
            && unauth.contains("no end-principal credential")
            && !unauth.contains("blobA")
            && !unauth.contains("blobB"),
        "an UNAUTHENTICATED /_node/blob/* request must be REFUSED fail-closed (503, default-deny), got:\n{unauth}"
    );

    // OP-COMPLETENESS, tenant-confined end-to-end under the sandbox:
    assert!(
        head_a.starts_with("HTTP/1.1 200") && head_a.contains("exists=true"),
        "tenant-a HEAD must confirm its OWN object exists, got:\n{head_a}"
    );
    assert!(
        list_a.starts_with("HTTP/1.1 200")
            && list_a.contains("doc")
            && list_a.contains("dir/a2")
            && !list_a.contains("dir/b2"),
        "tenant-a LIST must enumerate ONLY its own guest-facing keys (doc + dir/a2) and NEVER tenant-b's \
         dir/b2 (ZERO foreign-tenant keys — a cross-tenant enumeration leak would show here), got:\n{list_a}"
    );
    assert!(
        list_page1.starts_with("HTTP/1.1 200")
            && list_page1.contains("keys=1")
            && list_page1.contains("cursor="),
        "a limit-1 LIST must return a BOUNDED single-key page + a resume cursor (paginated list_page, \
         NOT an unbounded whole-keyspace drain), got:\n{list_page1}"
    );
    assert!(
        delete_a.starts_with("HTTP/1.1 200") && delete_a.contains("deleted=true"),
        "tenant-a DELETE must succeed on its OWN object, got:\n{delete_a}"
    );
    assert!(
        read_a_gone.starts_with("HTTP/1.1 503"),
        "tenant-a's object must be GONE after its own delete (fail-closed miss), got:\n{read_a_gone}"
    );
    assert!(
        read_b_after.starts_with("HTTP/1.1 200") && read_b_after.contains("blobB"),
        "tenant-b's same-key object must be UNTOUCHED by tenant-a's delete (zero cross-tenant reach), \
         got:\n{read_b_after}"
    );

    let _ = std::fs::remove_dir_all(&tmp);

    // The OPS marker the CI gate greps — reached only after HEAD/LIST/DELETE served tenant-confined,
    // with a cross-tenant enumeration-leak check (tenant-a never lists tenant-b's key) + delete isolation.
    println!("PRIVSEP NODE SELF-HOST BLOB DATA-PLANE OPS OK");
    // The AUTH marker the CI gate greps — reached only after an UNAUTHENTICATED request was REFUSED AND
    // AUTHENTICATED, end-principal-authorized reads served tenant-confined objects.
    println!("PRIVSEP NODE SELF-HOST BLOB DATA-PLANE AUTH OK");
    // The marker the CI gate greps — reached only after the node stood up under the sandbox AND served a
    // TENANT-CONFINED blob read for each of two tenants LOCALLY in-process with zero cross-tenant leakage.
    println!("PRIVSEP NODE SELF-HOST BLOB DATA-PLANE OK");
}

/// (C-MSG-DATAPLANE) Live gate for the **Phase-5 SERVED guest MESSAGING DATA-PLANE under the sandbox
/// (HELD → LOCAL serve)**: a `node_serve: node-self-host` composition whose `core` HOLDS `backend.kv` +
/// `backend.blob` + `backend.messaging` (co-resident, as the storage grouping forces) SERVES
/// `/_node/messaging/{publish,consume}/<topic>` IN-PROCESS — the data-holder serving its OWN held
/// backend, NOT a relay. `core` resolves the request's VERIFIED tenant from its held control plane and
/// serves under that tenant through `LogMessaging` over the SAME object store + the node's EXISTING
/// control-plane KV (no second kv-slate writer), confined to a scoped topic prefix
/// (`nodedp-msg/<project>/<site>/<tenant>/bus/<topic>`) + the verified tenant stamped as the per-message
/// `signed_context` — ZERO cross-tenant reach.
///
/// **TWO-TENANT fixture + ZERO foreign-tenant messages.** Two `domain/<host>` → owner mappings carry
/// DISTINCT tenant tags. Each tenant PUBLISHES then CONSUMES the SAME topic `orders`; `tenant-a.test`
/// must consume ONLY its own message (`msgA`) and NEVER `msgB`, mirror for `tenant-b.test` — disjoint
/// scoped topic namespaces. The node serves only AFTER `core`'s boot messaging self-validation
/// constructed the configured bus under its co-resident `backend.kv`+`backend.blob` Landlock/seccomp
/// profile, so a served, tenant-confined response PROVES the messaging data plane serves under the sandbox.
///
/// **INTERNAL-ONLY + END-PRINCIPAL-AUTHENTICATED (design §4 item 6).** Same chain as the blob gate
/// (`cose::verify` + per-call PoP + freshness + anti-replay + revocation + `rights_for` `Site·{Read,Write}`
/// on `shop/main`); an UNAUTHENTICATED request is REFUSED fail-closed (503).
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST MESSAGING DATA-PLANE OK` + `PRIVSEP NODE SELF-HOST MESSAGING DATA-PLANE AUTH OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition whose core HOLDS \
            backend.kv+backend.blob+backend.messaging and LOCAL-serves /_node/messaging/{publish,consume}; \
            pre-seeds two per-domain tenant tags, publishes+consumes a message per tenant and asserts ZERO \
            foreign-tenant messages + an unauthenticated request refused (Linux + `sandbox`); run via \
            --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_messaging_data_plane_serves_end_to_end() {
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{
        AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg, mint_authority_pop,
        mint_delegatable,
    };
    use boatramp_core::kv::KvOpenPolicy;
    use boatramp_core::project::DomainOwner;
    use boatramp_node::backends::{KvBackend, build_kv};
    use boatramp_server::privsep_authority::{CONTROL_MUTATION_POP_OP, control_mutation_pop_bytes};

    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-messaging-dataplane-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let handlers_sql_dir = data_dir.join("handlers-sql");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    let mint_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread runtime for the credential mints");
    let root = LocalSigner::generate(TokenAlg::Es256);
    let holder = LocalSigner::generate(TokenAlg::Es256);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mint = |nonce: u128, path: &str, host: &str| -> (String, String) {
        mint_rt.block_on(async {
            let claims = Claims {
                roles: vec![GrantedRole::scoped("publisher", "shop/main")],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), &root)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes("POST", path, host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, &holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        })
    };

    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime to pre-seed the control-plane KV");
        rt.block_on(async {
            let kv = build_kv(
                KvBackend::Slatedb,
                &data_dir,
                None,
                KvOpenPolicy::SelfHeal,
                None,
            )
            .await
            .expect("open the control-plane KV to seed domain tenant tags");
            kv.put(
                "domain/tenant-a.test",
                DomainOwner::new("shop", "main")
                    .with_context("A")
                    .to_bytes(),
            )
            .await
            .expect("seed tenant-a.test → shop/main tag A");
            kv.put(
                "domain/tenant-b.test",
                DomainOwner::new("shop", "main")
                    .with_context("B")
                    .to_bytes(),
            )
            .await
            .expect("seed tenant-b.test → shop/main tag B");
            kv.close().await.expect("close the seeded control-plane KV");
        });
    }

    let cfg = format!(
        r#"(
    serve: (
        addr: "127.0.0.1:{port}",
        data_dir: "{data_dir}",
        auth_root_public_key: "{root_pub}",
    ),
    handlers: ( bindings: ( sql: ( dir: "{handlers_sql_dir}" ) ) ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        handlers_sql_dir = handlers_sql_dir.display(),
        root_pub = root.public_key().to_hex(),
    );
    std::fs::write(&cfg_path, &cfg)
        .expect("write the self-host messaging data-plane privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root_proc, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut nonce: u128 = 0;
    let mut serve = |path: &str, host: &str, body: &str| -> Option<String> {
        nonce += 1;
        // The PoP binds `cred.path = req.uri().path()` (query EXCLUDED), so SIGN the bare path (before
        // any `?query`) but SEND the full path+query — a publish variant's `?delay-ms=`/`?ttl-ms=`/
        // `?priority=` rides the query without breaking the PoP (mirrors the blob LIST gate).
        let sign_path = path.split('?').next().unwrap_or(path);
        let (token, pop) = mint(nonce, sign_path, host);
        try_http_post_body_authed(&addr, path, host, body, &token, nonce, &pop).ok()
    };
    loop {
        if Instant::now() > deadline {
            let _ = root_proc.kill();
            let _ = root_proc.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host messaging data-plane node did not serve within 25s");
        }
        if let Ok(Some(status)) = root_proc.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host messaging data-plane \
                 composition failed to stand up (core's end-principal verifier could not resolve the \
                 trust root? a backend.messaging/kv/blob Landlock EACCES? sandbox not Enforced?)"
            );
        }
        match serve("/_node/messaging/publish/orders", "tenant-a.test", "msgA") {
            Some(resp) if resp.starts_with("HTTP/1.1 200") => break,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }
    let consume_a = serve("/_node/messaging/consume/orders", "tenant-a.test", "")
        .expect("consume tenant-a's backlog once the node is up");
    let _ = serve("/_node/messaging/publish/orders", "tenant-b.test", "msgB")
        .expect("publish tenant-b's message");
    let consume_b = serve("/_node/messaging/consume/orders", "tenant-b.test", "")
        .expect("consume tenant-b's backlog");
    let unauth = try_http_post_body(
        &addr,
        "/_node/messaging/consume/orders",
        "tenant-a.test",
        "",
    )
    .expect("issue the unauthenticated messaging consume");

    // OP-COMPLETENESS (monolith guest-WIT parity): a publish VARIANT (delayed — `?delay-ms=` rides the
    // query, PoP binds the bare path) + the read-only stats gauges (topic-stats + groups) each SERVE
    // end-to-end under the real sandbox + end-principal auth.
    let variant = serve(
        "/_node/messaging/publish/orders?delay-ms=50",
        "tenant-a.test",
        "msgDelayed",
    )
    .expect("publish a delayed-variant message");
    let stats_a = serve("/_node/messaging/stats/orders", "tenant-a.test", "")
        .expect("read tenant-a's topic-stats gauges");
    let groups_a = serve("/_node/messaging/groups/orders", "tenant-a.test", "")
        .expect("read tenant-a's consumer-group gauges");

    let _ = root_proc.kill();
    let _ = root_proc.wait();

    assert!(
        consume_a.starts_with("HTTP/1.1 200")
            && consume_a.contains("msgA")
            && !consume_a.contains("msgB"),
        "tenant-a.test must consume ONLY msgA (zero foreign-tenant messages), got:\n{consume_a}"
    );
    assert!(
        consume_b.starts_with("HTTP/1.1 200")
            && consume_b.contains("msgB")
            && !consume_b.contains("msgA"),
        "tenant-b.test must consume ONLY msgB (zero foreign-tenant messages), got:\n{consume_b}"
    );
    assert!(
        unauth.starts_with("HTTP/1.1 503")
            && unauth.contains("no end-principal credential")
            && !unauth.contains("msgA")
            && !unauth.contains("msgB"),
        "an UNAUTHENTICATED /_node/messaging/* request must be REFUSED fail-closed (503, default-deny), \
         got:\n{unauth}"
    );
    assert!(
        variant.starts_with("HTTP/1.1 200") && variant.contains("published=1"),
        "a publish VARIANT (delayed — `?delay-ms=`) must SERVE 200 + publish under the tenant's scoped \
         topic (the serve relays to publish_delayed_ctx), got:\n{variant}"
    );
    assert!(
        stats_a.starts_with("HTTP/1.1 200") && stats_a.contains("backlog="),
        "tenant-a's topic-stats must SERVE 200 with the read-only gauges (dead_letter/backlog/in_flight) \
         for its scoped topic, got:\n{stats_a}"
    );
    assert!(
        groups_a.starts_with("HTTP/1.1 200") && groups_a.contains("groups="),
        "tenant-a's consumer-group gauges must SERVE 200 for its scoped topic, got:\n{groups_a}"
    );

    let _ = std::fs::remove_dir_all(&tmp);

    println!("PRIVSEP NODE SELF-HOST MESSAGING DATA-PLANE AUTH OK");
    println!("PRIVSEP NODE SELF-HOST MESSAGING DATA-PLANE OPS OK");
    println!("PRIVSEP NODE SELF-HOST MESSAGING DATA-PLANE OK");
}

/// (C-BLOB) Live gate for the **Phase-5 `backend.blob` SELF-HOST — the OBJECT-STORAGE DATA PLANE on the
/// lightweight `os-process` substrate**: a `node_serve: node-self-host` composition whose serving `core`
/// holds `backend.blob` AND has a handler data plane configured (`[handlers]`) STANDS UP AND SERVES —
/// which it can do only after `core`'s boot object-storage self-validation (`run_node_blob_plane_self_validation`
/// → `validate_node_blob_plane`) OPENED the node's already-CONFIGURED `fs` object store (DSN-serve) and
/// ran a reserved `put` + `head` + `delete` round-trip UNDER `core`'s per-capability Landlock+seccomp
/// profile. This is the object-store counterpart of the `backend.sql` SQL-plane gate: it proves the fs
/// store open under the `backend.blob` Landlock grant (`<data_dir>/blobs` — the former `"blob"` leaf was a
/// MISMATCH that would EACCES) + the object-store write/read/delete syscalls survive the derived seccomp
/// profile. If the sandbox denied the object op, `run_node_blob_plane_self_validation` returns `Err` →
/// `core` exits → `FailNodeClosed` → the "exited early" panic below fires.
///
/// **DSN-serve ONLY.** The holder opens the already-configured DEFAULT object store; it does NOT resolve a
/// sealed base credential, a per-project/BYO overlay, or serve a guest relay (the owner-gated
/// authority-serve follow-on). **Tenant-fencing preserved:** the probe reaches the store only through the
/// per-project `BlobBackends::backend(default)` resolver on a reserved key structurally disjoint from every
/// `hblob/{scope}/…` guest namespace, authenticated by construction (never a client's objects).
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)` job
/// greps `PRIVSEP NODE SELF-HOST BLOB-PLANE OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition with a backend.blob data-holder \
            (handler data plane configured) on os-process; the node stands up only after the boot \
            object-storage self-validation opens the configured fs object store under the backend.blob \
            Landlock grant (<data_dir>/blobs) and runs a reserved put + head + delete round-trip; run via \
            --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_blob_plane_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-blob-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let handlers_sql_dir = data_dir.join("handlers-sql");
    let blobs_dir = data_dir.join("blobs");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The SAME known-valid 4-instance composition the read/write/SQL-plane gates use, with
    // `node_serve: node-self-host` AND a handler data plane configured (`[handlers]` — what arms the
    // blob/messaging boot self-validations via `config.handlers.is_some()`; the read/write-plane gates
    // omit it, so they are unaffected). `core` holds `backend.blob` on os-process, so it runs the boot
    // object-storage self-validation at stand-up: open the configured fs store under the sandbox + a
    // reserved put/head/delete round-trip. (The sql dir is carried verbatim from the SQL gate's proven
    // config; `core` also holds backend.sql, so its SQL probe fires + passes too — extra coverage.)
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    handlers: ( bindings: ( sql: ( dir: "{handlers_sql_dir}" ) ) ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        handlers_sql_dir = handlers_sql_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host blob privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    // Poll a GET until the node serves. The node serves ONLY after `core` ran its boot object-storage
    // self-validation (gated on `config.handlers.is_some()`), which OPENED the configured fs object store
    // under `core`'s Landlock grant and ran a reserved put/head/delete round-trip — so a served response
    // PROVES the object-store data plane stood up under `core`'s Landlock+seccomp profile.
    let read_resp = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host blob-plane node did not serve within 25s");
        }
        // Fail-closed: if the root exited, the load-bearing case is the object-storage self-validation
        // hitting a fail-closed EACCES / killed syscall opening the fs store under `core`'s derived
        // Landlock+seccomp profile (a `backend.blob` rw-grant/path mismatch — e.g. the former `"blob"`
        // leaf — or a killed object-store syscall), so `run_node_blob_plane_self_validation` returned
        // `Err` → `core` exited → FailNodeClosed.
        if let Ok(Some(status)) = root.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host blob-plane composition \
                 failed to stand up (the backend.blob object store would not open / answer a \
                 put+head+delete under the derived Landlock profile? a `blobs` grant/path mismatch \
                 EACCES? a killed object-store syscall? sandbox not Enforced?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    let _ = root.kill();
    let _ = root.wait();

    // The node is up — which it could only be AFTER `core`'s object-storage self-validation passed under
    // Landlock — and its read plane answers a real read (NOT the Phase-1 stub).
    assert!(
        read_resp.contains("node-self-host read plane"),
        "expected the node read-plane body (the node stood up after the boot blob-plane self-validation), \
         got:\n{read_resp}"
    );
    assert!(
        !read_resp.contains("Phase 1 minimal serve"),
        "the node-self-host backend must NOT serve the guest-workloads stub (the router must run live), \
         got:\n{read_resp}"
    );

    // Belt-and-braces: the self-validation's put created the object under the `backend.blob` grant
    // (`<data_dir>/blobs`), proving the fs open landed inside the granted subtree (not a sibling path a
    // Landlock grant/path mismatch — the former `"blob"` leaf — would have forced).
    assert!(
        blobs_dir.exists(),
        "expected the fs object-store directory (the backend.blob grant `{}`) to exist after the blob \
         self-validation opened the configured store under the sandbox",
        blobs_dir.display()
    );

    let _ = std::fs::remove_dir_all(&tmp);

    // The marker the CI gate greps — reached only after the node stood up (its boot object-storage
    // self-validation opened the configured fs store under Landlock + ran a put/head/delete round-trip)
    // AND served a real read-plane response over the full composed, sandboxed path.
    println!("PRIVSEP NODE SELF-HOST BLOB-PLANE OK");
}

/// (C-MSG) Live gate for the **Phase-5 `backend.messaging` SELF-HOST — the MESSAGING DATA PLANE on the
/// lightweight `os-process` substrate**: a `node_serve: node-self-host` composition whose serving `core`
/// holds `backend.messaging` (CO-RESIDENT with `backend.kv` + `backend.blob`, as it must be) AND has a
/// handler data plane configured STANDS UP AND SERVES — which it can do only after `core`'s boot messaging
/// self-validation (`run_node_messaging_plane_self_validation` → `validate_node_messaging_plane`)
/// CONSTRUCTED the node's already-CONFIGURED message bus (`LogMessaging` over the SAME default blob + KV
/// stores the monolith builds) and ran a reserved-topic `publish` + `backlog` + `purge` round-trip UNDER
/// `core`'s per-capability Landlock+seccomp profile.
///
/// This is the decisive proof of the ONE backend whose default store has NO own subtree: `LogMessaging`
/// is layered on the node's KV (`<data_dir>/kv-slate`, index keys `mq*/…`) + blob (`<data_dir>/blobs`,
/// payload keys `mqp/…`/`mqgp/…`) stores, so the probe reaches those subtrees ONLY via the `kv-slate` +
/// `blobs` grants `core` holds by CO-RESIDENCY with `backend.kv` + `backend.blob`. A messaging holder
/// MIS-SPLIT off that co-residency would EACCES-open a store it was not granted → `Err` → `core` exits →
/// `FailNodeClosed` → the "exited early" panic (the fail-closed backstop). If the sandbox denied the
/// publish/backlog/purge, the same path fires.
///
/// **DSN-serve ONLY.** No served guest→backend.messaging relay, and no per-message `signed_context` tenant
/// propagation on a served path (the owner-gated follow-on). **Tenant-fencing preserved:** the probe routes
/// through the SAME `LogMessaging` on a reserved topic structurally disjoint from every `{project}/bus/…`
/// namespace, authenticated by construction (never a client's bus).
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)` job
/// greps `PRIVSEP NODE SELF-HOST MESSAGING-PLANE OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition with a backend.messaging \
            data-holder (co-resident with backend.kv + backend.blob, handler data plane configured) on \
            os-process; the node stands up only after the boot messaging self-validation constructs the \
            configured LogMessaging over the kv-slate + blobs stores under the Landlock grants and runs a \
            reserved publish + backlog + purge round-trip; run via --include-ignored in the `live gate \
            (privsep)` job"]
fn privsep_node_self_host_messaging_plane_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-msg-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let handlers_sql_dir = data_dir.join("handlers-sql");
    let blobs_dir = data_dir.join("blobs");
    let kv_slate_dir = data_dir.join("kv-slate");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The SAME known-valid 4-instance composition, `node_serve: node-self-host`, handler data plane
    // configured. `core` holds `backend.messaging` CO-RESIDENT with `backend.kv` + `backend.blob` (the
    // only valid shape for the default LogMessaging, which has no own store), so it runs the boot messaging
    // self-validation at stand-up: construct LogMessaging over the configured kv-slate + blobs stores under
    // the sandbox + a reserved publish/backlog/purge round-trip.
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    handlers: ( bindings: ( sql: ( dir: "{handlers_sql_dir}" ) ) ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        handlers_sql_dir = handlers_sql_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host messaging privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    // Poll a GET until the node serves. The node serves ONLY after `core` ran its boot messaging
    // self-validation (gated on `config.handlers.is_some()`), which CONSTRUCTED LogMessaging over the
    // configured kv-slate + blobs stores under `core`'s Landlock grants and ran a publish/backlog/purge
    // round-trip — so a served response PROVES the messaging data plane stood up under the sandbox.
    let read_resp = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host messaging-plane node did not serve within 25s");
        }
        // Fail-closed: if the root exited, the load-bearing case is the messaging self-validation hitting a
        // fail-closed EACCES opening the kv-slate/blobs stores under `core`'s derived Landlock profile (the
        // mis-split case, or a killed store syscall), so `run_node_messaging_plane_self_validation`
        // returned `Err` → `core` exited → FailNodeClosed.
        if let Ok(Some(status)) = root.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host messaging-plane \
                 composition failed to stand up (the LogMessaging kv-slate/blobs stores would not open / \
                 answer a publish+backlog+purge under the derived Landlock profile? a messaging holder \
                 mis-split off its backend.kv+backend.blob co-residency? a killed store syscall? sandbox \
                 not Enforced?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    let _ = root.kill();
    let _ = root.wait();

    // The node is up — which it could only be AFTER `core`'s messaging self-validation passed under
    // Landlock — and its read plane answers a real read (NOT the Phase-1 stub).
    assert!(
        read_resp.contains("node-self-host read plane"),
        "expected the node read-plane body (the node stood up after the boot messaging-plane \
         self-validation), got:\n{read_resp}"
    );
    assert!(
        !read_resp.contains("Phase 1 minimal serve"),
        "the node-self-host backend must NOT serve the guest-workloads stub (the router must run live), \
         got:\n{read_resp}"
    );

    // Belt-and-braces: the self-validation's publish created the messaging payload under the
    // `backend.blob` grant (`<data_dir>/blobs`) and the index under the `backend.kv` grant
    // (`<data_dir>/kv-slate`) — proving the default LogMessaging reuses BOTH co-resident store subtrees
    // (it has no own subtree), opened inside the granted walls (not sibling paths a mismatch would force).
    assert!(
        blobs_dir.exists(),
        "expected the messaging payload store (the backend.blob grant `{}`) to exist after the messaging \
         self-validation published under the sandbox",
        blobs_dir.display()
    );
    assert!(
        kv_slate_dir.exists(),
        "expected the messaging index store (the backend.kv grant `{}`) to exist after the messaging \
         self-validation published under the sandbox",
        kv_slate_dir.display()
    );

    let _ = std::fs::remove_dir_all(&tmp);

    // The marker the CI gate greps — reached only after the node stood up (its boot messaging
    // self-validation constructed LogMessaging over the co-resident kv-slate + blobs stores under Landlock
    // + ran a publish/backlog/purge round-trip) AND served a real read-plane response.
    println!("PRIVSEP NODE SELF-HOST MESSAGING-PLANE OK");
}

/// (D) Live gate for **P5-3-serve — the SERVED, AUTHORIZED client control-plane mutation** (the
/// highest-stakes privsep delta: client→control-plane-write authz). This is the DECISIVE proof that the
/// authz chain is correct AND that the authorized write lands UNDER the real `backend.kv` Landlock
/// profile — a host test is a false green for the authz decision.
///
/// A `node_serve: node-self-host` composition where `core` holds BOTH `control.admin-api` AND
/// `backend.kv` (so it serves a mutation's authorize + write sub-ops LOCALLY — the crown jewels live on
/// a separate `jewels` instance, since the crown-jewel-exclusion lint forbids a crown jewel co-residing
/// a control surface), with `serve.auth_root_public_key` set to a key THIS test holds the private half
/// of. Proves BOTH:
/// - **(a) POSITIVE:** an AUTHORIZED `PUT /api/routing/acme/blog/served.example` — a valid cnf-bound
///   `publisher@acme/blog` role token (trust-root-signed) + a per-call PoP bound to the mutation —
///   SERVES (200), and the write LANDS: a follow-up read-plane `GET Host: served.example` resolves (200).
///   The node served it only AFTER `core` verified the end principal (`cose::verify` + PoP), authorized
///   it (default-deny RBAC), and the write completed under `core`'s `backend.kv` Landlock/seccomp wall.
/// - **(b) NEGATIVE:** a FORGED principal (token signed by a non-trust-root key) and a MISSING-PoP
///   mutation are BOTH REFUSED fail-closed (503). The positive AND the negative — the authz decision is
///   only proven by both.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST CONTROL-MUTATION OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host control-plane composition; an AUTHORIZED \
            client mutation serves + lands under the backend.kv Landlock profile, a forged / missing-PoP \
            one is refused 503; run via --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_control_mutation_serves_end_to_end() {
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{
        AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg, mint_authority_pop,
        mint_delegatable,
    };
    use boatramp_server::privsep_authority::{CONTROL_MUTATION_POP_OP, control_mutation_pop_bytes};

    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-ctrlmut-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The control-plane trust root (the test holds the PRIVATE half; the node gets only the PUBLIC half
    // via `serve.auth_root_public_key`) + the end principal's holder key (a frontend relay never holds
    // it). A small current-thread runtime drives the async mints (this is a sync `#[test]`).
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build a current-thread runtime for the mints");
    let root = LocalSigner::generate(TokenAlg::Es256);
    let holder = LocalSigner::generate(TokenAlg::Es256);
    let forger = LocalSigner::generate(TokenAlg::Es256);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let method = "PUT";
    let path = "/api/routing/acme/blog/served.example";
    let transport_host = "node-admin";
    // Mint a cnf-bound role token + a per-call PoP bound to THIS mutation, signed by `signer`.
    let mint = |signer: &LocalSigner, role: GrantedRole, nonce: u128| -> (String, String) {
        rt.block_on(async {
            let claims = Claims {
                roles: vec![role],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes(method, path, transport_host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, &holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        })
    };

    // A VALID composition: `core` holds control.admin-api + backend.* (serves the mutation's sub-ops
    // LOCALLY), the 6 crown jewels live on a separate `jewels` instance (crown-jewel exclusion forbids
    // control+crown co-residency), union == ALL, no forbidden public-listener co-residency.
    let cfg = format!(
        r#"(
    serve: (
        addr: "127.0.0.1:{port}",
        data_dir: "{data_dir}",
        auth_root_public_key: "{root_pub}",
    ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "jewels": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                ],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "control.admin-api", "exec.compute",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        root_pub = root.public_key().to_hex(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host control-mutation privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root_proc, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    // Poll until the node serves (a read-plane 404 proves `core` stood up — its boot write-plane
    // self-validation passed under Landlock — and the control plane authorizer was built).
    loop {
        if Instant::now() > deadline {
            let _ = root_proc.kill();
            let _ = root_proc.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host control-mutation node did not serve within 25s");
        }
        if let Ok(Some(status)) = root_proc.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host control-mutation \
                 composition failed to stand up (sandbox not Enforced? the control plane verifier could \
                 not resolve the trust root? a backend.kv Landlock EACCES?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if resp.contains("node-self-host read plane") => break,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }

    // --- (a) POSITIVE: an authorized publisher@acme/blog serves the mutation (200) + the write lands.
    let (token, pop) = mint(&root, GrantedRole::scoped("publisher", "acme/blog"), 1);
    let served = try_http_put_authed(&addr, path, transport_host, &token, 1, Some(&pop))
        .expect("issue the authorized control-plane PUT");
    // --- read-back: the P5-2 read plane now resolves `served.example` (the write LANDED).
    let read_back = try_http_get_host(&addr, "served.example").expect("read-back GET");

    // --- (b) NEGATIVE 1: a FORGED principal (token signed by a non-trust-root key) ⇒ 503.
    let (ftoken, fpop) = mint(&forger, GrantedRole::scoped("publisher", "acme/blog"), 2);
    let forged = try_http_put_authed(&addr, path, transport_host, &ftoken, 2, Some(&fpop))
        .expect("issue the forged control-plane PUT");

    // --- (b) NEGATIVE 2: a MISSING PoP (no boatramp-privsep-pop header) ⇒ 503 (default-deny).
    let (token3, _pop3) = mint(&root, GrantedRole::scoped("publisher", "acme/blog"), 3);
    let no_pop = try_http_put_authed(&addr, path, transport_host, &token3, 3, None)
        .expect("issue the missing-PoP control-plane PUT");

    let _ = root_proc.kill();
    let _ = root_proc.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    // Assertions AFTER teardown (so a failure never leaks the forked node / tmp dir).
    assert!(
        served.starts_with("HTTP/1.1 200") && served.contains("authorized mutation served"),
        "an AUTHORIZED client mutation must SERVE (200) under the backend.kv Landlock profile, got:\n{served}"
    );
    assert!(
        read_back.starts_with("HTTP/1.1 200") && read_back.contains("resolves"),
        "the authorized write must LAND + be readable via the read plane (GET resolves), got:\n{read_back}"
    );
    assert!(
        forged.starts_with("HTTP/1.1 503") && forged.contains("end-principal verification failed"),
        "a FORGED principal (not trust-root-signed) must be REFUSED 503, got:\n{forged}"
    );
    assert!(
        no_pop.starts_with("HTTP/1.1 503") && no_pop.contains("no end-principal credential"),
        "a MISSING-PoP mutation must be REFUSED 503 (default-deny), got:\n{no_pop}"
    );

    // The marker the CI gate greps — reached ONLY after the AUTHORIZED mutation served + landed under
    // Landlock AND both the forged and missing-PoP mutations were refused fail-closed.
    println!("PRIVSEP NODE SELF-HOST CONTROL-MUTATION OK");
}

/// (D-CROWN) Live gate for **P5-3-serve crown-mint-relay — the SERVED crown-jewel MINT/SIGN** (the
/// crown jewel, the highest-stakes privsep delta: a client→control-plane MINT driving the SIGNER). This
/// is the DECISIVE proof that a served control-plane mint RELAYS to a SPLIT `token.signer` over the
/// INFO-1-verified WS-E `serve_authority` grammar endpoint, that the signer stands up + unlocks its key
/// + serves + mints UNDER the real sandbox, and that NO key crosses the link.
///
/// A `node_serve: node-self-host` composition where `node` holds `control.admin-api` + `backend.kv`
/// (so it AUTHORIZES the end principal LOCALLY) and RELAYS the crown-jewel `token.signer` mint sub-op
/// to a SPLIT `signer` instance (the 6 crown jewels, co-resident so it unlocks its sealed signing key
/// in-process) over a dedicated `AuthorityServe`-marked `to-signer` link — the SAME `run_authority_serve`
/// serve the WS-E grammar runs. The signer's SEALED key IS the control-plane auth root (so a minted
/// token verifies against `serve.auth_root_public_key`, and the context tokens are trust-root-signed by
/// the same key). Proves:
/// - **(a) POSITIVE:** `POST /api/tokens` with a valid cnf-bound `admin` credential + a per-call
///   control-mutation PoP (the authorize gate, `Tokens·Admin`) AND the ORIGINATING client's OWN signed
///   WS-E `AuthorityCall` (a `MintToken`, its PoP signed with the client's holder key — the cross-repo
///   guest-SDK half, produced in-repo here with the `cose` primitives) in the body ⇒ 200 + a MINTED
///   token that VERIFIES against the trust root — a RESULT, NEVER the signing key (the `AuthorityResponse`
///   type forecloses key material). The node served it only after `signer` unlocked + verified its key
///   AND re-validated the WS-E call AT THE SIGNER (context + PoP + anti-replay + the subset check) under
///   its crown-jewel Landlock profile.
/// - **(b) NEGATIVE (503):** an UNAUTHENTICATED mint (no credential) is refused fail-closed (default-deny),
///   and a FORGED principal (token not trust-root-signed) is refused at the authorize gate.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST CROWN-MINT OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition that SPLITS token.signer onto \
            its own crown-jewel instance reached over a dedicated AuthorityServe link; a node holding \
            control.admin-api + backend.kv serves an AUTHORIZED client mint by relaying the WS-E \
            AuthorityCall to the signer, which mints under its Landlock profile (no key crosses); an \
            unauthenticated / forged mint is refused 503; run via --include-ignored in the `live gate \
            (privsep)` job"]
fn privsep_node_self_host_crown_mint_serves_end_to_end() {
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{
        AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg, mint_authority_pop,
        mint_delegatable, verify_credential,
    };
    use boatramp_server::privsep_authority::{
        AuthorityCall, AuthorityContext, AuthorityRequest, CONTROL_MUTATION_POP_OP,
        MAX_MINTED_TOKEN_TTL_SECS, control_mutation_pop_bytes,
    };

    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-crown-mint-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    let secrets_dir = data_dir.join("secrets");
    std::fs::create_dir_all(&secrets_dir).expect("create the node data + secrets dirs");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // The control-plane auth root IS the `token.signer`'s signing key: the test holds the PRIVATE half
    // (to mint the end-principal context tokens), SEALS it as the signer's key, and gives the node only
    // the PUBLIC half via `serve.auth_root_public_key`. So a minted token (signed by the signer's
    // unlocked key) verifies against the same trust root the context tokens are signed under. A fixed
    // ed25519 seed makes it reproducible; the holder key (the end principal's `cnf`) is separate — a key
    // a frontend relay never holds (it signs the control-mutation PoP AND the WS-E mint-request PoP).
    let signer_spec = format!("ed25519:{}", "11".repeat(32)); // a real 32-byte ed25519 seed
    let root = LocalSigner::from_private_hex(&signer_spec)
        .expect("build the auth root from the sealed spec");
    let holder = LocalSigner::generate(TokenAlg::Es256);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Pre-seal the signer key exactly as the running co-resident sealer will read it: a `[secrets]`
    // local KEK file + the signer key spec KEK-wrapped to a blob file (the SAME shape the sealer+signer
    // unseal gate seals). The signer instance co-resides the sealer, so it unlocks IN-PROCESS.
    let kek_file = secrets_dir.join("kek");
    let sealed_file = secrets_dir.join("signer.sealed");
    {
        let kek = LocalKek::load_or_generate(&kek_file).expect("create the [secrets] KEK file");
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime to drive the async wrap");
        let sealed = rt
            .block_on(kek.wrap(signer_spec.as_bytes()))
            .expect("seal the signer key with the KEK");
        std::fs::write(&sealed_file, &sealed).expect("write the sealed signer-key blob");
    }

    let path = "/api/tokens";
    let transport_host = "node-admin";
    // A small current-thread runtime drives the async credential + WS-E-call mints (this is a sync test).
    let mint_rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build a current-thread runtime for the mints");
    // Mint, for one call: the end-principal context token (admin, cnf-bound) + its control-mutation PoP
    // (the authorize gate) + the ORIGINATING client's signed WS-E `AuthorityCall` body (a `MintToken`
    // for admin, PoP signed with the holder key). `signer` picks the issuer (root = trust root, or a
    // forger for the negative).
    let mint = |signer: &LocalSigner, nonce: u128| -> (String, String, String) {
        mint_rt.block_on(async {
            let claims = Claims {
                roles: vec![GrantedRole::global("admin")],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes("POST", path, transport_host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, &holder, now)
                .await
                .expect("mint the control-mutation PoP");
            let call = AuthorityCall::signed(
                AuthorityContext::from_token(token.clone()),
                AuthorityRequest::MintToken {
                    requested_roles: vec![GrantedRole::global("admin")],
                    ttl_secs: MAX_MINTED_TOKEN_TTL_SECS,
                },
                &holder,
                now,
            )
            .await
            .expect("sign the WS-E mint call");
            let body = serde_json::to_string(&call).expect("serialize the WS-E mint call");
            (token, pop, body)
        })
    };

    // The composition: `node` holds control.admin-api + backend.* + exec.compute (authorizes LOCALLY,
    // relays the mint), `signer` holds the 6 crown jewels (co-resident sealer ⇒ unlocks its token.signer
    // key in-process) + serves the WS-E grammar on the `AuthorityServe`-marked `to-signer` link, `edge`
    // is the public parser splicing inward, `aux` closes the authority union. Union == ALL; no crown
    // co-resident with a listener/exec/control.
    let cfg = format!(
        r#"(
    serve: (
        addr: "127.0.0.1:{port}",
        data_dir: "{data_dir}",
        auth_root_public_key: "{root_pub}",
        signer: Sealed(key_ref: "path:{sealed}"),
    ),
    secrets: ( envelope: "local", kek_file: "{kek}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-node"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "signer": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                ],
                sandbox: Derived,
                links: ["to-signer"],
            ),
            "node": (
                capabilities: [
                    "control.admin-api", "exec.compute",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-node", "to-signer"],
            ),
        }},
        links: {{
            "to-node":   (from: "edge", to: "node", transport: Local, purpose: Relay),
            "to-signer": (from: "node", to: "signer", transport: Local, purpose: AuthorityServe),
        }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        root_pub = root.public_key().to_hex(),
        sealed = sealed_file.display(),
        kek = kek_file.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host crown-mint privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root_proc, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    // Poll until the node serves (a read-plane response proves `node` stood up — its boot write-plane
    // self-validation passed under Landlock, the control-plane verifier built, the crown-mint relay
    // client wired — and `signer` unlocked + is serving the WS-E grammar).
    loop {
        if Instant::now() > deadline {
            let _ = root_proc.kill();
            let _ = root_proc.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host crown-mint node did not serve within 25s");
        }
        if let Ok(Some(status)) = root_proc.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host crown-mint composition \
                 failed to stand up (the signer could not unlock/serve its key? the authority-serve \
                 precondition gate refused? a crown-jewel authority-serve Landlock EACCES on the audit \
                 sink under <data_dir>/privsep? sandbox not Enforced?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if resp.contains("node-self-host read plane") => break,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }

    // --- (a) POSITIVE: an authorized `admin` mints a subset of its OWN roles. Retry on a startup-
    // transient relay 503 with a FRESH nonce (so a retry does not trip anti-replay on the authorize gate).
    let mut nonce: u128 = 0;
    let served = loop {
        if Instant::now() > deadline {
            let _ = root_proc.kill();
            let _ = root_proc.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host crown mint did not serve a 200 within the deadline");
        }
        nonce += 1;
        let (token, pop, body) = mint(&root, nonce);
        match try_http_post_body_authed(&addr, path, transport_host, &body, &token, nonce, &pop) {
            Ok(resp) if resp.starts_with("HTTP/1.1 200") => break resp,
            // A transient pre-serve 503 while `signer` finishes standing up — retry (fresh nonce).
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    // --- (b) NEGATIVE 1: an UNAUTHENTICATED mint (no credential headers, no body) ⇒ 503 (default-deny).
    let unauth = try_http_post_body(&addr, path, transport_host, "")
        .expect("issue the unauthenticated crown mint");
    // --- (b) NEGATIVE 2: a FORGED principal (token signed by a non-trust-root key) ⇒ 503 at the gate.
    let forger = LocalSigner::generate(TokenAlg::Es256);
    nonce += 1;
    let (ftoken, fpop, fbody) = mint(&forger, nonce);
    let forged =
        try_http_post_body_authed(&addr, path, transport_host, &fbody, &ftoken, nonce, &fpop)
            .expect("issue the forged crown mint");

    let _ = root_proc.kill();
    let _ = root_proc.wait();

    // Extract the minted token from the positive response (the long no-space line after the marker) and
    // prove it is a REAL trust-root-signed credential (a RESULT), NEVER key material.
    let minted = served
        .lines()
        .map(str::trim)
        .find(|l| l.len() > 40 && !l.contains(' ') && !l.contains(':'))
        .unwrap_or("");
    let minted_ok =
        !minted.is_empty() && verify_credential(minted, &root.public_key(), now).is_ok();

    let _ = std::fs::remove_dir_all(&tmp);

    // Assertions AFTER teardown (so a failure never leaks the forked node / tmp dir).
    assert!(
        served.contains("authorized mint served"),
        "an AUTHORIZED crown-jewel mint must SERVE (200), got:\n{served}"
    );
    assert!(
        minted_ok,
        "the 200 response must carry a MINTED token that verifies against the trust root (a RESULT — \
         never the signing key; the AuthorityResponse type forecloses key material), got:\n{served}"
    );
    assert!(
        unauth.starts_with("HTTP/1.1 503") && unauth.contains("no end-principal credential"),
        "an UNAUTHENTICATED crown mint must be REFUSED fail-closed (503, default-deny), got:\n{unauth}"
    );
    assert!(
        forged.starts_with("HTTP/1.1 503") && forged.contains("end-principal verification failed"),
        "a FORGED principal must be REFUSED at the authorize gate (503), got:\n{forged}"
    );

    // The marker the CI gate greps — reached ONLY after the node stood up (its boot write-plane
    // self-validation passed under Landlock, the control plane + crown-mint relay built, and `signer`
    // unlocked + served the WS-E grammar under its crown-jewel Landlock profile), an AUTHENTICATED,
    // end-principal-authorized mint RELAYED to the split signer + returned a VERIFIABLE minted token
    // (no key crossed the link), AND an unauthenticated + a forged mint were both refused fail-closed.
    println!("PRIVSEP NODE SELF-HOST CROWN-MINT OK");
}

/// (E) The P5-4 **cross-instance authorize relay** live gate — the DECISIVE proof of the
/// cross-instance control-plane authz TRUST decision under REAL Landlock. A host test over a socketpair
/// proves the wire protocol + decision logic; only a forked composition on a real Landlock kernel
/// proves the SPLIT holds end-to-end — so this is the authoritative gate ([[ignore-gated-tests-not-evidence]]).
///
/// A `node_serve: node-self-host` composition where `authorize` (`control.admin-api`) is held on a
/// DIFFERENT instance (`control`) than the `backend.kv` write (`core`): `core` (holds `backend.kv` +
/// the other backends + `exec.compute`, NOT `control.admin-api`) receives the client fd from `edge`,
/// decomposes the mutation, and RELAYS the `authorize` sub-op to `control` (holds only
/// `control.admin-api`) over a `control-authorize-serve`-marked link; `control` re-validates the
/// end-principal context + per-call PoP AT THE DESTINATION and answers the `rights_for` DECISION (never
/// a key), and `core` — the revocation-marker authority — enforces revocation + applies the write under
/// its `backend.kv` Landlock profile. Proves:
/// - **(a) POSITIVE:** an AUTHORIZED `PUT /api/routing/acme/blog/served.example` (a valid cnf-bound
///   `publisher@acme/blog` role token + a per-call PoP) SERVES cross-instance (200) and the write LANDS
///   (a follow-up read-plane `GET Host: served.example` resolves). The node served it only after the
///   SEPARATE `control` instance verified + authorized the principal and `core` wrote under Landlock.
/// - **(b) NEGATIVES:** a FORGED principal (non-trust-root key) is refused by the DESTINATION
///   re-validation (no asserted-id trust across the link); a MISSING-PoP mutation is default-denied; and
///   a verbatim REPLAY of the accepted call is refused by the destination's anti-replay. All 503.
///
/// (The "relay to a non-grammar endpoint is refused" negative is a PURE ROUTING decision — proven
/// decisively by the host tests `p5_4_cross_instance_authorize_relay_serves_and_fail_closes` (NEGATIVE
/// 7) + `p5_1_node_router_serves_held_relays_the_rest_refuses_unreachable`; it needs no Landlock, so a
/// host test is not a false green for it.)
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST CROSS-INSTANCE AUTHORIZE OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition that SPLITS control.admin-api \
            onto a separate instance; an AUTHORIZED client mutation serves cross-instance over the \
            control-authorize relay + lands under the backend.kv Landlock profile, a forged / \
            missing-PoP / replayed one is refused 503; run via --include-ignored in `live gate (privsep)`"]
fn privsep_node_self_host_cross_instance_authorize_serves_end_to_end() {
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{
        AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg, mint_authority_pop,
        mint_delegatable,
    };
    use boatramp_server::privsep_authority::{CONTROL_MUTATION_POP_OP, control_mutation_pop_bytes};

    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-xinst-authz-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build a current-thread runtime for the mints");
    let root = LocalSigner::generate(TokenAlg::Es256);
    let holder = LocalSigner::generate(TokenAlg::Es256);
    let forger = LocalSigner::generate(TokenAlg::Es256);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let method = "PUT";
    let path = "/api/routing/acme/blog/served.example";
    let transport_host = "node-admin";
    let mint = |signer: &LocalSigner, role: GrantedRole, nonce: u128| -> (String, String) {
        rt.block_on(async {
            let claims = Claims {
                roles: vec![role],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes(method, path, transport_host);
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, &holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        })
    };

    // The SPLIT composition: `control` holds ONLY `control.admin-api` (the authorizer); `core` holds
    // `backend.kv` + the other backends + `exec.compute` (the serving writer) and RELAYS the authorize
    // sub-op to `control` over the `control-authorize-serve`-marked `core-to-control` link. `edge` is
    // the public parser frontend; `aux` holds the other listeners + exec.wasmtime + acme; `jewels` holds
    // the 6 crown jewels. union == ALL, no forbidden co-residency, exactly one control.admin-api on the
    // control-authorize link.
    let cfg = format!(
        r#"(
    serve: (
        addr: "127.0.0.1:{port}",
        data_dir: "{data_dir}",
        auth_root_public_key: "{root_pub}",
    ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "jewels": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                ],
                sandbox: Derived,
                links: [],
            ),
            "control": (
                capabilities: ["control.admin-api"],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["core-to-control"],
            ),
            "core": (
                capabilities: [
                    "exec.compute",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core", "core-to-control"],
            ),
        }},
        links: {{
            "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay),
            "core-to-control": (from: "core", to: "control", transport: Local, purpose: ControlAuthorizeServe),
        }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        root_pub = root.public_key().to_hex(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the cross-instance-authorize privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root_proc, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if Instant::now() > deadline {
            let _ = root_proc.kill();
            let _ = root_proc.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("the node-self-host cross-instance-authorize node did not serve within 25s");
        }
        if let Ok(Some(status)) = root_proc.try_wait() {
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the cross-instance-authorize composition \
                 failed to stand up (sandbox not Enforced? the split `control` verifier could not \
                 resolve the trust root? a backend.kv Landlock EACCES? the control-authorize link not \
                 wired?)"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if resp.contains("node-self-host read plane") => break,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }

    // --- (a) POSITIVE: an authorized publisher@acme/blog serves cross-instance (200) + the write lands.
    let (token, pop) = mint(&root, GrantedRole::scoped("publisher", "acme/blog"), 1);
    let served = try_http_put_authed(&addr, path, transport_host, &token, 1, Some(&pop))
        .expect("issue the authorized cross-instance PUT");
    let read_back = try_http_get_host(&addr, "served.example").expect("read-back GET");

    // --- (b) NEGATIVE 1: a FORGED principal (non-trust-root key) ⇒ the DESTINATION re-validation fails.
    let (ftoken, fpop) = mint(&forger, GrantedRole::scoped("publisher", "acme/blog"), 2);
    let forged = try_http_put_authed(&addr, path, transport_host, &ftoken, 2, Some(&fpop))
        .expect("issue the forged cross-instance PUT");

    // --- (b) NEGATIVE 2: a MISSING PoP ⇒ default-deny (before any relay).
    let (token3, _pop3) = mint(&root, GrantedRole::scoped("publisher", "acme/blog"), 3);
    let no_pop = try_http_put_authed(&addr, path, transport_host, &token3, 3, None)
        .expect("issue the missing-PoP cross-instance PUT");

    // --- (b) NEGATIVE 3: a verbatim REPLAY of the accepted call ⇒ the DESTINATION anti-replay refuses.
    let replay = try_http_put_authed(&addr, path, transport_host, &token, 1, Some(&pop))
        .expect("issue the replayed cross-instance PUT");

    let _ = root_proc.kill();
    let _ = root_proc.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        served.starts_with("HTTP/1.1 200") && served.contains("authorized mutation served"),
        "an AUTHORIZED client mutation must SERVE (200) over the cross-instance authorize relay, got:\n{served}"
    );
    assert!(
        read_back.starts_with("HTTP/1.1 200") && read_back.contains("resolves"),
        "the cross-instance-authorized write must LAND + be readable via the read plane, got:\n{read_back}"
    );
    assert!(
        forged.starts_with("HTTP/1.1 503"),
        "a FORGED principal must be REFUSED 503 (destination re-validation), got:\n{forged}"
    );
    assert!(
        no_pop.starts_with("HTTP/1.1 503") && no_pop.contains("no end-principal credential"),
        "a MISSING-PoP mutation must be REFUSED 503 (default-deny), got:\n{no_pop}"
    );
    assert!(
        replay.starts_with("HTTP/1.1 503") && replay.contains("anti-replay"),
        "a verbatim REPLAY must be REFUSED 503 by the destination anti-replay, got:\n{replay}"
    );

    // The marker the CI gate greps — reached ONLY after the AUTHORIZED cross-instance mutation served +
    // landed under Landlock AND the forged / missing-PoP / replayed mutations were all refused.
    println!("PRIVSEP NODE SELF-HOST CROSS-INSTANCE AUTHORIZE OK");
}

/// (E, P5-4-proper) Live gate for the **node-own wasm EXECUTION ENGINE self-host**: a
/// `node_serve: node-self-host` composition whose `aux` instance HOLDS `exec.wasmtime` — i.e. the node
/// OWNS its wasm execution engine — STANDS UP + SERVES, which it can do only after `aux`'s boot engine
/// self-validation (`HandlerEngine::self_validate_stand_up`) BUILT the wasm engine and COMPILED a
/// component — the cranelift codegen → executable-`mmap(PROT_EXEC)` path a read/write/stub serve never
/// touches — UNDER `aux`'s per-capability Landlock+seccomp profile. **This is the decisive P5-4 proof**
/// the task demands for the engine tier: the JIT compile completes with NO fail-closed EACCES / killed
/// syscall under real Landlock (kernel 6.12 / ABI V5 on lighthouse). If the sandbox killed a syscall
/// cranelift needs (or walled its codegen), `run_node_exec_engine_self_validation` returns `Err` →
/// `aux` exits → `FailNodeClosed` tears `__root` down → the "exited early" panic below fires (exactly
/// what this gate surfaces).
///
/// Two assertions make it decisive, not hollow: (1) the node SERVES a real read-plane response —
/// proving the WHOLE composition (incl. `aux`'s fail-closed engine self-validation) stood up; and (2)
/// `aux`'s engine self-validation SUCCESS log appears in the root's stderr — proving the self-validation
/// RAN + PASSED under the sandbox (a silent skip / compile-out, or a build that never reached the
/// compile, fails assertion 2). The engine self-validation is COMPILE-only; guest EXECUTION under the
/// instance sandbox is separately proven by the per-tenant template gate.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST EXEC-ENGINE OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition whose aux holds \
            exec.wasmtime; aux's boot engine self-validation must build the wasm engine + compile a \
            component under aux's Landlock/seccomp profile (no fail-closed EACCES) or the node fails \
            closed; run via --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_exec_engine_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-engine-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");
    let stderr_path = tmp.join("root.stderr.log");

    // The SAME known-valid 4-instance composition the read-/write-plane gates use (edge/aux/ops/core:
    // union == ALL, no forbidden co-residency), with `node_serve: node-self-host`. `aux` holds
    // `exec.wasmtime` (+ the other listeners + acme) and NO links → it self-validates the node-own wasm
    // engine at stand-up, then parks holding it inert (the node-own-function SERVE routing is P5-4's
    // surfaced remaining work); `core` (backend.kv on os-process) serves the read plane so the gate can
    // confirm the WHOLE composition — `aux` included — stood up.
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host exec-engine privsep config");

    // Redirect the root's stderr to a FILE (not a pipe — a pipe would block the serving root once its
    // buffer filled); the test reads it at the end to assert `aux`'s engine self-validation log.
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    let response = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "the node-self-host exec-engine node did not serve within 25s\n--- root stderr ---\n{log}"
            );
        }
        // Fail-closed: if the root exited, the composition failed to stand up — most tellingly here,
        // `aux`'s engine self-validation hit a fail-closed EACCES / killed syscall compiling under its
        // Landlock/seccomp profile (the live-gated P5-4 unknown).
        if let Ok(Some(status)) = root.try_wait() {
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host exec-engine composition \
                 failed to stand up (aux's wasm engine would not compile a component under the \
                 exec.wasmtime Landlock/seccomp profile? sandbox not Enforced? the backend.kv KV would \
                 not open?).\n--- root stderr ---\n{log}"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    // `aux` self-validates its engine at stand-up, CONCURRENTLY with `core` coming up — so `core`
    // may serve the read plane (breaking the loop above) a beat BEFORE `aux` flushes its success log.
    // Poll the stderr log for that line (while the root is still alive) up to a short deadline; the
    // self-validation completes in tens of ms (well short of its own 30s probe timeout), so a line
    // still ABSENT here means it genuinely did not complete — a real failure, not a read race. (If the
    // root died meanwhile, assertion (2) surfaces the captured stderr.)
    const ENGINE_OK_LOG: &str =
        "wasm engine self-validated under the exec.wasmtime Landlock/seccomp profile";
    let log_deadline = Instant::now() + Duration::from_secs(10);
    let log = loop {
        let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        if log.contains(ENGINE_OK_LOG) || matches!(root.try_wait(), Ok(Some(_))) {
            break log;
        }
        if Instant::now() > log_deadline {
            break log;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    // (1) The node served a REAL read-plane response (the whole composition — `aux` included — stood up).
    assert!(
        response.contains("node-self-host read plane"),
        "expected the node read-plane body (the composition served a real read), got:\n{response}"
    );
    assert!(
        !response.contains("Phase 1 minimal serve"),
        "the node-self-host backend must NOT serve the guest-workloads stub body, got:\n{response}"
    );
    // (2) `aux`'s engine self-validation RAN + PASSED under its sandbox (not a silent skip / compile-out,
    //     not a fail-closed EACCES — which would have exited aux → FailNodeClosed above).
    assert!(
        log.contains(ENGINE_OK_LOG),
        "expected aux's node-own wasm engine self-validation SUCCESS log (proving the engine compiled a \
         component under the exec.wasmtime Landlock/seccomp profile), got root stderr:\n{log}"
    );

    // The marker the CI gate greps — reached only after the node served AND aux's engine self-validation
    // passed under the sandbox.
    println!("PRIVSEP NODE SELF-HOST EXEC-ENGINE OK");
}

/// (C-GATEWAY) Live gate for the **Phase-5 `listen.gateway` SELF-HOST — the node-own reverse-proxy
/// GATEWAY dial path on the lightweight `os-process` substrate** (OWNER DECISION D3 "control-plane
/// routes only"): a `node_serve: node-self-host` composition whose `aux` holds `listen.gateway` STANDS
/// UP AND SERVES (via `core`'s read plane) — which it can do only after `aux`'s boot gateway dial-path
/// self-validation (`run_node_gateway_self_validation` →
/// `boatramp_server::privsep_gateway::validate_node_gateway_plane`) PROVED, UNDER `aux`'s per-capability
/// Landlock+seccomp profile, BOTH teeth of the hard trust rule the node-own gateway runs under:
///
/// - **(a) a dial to a CONTROL-PLANE-RESOLVED route is ALLOWED** — it binds the reserved loopback probe
///   listener (the `listen.gateway` bind/listen grant), resolves a reserved probe path against a
///   control-plane route set via `resolve_gateway`, runs the resolved upstream through the EXISTING
///   pinned anti-SSRF/anti-rebind gate (`proxy::resolve_target` + `proxy::gateway_addr_allowed_for`),
///   and DIALS it over the outbound `connect` grant (the load-bearing proof the gateway's dial path
///   works under the derived seccomp/Landlock profile — a read/park serve never exercises `connect`);
///   and
/// - **(b) a dial to a NON-resolved / non-allowed host is REFUSED** — an unrouted/arbitrary path
///   resolves to NOTHING (control-plane-routes-only: the gateway has nothing to dial), and the SAME
///   SSRF gate still refuses the cloud-metadata address (every tier) + a project-RAW private/loopback
///   target (posture-independent).
///
/// If the sandbox killed the `bind`/`listen`/`connect` the gateway needs, or the dial trust rule had no
/// teeth, `run_node_gateway_self_validation` returns `Err` → `aux` exits → `FailNodeClosed` tears
/// `__root` down → the "exited early" panic below fires.
///
/// **Privsep invariants proven by construction (not just by this serve):** `aux` holds `listen.gateway`
/// (a public, untrusted-byte frontend) and NO `backend.*` / crown-jewel — the composition's
/// public-listener-forbidden-partner lint refuses co-locating a backend/key with a listener, and
/// `sandbox::backend_state_subdir` returns `None` for every listener, so the gateway instance's derived
/// profile carries NO `kv-slate`/key/crown-jewel grant (only bind/listen + the restricted outbound
/// dial). **DSN-serve-analog only:** the FULL served reverse-proxy of guest/node traffic through the
/// confined instance (the live per-request control-plane route set + end-principal re-validation) is the
/// owner-gated follow-on; this probe pins a reserved route set to a loopback target.
///
/// Two assertions make it decisive, not hollow: (1) the node SERVES a real read-plane response — proving
/// the WHOLE composition (incl. `aux`'s fail-closed gateway dial-path self-validation) stood up; and (2)
/// `aux`'s gateway self-validation SUCCESS log appears in the root's stderr — proving the self-validation
/// RAN + PASSED under the sandbox (a silent skip / compile-out fails assertion 2).
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST GATEWAY OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition whose aux holds \
            listen.gateway; aux's boot gateway dial-path self-validation must bind its listener + prove \
            a control-plane-resolved route dials ALLOWED (through the pinned anti-SSRF gate + connect) \
            and a non-resolved/non-allowed host is REFUSED, under aux's Landlock/seccomp profile, or the \
            node fails closed; run via --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_gateway_plane_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-gateway-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");
    let stderr_path = tmp.join("root.stderr.log");

    // The SAME known-valid 4-instance composition the read-/write-plane + exec-engine gates use
    // (edge/aux/ops/core: union == ALL, no forbidden co-residency), with `node_serve: node-self-host`.
    // `aux` holds `listen.gateway` (+ the other listeners + exec.wasmtime + acme) and NO links → it
    // self-validates the node-own gateway DIAL PATH at stand-up, then parks holding `listen.gateway`
    // inert (the served reverse-proxy is the owner-gated follow-on); `core` (backend.kv on os-process)
    // serves the read plane so the gate can confirm the WHOLE composition — `aux` included — stood up.
    // NB `aux` ALSO runs the exec-engine self-validation (it holds exec.wasmtime); both must pass for
    // the node to serve, so this gate implicitly re-covers that too.
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-core"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core"],
            ),
        }},
        links: {{ "to-core": (from: "edge", to: "core", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host gateway privsep config");

    // Redirect the root's stderr to a FILE (not a pipe — a pipe would block the serving root once its
    // buffer filled); the test reads it at the end to assert `aux`'s gateway self-validation log.
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(25);
    let response = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "the node-self-host gateway node did not serve within 25s\n--- root stderr ---\n{log}"
            );
        }
        // Fail-closed: if the root exited, the composition failed to stand up — most tellingly here,
        // `aux`'s gateway dial-path self-validation hit a fail-closed EPERM / killed bind-connect under
        // its Landlock/seccomp profile, or the dial trust rule refused the control-plane-resolved route
        // / admitted a non-allowed host (the live-gated unknown).
        if let Ok(Some(status)) = root.try_wait() {
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host gateway composition \
                 failed to stand up (aux's gateway dial path would not bind/connect under the \
                 listen.gateway Landlock/seccomp profile? the control-plane-resolved route was refused, \
                 or a non-allowed host admitted? sandbox not Enforced?).\n--- root stderr ---\n{log}"
            );
        }
        match try_http_get(&addr) {
            Ok(resp) if !resp.is_empty() => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    // `aux` self-validates its gateway dial path at stand-up, CONCURRENTLY with `core` coming up — so
    // `core` may serve the read plane (breaking the loop above) a beat BEFORE `aux` flushes its success
    // log. Poll the stderr log for that line (while the root is still alive) up to a short deadline; the
    // self-validation completes in tens of ms (well short of its own 30s probe timeout), so a line still
    // ABSENT here means it genuinely did not complete — a real failure, not a read race.
    const GATEWAY_OK_LOG: &str =
        "dial path self-validated under the listen.gateway Landlock/seccomp profile";
    let log_deadline = Instant::now() + Duration::from_secs(10);
    let log = loop {
        let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        if log.contains(GATEWAY_OK_LOG) || matches!(root.try_wait(), Ok(Some(_))) {
            break log;
        }
        if Instant::now() > log_deadline {
            break log;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    // (1) The node served a REAL read-plane response (the whole composition — `aux` included — stood up).
    assert!(
        response.contains("node-self-host read plane"),
        "expected the node read-plane body (the composition served a real read), got:\n{response}"
    );
    assert!(
        !response.contains("Phase 1 minimal serve"),
        "the node-self-host backend must NOT serve the guest-workloads stub body, got:\n{response}"
    );
    // (2) `aux`'s gateway dial-path self-validation RAN + PASSED under its sandbox (not a silent skip /
    //     compile-out, not a fail-closed EPERM — which would have exited aux → FailNodeClosed above).
    assert!(
        log.contains(GATEWAY_OK_LOG),
        "expected aux's node-own gateway dial-path self-validation SUCCESS log (proving it bound its \
         listener + dialed a control-plane-resolved route ALLOWED and refused a non-allowed host under \
         the listen.gateway Landlock/seccomp profile), got root stderr:\n{log}"
    );

    // The marker the CI gate greps — reached only after the node served AND aux's gateway dial-path
    // self-validation proved BOTH teeth of control-plane-routes-only under the sandbox.
    println!("PRIVSEP NODE SELF-HOST GATEWAY OK");
}

/// (C-GATEWAY-SERVE) Live gate for the **Phase-5 `listen.gateway` SELF-HOST — the node-own
/// reverse-proxy SERVE** (OWNER DECISION D3 "control-plane routes only"): a `node_serve:
/// node-self-host` composition whose `edge` holds `listen.gateway` (the node-own reverse-proxy front
/// door, binding `serve.addr`) wired a dedicated `GatewayRouteResolveServe` link to `core` (holds
/// `backend.kv` — the RESOLVER) SERVES a reverse-proxy request END-TO-END: `edge` accepts the public
/// client, PEEKs its `Host`+path, RELAYS a route-resolve query to `core` over the dedicated link,
/// `core` resolves it CONTROL-PLANE-ROUTES-ONLY against the pre-seeded control-plane route set, `edge`
/// dials the resolved upstream under the PINNED anti-SSRF gate (`proxy::resolve_target` +
/// `gateway_addr_allowed_for`) and splices. Under the composed, sandboxed, mediated-link path.
///
/// Two assertions make it decisive:
/// - **(1) a CONTROL-PLANE route to an allowed loopback upstream proxies END-TO-END** — a request to
///   `app.test/app` reaches the test's loopback upstream server and its body comes back through the
///   gateway splice. Proves the whole serve path (peek → relay-resolve → SSRF-gated dial → splice)
///   stood up under the sandbox.
/// - **(2) a CONTROL-PLANE route to the cloud-metadata address (169.254.169.254) is REFUSED** — even
///   though the operator DECLARED the route (it is in the control-plane route set `core` resolves), the
///   pinned anti-SSRF gate at `edge`'s dial REFUSES it (503), never an open proxy to the metadata
///   endpoint. This is the load-bearing SSRF-teeth-on-the-serve-path proof: the gate binds the DIAL,
///   not just the declare.
///
/// `edge` holds NO `backend.*` (the mediated-link lint): it cannot read the route set itself — the
/// `backend.kv` RESOLVER (`core`) is the sole route authority, reached only over the dedicated typed
/// link (the client fd NEVER crosses it; `edge` dials the upstream itself over its outbound-connect
/// grant). `is_wired(NodeSelfHost)` stays `false` (the P5-6 flip is separate). If the sandbox killed
/// the bind/connect `edge` needs, or `core` could not resolve, the node fails closed and the loop below
/// panics on the early exit / no-serve.
///
/// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
/// job greps `PRIVSEP NODE SELF-HOST GATEWAY SERVE OK`.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition whose edge holds \
            listen.gateway wired a GatewayRouteResolveServe link to the backend.kv resolver; edge must \
            peek+relay-resolve a request control-plane-routes-only, dial the resolved upstream under the \
            pinned anti-SSRF gate + splice (an allowed loopback upstream proxies end-to-end; a \
            control-plane route to 169.254.169.254 is REFUSED 503), under the per-instance sandbox; run \
            via --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_gateway_serve_serves_end_to_end() {
    use boatramp_core::config::SiteConfig;
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::gateway::{GatewayConfig, GatewayRoute, Upstream};
    use boatramp_core::kv::KvOpenPolicy;
    use boatramp_core::project::{DomainOwner, ProjectRef};
    use boatramp_node::backends::{KvBackend, build_kv};
    use std::sync::Arc;

    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-gateway-serve-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");
    let stderr_path = tmp.join("root.stderr.log");

    // A loopback UPSTREAM server (the node's own control-plane upstream). It answers any request with a
    // fixed 200 + a marker body, on each connection, for the life of the test (detached — the process
    // exits at test end; a blocking accept loop needs no clean shutdown here).
    const UPSTREAM_BODY: &str = "UPSTREAM-PROXY-OK-marker";
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind the loopback upstream");
    let upstream_port = upstream_listener
        .local_addr()
        .expect("upstream addr")
        .port();
    std::thread::spawn(move || {
        for conn in upstream_listener.incoming() {
            let Ok(mut c) = conn else { break };
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf); // read (ignore) the proxied request head
            // Content-Length-framed, NO `connection: close` — so the gateway's keep-alive to the CLIENT
            // is governed by the client's request (the h1 codec reframes hop-by-hop headers), letting the
            // keep-alive regression send request #2 on the same client connection.
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{}",
                UPSTREAM_BODY.len(),
                UPSTREAM_BODY
            );
            let _ = c.write_all(resp.as_bytes());
            let _ = c.flush();
        }
    });

    // PRE-SEED the control-plane store on disk, then CLOSE it so the node opens it as the sole writer:
    //   (1) `domain/app.test` → owner `shop/main` (how the resolver maps Host → site); and
    //   (2) the SITE `shop/main`'s gateway (the CONTROL-PLANE route set): `/app` → the loopback
    //       upstream (ALLOWED), and `/meta` → `http://169.254.169.254/` (a control-plane-DECLARED route
    //       to the cloud-metadata address — declare-time does not block the IP; the serve-time anti-SSRF
    //       gate at edge's dial MUST refuse it). `build_kv`/`FsStorage` open the SAME `<data_dir>`
    //       `kv-slate` + `blobs` the node's `backend.kv` holder opens.
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime to pre-seed the control-plane store");
        rt.block_on(async {
            let kv = build_kv(
                KvBackend::Slatedb,
                &data_dir,
                None,
                KvOpenPolicy::SelfHeal,
                None,
            )
            .await
            .expect("open the control-plane KV to seed the gateway route set");
            kv.put(
                "domain/app.test",
                DomainOwner::new("shop", "main").to_bytes(),
            )
            .await
            .expect("seed app.test → shop/main");
            let mut gw = GatewayConfig::default();
            gw.upstreams.insert(
                "app".to_string(),
                Upstream {
                    target: format!("http://127.0.0.1:{upstream_port}/"),
                    ..Default::default()
                },
            );
            gw.upstreams.insert(
                "meta".to_string(),
                Upstream {
                    target: "http://169.254.169.254/".to_string(),
                    ..Default::default()
                },
            );
            gw.routes.push(GatewayRoute {
                matches: "/app".to_string(),
                upstream: "app".to_string(),
            });
            gw.routes.push(GatewayRoute {
                matches: "/meta".to_string(),
                upstream: "meta".to_string(),
            });
            let site = SiteConfig {
                gateway: Some(gw),
                ..Default::default()
            };
            let storage = Arc::new(boatramp_storage::FsStorage::new(data_dir.join("blobs")));
            let store = DeployStore::new(storage, kv.clone());
            store
                .set_site_config(ProjectRef::new("shop"), "main", &site)
                .await
                .expect("persist the control-plane gateway route set");
            kv.close().await.expect("close the seeded control-plane KV");
        });
    }

    // The composition: `edge` holds the public listeners INCL. `listen.gateway` (binds serve.addr) +
    // two links to `core` — `to-core-splice` (Relay; `core`'s idle client-splice link, satisfying its
    // backend serve loop) and `to-resolve` (the dedicated GatewayRouteResolveServe link). `edge` holds
    // NO backend (the mediated-link lint). `core` holds `backend.kv` (the RESOLVER) + the other backends
    // + crown jewels, on os-process. `aux`/`ops` close the union. `security.profile = single-tenant`
    // opts loopback upstreams in so the node's own loopback control-plane upstream passes the operator
    // anti-SSRF tier (the metadata refusal is posture-INDEPENDENT regardless).
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    security: ( profile: "single-tenant" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse", "listen.gateway"],
                sandbox: Derived,
                links: ["to-core-splice", "to-resolve"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-core-splice", "to-resolve"],
            ),
        }},
        links: {{
            "to-core-splice": (from: "edge", to: "core", transport: Local, purpose: Relay),
            "to-resolve": (from: "edge", to: "core", transport: Local, purpose: GatewayRouteResolveServe),
        }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host gateway-serve privsep config");

    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    // Read ONE complete HTTP/1.1 response (head + Content-Length body) from a stream — so a keep-alive
    // connection can be read request-by-request.
    fn read_one_http_response(s: &mut TcpStream) -> std::io::Result<String> {
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = s.read(&mut tmp)?;
            if n == 0 {
                return Ok(String::from_utf8_lossy(&buf).into_owned());
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
        let content_length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            let n = s.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
    // ONE request on its OWN connection (Connection: close) — used for the node-up retry + the SSRF
    // check. The node-up retry loops until the `/app` control-plane route proxies the upstream body.
    let gw_request = |path: &str, host: &str| -> std::io::Result<String> {
        let mut s = TcpStream::connect(&addr)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes())?;
        read_one_http_response(&mut s)
    };

    let deadline = Instant::now() + Duration::from_secs(25);
    let allowed = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "the node-self-host gateway serve did not proxy within 25s\n--- root stderr ---\n{log}"
            );
        }
        if let Ok(Some(status)) = root.try_wait() {
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host gateway-serve \
                 composition failed to stand up (edge's gateway frontend would not bind/accept/connect \
                 under the listen.gateway sandbox? core could not resolve the route? sandbox not \
                 Enforced?).\n--- root stderr ---\n{log}"
            );
        }
        match gw_request("/app", "app.test") {
            Ok(resp) if resp.contains(UPSTREAM_BODY) => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    // The SSRF tooth: a CONTROL-PLANE-DECLARED route to the cloud-metadata address must be REFUSED at
    // edge's per-request dial (the pinned anti-SSRF gate), never proxied. Expect a 5xx, NOT the body.
    let refused = gw_request("/meta", "app.test").unwrap_or_default();

    // THE PER-REQUEST / KEEP-ALIVE REGRESSION (the HIGH this rework closes): on ONE keep-alive
    // connection, request #1 (`/app`) proxies to the control-plane upstream, and request #2 (`/nope`,
    // an UNROUTED path) on the SAME connection is RE-RESOLVED and REFUSED (503) — NOT forwarded to
    // request #1's upstream. Under the OLD per-connection byte-splice, request #2 would have reached
    // request #1's upstream (the bypass). This proves the route + SSRF gate run PER REQUEST.
    let keepalive = (|| -> std::io::Result<(String, String)> {
        let mut s = TcpStream::connect(&addr)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        // Request #1: KEEP-ALIVE (no Connection: close) → the connection stays open for request #2.
        s.write_all(b"GET /app HTTP/1.1\r\nHost: app.test\r\n\r\n")?;
        let r1 = read_one_http_response(&mut s)?;
        // Request #2 on the SAME connection: an unrouted path — must be re-resolved + refused, never
        // forwarded to request #1's upstream.
        s.write_all(b"GET /nope HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")?;
        let r2 = read_one_http_response(&mut s)?;
        Ok((r1, r2))
    })()
    .unwrap_or_else(|e| (format!("<keepalive #1 io error: {e}>"), String::new()));

    let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    // (1) The allowed control-plane route proxied END-TO-END (the loopback upstream's body came back
    //     through the gateway) — the whole per-request serve path stood up under the sandbox.
    assert!(
        allowed.contains(UPSTREAM_BODY),
        "expected the loopback upstream body proxied through the node-own gateway, got:\n{allowed}"
    );
    // (2) The control-plane route to 169.254.169.254 was REFUSED at the dial (pinned anti-SSRF gate) —
    //     403 Forbidden, never the upstream body, never an open proxy to the metadata endpoint. The
    //     node-own gateway reuses the monolith `dispatch_gateway`, whose `gateway_addr_allowed_for`
    //     refusal maps to `403 Forbidden` ("gateway upstream not allowed") — see boatramp-server/proxy.
    assert!(
        !refused.contains(UPSTREAM_BODY),
        "the cloud-metadata route must NOT proxy (the anti-SSRF gate must refuse it), got:\n{refused}"
    );
    assert!(
        refused.contains("403"),
        "the cloud-metadata route must be REFUSED by the pinned anti-SSRF gate with 403 Forbidden \
         (dispatch_gateway's gateway_addr_allowed_for refusal — fail-closed, no open proxy), got:\n{refused}"
    );
    // (3) PER-REQUEST / KEEP-ALIVE: request #1 on the keep-alive connection proxied, and request #2 (an
    //     unrouted path) on the SAME connection was RE-RESOLVED + REFUSED 503 — NOT forwarded to request
    //     #1's upstream (the per-connection HIGH is closed).
    let (ka1, ka2) = keepalive;
    assert!(
        ka1.contains(UPSTREAM_BODY),
        "keep-alive request #1 (/app) must proxy the upstream body, got:\n{ka1}"
    );
    assert!(
        !ka2.contains(UPSTREAM_BODY),
        "keep-alive request #2 (/nope, unrouted) must NOT reach request #1's upstream — the route is \
         re-resolved PER REQUEST; got:\n{ka2}"
    );
    assert!(
        ka2.contains("503"),
        "keep-alive request #2 (an unrouted path) must be REFUSED 503 (re-resolved per request), got:\n{ka2}"
    );
    // (4) edge's gateway FRONTEND serve loop stood up (not a silent skip / a fallthrough to the generic
    //     splice path) — its accept log appeared in the root's stderr.
    assert!(
        log.contains("gateway frontend: accepting on the listen.gateway fd"),
        "expected edge's node-own gateway frontend serve log (proving run_gateway_frontend stood up, \
         not the generic listener-splice path), got root stderr:\n{log}"
    );

    // The marker the CI gate greps — reached only after the node PROXIED an allowed control-plane route
    // end-to-end, REFUSED a control-plane route to the metadata address at the pinned SSRF gate, AND
    // RE-RESOLVED + refused a keep-alive request #2 (the per-request / per-connection-HIGH regression).
    println!("PRIVSEP NODE SELF-HOST GATEWAY SERVE OK");
}

// =============================================================================
// HIGH-1 LIVE GATE — the cross-instance `/proc/<pid>/mem` key-disclosure WALL.
// =============================================================================
//
// The final privsep Security re-review found (HIGH-1) that on the same-kernel instance substrates
// (OsProcess default + the Container "simple model") the VFS path to a sibling's `/proc/<pid>/mem` was
// left open: all instances run as the same node uid in the SHARED host pid namespace, `/proc` is
// read-granted in every derived Landlock profile, and `openat`/`pread64` are allowed — so a compromised
// frontend instance could `openat("/proc/<signer-pid>/mem")` + `pread64` a crown-jewel key straight out
// of a holder's mlocked address space, bypassing the ptrace/process_vm_readv seccomp KILL (that VFS read
// issues NO ptrace syscall). The fix: every served instance calls `sandbox::set_process_undumpable()`
// (`prctl(PR_SET_DUMPABLE, 0)`) post-exec, which reparents its `/proc/<pid>/*` to root:root and gates
// them behind `ptrace_may_access` — so a capless same-uid sibling gets `EPERM`/`EACCES`.
//
// This assertion (invoked from `privsep_two_instance_composition_serves_end_to_end`, while that real
// `__root` composition is serving) PROVES the wall against the REAL crown-jewel `core` instance, and is
// MUTATION-verifiable: with the fix present the capless same-uid sibling is DENIED (`PRIVSEP PROC-MEM
// WALL OK`); revert `set_process_undumpable()` and the SAME read SUCCEEDS (the reader reports DISCLOSED
// and the assertion fails), proving the gate has teeth. The CI `live gate (privsep)` job greps the
// marker, so a silent skip / compile-out fails the merge (the "ignore-gated tests != evidence" rule).

/// The success marker the CI `live gate (privsep)` job greps for the HIGH-1 wall.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
const PROC_MEM_WALL_MARKER: &str = "PRIVSEP PROC-MEM WALL OK";

/// The `/proc/sys/kernel/yama/ptrace_scope` sysctl (absent on a kernel built without
/// `CONFIG_SECURITY_YAMA`).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
const PTRACE_SCOPE_PATH: &str = "/proc/sys/kernel/yama/ptrace_scope";

/// Reader-child verdicts (reported via `_exit`, like the netns/pathuds fork-probes above).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
mod proc_mem_probe_codes {
    pub const WALL_OK: i32 = 60; // the read was DENIED (EPERM/EACCES) — the PR_SET_DUMPABLE(0) wall held
    pub const DISCLOSED: i32 = 61; // the read was ADMITTED (open+read) — the wall is DOWN (mutation signal)
    pub const CAPDROP_FAILED: i32 = 62; // the reader could not shed CAP_SYS_PTRACE (would be a false pass)
    pub const TARGET_GONE: i32 = 63; // `/proc/<pid>/mem` open ENOENT/ESRCH — the core PID vanished (race)
    pub const SETUP_FAILED: i32 = 64; // an unexpected open/read errno (not a verdict)
}

/// The decoded verdict of the cross-instance `/proc/<pid>/mem` probe, captured WHILE the node is still
/// serving but asserted AFTER teardown (so a failure does not leak the node).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
struct ProcMemVerdict {
    code: i32,
    detail: String,
}

/// Find the PID of the privsep instance whose re-exec cmdline carries the unique
/// `__instance <label> --config <cfg_path>` token (the SAME token shape `read_container_core_caps`
/// matches). `cmdline` is `0444`/world-readable even for a non-dumpable target, so the harness (same
/// uid as the instance) can scan it without any capability. Pure-Rust `/proc` walk (no `sudo`).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn find_instance_pid(cfg_path: &std::path::Path, label: &str) -> Option<i32> {
    let token = format!("__instance {label} --config {}", cfg_path.display());
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        // `cmdline` args are NUL-separated; translate NUL→space to match the token shape above.
        if let Ok(raw) = std::fs::read(entry.path().join("cmdline")) {
            let joined = String::from_utf8_lossy(&raw).replace('\0', " ");
            if joined.contains(&token) {
                return name.parse::<i32>().ok();
            }
        }
    }
    None
}

/// Best-effort lower `kernel.yama.ptrace_scope` to 0 for the probe window, returning the prior value to
/// restore (`None` ⇒ Yama absent, already 0, or we could not lower it — nothing to restore).
///
/// WHY: with `ptrace_scope >= 1`, Yama INDEPENDENTLY blocks a non-ancestor same-uid reader EVEN when the
/// target is dumpable — which would MASK a revert of the dumpable fix (the gate would stay green with the
/// hole reopened: no teeth). The dumpable fix itself denies REGARDLESS of `ptrace_scope`, so lowering it
/// NEVER changes the fix-present (WALL_OK) result — it only lets the MUTATION demonstrate the disclosure,
/// giving the gate real teeth. Writes the sysctl directly when root, else via passwordless `sudo -n`
/// (CI runners + lighthouse have it). A box without either keeps its current scope: the gate still
/// passes with the fix, but its teeth then hold only where `ptrace_scope` is already 0 or Yama is absent
/// (documented in the mutation-proof recipe).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn lower_ptrace_scope_best_effort() -> Option<String> {
    let prior = std::fs::read_to_string(PTRACE_SCOPE_PATH).ok()?; // None ⇒ Yama absent ⇒ nothing to do
    let prior = prior.trim().to_string();
    if prior == "0" {
        return None; // already permissive — no change, nothing to restore
    }
    if write_ptrace_scope("0") {
        Some(prior)
    } else {
        None
    }
}

/// Restore a `ptrace_scope` value previously lowered by [`lower_ptrace_scope_best_effort`] (best-effort).
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn restore_ptrace_scope_best_effort(prior: Option<String>) {
    if let Some(prior) = prior {
        let _ = write_ptrace_scope(&prior);
    }
}

/// Write `value` to the `ptrace_scope` sysctl — directly if root, else via passwordless `sudo -n`.
/// Returns whether the write succeeded.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn write_ptrace_scope(value: &str) -> bool {
    if std::fs::write(PTRACE_SCOPE_PATH, value).is_ok() {
        return true;
    }
    Command::new("sudo")
        .arg("-n")
        .arg("sh")
        .arg("-c")
        .arg(format!("echo {value} > {PTRACE_SCOPE_PATH}"))
        .status()
        .is_ok_and(|s| s.success())
}

/// Fork ONE child that stands in for a COMPROMISED same-uid sibling instance: shed ALL capabilities
/// (so it holds no `CAP_SYS_PTRACE` — the crux, else a full-cap root reader would bypass the dumpable
/// gate and false-pass), then `open("/proc/<target>/mem")` + `pread` and `_exit` a
/// [`proc_mem_probe_codes`] verdict. Returns the child's exit code.
///
/// The child performs NO heap allocation after the fork (the `/proc/<pid>/mem` path is built as a
/// `CString` in the PARENT, and the body is `prctl`/`capset`/`open`/`pread`/`close` syscalls only) — the
/// async-signal-safe discipline the sibling fork-probes rely on, which makes the raw `fork` safe even
/// though this probe (unlike the netns/pathuds ones) runs inline in the possibly-multi-threaded harness.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn fork_proc_mem_reader(target_pid: i32) -> i32 {
    use proc_mem_probe_codes as code;

    // Built BEFORE the fork — no post-fork allocation in the child.
    let mem_path =
        std::ffi::CString::new(format!("/proc/{target_pid}/mem")).expect("no NUL in path");
    let is_root = process_is_root();

    // SAFETY: a single selected live test ⇒ no concurrent harness thread allocating at the fork instant,
    // and the child below only ever calls async-signal-safe syscalls (no malloc) — the SAME assumption
    // the netns/pathuds fork-probes above document.
    let pid = unsafe { libc::fork() };
    assert!(
        pid >= 0,
        "fork() failed: {}",
        std::io::Error::last_os_error()
    );
    if pid == 0 {
        // ---- the reader child: become capless, then attempt the cross-instance read ----
        // Shed capabilities so this reader holds NO CAP_SYS_PTRACE. THE CRUX: a full-cap root reader
        // holds CAP_SYS_PTRACE and would bypass the dumpable gate (the read would succeed even WITH the
        // fix ⇒ a false pass). Mirror a served instance/relay as closely as practical:
        // `drop_all_capabilities()` (SECBIT_NOROOT + empty bounding set) THEN
        // `clear_current_capabilities()` (the in-process effective/permitted clear — this reader never
        // execs, exactly like the relay). `drop_all`'s `PR_SET_SECUREBITS` needs `CAP_SETPCAP`; when the
        // harness is already NON-root it holds none, so tolerate `drop_all`'s failure THERE (the reader
        // is already capless) but ALWAYS require the effective-set clear (which needs no privilege and is
        // the step that actually strips `CAP_SYS_PTRACE` from THIS reader). As root, `drop_all` MUST
        // succeed (CAP_SETPCAP is held), else the reader could retain ptrace authority ⇒ a false pass.
        let drop_all_ok = boatramp_server::sandbox::drop_all_capabilities().is_ok();
        if boatramp_server::sandbox::clear_current_capabilities().is_err() {
            unsafe { libc::_exit(code::CAPDROP_FAILED) };
        }
        if is_root && !drop_all_ok {
            unsafe { libc::_exit(code::CAPDROP_FAILED) };
        }

        // Open the target's `/proc/<pid>/mem`. With the fix (target non-dumpable) the file is
        // root-owned + `ptrace_may_access`-gated, so a capless same-uid sibling is DENIED here with
        // EPERM (ptrace gate) or EACCES (DAC, when the reparented root:root file is unreadable to a
        // non-root reader) — both are the wall.
        let fd = unsafe { libc::open(mem_path.as_ptr(), libc::O_RDONLY) };
        if fd < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e == libc::EPERM || e == libc::EACCES {
                unsafe { libc::_exit(code::WALL_OK) };
            }
            if e == libc::ENOENT || e == libc::ESRCH {
                unsafe { libc::_exit(code::TARGET_GONE) };
            }
            unsafe { libc::_exit(code::SETUP_FAILED) };
        }
        // `open` SUCCEEDED ⇒ `ptrace_may_access` ADMITTED this reader at open time. Attempt a read: a
        // read that is denied (EPERM/EACCES) is still the wall; a read that returns bytes — OR fails only
        // for a benign reason such as EIO at an unmapped offset 0 — means the reader has a live handle to
        // the target's address space (it could walk `/proc/<pid>/maps` and pread a mapped key) ⇒ the wall
        // is DOWN (disclosure).
        let mut buf = [0u8; 1];
        let n = unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut libc::c_void, 1, 0) };
        if n < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            unsafe { libc::close(fd) };
            if e == libc::EPERM || e == libc::EACCES {
                unsafe { libc::_exit(code::WALL_OK) };
            }
            unsafe { libc::_exit(code::DISCLOSED) };
        }
        unsafe { libc::close(fd) };
        unsafe { libc::_exit(code::DISCLOSED) };
    }
    // ---- the parent: reap the child + decode its exit code ----
    let mut status: libc::c_int = 0;
    let r = unsafe { libc::waitpid(pid, &mut status as *mut libc::c_int, 0) };
    assert_eq!(
        r,
        pid,
        "waitpid() failed: {}",
        std::io::Error::last_os_error()
    );
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}

/// Probe the cross-instance `/proc/<pid>/mem` wall against the live crown-jewel `core` instance (HIGH-1).
/// Locates `core`'s PID, neutralizes Yama so the mutation keeps its teeth (see
/// [`lower_ptrace_scope_best_effort`]), forks the capless same-uid reader, restores Yama, and returns the
/// verdict. Call WHILE the node is still serving.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn probe_cross_instance_proc_mem_wall(cfg_path: &std::path::Path) -> ProcMemVerdict {
    use proc_mem_probe_codes as code;

    let core_pid = match find_instance_pid(cfg_path, "core") {
        Some(p) => p,
        None => {
            return ProcMemVerdict {
                code: code::TARGET_GONE,
                detail: "could not locate the serving `core` instance by its \
                         `__instance core --config <cfg>` cmdline token in /proc"
                    .to_string(),
            };
        }
    };

    let prior_scope = lower_ptrace_scope_best_effort();
    let exit_code = fork_proc_mem_reader(core_pid);
    restore_ptrace_scope_best_effort(prior_scope);

    ProcMemVerdict {
        code: exit_code,
        detail: format!("core pid={core_pid}"),
    }
}

/// Assert the HIGH-1 wall held (the capless sibling was DENIED) and emit the CI marker. A hard gate: any
/// non-`WALL_OK` verdict — including a probe that could not run — FAILS rather than silently skip.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
fn assert_proc_mem_wall(verdict: ProcMemVerdict) {
    use proc_mem_probe_codes as code;
    let ProcMemVerdict { code: got, detail } = verdict;
    assert_eq!(
        got,
        code::WALL_OK,
        "HIGH-1 cross-instance /proc/<pid>/mem wall ({detail}): a CAPLESS same-uid sibling MUST be \
         DENIED (EPERM/EACCES) reading the crown-jewel `core` instance's memory — the \
         PR_SET_DUMPABLE(0) wall. Verdict codes: {disclosed}=DISCLOSED (the wall is DOWN — the open+read \
         was ADMITTED: either the `set_process_undumpable` flip regressed, OR on a reverted-mutation run \
         this is the EXPECTED failure that proves the gate's teeth), {capdrop}=CAPDROP_FAILED (the \
         reader could not shed CAP_SYS_PTRACE ⇒ refused as a would-be false pass), {gone}=TARGET_GONE \
         (the `core` PID was not found ⇒ the probe could not run, so it FAILS rather than silently \
         skip), {setup}=SETUP_FAILED (an unexpected open/read errno).",
        disclosed = code::DISCLOSED,
        capdrop = code::CAPDROP_FAILED,
        gone = code::TARGET_GONE,
        setup = code::SETUP_FAILED,
    );
    // The marker the CI gate greps — reached only after the capless sibling was walled off.
    println!("{PROC_MEM_WALL_MARKER}");
}

// =============================================================================
// (F, P5-4 — owner decisions D4 + D5) NODE-OWN FUNCTION serve routing + the
// node-own-EXCLUSIVE wasmtime compile cache.
// =============================================================================
//
// This single `#[ignore]`d gate proves BOTH halves of the last data/compute-plane privsep increment
// before the P5-6 flip, under the real kernel + the per-instance Landlock/seccomp wall:
//
//   (a) D4 — a NODE-OWN FUNCTION is SERVED by a NODE-SCOPED `exec.wasmtime` engine. A node-self-host
//       composition's `edge` frontend splices to `fnx`, a static instance holding ONLY `exec.wasmtime`
//       (the node's OWN engine, DISTINCT from the per-tenant guest templates — no `PerTenantTemplate`
//       lifecycle, no guest project scope). A `GET /_node/fn/console` is classified to the
//       `exec.wasmtime` EXECUTION surface, routed `Local`, and SERVED by invoking the node-scoped
//       engine (compile + instantiate + call under `fnx`'s derived profile) — the body carries the
//       engine's answer (42). A killed JIT syscall / Landlock wall ⇒ the invoke fails ⇒ 503 ⇒ the poll
//       never sees `answer=42` ⇒ the gate times out LOUD; a stubbed 200 would carry no answer.
//
//   (b) D5 — the compile cache is node-own-EXCLUSIVE, with TEETH. The node-own `exec.wasmtime` holder
//       is granted `<data_dir>/wasmtime-cache` RW Landlock-exclusively (the substitute for the local
//       cache's missing content MAC). A SECOND fork proves the exclusivity has teeth: a composition
//       that places a node-own (non-template) `exec.wasmtime` holder on TWO instances is REFUSED
//       fail-closed BEFORE any spawn (the root exits non-zero, its stderr naming the exclusivity
//       violation) — so no OTHER instance can be granted/write the cache (a second writer is a
//       cross-instance cache-poisoning → RCE vector). Guests get NO shared cache: a per-tenant template
//       holds the same `{exec.wasmtime}` cap set but is exempt from the grant (the lifecycle, not the
//       cap set, decides), so this gate's node-own engine is the ONLY cache writer.
//
// INTERNAL-ONLY + END-PRINCIPAL-AUTHENTICATED + AUTHORIZED AT THE kv HOLDER (design §4 item 6; gap-1):
// the owner decided node-own functions are internal-only, and the `/_node/fn/*` surface is reachable from
// the public listener, so it is now DEFAULT-DENY AND served + authorized by the `backend.kv` holder (the
// held→local path). `fnx` co-holds `backend.kv` + `exec.wasmtime`, so it AUTHORIZES the end principal
// LOCALLY — the SAME `authorize_local` chain as the control-mutation path: `cose::verify` + per-call PoP
// + tightened-freshness + anti-replay + TOKEN REVOCATION + a DEFAULT-DENY `rights_for` requiring the
// NODE-GLOBAL `System·Admin` right (a node-own function is NODE code → a node-admin gate, never a
// per-tenant right) — BEFORE invoking the node-scoped engine IN-PROCESS. This gate serves AUTHORIZED (a
// `admin`/System·Admin credential, answer=42) AND asserts an UNAUTHENTICATED request is REFUSED
// fail-closed (503). The test holds the PRIVATE trust root; `fnx` gets the PUBLIC half via
// `serve.auth_root_public_key`. (The SPLIT-exec path — a kv relayer relaying to a separate exec holder
// over the invoke relay, with revocation enforced across the relay — is `privsep_node_self_host_fn_relay_…`.)
//
// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
// job greps `PRIVSEP NODE SELF-HOST FUNCTIONS OK` + `PRIVSEP NODE SELF-HOST FUNCTIONS AUTH OK`.

/// The success marker the CI gate greps.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
const FUNCTIONS_MARKER: &str = "PRIVSEP NODE SELF-HOST FUNCTIONS OK";

#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition whose fnx co-holds \
            backend.kv + exec.wasmtime and serves a node-own function LOCALLY (authorized at the kv \
            holder — System·Admin + revocation) through the node-scoped engine under its \
            Landlock/seccomp profile; a second fork proves the node-own exec cache is EXCLUSIVE (a \
            two-holder composition is refused). Run via --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_functions_serves_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-functions-{}",
        std::process::id()
    ));

    // ---- (a) + the live cache grant: the SERVING composition ------------------------------------
    //
    // The known-valid union==ALL, no-forbidden-co-residency shape, with exec.wasmtime co-resident on the
    // `backend.kv` holder `fnx` that RECEIVES the frontend splice (so a node-own function request reaches
    // the node-scoped engine AND is authorized against the held control plane — the held→local path).
    // `node_serve: NodeSelfHost`.
    // The `/_node/fn/*` surface is now INTERNAL-ONLY + END-PRINCIPAL-AUTHENTICATED + node-admin-gated
    // (design §4 item 6; gap-1): `fnx` (co-holding backend.kv + exec.wasmtime) authorizes the
    // end-principal credential (revocation + System·Admin) before invoking the node-scoped engine. The
    // test holds the PRIVATE trust root; `fnx`
    // gets the PUBLIC half via `serve.auth_root_public_key`. The holder key is the end principal's.
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{
        AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg, mint_authority_pop,
        mint_delegatable,
    };
    use boatramp_server::privsep_authority::{CONTROL_MUTATION_POP_OP, control_mutation_pop_bytes};

    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");
    let stderr_path = tmp.join("root.stderr.log");
    let mint_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread runtime for the credential mints");
    let root_signer = LocalSigner::generate(TokenAlg::Es256);
    let holder = LocalSigner::generate(TokenAlg::Es256);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Mint a cnf-bound role token + a PoP bound to `GET /_node/fn/console` for Host `node.local`. The
    // role is `admin` (global) so it satisfies the NODE-GLOBAL `System·Admin` right the node-own
    // function gate now requires (gap-1: the serving backend.kv holder authorizes the end principal —
    // revocation + the node-admin right — BEFORE invoking the node-scoped engine). A fresh nonce per
    // poll attempt is safe.
    let mint = |nonce: u128| -> (String, String) {
        mint_rt.block_on(async {
            let claims = Claims {
                roles: vec![GrantedRole::global("admin")],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), &root_signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes("GET", "/_node/fn/console", "node.local");
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, &holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        })
    };
    let cfg = format!(
        r#"(
    serve: (
        addr: "127.0.0.1:{port}",
        data_dir: "{data_dir}",
        auth_root_public_key: "{root_pub}",
    ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-fn"],
            ),
            "fnx": (
                capabilities: [
                    "exec.wasmtime",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-fn"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: [],
            ),
        }},
        links: {{ "to-fn": (from: "edge", to: "fnx", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        root_pub = root_signer.public_key().to_hex(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host functions privsep config");

    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    // Poll the node-own function endpoint (AUTHENTICATED, a fresh nonce per attempt) until the
    // node-scoped engine serves `answer=42` (a real invoke under the sandbox), or the root exits early
    // (a stand-up fail-close), or we time out.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut nonce: u128 = 0;
    let response = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "the node-self-host node did not serve a node-own function within 30s (the node-scoped \
                 engine's compile/instantiate/invoke under fnx's Landlock/seccomp profile never produced \
                 answer=42, or the end-principal credential never re-validated?)\n--- root stderr ---\n{log}"
            );
        }
        if let Ok(Some(status)) = root.try_wait() {
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host functions composition \
                 failed to stand up (fnx's node-scoped engine would not build/compile under the \
                 exec.wasmtime Landlock/seccomp profile? fnx's end-principal verifier could not resolve \
                 the trust root? the exclusive wasmtime-cache grant denied? sandbox not Enforced?).\n\
                 --- root stderr ---\n{log}"
            );
        }
        nonce += 1;
        let (token, pop) = mint(nonce);
        match try_http_get_path_authed(&addr, "/_node/fn/console", &token, nonce, &pop) {
            Ok(resp) if resp.contains("answer=42") => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    // (a0) DEFAULT-DENY: an UNAUTHENTICATED node-own function request (no end-principal credential) is
    // REFUSED fail-closed (503) — the surface is internal-only, so an external caller cannot invoke a
    // node-own function. Sent while the node is up (the authenticated serve above succeeded).
    let unauth = try_http_get_path(&addr, "/_node/fn/console").unwrap_or_default();

    // The node-own engine's BUILD log (deterministic at stand-up) — proves the node-scoped engine was
    // built for the node's OWN functions (not a silent skip / compile-out).
    const ENGINE_BUILD_LOG: &str =
        "node-scoped exec.wasmtime engine built for the node's OWN functions";
    let log_deadline = Instant::now() + Duration::from_secs(10);
    let log = loop {
        let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        if log.contains(ENGINE_BUILD_LOG) || matches!(root.try_wait(), Ok(Some(_))) {
            break log;
        }
        if Instant::now() > log_deadline {
            break log;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    // Snapshot whether the node-own holder's EXCLUSIVE cache subtree was created + populated (the grant
    // is live + writable by the node-own engine) BEFORE tearing the composition down.
    let cache_dir = data_dir.join("wasmtime-cache");
    let cache_exists = cache_dir.is_dir();
    let cache_nonempty = std::fs::read_dir(&cache_dir)
        .map(|mut d| d.next().is_some())
        .unwrap_or(false);
    let _ = root.kill();
    let _ = root.wait();

    // (a1) A real node-own function response from the node-scoped engine (answer=42) — never a stub.
    assert!(
        response.starts_with("HTTP/1.1 200") && response.contains("answer=42"),
        "expected the node-scoped engine's node-own function result (answer=42), got:\n{response}"
    );
    assert!(
        response.contains("node-own function") && !response.contains("Phase 1 minimal serve"),
        "the body must be the node-own function result, NOT the guest-workloads stub, got:\n{response}"
    );
    // (a0) An UNAUTHENTICATED node-own function request was REFUSED fail-closed (default-deny) — never
    // the engine's answer, so the surface is INTERNAL-ONLY (end-principal-authenticated).
    assert!(
        unauth.starts_with("HTTP/1.1 503")
            && unauth.contains("no end-principal credential")
            && !unauth.contains("answer=42"),
        "an UNAUTHENTICATED /_node/fn/* request must be REFUSED fail-closed (503, default-deny — \
         internal-only), never invoke the node-own function, got:\n{unauth}"
    );
    // (a2) The node-scoped engine was BUILT for the node's own functions (ran, not a skip/compile-out).
    assert!(
        log.contains(ENGINE_BUILD_LOG),
        "expected fnx's node-scoped engine BUILD log (proving the node-own engine stood up), got root \
         stderr:\n{log}"
    );
    // (a3) The node-own EXCLUSIVE cache subtree exists (the grant pre-creates it before the wall). A
    //      HARD assert: a missing subtree means the grant-derivation never ran for the node-own holder.
    assert!(
        cache_exists,
        "the node-own exec cache subtree {cache_dir:?} must exist (the exclusive grant pre-creates it)"
    );
    // Whether the node-own engine actually WROTE compile artifacts under the RW grant is a SOFT signal
    // (wasmtime's cache write is best-effort + may flush lazily) — surfaced, not asserted, so a timing
    // quirk never false-REDs this gate. The hard exclusivity teeth are the two-holder refusal below.
    eprintln!(
        "[gate] node-own exec cache {cache_dir:?}: exists={cache_exists}, non_empty={cache_nonempty} \
         (non_empty is the live RW-grant signal; the exclusivity teeth are the two-holder refusal)"
    );

    // ---- (b) the EXCLUSIVITY teeth: a TWO-holder composition is REFUSED fail-closed ---------------
    //
    // Same shape, but exec.wasmtime ALSO on `aux` (a second static, non-template node-own holder). The
    // root must REFUSE before any spawn — two instances cannot each be granted the (MAC-less) cache.
    let tmp2 = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-functions-excl-{}",
        std::process::id()
    ));
    let data_dir2 = tmp2.join("data");
    std::fs::create_dir_all(&data_dir2).expect("create the exclusivity-negative data dir");
    let port2 = free_port();
    let cfg_path2 = tmp2.join("boatramp.cfg");
    let cfg2 = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port2}", data_dir: "{data_dir2}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-fn"],
            ),
            "fnx": (
                capabilities: ["exec.wasmtime"],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-fn"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: [],
            ),
        }},
        links: {{ "to-fn": (from: "edge", to: "fnx", transport: Local, purpose: Relay) }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port2 = port2,
        data_dir2 = data_dir2.display(),
    );
    std::fs::write(&cfg_path2, &cfg2).expect("write the exclusivity-negative privsep config");

    let stderr_path2 = tmp2.join("root.stderr.log");
    let (mut root2, port2) =
        fork_root_tolerating_port_race(bin, &cfg_path2, &stderr_path2, "boatramp=info", port2);

    let deadline2 = Instant::now() + Duration::from_secs(20);
    let status2 = loop {
        if let Ok(Some(status)) = root2.try_wait() {
            break status;
        }
        if Instant::now() > deadline2 {
            let _ = root2.kill();
            let _ = root2.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            let _ = std::fs::remove_dir_all(&tmp2);
            panic!(
                "`boatramp __root` did not refuse a TWO-holder node-own exec cache composition within \
                 20s — the D5 exclusivity check regressed (two instances must not each be granted the \
                 MAC-less compile cache)"
            );
        }
        if try_http_get(&format!("127.0.0.1:{port2}"))
            .map(|r| !r.is_empty())
            .unwrap_or(false)
        {
            let _ = root2.kill();
            let _ = root2.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            let _ = std::fs::remove_dir_all(&tmp2);
            panic!(
                "a composition with TWO node-own exec.wasmtime holders SERVED — the node-own exec cache \
                 exclusivity MUST be refused fail-closed, never stood up"
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let stderr2 = std::fs::read_to_string(&stderr_path2).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::remove_dir_all(&tmp2);

    assert!(
        !status2.success(),
        "the root must EXIT NON-ZERO refusing a two-holder node-own exec cache composition, got a \
         success exit.\n--- root stderr ---\n{stderr2}"
    );
    assert!(
        stderr2.contains("compile cache must be EXCLUSIVE"),
        "the refusal must name the node-own exec cache EXCLUSIVITY violation (the D5 teeth), got exit \
         {:?}:\n--- root stderr ---\n{stderr2}",
        status2.code(),
    );

    // The AUTH marker the CI gate greps — an UNAUTHENTICATED node-own function request was REFUSED
    // fail-closed (default-deny) while an AUTHENTICATED one served (the `/_node/fn/*` surface is
    // INTERNAL-ONLY + end-principal-authenticated, design §4 item 6).
    println!("PRIVSEP NODE SELF-HOST FUNCTIONS AUTH OK");
    // The marker the CI gate greps — reached ONLY after (a) a node-own function was served by the
    // node-scoped engine with a live exclusive cache AND (b) a two-holder composition was refused.
    println!("{FUNCTIONS_MARKER}");
}

// =============================================================================
// (20) NODE-OWN-FUNCTION SPLIT-EXEC INVOKE RELAY — the gap-2 closure (held→local / split→relay).
// =============================================================================
//
// The node-own-function engine is SPLIT onto its OWN isolated instance `fnx` (holds `exec.wasmtime` +
// the EXCLUSIVE wasmtime compile cache), reached by a relaying `backend.kv`/control instance `node` over
// a DEDICATED `NodeFunctionInvokeServe` link — the SAME held→local / split→relay model the data plane
// uses, applied to `/_node/fn/*`. A node-own function request spliced inward by the public parser is:
//   (1) CLASSIFIED by `node` to the `exec.wasmtime` EXECUTION surface;
//   (2) AUTHORIZED at `node` (which holds the `backend.kv` control plane — the revocation/policy feed):
//       the SAME `authorize_local` chain as the control-mutation path — `cose::verify` + per-call PoP +
//       tightened freshness + anti-replay + TOKEN REVOCATION + a DEFAULT-DENY `rights_for` requiring the
//       NODE-GLOBAL `System·Admin` right (gap-1: a node-own function is NODE code → a node-admin gate);
//   (3) ROUTED `exec.wasmtime` → NOT held by `node` → `RelayNodeFunction` over the dedicated link →
//       RELAYED (already-authorized) to `fnx`, which invokes the node-scoped engine under ITS
//       per-capability Landlock/seccomp profile and answers the engine's result (42).
// The relayer NEVER holds the engine in-process (the mediated-link invariant); `fnx` NEVER serves
// `/_node/fn/*` HTTP nor re-authenticates (it holds no feed — it trusts the relayer's authorization, the
// SAME trust model as the data-plane holder). This gate serves AUTHORIZED (admin/System·Admin ⇒
// answer=42) over the relay AND asserts an UNAUTHENTICATED request is REFUSED (503) AND a WRONG-RIGHT
// credential (a valid `viewer` lacking `System·Admin`) is REFUSED (503) — the node-admin authz runs AT
// THE RELAYER (incl. the revocation gate) BEFORE any relay. (The REVOKED-principal refusal is
// mutation-verified in the HOST unit test `p5_node_fn_split_relay_authorizes_at_kv_holder_and_relays_or_refuses`
// — which writes an `authz/revoked/<cti>` marker to the relayer's KV and asserts 503 across the relay —
// because a test-minted token cannot be revoked through the fork's API (`revoke_token` requires stored
// token-meta) and direct on-disk SlateDB seeding fights the node's single-writer lock; the live gate's
// WRONG-RIGHT refusal drives the SAME `authorize_local` chain that contains the revocation gate.)
//
// `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]`; the CI `live gate (privsep)`
// job greps `PRIVSEP NODE SELF-HOST FN RELAY OK`.

#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition whose exec.wasmtime is SPLIT \
            onto fnx reached by the backend.kv relayer `node` over a dedicated NodeFunctionInvokeServe \
            link; node authorizes the end principal (System·Admin + revocation) then RELAYS the invoke, \
            and fnx invokes the node-scoped engine under its Landlock/seccomp profile. Run via \
            --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_fn_relay_serves_end_to_end() {
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{
        AuthorityPopBinding, Claims, KIND_ROLE, LocalSigner, Signer, TokenAlg, mint_authority_pop,
        mint_delegatable,
    };
    use boatramp_server::privsep_authority::{CONTROL_MUTATION_POP_OP, control_mutation_pop_bytes};

    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-fn-relay-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");
    let stderr_path = tmp.join("root.stderr.log");

    let mint_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread runtime for the credential mints");
    let root_signer = LocalSigner::generate(TokenAlg::Es256);
    let holder = LocalSigner::generate(TokenAlg::Es256);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Mint a cnf-bound role token + a PoP bound to `GET /_node/fn/console` for Host `node.local`, with
    // the GIVEN role: `admin` (global) satisfies the NODE-GLOBAL `System·Admin` the gate requires; a
    // scoped `viewer` does NOT (the wrong-right negative). A fresh nonce per attempt is safe.
    let mint = |role: GrantedRole, nonce: u128| -> (String, String) {
        mint_rt.block_on(async {
            let claims = Claims {
                roles: vec![role],
                kind: KIND_ROLE.to_string(),
                ttl_secs: Some(300),
                now_unix: now,
            };
            let token = mint_delegatable(&claims, &holder.public_key(), &root_signer)
                .await
                .expect("mint the role token");
            let req_bytes = control_mutation_pop_bytes("GET", "/_node/fn/console", "node.local");
            let binding = AuthorityPopBinding {
                op: CONTROL_MUTATION_POP_OP,
                context_token: &token,
                nonce,
                request_bytes: &req_bytes,
            };
            let pop = mint_authority_pop(&binding, &holder, now)
                .await
                .expect("mint the PoP");
            (token, pop)
        })
    };

    // The composition: `node` holds backend.* + control.admin-api + exec.compute (serves /_node/fn/* +
    // AUTHORIZES the end principal against its held control plane, then RELAYS the invoke); `fnx` holds
    // exec.wasmtime (the node's OWN engine + EXCLUSIVE cache) and serves the invoke grammar on the
    // `NodeFunctionInvokeServe`-marked `to-fnx` link; `edge` is the public parser splicing inward to
    // `node`; `core` closes the crown-jewel union (parks inert, no signer config); `aux` the listeners.
    // Union == ALL; no crown co-resident with a listener/exec/control; exec.wasmtime is the sole node-own
    // holder (gets the exclusive cache). `node` does NOT hold exec.wasmtime (the SPLIT).
    let cfg = format!(
        r#"(
    serve: (
        addr: "127.0.0.1:{port}",
        data_dir: "{data_dir}",
        auth_root_public_key: "{root_pub}",
    ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: ["to-node"],
            ),
            "fnx": (
                capabilities: ["exec.wasmtime"],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-fnx"],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: [],
            ),
            "node": (
                capabilities: [
                    "control.admin-api", "exec.compute",
                    "backend.kv", "backend.sql", "backend.blob", "backend.messaging",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["to-node", "to-fnx"],
            ),
        }},
        links: {{
            "to-node": (from: "edge", to: "node", transport: Local, purpose: Relay),
            "to-fnx":  (from: "node", to: "fnx", transport: Local, purpose: NodeFunctionInvokeServe),
        }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
        root_pub = root_signer.public_key().to_hex(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the self-host fn-relay privsep config");

    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    let addr = format!("127.0.0.1:{port}");
    // Poll the node-own function endpoint (AUTHORIZED admin, fresh nonce per attempt) until the SPLIT
    // exec holder serves `answer=42` over the relay, or the root exits early (a stand-up fail-close), or
    // we time out.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut nonce: u128 = 0;
    let response = loop {
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "the node-self-host node did not serve a node-own function over the SPLIT-exec invoke \
                 relay within 30s (node authorized + relayed? fnx invoked the node-scoped engine under \
                 its Landlock/seccomp profile?)\n--- root stderr ---\n{log}"
            );
        }
        if let Ok(Some(status)) = root.try_wait() {
            let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` exited early ({status}) — the node-self-host fn-relay composition \
                 failed to stand up (fnx's node-scoped engine would not build/compile under the \
                 exec.wasmtime Landlock/seccomp profile? node's end-principal verifier could not resolve \
                 the trust root? the invoke-serve link / relay client was not wired? the exclusive \
                 wasmtime-cache grant denied? sandbox not Enforced?).\n--- root stderr ---\n{log}"
            );
        }
        nonce += 1;
        let (token, pop) = mint(GrantedRole::global("admin"), nonce);
        match try_http_get_path_authed(&addr, "/_node/fn/console", &token, nonce, &pop) {
            Ok(resp) if resp.contains("answer=42") => break resp,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    };

    // (a0) DEFAULT-DENY: an UNAUTHENTICATED node-own function request is REFUSED (503) — internal-only.
    let unauth = try_http_get_path(&addr, "/_node/fn/console").unwrap_or_default();
    // (a1) WRONG-RIGHT: a VALID `viewer` credential lacking the node-global `System·Admin` is REFUSED
    //      (503) — the node-admin authz (the full authorize_local chain, incl. the revocation gate) runs
    //      AT THE RELAYER before any relay (gap-1: authz at the backend.kv holder for the relay path).
    nonce += 1;
    let (vtok, vpop) = mint(GrantedRole::scoped("viewer", "any/site"), nonce);
    let wrong_right = try_http_get_path_authed(&addr, "/_node/fn/console", &vtok, nonce, &vpop)
        .unwrap_or_default();

    let _ = root.kill();
    let _ = root.wait();
    let _ = std::fs::remove_dir_all(&tmp);

    // (a) A real node-own function response served OVER THE RELAY by the split exec holder (answer=42).
    assert!(
        response.starts_with("HTTP/1.1 200") && response.contains("answer=42"),
        "expected the SPLIT exec holder's node-own function result over the relay (answer=42), got:\n{response}"
    );
    assert!(
        response.contains("node-own function") && !response.contains("Phase 1 minimal serve"),
        "the body must be the node-own function result, NOT the guest-workloads stub, got:\n{response}"
    );
    // (a0) UNAUTHENTICATED → refused fail-closed (never the engine's answer).
    assert!(
        unauth.starts_with("HTTP/1.1 503")
            && unauth.contains("no end-principal credential")
            && !unauth.contains("answer=42"),
        "an UNAUTHENTICATED split-relay node-own function request must be REFUSED 503 (default-deny), \
         never invoked, got:\n{unauth}"
    );
    // (a1) WRONG-RIGHT → refused fail-closed at the relayer (the node-admin gate, before any relay).
    assert!(
        wrong_right.starts_with("HTTP/1.1 503")
            && wrong_right.contains("not authorized")
            && !wrong_right.contains("answer=42"),
        "a WRONG-RIGHT (non-System·Admin) split-relay request must be REFUSED 503 at the relayer BEFORE \
         any relay (the node-admin authz runs at the backend.kv holder), got:\n{wrong_right}"
    );

    // The marker the CI gate greps — reached ONLY after a node-own function was served END-TO-END over
    // the SPLIT-exec invoke relay (authorized at the kv holder, invoked at the split exec holder under
    // its sandbox) AND an unauthenticated + a wrong-right request were both refused fail-closed.
    println!("PRIVSEP NODE SELF-HOST FN RELAY OK");
}

// =============================================================================
// (19, P5-6 precondition) MESSAGING STORAGE-LAYER CO-RESIDENCY — mis-split refusal.
// =============================================================================
//
// `backend.messaging` has NO own on-disk store: the default `LogMessaging` layers its indexes on the
// node's KV (`<data_dir>/kv-slate`, keys `mq*/…`) and its payloads on blobs (`<data_dir>/blobs`, keys
// `mqp/…`/`mqgp/…`). The owner's chosen shape is STORAGE-LAYER GROUPING — a `backend.messaging` holder
// CO-RESIDES `backend.kv` + `backend.blob` and reaches its data through their Landlock grants. A
// MIS-SPLIT (a `backend.messaging` instance WITHOUT the co-held kv+blob grants) used to fail closed only
// at the RUNTIME boot probe (an EACCES opening the un-granted store subtree → FailNodeClosed). This gate
// proves the P5-6-flip precondition: the mis-split is now refused by a STRUCTURAL composition lint
// (`CompositionViolation::MessagingWithoutKvBlobCoResidency`, in `check_composition_closure`) — the root
// exits non-zero BEFORE any spawn, its stderr naming the missing co-residency — so no instance that
// could never reach its bus store is ever stood up.
//
// Mirrors the exclusive-cache two-holder mis-split teeth (the (b) half of the FUNCTIONS gate above): the
// composition is otherwise VALID (union == ALL, no other refusal), so the messaging-co-residency lint is
// the SOLE fault, and a weakened/removed lint lets it stand up (RED). `#[cfg(all(target_os = "linux",
// feature = "sandbox"))]` + `#[ignore]` like the other live gates; the CI `live gate (privsep)` job greps
// `PRIVSEP MESSAGING CO-RESIDENCY REFUSED OK`.

/// The success marker the CI gate greps.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
const MESSAGING_CO_RESIDENCY_MARKER: &str = "PRIVSEP MESSAGING CO-RESIDENCY REFUSED OK";

#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition that places backend.messaging \
            on an instance LACKING the co-held backend.kv + backend.blob grants; the root must refuse \
            fail-closed via the structural composition lint (messaging has no own store) and exit \
            non-zero BEFORE any spawn, never serving. Run via --include-ignored in the `live gate \
            (privsep)` job"]
fn privsep_messaging_co_residency_mis_split_refused_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-msg-missplit-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // A valid union==ALL composition (no forbidden co-residency), node-self-host, EXCEPT that
    // `backend.messaging` is split onto its OWN `msg` instance that holds NEITHER `backend.kv` NOR
    // `backend.blob` — the ONE thing to refuse. `core` holds the crown jewels + kv/sql/blob (so the
    // union is still complete); `msg` is the mis-split. The messaging-co-residency lint is therefore
    // the SOLE refusal.
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: [],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "core": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                    "backend.kv", "backend.sql", "backend.blob",
                ],
                sandbox: Derived,
                substrate: OsProcess,
                links: [],
            ),
            "msg": (
                capabilities: ["backend.messaging"],
                sandbox: Derived,
                substrate: OsProcess,
                links: [],
            ),
        }},
        links: {{}},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the messaging mis-split privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    // The root must REFUSE and exit promptly (the composition lint fires before any spawn) — it never
    // binds the listener, so a GET never connects. Poll for the exit; past the deadline (or on any
    // served response) fail LOUD.
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Ok(Some(status)) = root.try_wait() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` did not refuse a backend.messaging mis-split (messaging without \
                 co-resident backend.kv + backend.blob) within 20s — the P5-6 structural co-residency \
                 lint regressed (the node must fail closed before any spawn, not stand up a messaging \
                 holder that can never reach its store)"
            );
        }
        if try_http_get(&format!("127.0.0.1:{port}"))
            .map(|r| !r.is_empty())
            .unwrap_or(false)
        {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "a node-self-host composition with a backend.messaging mis-split SERVED — the \
                 storage-layer co-residency MUST be refused fail-closed, never stood up"
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    };

    let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        !status.success(),
        "the root must EXIT NON-ZERO refusing a backend.messaging mis-split (it must not stand the \
         node up), got a success exit.\n--- root stderr ---\n{stderr}"
    );
    // The refusal must name the structural messaging-co-residency violation (the composition lint's
    // Display), proving THIS lint fired — not some unrelated refusal.
    assert!(
        stderr.contains("backend.messaging") && stderr.contains("MUST co-reside BOTH"),
        "the refusal must name the messaging storage-layer co-residency violation, got exit {:?}:\n\
         --- root stderr ---\n{stderr}",
        status.code(),
    );

    // The marker the CI gate greps — reached only after the root refused the mis-split fail-closed.
    println!("{MESSAGING_CO_RESIDENCY_MARKER}");
}

// =============================================================================
// (21, P5-6 precondition) BACKEND-DATA-PLANE-SERVE EXACTLY-ONE-DATA-HOLDER — mis-composition refusal.
// =============================================================================
//
// The served guest data plane (sql/blob/messaging) reaches a SPLIT backend ONLY over a dedicated
// `backend-data-plane-serve` link (the MEDIATED-LINK invariant): a RELAYER holding `backend.kv` (it reads
// the control plane to resolve the request's verified tenant) RELAYS a typed request to the ONE
// data-holder endpoint, which serves it under its own held credential. The data-plane relay derivation
// (`compute_backend_dataplane_links`) relies STRUCTURALLY on an XOR keyed on `backend.kv`: EXACTLY ONE
// endpoint holds `backend.kv` (the relayer), the OTHER is the data-holder. Keying on `backend.kv` (not a
// coarse "holds any served backend" XOR) is load-bearing — the relayer legitimately co-holds
// backend.blob/backend.messaging (the storage grouping), so both endpoints routinely hold a served
// backend. This gate proves the new composition-closure clause
// (`CompositionViolation::BackendDataPlaneServeLinkNotSingleDataHolder`, the group-B analog of the
// control-authorize-serve single-endpoint check) lifts that XOR to a STRUCTURAL, before-spawn refusal:
// a node-self-host composition whose `backend-data-plane-serve` link has TWO `backend.kv` endpoints (the
// ambiguous "which endpoint relays?" shape the derivation cannot resolve) is refused fail-closed, the
// root exiting non-zero BEFORE any spawn, its stderr naming the link + the two kv endpoints — so no node
// whose data-plane relay cannot pick a relayer/holder is ever stood up.
//
// Fully attributable to the NEW clause: the clause has NO pre-existing coverage (unlike the mediated-link
// clause, which coincides with the always-on least-privilege listener+backend refusal), so a refusal here
// is the new lint firing end-to-end, not an older one. The composition is otherwise VALID (union == ALL,
// no other refusal), so the exactly-one-data-holder clause is the SOLE fault, and a weakened/removed lint
// lets it stand up (RED). `#[cfg(all(target_os = "linux", feature = "sandbox"))]` + `#[ignore]` like the
// other live gates; the CI `live gate (privsep)` job greps `PRIVSEP NODE SELF-HOST DATA-HOLDER XOR REFUSED OK`.

/// The success marker the CI gate greps.
#[cfg(all(target_os = "linux", feature = "sandbox"))]
const DATA_HOLDER_XOR_MARKER: &str = "PRIVSEP NODE SELF-HOST DATA-HOLDER XOR REFUSED OK";

#[cfg(all(target_os = "linux", feature = "sandbox"))]
#[test]
#[ignore = "live: forks boatramp __root for a node-self-host composition whose backend-data-plane-serve \
            link has TWO backend.kv endpoints (ambiguous — which endpoint relays / resolves the tenant); \
            the root must refuse fail-closed via the structural composition lint and exit non-zero BEFORE \
            any spawn, never serving. Run via --include-ignored in the `live gate (privsep)` job"]
fn privsep_node_self_host_data_plane_serve_xor_refused_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_boatramp");
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "boatramp-privsep-selfhost-dpxor-{}",
        std::process::id()
    ));
    let data_dir = tmp.join("data");
    std::fs::create_dir_all(&data_dir).expect("create the node data dir");
    let port = free_port();
    let cfg_path = tmp.join("boatramp.cfg");

    // A valid union==ALL composition (no forbidden co-residency), node-self-host, EXCEPT that the
    // `dup-kv` backend-data-plane-serve link connects `data` (holds backend.kv + sql + blob + messaging)
    // and `data2` (holds backend.kv + backend.sql) — so BOTH endpoints hold `backend.kv`: the ambiguous
    // "which endpoint is the relayer?" shape. `data` keeps kv+blob+messaging co-resident (messaging
    // storage-layer co-residency satisfied); `data2`'s duplicate kv+sql is allowed (non-crown); and the
    // exactly-one-data-holder lint is the SOLE refusal.
    let cfg = format!(
        r#"(
    serve: ( addr: "127.0.0.1:{port}", data_dir: "{data_dir}" ),
    privsep: (
        instances: {{
            "edge": (
                capabilities: ["listen.public-tls", "listen.http-parse"],
                sandbox: Derived,
                links: [],
            ),
            "aux": (
                capabilities: [
                    "listen.mail", "listen.overlay",
                    "listen.s3ingress", "listen.inbound-tcp", "listen.gateway",
                    "exec.wasmtime", "acme.dns-control",
                ],
                sandbox: Derived,
                links: [],
            ),
            "ops": (
                capabilities: ["exec.compute", "control.admin-api"],
                sandbox: Derived,
                links: [],
            ),
            "jewels": (
                capabilities: [
                    "secrets.sealer", "token.signer", "image.signer", "overlay.dial-signer",
                    "s3ingress.root", "cluster.join-signer",
                ],
                sandbox: Derived,
                links: [],
            ),
            "data": (
                capabilities: ["backend.kv", "backend.sql", "backend.blob", "backend.messaging"],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["dup-kv"],
            ),
            "data2": (
                capabilities: ["backend.kv", "backend.sql"],
                sandbox: Derived,
                substrate: OsProcess,
                links: ["dup-kv"],
            ),
        }},
        links: {{
            "dup-kv": (from: "data", to: "data2", transport: Local, purpose: BackendDataPlaneServe),
        }},
        node_serve: NodeSelfHost,
    ),
)"#,
        port = port,
        data_dir = data_dir.display(),
    );
    std::fs::write(&cfg_path, &cfg).expect("write the data-plane-serve XOR privsep config");

    let stderr_path = tmp.join("root.stderr.log");
    let (mut root, port) =
        fork_root_tolerating_port_race(bin, &cfg_path, &stderr_path, "boatramp=info", port);

    // The root must REFUSE and exit promptly (the composition lint fires before any spawn) — it never
    // binds the listener, so a GET never connects. Poll for the exit; past the deadline (or on any
    // served response) fail LOUD.
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Ok(Some(status)) = root.try_wait() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "`boatramp __root` did not refuse a backend-data-plane-serve link with two backend.kv \
                 endpoints within 20s — the exactly-one-data-holder composition lint regressed (the node \
                 must fail closed before any spawn, not stand up an ambiguous data-plane relay)"
            );
        }
        if try_http_get(&format!("127.0.0.1:{port}"))
            .map(|r| !r.is_empty())
            .unwrap_or(false)
        {
            let _ = root.kill();
            let _ = root.wait();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!(
                "a node-self-host composition with an ambiguous backend-data-plane-serve link SERVED — \
                 the exactly-one-data-holder XOR MUST be refused fail-closed, never stood up"
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    };

    let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        !status.success(),
        "the root must EXIT NON-ZERO refusing an ambiguous data-plane-serve link (it must not stand the \
         node up), got a success exit.\n--- root stderr ---\n{stderr}"
    );
    // The refusal must name the structural exactly-one-data-holder violation (the composition lint's
    // Display), proving THIS new clause fired — the link name + the `backend-data-plane-serve` grammar.
    assert!(
        stderr.contains("dup-kv") && stderr.contains("backend-data-plane-serve"),
        "the refusal must name the exactly-one-data-holder violation on the `dup-kv` link, got exit \
         {:?}:\n--- root stderr ---\n{stderr}",
        status.code(),
    );

    // The marker the CI gate greps — reached only after the root refused the ambiguous link fail-closed.
    println!("{DATA_HOLDER_XOR_MARKER}");
}
