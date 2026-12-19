//! Shared by the JS live tests: install a package's dependencies with `npm ci` ONCE per lockfile
//! state, safely across test binaries and processes.
//!
//! `npm ci` always deletes `node_modules` first, so two installs of the same package (the SDK is
//! installed by every JS live test; cargo runs the test binaries back to back and a developer or
//! another job may run them concurrently) race by design: one wipes the tree the other is reading
//! or deleting — CI run 50511772229 died with `EAGAIN … rmdir node_modules/fflate/lib` this way on
//! the pool's shared work-dir filesystem. So the install is:
//!
//! - serialised by an exclusive cross-process lock (`<pkg>/.boatramp/npm-ci.lock`, `File::lock`);
//! - skipped when `node_modules` was already installed from exactly this `package-lock.json`
//!   (a stamp holding the lockfile's bytes, written after a successful install, wiped with
//!   `node_modules` by the next real `npm ci`);
//! - retried (bounded) on `EAGAIN`, the errno's documented "try again" meaning, in case the
//!   filesystem itself reports it.

use std::path::Path;
use std::process::Command;

const STAMP: &str = "node_modules/.boatramp-npm-ci-stamp";

/// `npm ci --no-audit --no-fund` in `dir` unless `node_modules` already matches its lockfile;
/// `then` runs under the same lock (e.g. the SDK's `stage-wit` + `build`). Panics with npm's
/// output on failure.
#[allow(dead_code)] // the self-test binary (tests/npm_ci_lock.rs) uses only `ensure_npm_ci_with`
pub fn ensure_npm_ci(dir: &Path, then: &[&[&str]]) {
    ensure_npm_ci_with(Path::new("npm"), dir, then);
}

/// [`ensure_npm_ci`] with an explicit `npm` program (a test stub).
pub fn ensure_npm_ci_with(npm_bin: &Path, dir: &Path, then: &[&[&str]]) {
    let lock_dir = dir.join(".boatramp");
    std::fs::create_dir_all(&lock_dir).expect("create the npm-ci lock dir");
    let lock = std::fs::File::create(lock_dir.join("npm-ci.lock")).expect("open the npm-ci lock");
    lock.lock().expect("take the npm-ci lock");

    let lockfile = std::fs::read(dir.join("package-lock.json")).expect("read package-lock.json");
    let current = std::fs::read(dir.join(STAMP)).ok();
    if current.as_deref() != Some(lockfile.as_slice()) {
        npm(npm_bin, dir, &["ci", "--no-audit", "--no-fund"]);
        std::fs::write(dir.join(STAMP), &lockfile).expect("write the npm-ci stamp");
    }
    for args in then {
        npm(npm_bin, dir, args);
    }
    // The lock is released when `lock` drops.
}

fn npm(npm_bin: &Path, dir: &Path, args: &[&str]) {
    const ATTEMPTS: u32 = 3;
    for attempt in 1..=ATTEMPTS {
        let out = Command::new(npm_bin)
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap_or_else(|e| panic!("spawn npm {}: {e}", args.join(" ")));
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            return;
        }
        if attempt < ATTEMPTS && text.contains("EAGAIN") {
            eprintln!(
                "npm {} in {}: EAGAIN (attempt {attempt}/{ATTEMPTS}), retrying",
                args.join(" "),
                dir.display()
            );
            std::thread::sleep(std::time::Duration::from_secs(u64::from(attempt) * 2));
            continue;
        }
        panic!(
            "npm {} in {} failed:\n{text}",
            args.join(" "),
            dir.display()
        );
    }
}
