//! Self-test of the JS live tests' shared `npm ci` helper (`common/npm_ci.rs`), in its own binary so
//! the live gates' pass counts are unaffected.

#[path = "common/npm_ci.rs"]
mod npm_ci;

use npm_ci::ensure_npm_ci_with;

/// Concurrent installers of ONE package never overlap and install once: two threads race
/// `ensure_npm_ci` against a stub `npm` that, for `ci`, wipes and slowly re-creates `node_modules`
/// (like the real one) and fails if another `ci` is running or `node_modules` vanished under it.
/// Exactly one `ci` runs; a second call after the lockfile changes reinstalls.
#[cfg(unix)]
#[test]
fn concurrent_installs_of_one_package_run_npm_ci_once_and_never_overlap() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("boatramp-npm-ci-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let pkg = root.join("pkg");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join("package-lock.json"), b"{\"v\":1}").unwrap();
    let stub = root.join("npm");
    std::fs::write(
        &stub,
        "#!/bin/sh\n\
         [ \"$1\" = ci ] || exit 0\n\
         mkdir .ci-running 2>/dev/null || { echo 'EOVERLAP: concurrent npm ci'; exit 1; }\n\
         echo x >> ci-count\n\
         rm -rf node_modules; mkdir node_modules; sleep 1; touch node_modules/ok\n\
         [ -f node_modules/ok ] || { rmdir .ci-running; exit 1; }\n\
         rmdir .ci-running\n",
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let (stub, pkg) = (stub.clone(), pkg.clone());
            std::thread::spawn(move || ensure_npm_ci_with(&stub, &pkg, &[&["run", "build"]]))
        })
        .collect();
    for t in threads {
        t.join()
            .expect("no installer failed (no overlap, no vanished node_modules)");
    }
    let count = || {
        std::fs::read_to_string(pkg.join("ci-count"))
            .unwrap()
            .lines()
            .count()
    };
    assert_eq!(
        count(),
        1,
        "the second installer found the stamp and skipped `npm ci`"
    );
    std::fs::write(pkg.join("package-lock.json"), b"{\"v\":2}").unwrap();
    ensure_npm_ci_with(&stub, &pkg, &[]);
    assert_eq!(count(), 2, "a changed lockfile reinstalls");
    let _ = std::fs::remove_dir_all(&root);
}
