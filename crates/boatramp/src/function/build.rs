//! `function build` — componentize a scaffolded function project to a WASI
//! component. The language is detected from the project files; each toolchain is
//! run version-pinned as a subprocess.

use super::{FunctionError, Result};

mod js;

/// The pinned `componentize-py` version `function build` runs via `uvx` for Python.
const COMPONENTIZE_PY_VERSION: &str = "0.25.0";

/// The jco version `function build` pins for JS components (validated round-trip:
/// `js_template_serve_live` deploys + serves the built template on a real node).
const JCO_VERSION: &str = "1.43.0";

/// The ComponentizeJS (StarlingMonkey) version `function build` pins alongside jco, so the
/// engine baked into a JS component never floats inside jco's `^0.23` range. It bakes in WASI
/// 0.2.10 — the version the template's `wit/` carries — so jco does NOT fall back to
/// componentize-js 0.19.3 (which it does for any `wasi:http` older than 0.2.10).
const COMPONENTIZE_JS_VERSION: &str = "0.23.0";

/// Optional path to the `wizer` pre-initializer jco runs inside ComponentizeJS (passed as
/// `jco componentize --wizer-bin`). Unset ⇒ npm's own prebuilt. NixOS cannot exec that prebuilt
/// (a generic-Linux dynamically-linked ELF), so the Linux `nix develop` shell sets this to a
/// patched copy of the SAME pinned wizer (`jcoWizer` in flake.nix).
const WIZER_BIN_ENV: &str = "BOATRAMP_JCO_WIZER_BIN";

/// Point the JS toolchain's wasmtime compilation cache somewhere writable.
///
/// The wizer pre-initializer that ComponentizeJS runs embeds wasmtime with its on-disk compilation
/// cache ENABLED, rooted at `$XDG_CACHE_HOME/wasmtime` (Linux default `$HOME/.cache`), and it fails
/// the whole build — `failed to create cache directory … Read-only file system` — when that
/// directory cannot be created. A cache is an optimization, never a build input, so a host whose
/// home is read-only (a hardened service account, a CI runner, a sandbox) must still build: when the
/// default location is not writable, the jco child gets `XDG_CACHE_HOME=<project>/.boatramp/cache`
/// (the project directory is already where the build writes its output). A writable default is
/// left untouched, so a normal host keeps its shared cache. macOS roots the cache under
/// `~/Library/Caches` (XDG is not consulted there), so this is Linux/BSD only.
fn ensure_writable_wasmtime_cache(cmd: &mut tokio::process::Command, project: &std::path::Path) {
    if let Some(fallback) = wasmtime_cache_fallback(
        std::env::var_os("XDG_CACHE_HOME"),
        std::env::var_os("HOME"),
        project,
    ) {
        tracing::info!(
            "the default wasmtime cache directory is not writable; caching the JS build's \
             pre-initialization under {}",
            fallback.display()
        );
        cmd.env("XDG_CACHE_HOME", fallback);
    }
}

/// The `XDG_CACHE_HOME` to hand the jco child, or `None` to leave the environment as is (see
/// [`ensure_writable_wasmtime_cache`]).
fn wasmtime_cache_fallback(
    xdg_cache_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    project: &std::path::Path,
) -> Option<std::path::PathBuf> {
    if cfg!(any(target_os = "macos", windows)) {
        return None;
    }
    let base = xdg_cache_home
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| home.map(|h| std::path::PathBuf::from(h).join(".cache")));
    if base.is_some_and(|b| dir_is_writable(&b.join("wasmtime"))) {
        return None;
    }
    let fallback = project.join(".boatramp").join("cache");
    std::fs::create_dir_all(&fallback).ok()?;
    Some(std::path::absolute(&fallback).unwrap_or(fallback))
}

/// Whether `dir` exists (or can be created) and accepts a new file — `create_dir_all` alone
/// succeeds on an existing read-only directory.
fn dir_is_writable(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".boatramp-write-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Build a function project to a component and return the produced `.wasm` path.
/// The language is detected from the project files: `Cargo.toml` ⇒ Rust
/// (`cargo build --target wasm32-wasip2`), `package.json` ⇒ JS
/// (`jco componentize`). The caller reports the produced path.
pub(super) async fn build_project(dir: Option<std::path::PathBuf>) -> Result<std::path::PathBuf> {
    let dir = dir.unwrap_or_else(|| std::path::PathBuf::from("."));
    let component = if dir.join("Cargo.toml").exists() {
        build_rust(&dir).await?
    } else if dir.join("package.json").exists() {
        build_js(&dir).await?
    } else if dir.join("pyproject.toml").exists() {
        build_python(&dir).await?
    } else {
        return Err(FunctionError::NoComponent);
    };
    Ok(component)
}

/// Compile a Rust function project → the produced component path. The artifact is located from
/// cargo's own build messages (`--message-format=json`), so a custom `CARGO_TARGET_DIR` or a
/// workspace target directory is honoured.
async fn build_rust(dir: &std::path::Path) -> Result<std::path::PathBuf> {
    let mut cmd = tokio::process::Command::new("cargo");
    cmd.args([
        "build",
        "--release",
        "--target",
        "wasm32-wasip2",
        "--message-format=json-render-diagnostics",
    ])
    .current_dir(dir);
    let output = stdout_only(cmd).await?;
    if !output.status.success() {
        return Err(FunctionError::BuildFailed);
    }
    let manifest = std::fs::canonicalize(dir.join("Cargo.toml")).ok();
    rust_artifact(&output.stdout, manifest.as_deref()).ok_or(FunctionError::NoComponent)
}

/// Run `cmd` capturing only its stdout; stderr (cargo's rendered diagnostics) stays inherited so
/// the user sees them live. (`Command::output()` would pipe — and swallow — stderr regardless.)
async fn stdout_only(mut cmd: tokio::process::Command) -> std::io::Result<std::process::Output> {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()?
        .wait_with_output()
        .await
}

/// The `.wasm` cdylib cargo reported building (`compiler-artifact` messages): the one of the
/// package at `manifest` when given, else the last one.
pub(super) fn rust_artifact(
    messages: &[u8],
    manifest: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    let mut found: Option<(bool, std::path::PathBuf)> = None;
    for line in messages.split(|&b| b == b'\n') {
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("reason").and_then(|r| r.as_str()) != Some("compiler-artifact") {
            continue;
        }
        let is_cdylib = v["target"]["kind"]
            .as_array()
            .is_some_and(|k| k.iter().any(|x| x.as_str() == Some("cdylib")));
        if !is_cdylib {
            continue;
        }
        let Some(wasm) = v["filenames"].as_array().and_then(|f| {
            f.iter()
                .filter_map(|x| x.as_str())
                .find(|x| x.ends_with(".wasm"))
        }) else {
            continue;
        };
        let ours = manifest.is_some_and(|m| {
            v["manifest_path"]
                .as_str()
                .and_then(|p| std::fs::canonicalize(p).ok())
                .is_some_and(|p| p == m)
        });
        if found.as_ref().is_none_or(|(o, _)| ours || !o) {
            found = Some((ours, std::path::PathBuf::from(wasm)));
        }
    }
    found.map(|(_, p)| p)
}

/// Componentize a JS function project → the produced component path. A project that depends on
/// `@boatramp/sdk` goes through the SDK's build pipeline ([`js::build_sdk`]); a raw template
/// project (no SDK) is componentized directly with its own lockfile-pinned
/// `node_modules/.bin/jco`, else (with a warning) `jco` fetched via `npx` (version-pinned) — see
/// [`raw_jco_command`]. `$BOATRAMP_JCO_WIZER_BIN` (when set) overrides the wizer binary jco
/// runs in both paths — see [`WIZER_BIN_ENV`].
async fn build_js(dir: &std::path::Path) -> Result<std::path::PathBuf> {
    if js::uses_sdk(dir) {
        return js::build_sdk(dir).await;
    }
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("function");
    let out = format!("{name}.wasm");
    let (program, args) = raw_jco_command(dir, &out);
    if program == std::path::Path::new("npx") {
        tracing::warn!(
            "{} has no node_modules/.bin/jco (run `npm install` — the template pins jco \
             {JCO_VERSION} as a devDependency, locked by package-lock.json); falling back to \
             `npx --yes`, which resolves the pinned version without a lockfile",
            dir.display()
        );
    }
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&args);
    if let Some(wizer) = std::env::var_os(WIZER_BIN_ENV).filter(|v| !v.is_empty()) {
        cmd.arg("--wizer-bin").arg(wizer);
    }
    ensure_writable_wasmtime_cache(&mut cmd, dir);
    let status = cmd.current_dir(dir).status().await?;
    if !status.success() {
        return Err(FunctionError::BuildFailed);
    }
    let component = dir.join(&out);
    if !component.exists() {
        return Err(FunctionError::NoComponent);
    }
    Ok(component)
}

/// The command componentizing a raw (non-SDK) JS project: the project's own lockfile-pinned
/// `node_modules/.bin/jco` (the template's devDependency) when installed, else `npx --yes` with the
/// pinned jco + componentize-js (`-p jco -p componentize-js` installs both into one npx env so jco
/// resolves the pinned componentize-js — but with no lockfile for their dependencies). `-d stdio`
/// drops StarlingMonkey's `wasi:filesystem` + stdin/stdout imports (the host's interface policy
/// refuses `wasi:filesystem`; stderr stays, so `console.error` still reaches the node log) —
/// SPIKES.md (b).
fn raw_jco_command(dir: &std::path::Path, out: &str) -> (std::path::PathBuf, Vec<String>) {
    let componentize = [
        "componentize",
        "handler.js",
        "--wit",
        "wit",
        "-n",
        "wasi:http/proxy",
        "-d",
        "stdio",
        "-o",
        out,
    ]
    .map(String::from);
    let local = dir.join("node_modules").join(".bin").join("jco");
    if local.is_file() {
        return (local, componentize.to_vec());
    }
    let mut args = vec![
        "--yes".to_string(),
        "-p".to_string(),
        format!("@bytecodealliance/jco@{JCO_VERSION}"),
        "-p".to_string(),
        format!("@bytecodealliance/componentize-js@{COMPONENTIZE_JS_VERSION}"),
        "jco".to_string(),
    ];
    args.extend(componentize);
    (std::path::PathBuf::from("npx"), args)
}

/// Componentize a Python function project with `componentize-py` → the produced
/// component path. Run version-pinned via `uvx` (so only `uv` is required; `nix
/// develop` provides it), falling back to `componentize-py` on `PATH`.
async fn build_python(dir: &std::path::Path) -> Result<std::path::PathBuf> {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("function");
    let out = format!("{name}.wasm");
    // `-d wit -w wasi:http/proxy componentize app -o <out>` — `app` is app.py.
    let build_args = [
        "-d",
        "wit",
        "-w",
        "wasi:http/proxy",
        "componentize",
        "app",
        "-o",
        &out,
    ];
    // Prefer a `componentize-py` already on PATH; otherwise fetch it via `uvx`.
    let status = if which("componentize-py") {
        tokio::process::Command::new("componentize-py")
            .args(build_args)
            .current_dir(dir)
            .status()
            .await?
    } else {
        tokio::process::Command::new("uvx")
            .arg("--from")
            .arg(format!("componentize-py=={COMPONENTIZE_PY_VERSION}"))
            .arg("componentize-py")
            .args(build_args)
            .current_dir(dir)
            .status()
            .await?
    };
    if !status.success() {
        return Err(FunctionError::BuildFailed);
    }
    let component = dir.join(&out);
    if !component.exists() {
        return Err(FunctionError::NoComponent);
    }
    Ok(component)
}

/// Whether an executable is on `PATH` (best-effort, for build-tool discovery).
fn which(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let p = dir.join(cmd);
                p.is_file()
            })
        })
        .unwrap_or(false)
}

/// The release component a Rust project's `function build` produces, located without building
/// (`cargo metadata`): `<target-dir>/wasm32-wasip2/release/<cdylib>.wasm`. `function routes`
/// reads it when no component path is given.
pub(super) async fn locate_rust_component(dir: &std::path::Path) -> Result<std::path::PathBuf> {
    let output = tokio::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(dir)
        .output()
        .await?;
    if !output.status.success() {
        return Err(FunctionError::NoComponent);
    }
    let v: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|_| FunctionError::NoComponent)?;
    let manifest = std::fs::canonicalize(dir.join("Cargo.toml")).ok();
    let target_dir = v["target_directory"]
        .as_str()
        .ok_or(FunctionError::NoComponent)?;
    let packages = v["packages"].as_array().ok_or(FunctionError::NoComponent)?;
    let name = packages
        .iter()
        .filter(|p| {
            manifest.is_none()
                || p["manifest_path"]
                    .as_str()
                    .and_then(|m| std::fs::canonicalize(m).ok())
                    == manifest
        })
        .flat_map(|p| p["targets"].as_array().cloned().unwrap_or_default())
        .find(|t| {
            t["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x.as_str() == Some("cdylib")))
        })
        .and_then(|t| t["name"].as_str().map(|n| n.replace('-', "_")))
        .ok_or(FunctionError::NoComponent)?;
    let path = std::path::Path::new(target_dir)
        .join("wasm32-wasip2/release")
        .join(format!("{name}.wasm"));
    if path.is_file() {
        Ok(path)
    } else {
        Err(FunctionError::NoComponent)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        COMPONENTIZE_JS_VERSION, JCO_VERSION, WIZER_BIN_ENV, dir_is_writable, raw_jco_command,
        rust_artifact, stdout_only,
    };

    /// A raw JS build prefers the project's lockfile-pinned `node_modules/.bin/jco` and only
    /// falls back to `npx --yes` (pinned versions, no lockfile) when it is not installed.
    #[test]
    fn a_raw_js_build_prefers_the_projects_own_jco() {
        let dir = std::env::temp_dir().join(format!("br-raw-jco-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (program, args) = raw_jco_command(&dir, "f.wasm");
        assert_eq!(program, std::path::PathBuf::from("npx"));
        assert_eq!(args[0], "--yes");
        assert!(args.contains(&format!("@bytecodealliance/jco@{JCO_VERSION}")));
        assert!(args.ends_with(&["-d".into(), "stdio".into(), "-o".into(), "f.wasm".into()]));
        let bin = dir.join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("jco"), "#!/bin/sh\n").unwrap();
        let (program, args) = raw_jco_command(&dir, "f.wasm");
        assert_eq!(program, bin.join("jco"));
        assert_eq!(args[0], "componentize");
        assert!(!args.iter().any(|a| a == "--yes"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A per-test scratch dir, removed (after restoring write permission) on drop.
    #[cfg(unix)]
    struct Scratch(std::path::PathBuf);
    #[cfg(unix)]
    impl Scratch {
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    #[cfg(unix)]
    impl Drop for Scratch {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            for d in ["home", "ro"] {
                let _ = std::fs::set_permissions(
                    self.0.join(d),
                    std::fs::Permissions::from_mode(0o755),
                );
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[cfg(unix)]
    fn scratch(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "boatramp-wasmtime-cache-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    /// A read-only cache base (the CI pool runner's `$HOME`) redirects the JS build's wasmtime cache
    /// into the project; a writable one is left alone. CI run 50266024820: wizer aborted every JS
    /// build with `failed to create cache directory: …/.cache/wasmtime (Read-only file system)`.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn an_unwritable_wasmtime_cache_falls_back_into_the_project() {
        use super::wasmtime_cache_fallback;
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("fallback");
        let project = root.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let ro_home = root.path().join("home");
        std::fs::create_dir_all(&ro_home).unwrap();
        std::fs::set_permissions(&ro_home, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::write(ro_home.join("probe"), b"x").is_ok() {
            eprintln!("running as root: permission bits do not bind; nothing to assert");
            return;
        }
        // Unwritable `$HOME/.cache` (no XDG override) → the project-local cache.
        let got = wasmtime_cache_fallback(None, Some(ro_home.clone().into()), &project).unwrap();
        assert!(got.ends_with(".boatramp/cache") && got.is_dir(), "{got:?}");
        // The same through an unwritable `$XDG_CACHE_HOME`.
        assert!(wasmtime_cache_fallback(Some(ro_home.clone().into()), None, &project).is_some());
        // A writable base is left untouched (a normal host keeps its shared cache).
        let rw = root.path().join("rw");
        assert_eq!(
            wasmtime_cache_fallback(Some(rw.clone().into()), Some(ro_home.into()), &project),
            None
        );
        assert!(rw.join("wasmtime").is_dir());
    }

    /// `create_dir_all` succeeds on an existing read-only directory, so writability is probed.
    #[cfg(unix)]
    #[test]
    fn writability_is_probed_not_inferred_from_existence() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("probe");
        assert!(dir_is_writable(&root.path().join("a/b")));
        let ro = root.path().join("ro");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::write(ro.join("probe"), b"x").is_ok() {
            eprintln!("running as root: permission bits do not bind; nothing to assert");
            return;
        }
        assert!(!dir_is_writable(&ro));
        assert!(
            std::fs::read_dir(&ro).unwrap().next().is_none(),
            "no probe left behind"
        );
    }

    /// Only stdout is captured: stderr (where cargo writes a failing build's errors) is passed
    /// through to the user, not swallowed into the captured output.
    #[tokio::test]
    async fn the_build_captures_stdout_and_passes_stderr_through() {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "echo out; echo err >&2; exit 3"]);
        let out = stdout_only(cmd).await.unwrap();
        assert_eq!(out.stdout, b"out\n");
        assert!(out.stderr.is_empty(), "stderr is inherited, not captured");
        assert_eq!(out.status.code(), Some(3));
    }

    #[test]
    fn the_cdylib_artifact_is_read_from_cargo_messages() {
        let msgs = br#"{"reason":"compiler-artifact","target":{"kind":["lib"]},"filenames":["/t/libdep.rlib"],"manifest_path":"/elsewhere/Cargo.toml"}
{"reason":"compiler-artifact","target":{"kind":["cdylib"]},"filenames":["/t/wasm32-wasip2/release/other.wasm"],"manifest_path":"/elsewhere/Cargo.toml"}
not json
{"reason":"compiler-artifact","target":{"kind":["cdylib"]},"filenames":["/t/wasm32-wasip2/release/mine.wasm"],"manifest_path":"/nonexistent/Cargo.toml"}
{"reason":"build-finished","success":true}
"#;
        assert_eq!(
            rust_artifact(msgs, None).unwrap(),
            std::path::PathBuf::from("/t/wasm32-wasip2/release/mine.wasm")
        );
        assert!(rust_artifact(b"{}\n", None).is_none());
    }

    /// The scaffolded JS template's own `npm run build` must use the SAME pinned toolchain and the
    /// SAME `-d stdio` as `function build`, so a user building with npm gets the component the
    /// served-on-a-node gate (`js_template_serve_live`) validated — not a drifted jco/engine.
    #[test]
    fn js_template_pins_match_function_build() {
        let pkg = include_str!("../../templates/js/package.json.tmpl");
        assert!(
            pkg.contains(&format!("\"@bytecodealliance/jco\": \"{JCO_VERSION}\"")),
            "templates/js/package.json.tmpl must pin jco {JCO_VERSION}"
        );
        assert!(
            pkg.contains(&format!(
                "\"@bytecodealliance/componentize-js\": \"{COMPONENTIZE_JS_VERSION}\""
            )),
            "templates/js/package.json.tmpl must pin componentize-js {COMPONENTIZE_JS_VERSION}"
        );
        assert!(
            pkg.contains("-n wasi:http/proxy -d stdio -o"),
            "templates/js/package.json.tmpl's build script must pass `-d stdio`"
        );
    }

    /// The flake's patched wizer (handed to jco via [`WIZER_BIN_ENV`] on Linux) must be the SAME
    /// version the pinned componentize-js resolves (packages/sdk/package-lock.json), and the dev
    /// shell must export it under the name `build_js` reads — so the NixOS build (the CI pool's
    /// `live gate (js-component-serve)`) runs the wizer every other host gets from npm.
    #[test]
    fn jco_wizer_pin_matches_the_sdk_lockfile() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let lock: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("packages/sdk/package-lock.json"))
                .expect("read packages/sdk/package-lock.json"),
        )
        .expect("parse packages/sdk/package-lock.json");
        let pkgs = &lock["packages"];
        assert_eq!(
            pkgs["node_modules/@bytecodealliance/componentize-js"]["version"],
            COMPONENTIZE_JS_VERSION,
            "packages/sdk/package-lock.json must lock componentize-js {COMPONENTIZE_JS_VERSION}"
        );
        let wizer = pkgs["node_modules/@bytecodealliance/wizer"]["version"]
            .as_str()
            .expect("packages/sdk/package-lock.json locks @bytecodealliance/wizer");

        let flake = std::fs::read_to_string(root.join("flake.nix")).expect("read flake.nix");
        let block = flake
            .split_once("jcoWizer =")
            .expect("flake.nix defines jcoWizer")
            .1;
        assert!(
            block
                .split_once("version = \"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .is_some_and(|(v, _)| v == wizer),
            "flake.nix jcoWizer must pin wizer {wizer} (componentize-js {COMPONENTIZE_JS_VERSION}'s lock)"
        );
        assert!(
            flake.contains(&format!("{WIZER_BIN_ENV} = \"${{jcoWizer}}/bin/wizer\";")),
            "the flake dev shell must export {WIZER_BIN_ENV} pointing at jcoWizer"
        );
    }
}
