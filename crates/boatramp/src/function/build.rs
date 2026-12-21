//! `function build` — componentize a scaffolded function project to a WASI
//! component. The language is detected from the project files; each toolchain is
//! run version-pinned as a subprocess.

use super::{FunctionError, Result};

mod js;

/// The pinned `componentize-py` version `function build` runs via `uvx` for Python.
const COMPONENTIZE_PY_VERSION: &str = "0.25.0";

/// The jco version `function build` pins for a raw (non-SDK) JS project — the same one the
/// `@boatramp/sdk` pipeline pins (`raw_js_pins_match_the_sdk_package`).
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

/// The `wizer` binary jco should run, wrapped so its wasmtime cache lands somewhere writable.
///
/// The wizer pre-initializer inside ComponentizeJS embeds wasmtime with its on-disk compilation
/// cache ENABLED, and it fails the whole build — `failed to create cache directory … Read-only
/// file system` — when the cache directory cannot be created. ComponentizeJS spawns wizer with a
/// REPLACED environment (`spawnSync(wizer, …, { env })` holding only its own `EXPORT*`/`IMPORT*`
/// variables), so neither `HOME` nor `XDG_CACHE_HOME` from the build's environment ever reaches it:
/// wasmtime then resolves the cache root from the passwd home (`getpwuid`), and a host whose
/// account home is read-only (a hardened service account, the CI pool runners, a sandbox) cannot
/// build at all — setting `XDG_CACHE_HOME` around jco does nothing.
///
/// So the only reliable lever is the wizer PROCESS itself: on Linux/BSD, jco gets `--wizer-bin
/// <project>/.boatramp/wizer`, a generated `/bin/sh` wrapper that sets `XDG_CACHE_HOME` explicitly
/// and `exec`s the real wizer ([`WIZER_BIN_ENV`], else the npm prebuilt installed next to the
/// project / SDK). The cache root is the build environment's own `$XDG_CACHE_HOME` (or
/// `$HOME/.cache`) when it is writable — a normal host keeps its shared cache — else
/// `<project>/.boatramp/cache`. wizer has no flag to disable the cache, so an explicit writable
/// root is the supported fix. (The variable also reaches the pre-initialised guest's environment
/// under `--inherit-env`, like componentize-js's own variables; it is a cache path, not a secret.)
///
/// `None` when no real wizer can be located (the raw template's `npx` fallback before
/// `npm install` — jco then uses its own default) or on macOS/Windows, which root the cache under
/// the platform cache directory and never consult `XDG_CACHE_HOME`.
fn wizer_bin_for(
    project: &std::path::Path,
    search_from: &[&std::path::Path],
) -> Option<std::path::PathBuf> {
    #[cfg(any(target_os = "macos", windows))]
    {
        let _ = (project, search_from);
        std::env::var_os(WIZER_BIN_ENV)
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let real = std::env::var_os(WIZER_BIN_ENV)
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| find_npm_wizer(search_from))?;
        let cache = wasmtime_cache_root(
            std::env::var_os("XDG_CACHE_HOME"),
            std::env::var_os("HOME"),
            project,
        )?;
        match write_wizer_wrapper(project, &real, &cache) {
            Ok(wrapper) => Some(wrapper),
            Err(err) => {
                tracing::warn!(%err, "could not write the wizer cache wrapper; running wizer directly");
                Some(real)
            }
        }
    }
}

#[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
/// The npm `@bytecodealliance/wizer-<platform>` prebuilt, resolved the way jco resolves it: ONLY from
/// the `node_modules` of a package root in `roots` (the project, the resolved `@boatramp/sdk`) —
/// each root is first narrowed to its nearest ancestor holding a `package.json` — never from any
/// further ancestor (a `node_modules` planted in a shared parent such as `/tmp` must not be run).
/// A candidate is also refused unless its whole path passes THE shared path-trust rule
/// ([`boatramp_core::path_trust`] — the same one the control-socket gate uses): every component
/// owned by the current user or root (inside a user namespace, unmapped owners only as the rootfs
/// prefix), none writable by others unless a sticky directory. `None` ⇒ the caller lets jco use its
/// own default.
#[cfg(unix)]
fn find_npm_wizer(roots: &[&std::path::Path]) -> Option<std::path::PathBuf> {
    let platform = match std::env::consts::ARCH {
        "x86_64" => "linux-x64",
        "aarch64" => "linux-arm64",
        _ => return None,
    };
    roots.iter().find_map(|root| {
        let root = std::fs::canonicalize(root).ok()?;
        let package_root = root
            .ancestors()
            .find(|a| a.join("package.json").is_file())?;
        let candidate = package_root
            .join("node_modules/@bytecodealliance")
            .join(format!("wizer-{platform}"))
            .join("wizer");
        let candidate = std::fs::canonicalize(&candidate).ok()?;
        if !candidate.is_file() {
            return None;
        }
        if let Err(err) = boatramp_core::path_trust::check_path(&candidate, WIZER_PATH_SUBJECT) {
            tracing::warn!(%err, "not running the npm wizer prebuilt");
            return None;
        }
        Some(candidate)
    })
}

#[cfg(not(unix))]
fn find_npm_wizer(_roots: &[&std::path::Path]) -> Option<std::path::PathBuf> {
    None
}

/// How the shared path-trust rule names a located wizer's path.
#[cfg(unix)]
const WIZER_PATH_SUBJECT: boatramp_core::path_trust::Subject<'static> =
    boatramp_core::path_trust::Subject {
        chain: "npm wizer path",
        leaf_rule: "the wizer binary must be owned by root or this user",
    };

/// Open `path` for writing as a NEW file, never following a symlink at it (`create_new` +
/// `O_NOFOLLOW`): a planted file or symlink there makes the open fail instead of being written
/// through.
#[cfg(unix)]
fn open_new_nofollow(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o700)
        .open(path)
}

/// Write `<project>/.boatramp/wizer`: `XDG_CACHE_HOME=<cache> exec <real> "$@"`.
///
/// The script goes to a RANDOM temp name opened `create_new` + `O_NOFOLLOW` (a planted file or
/// symlink there is never written through), gets its 0755 mode on the open handle, and is then
/// `rename`d over the final path (which replaces a symlink rather than following it); the temp is
/// removed if anything fails. A concurrent build never execs a half-written script.
#[cfg(unix)]
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn write_wizer_wrapper(
    project: &std::path::Path,
    real: &std::path::Path,
    cache: &std::path::Path,
) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write as _;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    // Single-quoted shell words from the raw bytes (non-UTF-8 paths survive); `'` → `'\''`.
    let quote = |p: &std::path::Path| {
        let mut out = vec![b'\''];
        for &b in p.as_os_str().as_bytes() {
            if b == b'\'' {
                out.extend_from_slice(b"'\\''");
            } else {
                out.push(b);
            }
        }
        out.push(b'\'');
        out
    };
    let dir = project.join(".boatramp");
    std::fs::create_dir_all(&dir)?;
    let wrapper = std::path::absolute(dir.join("wizer"))?;
    let mut script =
        b"#!/bin/sh\n# Generated by `boatramp function build`: componentize-js runs wizer with a \
        replaced\n# environment, so its wasmtime cache root is set here (see function/build.rs).\n\
        XDG_CACHE_HOME="
            .to_vec();
    script.extend(quote(cache));
    script.extend_from_slice(b"\nexport XDG_CACHE_HOME\nexec ");
    script.extend(quote(&std::path::absolute(real)?));
    script.extend_from_slice(b" \"$@\"\n");

    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(std::io::Error::other)?;
    let tmp = dir.join(format!(".wizer.{}.tmp", u64::from_le_bytes(nonce)));
    let mut file = open_new_nofollow(&tmp)?;
    let written = file
        .write_all(&script)
        .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(0o755)))
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&tmp, &wrapper));
    if let Err(err) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(wrapper)
}

#[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
/// The wasmtime cache root for wizer (see [`wizer_bin_for`]): the build environment's own
/// `$XDG_CACHE_HOME` (else `$HOME/.cache`) when writable, else `<project>/.boatramp/cache`.
fn wasmtime_cache_root(
    xdg_cache_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    project: &std::path::Path,
) -> Option<std::path::PathBuf> {
    let base = xdg_cache_home
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| home.map(|h| std::path::PathBuf::from(h).join(".cache")));
    if let Some(base) = base.filter(|b| b.is_absolute() && dir_is_writable(&b.join("wasmtime"))) {
        return Some(base);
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
/// [`raw_jco_command`]. Both paths run wizer through [`wizer_bin_for`] (`$BOATRAMP_JCO_WIZER_BIN`,
/// when set, names the real wizer — see [`WIZER_BIN_ENV`]).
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
    if let Some(wizer) = wizer_bin_for(dir, &[dir]) {
        cmd.arg("--wizer-bin").arg(wizer);
    }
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

    /// A read-only cache base (the CI pool runner's `$HOME`) sends the wasmtime cache into the
    /// project; a writable `$XDG_CACHE_HOME` / `$HOME/.cache` is used as is (a shared cache).
    #[cfg(unix)]
    #[test]
    fn the_wasmtime_cache_root_is_a_writable_base_or_the_project() {
        use super::wasmtime_cache_root;
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("root");
        let project = root.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let ro_home = root.path().join("home");
        std::fs::create_dir_all(&ro_home).unwrap();
        std::fs::set_permissions(&ro_home, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::write(ro_home.join("probe"), b"x").is_ok() {
            eprintln!("running as root: permission bits do not bind; nothing to assert");
            return;
        }
        let got = wasmtime_cache_root(None, Some(ro_home.clone().into()), &project).unwrap();
        assert!(got.ends_with(".boatramp/cache") && got.is_dir(), "{got:?}");
        let got = wasmtime_cache_root(Some(ro_home.clone().into()), None, &project).unwrap();
        assert!(got.ends_with(".boatramp/cache"), "{got:?}");
        let rw = root.path().join("rw");
        assert_eq!(
            wasmtime_cache_root(Some(rw.clone().into()), Some(ro_home.into()), &project),
            Some(rw.clone())
        );
    }

    /// THE root cause of CI runs 50266024820 / 50493796683: componentize-js spawns wizer with a
    /// REPLACED environment (`spawnSync(wizer, …, { env })` — no `HOME`, no `XDG_CACHE_HOME`), so
    /// wasmtime resolved its cache from the (read-only) passwd home whatever the build's env said.
    /// Reproduced here with the same spawn semantics (`env_clear`) against a stand-in wizer that
    /// reports its environment: called directly it sees no cache root; through the generated
    /// wrapper it sees exactly the chosen one, and its arguments pass through untouched.
    #[cfg(unix)]
    #[test]
    fn the_wizer_wrapper_survives_componentize_js_replacing_the_environment() {
        use super::write_wizer_wrapper;
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("wrapper");
        let project = root.path().join("my proj's dir");
        std::fs::create_dir_all(&project).unwrap();
        let fake = root.path().join("fake-wizer");
        std::fs::write(
            &fake,
            "#!/bin/sh\necho \"XDG=${XDG_CACHE_HOME:-<unset>} ARGS=$*\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cache = root.path().join("cache dir");
        let run = |bin: &std::path::Path| {
            let out = std::process::Command::new(bin)
                .args(["--init-func", "componentize.wizer"])
                .env_clear() // what componentize-js's spawnSync({ env }) does
                .env("SOURCE_NAME", "handler.js")
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        assert!(
            run(&fake).starts_with("XDG=<unset>"),
            "precondition: a replaced env carries no cache root"
        );
        let wrapper = write_wizer_wrapper(&project, &fake, &cache).unwrap();
        assert!(wrapper.ends_with(".boatramp/wizer"));
        assert_eq!(
            run(&wrapper).trim(),
            format!(
                "XDG={} ARGS=--init-func componentize.wizer",
                cache.display()
            )
        );
    }

    /// LOW-A: the npm wizer prebuilt is taken ONLY from a package root's own `node_modules` — a
    /// `node_modules` planted in a parent directory (a shared `/tmp`, say) is never run, even when
    /// the project has none of its own; the project's own install is found.
    #[cfg(unix)]
    #[test]
    fn a_wizer_planted_in_a_parent_directory_is_never_used() {
        use super::find_npm_wizer;
        let platform = match std::env::consts::ARCH {
            "x86_64" => "linux-x64",
            "aarch64" => "linux-arm64",
            _ => return,
        };
        let root = scratch("planted");
        let rel = format!("node_modules/@bytecodealliance/wizer-{platform}/wizer");
        let plant = |base: &std::path::Path| {
            let bin = base.join(&rel);
            std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
            std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
            bin
        };
        plant(root.path()); // the attacker's parent-dir copy
        let project = root.path().join("ci/proj");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("package.json"), b"{}").unwrap();
        assert_eq!(
            find_npm_wizer(&[&project]),
            None,
            "a parent directory's node_modules must not be searched"
        );
        let own = plant(&project);
        assert_eq!(
            find_npm_wizer(&[&project]),
            Some(std::fs::canonicalize(own).unwrap()),
            "the project's own install is used"
        );
    }

    /// LOW-A/LOW-C: a located wizer's path goes through THE shared path-trust rule (the control
    /// socket's): every component owned by euid or root, nothing writable by others unless a sticky
    /// directory — and, inside a user namespace with an incomplete uid map (the nix build sandbox,
    /// where `/` shows as the overflow uid), unmapped owners ONLY as the rootfs prefix.
    #[cfg(unix)]
    #[test]
    fn foreign_writable_path_entries_are_refused() {
        use super::WIZER_PATH_SUBJECT;
        use boatramp_core::path_trust::{PathEntry, UserNsView, chain_verdict};
        use std::path::Path;
        const ME: u32 = 1000;
        const OTHER: u32 = 1001;
        const OV: u32 = 65534;
        let strict = UserNsView::from_proc(true, Some("0 0 4294967295\n"), Some("65534\n"));
        // The nix build sandbox shape, from INJECTED /proc contents (one uid mapped).
        let sandbox = UserNsView::from_proc(true, Some("1000 30001 1\n"), Some("65534\n"));
        let dir = |path: &'static str, owner, mode| PathEntry {
            path: Path::new(path),
            owner,
            mode,
            is_dir: true,
        };
        let file = |owner, mode| PathEntry {
            path: Path::new("/w/node_modules/wizer"),
            owner,
            mode,
            is_dir: false,
        };
        let ok = |chain: &[PathEntry<'_>], v: &UserNsView| {
            chain_verdict(chain, ME, v, WIZER_PATH_SUBJECT).is_ok()
        };
        let root = dir("/", 0, 0o755);
        // Ownership: only euid or root.
        assert!(
            ok(&[root, dir("/w", ME, 0o755), file(ME, 0o755)], &strict),
            "euid-owned 0755"
        );
        assert!(
            ok(&[root, dir("/w", 0, 0o755), file(0, 0o755)], &strict),
            "root-owned 0755"
        );
        assert!(
            !ok(&[root, dir("/w", OTHER, 0o755), file(ME, 0o755)], &strict),
            "foreign 0755 dir"
        );
        assert!(
            !ok(&[root, dir("/w", ME, 0o755), file(OTHER, 0o755)], &strict),
            "foreign file"
        );
        // Group/other-writable: only a sticky dir owned by euid or root.
        let tmp = dir("/tmp", 0, 0o1777);
        assert!(
            ok(&[root, tmp, dir("/w", ME, 0o700), file(ME, 0o755)], &strict),
            "/tmp shape"
        );
        assert!(
            !ok(
                &[
                    root,
                    dir("/tmp", OTHER, 0o1777),
                    dir("/w", ME, 0o700),
                    file(ME, 0o755)
                ],
                &strict
            ),
            "foreign-owned sticky dir"
        );
        assert!(
            !ok(&[root, dir("/w", ME, 0o777), file(ME, 0o755)], &strict),
            "own 0777 dir"
        );
        assert!(
            !ok(&[root, dir("/w", 0, 0o775), file(ME, 0o755)], &strict),
            "group-writable"
        );
        assert!(
            !ok(&[root, dir("/w", ME, 0o755), file(ME, 0o1777)], &strict),
            "sticky file"
        );
        // The nix sandbox: `/` shows as the overflow uid (unmapped host root) above our own dirs.
        let nix = [
            dir("/", OV, 0o755),
            dir("/build", ME, 0o700),
            file(ME, 0o755),
        ];
        assert!(
            ok(&nix, &sandbox),
            "unmapped rootfs prefix inside a partial user namespace"
        );
        assert!(!ok(&nix, &strict), "…but never outside one");
        assert!(
            !ok(
                &[
                    dir("/", OV, 0o755),
                    dir("/b", ME, 0o755),
                    dir("/b/x", OV, 0o755),
                    file(ME, 0o755)
                ],
                &sandbox
            ),
            "an unmapped owner BELOW one of ours is refused"
        );
        assert!(
            !ok(&[dir("/", OV, 0o755), file(OV, 0o755)], &sandbox),
            "the leaf must be ours"
        );
    }

    /// LOW-B: the wrapper's temp file never writes through a planted symlink (or file), and a
    /// symlink planted at the FINAL path is replaced, not followed — its target is untouched.
    #[cfg(unix)]
    #[test]
    fn the_wrapper_never_writes_through_a_planted_symlink() {
        use super::{open_new_nofollow, write_wizer_wrapper};
        let root = scratch("symlink");
        let victim = root.path().join("victim");
        std::fs::write(&victim, b"original").unwrap();
        let link = root.path().join("tmp-link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(
            open_new_nofollow(&link).is_err(),
            "a symlink at the temp path is refused"
        );
        let file = root.path().join("tmp-file");
        std::fs::write(&file, b"planted").unwrap();
        assert!(
            open_new_nofollow(&file).is_err(),
            "an existing file is never reused"
        );

        let project = root.path().join("proj");
        std::fs::create_dir_all(project.join(".boatramp")).unwrap();
        std::os::unix::fs::symlink(&victim, project.join(".boatramp/wizer")).unwrap();
        let wrapper = write_wizer_wrapper(
            &project,
            std::path::Path::new("/opt/wizer"),
            std::path::Path::new("/c"),
        )
        .unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
        let meta = std::fs::symlink_metadata(&wrapper).unwrap();
        assert!(
            meta.file_type().is_file(),
            "the final path is now a regular file"
        );
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(meta.permissions().mode() & 0o777, 0o755);
        let leftovers: Vec<_> = std::fs::read_dir(project.join(".boatramp"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no temp file left behind");
    }

    /// Cosmetic: a non-UTF-8 path is quoted byte-for-byte (the wrapper execs exactly it).
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn the_wrapper_quotes_non_utf8_paths_byte_exact() {
        use super::write_wizer_wrapper;
        use std::os::unix::ffi::OsStrExt;
        let root = scratch("nonutf8");
        let real = root
            .path()
            .join(std::ffi::OsStr::from_bytes(b"wiz\xffer it's"));
        let wrapper = write_wizer_wrapper(root.path(), &real, std::path::Path::new("/c")).unwrap();
        let script = std::fs::read(wrapper).unwrap();
        let mut want = b"exec '".to_vec();
        want.extend_from_slice(root.path().as_os_str().as_bytes());
        want.extend_from_slice(b"/wiz\xffer it'\\''s' \"$@\"");
        assert!(
            script.windows(want.len()).any(|w| w == want.as_slice()),
            "{}",
            String::from_utf8_lossy(&script)
        );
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

    /// A raw (non-SDK) JS project's build pins the SAME toolchain the SDK package's pipeline runs
    /// (the scaffolded template builds through `@boatramp/sdk`, whose `package.json` pins jco and
    /// componentize-js): one JS toolchain, whichever path a project takes.
    #[test]
    fn raw_js_pins_match_the_sdk_package() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let pkg: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("packages/sdk/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(pkg["dependencies"]["@bytecodealliance/jco"], JCO_VERSION);
        assert_eq!(
            pkg["dependencies"]["@bytecodealliance/componentize-js"],
            COMPONENTIZE_JS_VERSION
        );
        // The template builds through the SDK (no toolchain of its own to drift).
        let tmpl = include_str!("../../templates/js/package.json.tmpl");
        assert!(tmpl.contains("\"@boatramp/sdk\""));
        assert!(!tmpl.contains("@bytecodealliance/jco"));
    }

    /// The flake's patched wizer (handed to jco via [`WIZER_BIN_ENV`] on Linux) must be the SAME
    /// version the pinned componentize-js resolves (packages/sdk/package-lock.json), and the dev
    /// shell must export it under the name `build_js` reads — so the NixOS build (the CI pool's
    /// JS live gates) runs the wizer every other host gets from npm.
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
