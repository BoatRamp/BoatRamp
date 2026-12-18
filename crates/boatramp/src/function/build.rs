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
/// project (no SDK) is componentized directly with `jco` fetched via `npx` (version-pinned), so
/// only Node is required. `$BOATRAMP_JCO_WIZER_BIN` (when set) overrides the wizer binary jco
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
    // `-p jco -p componentize-js` installs both pinned packages into one npx env, so jco resolves
    // the pinned componentize-js. `-d stdio` drops StarlingMonkey's `wasi:filesystem` + stdin/
    // stdout imports (the host's interface policy refuses `wasi:filesystem`; stderr stays, so
    // `console.error` still reaches the node log) — SPIKES.md (b).
    let mut cmd = tokio::process::Command::new("npx");
    cmd.args([
        "--yes",
        "-p",
        &format!("@bytecodealliance/jco@{JCO_VERSION}"),
        "-p",
        &format!("@bytecodealliance/componentize-js@{COMPONENTIZE_JS_VERSION}"),
        "jco",
        "componentize",
        "handler.js",
        "--wit",
        "wit",
        "-n",
        "wasi:http/proxy",
        "-d",
        "stdio",
        "-o",
        &out,
    ]);
    if let Some(wizer) = std::env::var_os(WIZER_BIN_ENV).filter(|v| !v.is_empty()) {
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
    use super::{COMPONENTIZE_JS_VERSION, JCO_VERSION, WIZER_BIN_ENV, rust_artifact, stdout_only};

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
