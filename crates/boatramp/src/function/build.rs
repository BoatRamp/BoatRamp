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

/// Compile a Rust function project → the produced component path.
async fn build_rust(dir: &std::path::Path) -> Result<std::path::PathBuf> {
    let status = tokio::process::Command::new("cargo")
        .args(["build", "--release", "--target", "wasm32-wasip2"])
        .current_dir(dir)
        .status()
        .await?;
    if !status.success() {
        return Err(FunctionError::BuildFailed);
    }
    // The cdylib output is a single `<crate>.wasm` under the release dir.
    let release = dir.join("target/wasm32-wasip2/release");
    std::fs::read_dir(&release)
        .ok()
        .and_then(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().and_then(|e| e.to_str()) == Some("wasm"))
        })
        .ok_or(FunctionError::NoComponent)
}

/// Componentize a JS function project → the produced component path. A project that depends on
/// `@boatramp/sdk` goes through the SDK's build pipeline ([`js::build_sdk`]); a raw template
/// project (no SDK) is componentized directly with `jco` fetched via `npx` (version-pinned), so
/// only Node is required.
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
    let status = tokio::process::Command::new("npx")
        .args([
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
        ])
        .current_dir(dir)
        .status()
        .await?;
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

#[cfg(test)]
mod tests {
    use super::{COMPONENTIZE_JS_VERSION, JCO_VERSION};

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
}
