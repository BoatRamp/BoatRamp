//! `function build` — componentize a scaffolded function project to a WASI
//! component. The language is detected from the project files; each toolchain is
//! run version-pinned as a subprocess.

use super::{FunctionError, Result};

/// The pinned `componentize-py` version `function build` runs via `uvx` for Python.
const COMPONENTIZE_PY_VERSION: &str = "0.25.0";

/// The jco version `function build` pins for JS components (validated round-trip).
const JCO_VERSION: &str = "1.25.2";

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

/// Componentize a JS function project with `jco` → the produced component path.
/// `jco` is fetched via `npx` (version-pinned), so only Node is required.
async fn build_js(dir: &std::path::Path) -> Result<std::path::PathBuf> {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("function");
    let out = format!("{name}.wasm");
    let status = tokio::process::Command::new("npx")
        .args([
            "--yes",
            &format!("@bytecodealliance/jco@{JCO_VERSION}"),
            "componentize",
            "handler.js",
            "--wit",
            "wit",
            "-n",
            "wasi:http/proxy",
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
    use super::{rust_artifact, stdout_only};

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
}
