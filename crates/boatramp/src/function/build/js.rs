//! `function build` for a JavaScript/TypeScript project on the handler SDK (`@boatramp/sdk`,
//! PLAN-first-party-ergonomic-sdk §3.3/§4.2).
//!
//! The pipeline itself ships IN the npm package (`@boatramp/sdk/build`, its `boatramp-sdk-build`
//! bin), so it is version-locked to the SDK code it bundles and runs its own pinned toolchain
//! (esbuild, jco 1.43.0, ComponentizeJS 0.23.0 — the package's exact dependencies, reproducible
//! through the project's lockfile, never an unpinned `npx` fetch):
//!
//! 1. esbuild-bundle the entry and load it in Node with the host imports stubbed (the probe);
//! 2. the **completeness check** — every `handler(...)` declared in the project's sources must
//!    have registered, else the build fails naming each one and why;
//! 3. derive the component's world from the `boatramp:*`/`wasi:*` imports that survived
//!    tree-shaking, `jco componentize -d stdio` against it;
//! 4. derive `requires` from the component's actual imports + the bundle's usage markers through
//!    the shared table (`packages/sdk/requires-table.json` ≡ `boatramp_sdk::requires::TABLE`)
//!    and stamp it, with the route table, into the component's `boatramp:function-manifest`.
//!
//! This side only finds the project's SDK, runs its build CLI with `--json`, and maps the result.

use std::path::{Path, PathBuf};

use super::super::{FunctionError, Result};

/// The SDK's build CLI inside an installed `@boatramp/sdk`.
const SDK_BUILD_CLI: &str = "dist/build/cli.js";

/// Whether the project at `dir` builds on the SDK: its `package.json` depends on `@boatramp/sdk`
/// (in `dependencies` or `devDependencies`).
pub(super) fn uses_sdk(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("package.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .is_some_and(|pkg| depends_on_sdk(&pkg))
}

fn depends_on_sdk(pkg: &serde_json::Value) -> bool {
    ["dependencies", "devDependencies"]
        .iter()
        .any(|k| pkg[k].get("@boatramp/sdk").is_some())
}

/// The installed SDK's build CLI, found like Node resolves a package: `node_modules/@boatramp/sdk`
/// in `dir` or any ancestor.
pub(super) fn find_sdk_cli(dir: &Path) -> Option<PathBuf> {
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    dir.ancestors()
        .map(|a| a.join("node_modules/@boatramp/sdk").join(SDK_BUILD_CLI))
        .find(|p| p.is_file())
}

/// What the SDK build CLI prints on stdout with `--json`: the result, or the failure.
#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum CliOutput {
    Built { component: PathBuf },
    Failed { error: String },
}

/// The last JSON object line of the CLI's stdout.
fn parse_output(stdout: &[u8]) -> Option<CliOutput> {
    String::from_utf8_lossy(stdout)
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l.trim()).ok())
}

/// Build an SDK project: run the installed SDK's pipeline and return the stamped component.
pub(super) async fn build_sdk(dir: &Path) -> Result<PathBuf> {
    let Some(cli) = find_sdk_cli(dir) else {
        return Err(FunctionError::JsBuild(format!(
            "{} depends on @boatramp/sdk, but it is not installed (no node_modules/@boatramp/sdk/{SDK_BUILD_CLI}): run `npm install` (or `npm ci`) there first",
            dir.display()
        )));
    };
    // `spawn` + `wait_with_output`, not `output()`: tokio's `output()` forces BOTH stdout and
    // stderr to pipes, which would swallow the progress (bundle, route table, world, requires) that
    // must stream to the terminal. Only stdout (the `--json` result) is captured.
    let mut cmd = tokio::process::Command::new("node");
    // The SDK pipeline runs jco (and its wizer) as a child of this node process and hands
    // `$BOATRAMP_JCO_WIZER_BIN` to jco as `--wizer-bin`: point it at the cache-safe wrapper.
    let sdk_root = cli.parent().unwrap_or(dir);
    if let Some(wizer) = super::wizer_bin_for(dir, &[sdk_root, dir]) {
        cmd.env(super::WIZER_BIN_ENV, wizer);
    }
    // The CLI runs with `dir` as its working directory, so the project is passed ABSOLUTE (a
    // relative `--dir` would otherwise resolve against itself).
    let project = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let output = cmd
        .arg(&cli)
        .arg("--project")
        .arg(&project)
        .arg("--json")
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()?
        .wait_with_output()
        .await?;
    match parse_output(&output.stdout) {
        Some(CliOutput::Built { component }) if output.status.success() => {
            if component.is_file() {
                Ok(component)
            } else {
                Err(FunctionError::NoComponent)
            }
        }
        Some(CliOutput::Failed { error }) => Err(FunctionError::JsBuild(error)),
        _ => Err(FunctionError::JsBuild(format!(
            "the @boatramp/sdk build ({}) failed ({}) without a result",
            cli.display(),
            output.status
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_uses_the_sdk_when_it_depends_on_it() {
        let dep = serde_json::json!({"dependencies": {"@boatramp/sdk": "^0.77.3"}});
        let dev = serde_json::json!({"devDependencies": {"@boatramp/sdk": "file:../sdk"}});
        let raw = serde_json::json!({"devDependencies": {"@bytecodealliance/jco": "1.43.0"}});
        assert!(depends_on_sdk(&dep));
        assert!(depends_on_sdk(&dev));
        assert!(!depends_on_sdk(&raw));
        assert!(!depends_on_sdk(&serde_json::json!({})));
    }

    #[test]
    fn the_sdk_cli_is_found_in_the_project_or_an_ancestor() {
        let root = std::env::temp_dir().join(format!("br-js-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let proj = root.join("apps/api");
        std::fs::create_dir_all(&proj).unwrap();
        assert!(find_sdk_cli(&proj).is_none());
        // A workspace-hoisted install (node_modules at the repo root) resolves too.
        let cli = root.join("node_modules/@boatramp/sdk").join(SDK_BUILD_CLI);
        std::fs::create_dir_all(cli.parent().unwrap()).unwrap();
        std::fs::write(&cli, "").unwrap();
        let found = find_sdk_cli(&proj).unwrap();
        assert_eq!(
            std::fs::canonicalize(found).unwrap(),
            std::fs::canonicalize(&cli).unwrap()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_cli_result_line_is_parsed() {
        let ok = b"progress\n{\"component\":\"/p/x.wasm\",\"size\":1,\"requires\":[]}\n";
        assert!(matches!(
            parse_output(ok),
            Some(CliOutput::Built { component }) if component == Path::new("/p/x.wasm")
        ));
        let failed =
            b"{\"error\":\"handler registration check failed: ...\",\"kind\":\"CompletenessError\"}\n";
        assert!(matches!(
            parse_output(failed),
            Some(CliOutput::Failed { error }) if error.starts_with("handler registration check failed")
        ));
        assert!(parse_output(b"no json here\n").is_none());
    }
}
