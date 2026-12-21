//! `function init` — scaffold a new function project from an embedded language
//! template. Pure local filesystem work (no network, no control plane).

use super::{FunctionError, Result};

/// What [`init_project`] scaffolded: the derived crate name and the created
/// project directory. The caller reports the outcome.
pub(super) struct Scaffolded {
    pub crate_name: String,
    pub dir: std::path::PathBuf,
}

/// The embedded function templates (`function init --lang <lang>`).
static RUST_TEMPLATE: include_dir::Dir<'_> =
    include_dir::include_dir!("$CARGO_MANIFEST_DIR/templates/rust");
static JS_TEMPLATE: include_dir::Dir<'_> =
    include_dir::include_dir!("$CARGO_MANIFEST_DIR/templates/js");
static PYTHON_TEMPLATE: include_dir::Dir<'_> =
    include_dir::include_dir!("$CARGO_MANIFEST_DIR/templates/python");

/// Where a scaffolded SDK project gets the boatramp SDK from.
#[derive(Debug, Clone)]
pub(super) enum SdkSource {
    /// The published SDK at this CLI's version (`boatramp-sdk = "X"`, `"@boatramp/sdk": "X"`;
    /// the SDK is released in lockstep with the CLI).
    Published,
    /// A boatramp checkout at this path: path / `file:` dependencies on its in-repo SDK.
    Checkout(std::path::PathBuf),
}

impl SdkSource {
    fn validate(&self) -> Result<()> {
        if let Self::Checkout(root) = self {
            for need in [
                "crates/boatramp-sdk/Cargo.toml",
                "packages/sdk/package.json",
            ] {
                if !root.join(need).is_file() {
                    return Err(FunctionError::SdkPath(root.join(need)));
                }
            }
        }
        Ok(())
    }

    /// The `boatramp-sdk` dependency value for `Cargo.toml` (a TOML value).
    fn cargo_dep(&self) -> String {
        match self {
            Self::Published => toml_string(env!("CARGO_PKG_VERSION")),
            Self::Checkout(root) => format!(
                "{{ path = {} }}",
                toml_string(&root.join("crates/boatramp-sdk").display().to_string())
            ),
        }
    }

    /// The `@boatramp/sdk` dependency value for `package.json` (the CONTENTS of a JSON string:
    /// escaped, without the surrounding quotes the template has).
    fn npm_dep(&self) -> String {
        let raw = match self {
            Self::Published => env!("CARGO_PKG_VERSION").to_string(),
            Self::Checkout(root) => format!("file:{}", root.join("packages/sdk").display()),
        };
        let quoted = serde_json::Value::String(raw).to_string();
        quoted[1..quoted.len() - 1].to_string()
    }
}

/// `s` as a TOML basic string (quotes, backslashes and control characters escaped), so a path
/// with any characters lands in `Cargo.toml` as exactly that path.
fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Scaffold a new function project from a language template.
pub(super) fn init_project(
    name: &str,
    lang: &str,
    dir: Option<std::path::PathBuf>,
    sdk: &SdkSource,
) -> Result<Scaffolded> {
    sdk.validate()?;
    let template = match lang {
        "rust" => &RUST_TEMPLATE,
        "js" | "javascript" => &JS_TEMPLATE,
        "python" | "py" => &PYTHON_TEMPLATE,
        other => return Err(FunctionError::UnknownLang(other.to_string())),
    };
    let crate_name = sanitize_crate_name(name);
    let target = dir
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join(&crate_name);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Create the project directory EXCLUSIVELY (never reuse one that appeared since a check — a
    // planted symlink in a shared `--dir` would redirect the writes).
    match std::fs::create_dir(&target) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(FunctionError::AlreadyExists(target));
        }
        Err(e) => return Err(e.into()),
    }
    write_template(template, &target, &crate_name, sdk)?;
    Ok(Scaffolded {
        crate_name,
        dir: target,
    })
}

/// Write every embedded template file to `dest_root`. Any `*.tmpl` file is written
/// without the `.tmpl` suffix with `BOATRAMP_FUNCTION_NAME` and the SDK dependency
/// (`BOATRAMP_SDK_DEP`, `BOATRAMP_SDK_NPM_DEP`) substituted (so `Cargo.toml.tmpl` /
/// `package.json.tmpl` become the real manifests).
fn write_template(
    dir: &include_dir::Dir,
    dest_root: &std::path::Path,
    crate_name: &str,
    sdk: &SdkSource,
) -> Result<()> {
    let mut files: Vec<&include_dir::File> = Vec::new();
    collect_files(dir, &mut files);
    for file in files {
        let rel = file.path();
        let is_tmpl = rel
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "tmpl");
        let (rel, contents) = if is_tmpl {
            let text = substitute(
                std::str::from_utf8(file.contents()).unwrap_or_default(),
                &[
                    ("BOATRAMP_FUNCTION_NAME", crate_name),
                    ("BOATRAMP_SDK_NPM_DEP", &sdk.npm_dep()),
                    ("BOATRAMP_SDK_DEP", &sdk.cargo_dep()),
                ],
            );
            (rel.with_extension(""), text.into_bytes())
        } else {
            (rel.to_path_buf(), file.contents().to_vec())
        };
        let dest = dest_root.join(&rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, contents)?;
    }
    Ok(())
}

/// Replace every placeholder in ONE pass over the TEMPLATE text: a substituted value is never
/// scanned again (a path that happens to contain a placeholder name stays that path). At each
/// position the longest matching placeholder wins.
fn substitute(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    'scan: while !rest.is_empty() {
        let mut best: Option<(&str, &str)> = None;
        for (k, v) in vars {
            if rest.starts_with(k) && best.is_none_or(|(bk, _)| k.len() > bk.len()) {
                best = Some((k, v));
            }
        }
        if let Some((k, v)) = best {
            out.push_str(v);
            rest = &rest[k.len()..];
            continue 'scan;
        }
        let c = rest.chars().next().expect("non-empty");
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Recursively gather every file in the embedded directory (paths are relative to
/// the template root).
fn collect_files<'a>(dir: &'a include_dir::Dir, out: &mut Vec<&'a include_dir::File<'a>>) {
    out.extend(dir.files());
    for sub in dir.dirs() {
        collect_files(sub, out);
    }
}

/// A valid Rust crate name from a function name: lowercase, non-alphanumerics → `-`,
/// collapsed, trimmed. Empty input becomes `function`.
pub(super) fn sanitize_crate_name(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "function".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::SdkSource;

    /// A checkout path with quotes, backslashes, braces or a newline lands in the manifests as
    /// exactly that path — never as TOML / JSON structure of its own.
    #[test]
    fn sdk_paths_are_escaped_in_both_manifests() {
        let root = std::path::PathBuf::from("/tmp/a \"b\" \\c {d}\n\"],x=1");
        let sdk = SdkSource::Checkout(root.clone());
        let cargo = format!("[dependencies]\nboatramp-sdk = {}\n", sdk.cargo_dep());
        let parsed: toml::Value = toml::from_str(&cargo).expect("valid TOML");
        assert_eq!(
            parsed["dependencies"]["boatramp-sdk"]["path"].as_str(),
            Some(
                root.join("crates/boatramp-sdk")
                    .display()
                    .to_string()
                    .as_str()
            )
        );
        let pkg = format!(
            "{{\"dependencies\": {{\"@boatramp/sdk\": \"{}\"}}}}",
            sdk.npm_dep()
        );
        let parsed: serde_json::Value = serde_json::from_str(&pkg).expect("valid JSON");
        // A path holding a placeholder name stays that path (one-pass substitution).
        let tricky = SdkSource::Checkout("/x/BOATRAMP_SDK_DEP/BOATRAMP_FUNCTION_NAME".into());
        let text = super::substitute(
            "{\"d\": \"BOATRAMP_SDK_NPM_DEP\"}\nsdk = BOATRAMP_SDK_DEP\n",
            &[
                ("BOATRAMP_FUNCTION_NAME", "fn"),
                ("BOATRAMP_SDK_NPM_DEP", &tricky.npm_dep()),
                ("BOATRAMP_SDK_DEP", &tricky.cargo_dep()),
            ],
        );
        let json_line = text.lines().next().unwrap();
        let v: serde_json::Value = serde_json::from_str(json_line).expect("valid JSON");
        assert_eq!(
            v["d"],
            "file:/x/BOATRAMP_SDK_DEP/BOATRAMP_FUNCTION_NAME/packages/sdk"
        );
        assert_eq!(
            parsed["dependencies"]["@boatramp/sdk"],
            format!("file:{}", root.join("packages/sdk").display())
        );
        assert_eq!(parsed["dependencies"].as_object().unwrap().len(), 1);
    }
}
