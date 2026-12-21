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
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    // Create the project directory EXCLUSIVELY and write every file THROUGH a handle to it (never
    // by path): a directory or symlink planted in a shared `--dir` — before or after the create —
    // can never redirect a write outside the new project.
    let mut out = ProjectDir::create(parent, &crate_name).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            FunctionError::AlreadyExists(target.clone())
        } else {
            e.into()
        }
    })?;
    write_template(template, &mut out, &crate_name, sdk)?;
    Ok(Scaffolded {
        crate_name,
        dir: target,
    })
}

/// The new project directory, written only relative to a handle opened on it.
///
/// On unix every step is `*at` with `O_NOFOLLOW`: the project directory is `mkdirat`-ed
/// (exclusive) under the parent's handle and opened `O_DIRECTORY | O_NOFOLLOW` (a symlink swapped in
/// after the create is refused, never followed); sub-directories are created and opened the same
/// way; files are created `O_CREAT | O_EXCL | O_NOFOLLOW` (an existing file or symlink fails). So
/// whatever appears in a shared parent, every byte lands inside the directory this call created.
struct ProjectDir {
    #[cfg(unix)]
    fd: rustix::fd::OwnedFd,
    #[cfg(not(unix))]
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl ProjectDir {
    const DIR_FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::DIRECTORY
        .union(rustix::fs::OFlags::NOFOLLOW)
        .union(rustix::fs::OFlags::RDONLY)
        .union(rustix::fs::OFlags::CLOEXEC);

    fn create(parent: &std::path::Path, name: &str) -> std::io::Result<Self> {
        use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
        // The parent is the user's own `--dir` (following its symlinks is their choice).
        let parent = open(
            parent,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        mkdirat(&parent, name, Mode::from_raw_mode(0o777))?;
        Ok(Self {
            fd: openat(&parent, name, Self::DIR_FLAGS, Mode::empty())?,
        })
    }

    /// Write `rel` (a relative template path, no `..`) under the project, creating its directories.
    fn write(&mut self, rel: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
        use rustix::fs::{Mode, OFlags, mkdirat, openat};
        use std::io::Write as _;
        let parts = rel_components(rel)?;
        let (file, dirs) = parts.split_last().expect("rel_components is non-empty");
        let mut owned: Option<rustix::fd::OwnedFd> = None;
        for d in dirs {
            let cur = owned.as_ref().unwrap_or(&self.fd);
            match mkdirat(cur, d.as_str(), Mode::from_raw_mode(0o777)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            let next = openat(cur, d.as_str(), Self::DIR_FLAGS, Mode::empty())?;
            owned = Some(next);
        }
        let cur = owned.as_ref().unwrap_or(&self.fd);
        let fd = openat(
            cur,
            file.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o666),
        )?;
        std::fs::File::from(fd).write_all(contents)
    }
}

#[cfg(not(unix))]
impl ProjectDir {
    fn create(parent: &std::path::Path, name: &str) -> std::io::Result<Self> {
        let path = parent.join(name);
        std::fs::create_dir(&path)?;
        Ok(Self { path })
    }

    fn write(&mut self, rel: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        let parts = rel_components(rel)?;
        let mut dest = self.path.clone();
        for p in &parts {
            dest.push(p);
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)?
            .write_all(contents)
    }
}

/// The plain name components of a relative template path (`..`, roots and prefixes refused).
fn rel_components(rel: &std::path::Path) -> std::io::Result<Vec<String>> {
    let bad = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("bad template path {}", rel.display()),
        )
    };
    let mut out = Vec::new();
    for c in rel.components() {
        match c {
            std::path::Component::Normal(s) => out.push(s.to_str().ok_or_else(bad)?.to_string()),
            std::path::Component::CurDir => {}
            _ => return Err(bad()),
        }
    }
    if out.is_empty() {
        return Err(bad());
    }
    Ok(out)
}

/// Write every embedded template file into the project (through `out`'s handle). Any `*.tmpl` file is written
/// without the `.tmpl` suffix with `BOATRAMP_FUNCTION_NAME` and the SDK dependency
/// (`BOATRAMP_SDK_DEP`, `BOATRAMP_SDK_NPM_DEP`) substituted (so `Cargo.toml.tmpl` /
/// `package.json.tmpl` become the real manifests).
fn write_template(
    dir: &include_dir::Dir,
    out: &mut ProjectDir,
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
        out.write(&rel, &contents)?;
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

    /// The review's L2: once created, the project is written through its handle — swapping the
    /// path for a symlink to elsewhere afterwards redirects nothing, and a file name that is
    /// already a symlink is refused, never followed.
    #[cfg(unix)]
    #[test]
    fn writes_go_through_the_created_directory_never_the_path() {
        let root = std::env::temp_dir().join(format!("br-scaffold-l2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut out = super::ProjectDir::create(&root, "proj").unwrap();
        // An attacker swaps `proj` for a symlink to a directory they control.
        std::fs::rename(root.join("proj"), root.join("moved")).unwrap();
        std::fs::create_dir(root.join("evil")).unwrap();
        std::os::unix::fs::symlink(root.join("evil"), root.join("proj")).unwrap();
        out.write(std::path::Path::new("src/lib.rs"), b"fn x() {}")
            .unwrap();
        out.write(std::path::Path::new("Cargo.toml"), b"[package]")
            .unwrap();
        assert_eq!(
            std::fs::read(root.join("moved/src/lib.rs")).unwrap(),
            b"fn x() {}"
        );
        assert!(root.join("moved/Cargo.toml").is_file());
        assert_eq!(
            std::fs::read_dir(root.join("evil")).unwrap().count(),
            0,
            "nothing escaped"
        );
        // A planted symlink at a file name (or a sub-directory name) is refused.
        std::fs::write(root.join("target.txt"), b"keep").unwrap();
        std::os::unix::fs::symlink(root.join("target.txt"), root.join("moved/README.md")).unwrap();
        assert!(out.write(std::path::Path::new("README.md"), b"x").is_err());
        std::os::unix::fs::symlink(root.join("evil"), root.join("moved/tests")).unwrap();
        assert!(out.write(std::path::Path::new("tests/a.rs"), b"x").is_err());
        assert_eq!(std::fs::read(root.join("target.txt")).unwrap(), b"keep");
        assert_eq!(std::fs::read_dir(root.join("evil")).unwrap().count(), 0);
        // A template path never climbs out.
        assert!(out.write(std::path::Path::new("../x"), b"x").is_err());
        assert!(out.write(std::path::Path::new("/etc/x"), b"x").is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// An existing project path (directory or symlink) is refused, not reused.
    #[cfg(unix)]
    #[test]
    fn an_existing_project_path_is_refused() {
        let root = std::env::temp_dir().join(format!("br-scaffold-l2b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("taken")).unwrap();
        let Err(err) =
            super::init_project("taken", "rust", Some(root.clone()), &SdkSource::Published)
        else {
            panic!("an existing project path must be refused");
        };
        assert!(
            matches!(err, super::FunctionError::AlreadyExists(_)),
            "{err:?}"
        );
        assert_eq!(
            std::fs::read_dir(root.join("elsewhere")).unwrap().count(),
            0
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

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
