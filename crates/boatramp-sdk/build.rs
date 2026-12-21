//! Stage the canonical host WIT into this crate's gitignored `wit/` (ratified decision D2).
//!
//! Rules (PLAN-first-party-ergonomic-sdk §3.2):
//! - **Packaged tree** (`Cargo.toml.orig` present — cargo writes it into every `.crate`): never touch
//!   `wit/`. It must already be there (the release path staged it); if it is not, fail loudly.
//! - **In-repo, neighbour present** (`../boatramp-handlers/wit`): copy it in when `wit/` is missing,
//!   or re-copy when it differs (a stale copy from an older checkout). Otherwise do nothing.
//! - **Neighbour missing and `wit/` present**: do nothing.
//! - **Neither present**: fail the build with an explicit message, so a forgotten staging step is a
//!   red `cargo publish` verification instead of a broken published crate.
//!
//! Then it encodes the SDK's per-entry-point worlds (`sdk-wit/world.wit` `*-entry`) as component-type
//! metadata into `OUT_DIR` — the bytes `#[handler]`/`#[http]`/`#[consumer]` embed in the guest crate,
//! so a component exposes exactly the entry points its code declares (`SPIKES.md` (h)).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let wit = manifest_dir.join("wit");
    let neighbour = manifest_dir.join("../boatramp-handlers/wit");
    let packaged = manifest_dir.join("Cargo.toml.orig").exists();

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=wit");

    if !packaged && neighbour.join("world.wit").is_file() {
        println!("cargo:rerun-if-changed=../boatramp-handlers/wit");
        let fresh =
            wit.join("world.wit").is_file() && trees_equal(&neighbour, &wit).unwrap_or(false);
        if !fresh {
            if wit.exists() {
                fs::remove_dir_all(&wit)
                    .unwrap_or_else(|e| panic!("remove stale {}: {e}", wit.display()));
            }
            copy_tree(&neighbour, &wit).unwrap_or_else(|e| {
                panic!("copy {} -> {}: {e}", neighbour.display(), wit.display())
            });
        }
        encode_entry_worlds(&manifest_dir);
        return;
    }

    if !wit.join("world.wit").is_file() {
        panic!(
            "boatramp-sdk: the host WIT is missing.\n\
             Expected `{}` (the gitignored copy of crates/boatramp-handlers/wit/).\n\
             In the boatramp repo it is copied automatically from the neighbouring \
             crates/boatramp-handlers/wit; a packaged crate must carry it. If you are packaging or \
             publishing, stage it first:\n  \
             rm -rf crates/boatramp-sdk/wit && cp -R crates/boatramp-handlers/wit crates/boatramp-sdk/wit\n\
             (`just publish` / `just publish-dry` do this for you).",
            wit.join("world.wit").display()
        );
    }
    encode_entry_worlds(&manifest_dir);
}

/// The entry-point worlds whose encodings the guest-side macros embed: `(world, file)`.
const ENTRY_WORLDS: &[(&str, &str)] = &[
    ("http-entry", "entry-http.bin"),
    ("consumer-entry", "entry-consumer.bin"),
    ("session-entry", "entry-session.bin"),
    ("tcp-listener-entry", "entry-tcp.bin"),
];

/// Encode each `boatramp:sdk/<kind>-entry` world as a `component-type` custom-section payload (the
/// format `wit-component` reads back when the linker componentizes the guest) into `OUT_DIR`.
fn encode_entry_worlds(manifest_dir: &Path) {
    println!("cargo:rerun-if-changed=sdk-wit");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let mut resolve = wit_parser::Resolve::default();
    // Canonical first: sdk-wit's wasi:http closure needs the canonical `wasi:io` (spike (d)).
    resolve
        .push_dir(manifest_dir.join("wit"))
        .unwrap_or_else(|e| panic!("parse wit/: {e:#}"));
    let (sdk, _) = resolve
        .push_dir(manifest_dir.join("sdk-wit"))
        .unwrap_or_else(|e| panic!("parse sdk-wit/: {e:#}"));
    for (world, file) in ENTRY_WORLDS {
        let id = resolve
            .select_world(&[sdk], Some(world))
            .unwrap_or_else(|e| panic!("sdk-wit has no world `{world}`: {e:#}"));
        let bytes = wit_component::metadata::encode(
            &resolve,
            id,
            wit_component::StringEncoding::UTF8,
            None,
        )
        .unwrap_or_else(|e| panic!("encode world `{world}`: {e:#}"));
        fs::write(out.join(file), bytes)
            .unwrap_or_else(|e| panic!("write {}: {e}", out.join(file).display()));
    }
}

/// Recursively copy `src` to `dst` (regular files and directories only).
fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        let ty = entry.file_type()?;
        if ty.is_dir() {
            copy_tree(&entry.path(), &to)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// Every file under both trees, relative path → bytes, compared for equality.
fn trees_equal(a: &Path, b: &Path) -> io::Result<bool> {
    Ok(collect(a, a)? == collect(b, b)?)
}

fn collect(root: &Path, dir: &Path) -> io::Result<Vec<(PathBuf, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<io::Result<_>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let ty = entry.file_type()?;
        let path = entry.path();
        if ty.is_dir() {
            out.extend(collect(root, &path)?);
        } else if ty.is_file() {
            let rel = path.strip_prefix(root).expect("under root").to_path_buf();
            out.push((rel, fs::read(&path)?));
        }
    }
    Ok(out)
}
