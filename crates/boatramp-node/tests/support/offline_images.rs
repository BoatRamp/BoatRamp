//! Offline OCI image feed for the native-container live gates.
//!
//! The native container backend pulls an image over its own daemonless HTTPS registry client
//! (webpki roots, public registries only), and the hermetic CI VM these gates run in has no
//! network. So the VM unpacks each image the gates use ONCE, from the pinned nix-store image
//! tarballs, and points `BOATRAMP_TEST_OFFLINE_IMAGES` at the result:
//!
//! ```text
//! $BOATRAMP_TEST_OFFLINE_IMAGES/<any>/ref          the image reference (e.g. `pgvector/pgvector:pg16`)
//! $BOATRAMP_TEST_OFFLINE_IMAGES/<any>/rootfs/      the unpacked rootfs (layers applied, owned as in the image)
//! $BOATRAMP_TEST_OFFLINE_IMAGES/<any>/config.json  its runtime config (`entrypoint`/`cmd`/`env`/`workdir`)
//! ```
//!
//! [`prestage`] copies each into a backend's image cache exactly as a completed pull leaves it
//! (`<data_dir>/compute/images/<sha256(ref)>.b<base>/` + `.boatramp-ready`, ownership shifted by
//! the userns base when root, and the `.imgcfg.json` runtime-config sidecar), so `materialize`
//! reuses it and never pulls. Unset (a dev box with network) ⇒ a no-op: the gate pulls as before.
//! Everything after the image source — the launch, the userns mapping, the database itself — is
//! the real path.

use std::path::Path;

/// Pre-stage every offline image into the image cache of a backend over `data_dir` whose
/// configured userns base is `base` (see `ContainerBackend::userns_base`).
pub fn prestage(data_dir: &Path, base: u32) {
    let Some(root) = std::env::var_os("BOATRAMP_TEST_OFFLINE_IMAGES") else {
        return;
    };
    let images = data_dir.join("compute").join("images");
    std::fs::create_dir_all(&images).expect("create the image cache");
    for entry in std::fs::read_dir(&root).expect("read BOATRAMP_TEST_OFFLINE_IMAGES") {
        let src = entry.expect("offline image entry").path();
        let image = std::fs::read_to_string(src.join("ref"))
            .unwrap_or_else(|e| panic!("{}/ref: {e}", src.display()))
            .trim()
            .to_string();
        let key = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(image.as_bytes()))
        };
        let dst = images.join(format!("{key}.b{base}"));
        if dst.join(".boatramp-ready").exists() {
            continue;
        }
        let _ = std::fs::remove_dir_all(&dst);
        // `cp -a` keeps the image's ownership, modes, symlinks and special files.
        let status = std::process::Command::new("cp")
            .arg("-a")
            .arg(src.join("rootfs"))
            .arg(&dst)
            .status()
            .expect("run cp");
        assert!(status.success(), "stage {image} into {}", dst.display());
        if nix_is_root() {
            shift_ownership(&dst, base).expect("shift the staged rootfs ownership");
        }
        std::fs::write(dst.join(".boatramp-ready"), b"1").expect("mark the staged rootfs ready");
        std::fs::copy(
            src.join("config.json"),
            images.join(format!("{key}.b{base}.imgcfg.json")),
        )
        .expect("stage the image runtime config");
        eprintln!("offline image {image} pre-staged at {}", dst.display());
    }
}

/// Whether this process runs as root (the backend shifts ownership only then).
fn nix_is_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

/// The backend's own staging shift: an id inside one container range (`< 65536`) moves to
/// `base + id`; anything else is left as is. Symlinks are relabelled, never followed.
fn shift_ownership(dir: &Path, base: u32) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if base == 0 {
        return Ok(());
    }
    let shift = |id: u32| if id < 65_536 { base + id } else { id };
    let mut stack = vec![dir.to_path_buf()];
    let meta = std::fs::symlink_metadata(dir)?;
    std::os::unix::fs::lchown(dir, Some(shift(meta.uid())), Some(shift(meta.gid())))?;
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d)? {
            let path = entry?.path();
            let meta = std::fs::symlink_metadata(&path)?;
            std::os::unix::fs::lchown(&path, Some(shift(meta.uid())), Some(shift(meta.gid())))?;
            if meta.file_type().is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}
