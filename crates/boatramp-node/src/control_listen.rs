//! Serve-time guards for the dedicated control-surface listener (`[serve.control_listen]`,
//! PLAN-control-listener).
//!
//! Config-load validation ([`crate::config`]) can only see the config file; these checks run in the
//! serve tail against the RESOLVED runtime values (the CLI/env can supply `serve.addr`) and the
//! resolved auth state:
//!
//! - [`enforce_control_surface_bind`] (H1) — the fail-closed unauthenticated-bind guard, applied where
//!   the control surface ACTUALLY lives: the public `addr` when the surface is merged, the dedicated
//!   TCP address when split, and the socket mode when split onto a unix socket.
//! - [`validate_control_listen_runtime`] (L5) — a dedicated TCP control address must not collide with
//!   any other listener the node binds (wildcard-aware), plus operator warnings.

use std::net::SocketAddr;

use boatramp_server::ControlListenTarget;

use crate::error::{Error, Result};

/// Fail-closed guard against exposing an UNAUTHENTICATED control surface (H1). Checks the listener
/// that actually carries `/api` + console + `/mcp`:
///
/// - no split ⇒ the public `addr` (the historical [`crate::auth::enforce_auth_bind`] check);
/// - `Tcp(ctrl)` ⇒ the dedicated control address (the public `addr` no longer carries the control
///   surface, so checking it would miss e.g. `addr = 127.0.0.1` + `control = 0.0.0.0:…`);
/// - `Unix { mode }` ⇒ with auth disabled the socket mode is the only gate, so a mode with any
///   group/other bit is refused unless the posture opts in (`allow_unauthenticated_public_bind`).
///
/// An auth-disabled control surface is always warned about.
pub fn enforce_control_surface_bind(
    public_addr: SocketAddr,
    control: Option<&ControlListenTarget>,
    auth: &boatramp_server::Auth,
    posture: &boatramp_core::security::SecurityPosture,
) -> Result<()> {
    match control {
        None => crate::auth::enforce_auth_bind(public_addr, auth, posture),
        Some(ControlListenTarget::Tcp(ctrl)) => {
            crate::auth::enforce_auth_bind(*ctrl, auth, posture)
        }
        Some(ControlListenTarget::Unix { path, mode, .. }) => {
            if auth.is_disabled() {
                if mode & 0o077 != 0 && !posture.allow_unauthenticated_public_bind {
                    return Err(Error::UnauthenticatedControlSocket {
                        path: path.clone(),
                        mode: *mode,
                    });
                }
                // The socket's own mode is not a portable gate (BSD/macOS don't enforce it on
                // `connect()`): with auth disabled, some directory on the socket's resolved path must
                // also deny group + other traversal, else other local users can reach it.
                #[cfg(unix)]
                if !posture.allow_unauthenticated_public_bind {
                    let dir = path.parent().unwrap_or(std::path::Path::new("/"));
                    match socket_dir_chain_is_private(dir) {
                        Ok(true) => {}
                        Ok(false) => {
                            return Err(Error::UnauthenticatedControlSocketDir {
                                dir: dir.to_path_buf(),
                                reason: "every directory on its path is traversable by group/other"
                                    .to_string(),
                            });
                        }
                        Err(e) => {
                            return Err(Error::UnauthenticatedControlSocketDir {
                                dir: dir.to_path_buf(),
                                reason: format!("its directory could not be inspected ({e})"),
                            });
                        }
                    }
                }
                tracing::warn!(
                    path = %path.display(),
                    mode = format_args!("{mode:#o}"),
                    "control-plane auth is DISABLED — the control socket's filesystem permissions are \
                     the only gate; keep it owner-only"
                );
            }
            Ok(())
        }
    }
}

/// Whether some directory on the RESOLVED (canonical) path to `dir` — the directory itself or any
/// ancestor — denies BOTH group and other traversal (`mode & 0o011 == 0`). If so, no other local user
/// can reach a socket inside it, whatever the platform does with the socket file's own mode.
#[cfg(unix)]
fn socket_dir_chain_is_private(dir: &std::path::Path) -> std::io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let canonical = std::fs::canonicalize(dir)?;
    for d in canonical.ancestors() {
        // A macOS extended ACL can grant traversal the mode bits don't show: a checked component with
        // a granting (or undeterminable) ACL fails the check closed.
        boatramp_server::control_dir_acl_check(d)?;
        if std::fs::metadata(d)?.permissions().mode() & 0o011 == 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether two listen addresses would clash: the same (non-ephemeral) port on the same IP, or on an
/// overlapping wildcard — `0.0.0.0`/`[::]` overlaps every specific IP on that port (and a dual-stack
/// `[::]` overlaps `0.0.0.0`). IPv4-mapped IPv6 addresses compare as their IPv4 form.
pub fn addrs_collide(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || a.port() != b.port() {
        return false;
    }
    let (ia, ib) = (a.ip().to_canonical(), b.ip().to_canonical());
    ia == ib || ia.is_unspecified() || ib.is_unspecified()
}

/// Serve-time validation of `[serve.control_listen]` against the RESOLVED listeners (L5):
///
/// - a `Tcp` control address colliding with the public `addr` (as resolved — the CLI/env can override
///   the config) or with any other listener in `others` (`(description, addr)`: the S3-ingress face,
///   the HTTP→HTTPS redirect, the cluster mesh, `[serve.listeners]`) is refused, fail-closed;
/// - a non-loopback `Tcp` control listener on a plaintext node (`tls_enabled = false`) is warned about
///   (the control surface would carry bearer tokens in clear text);
/// - a `Unix` socket mode with any "other" bit is warned about (any local user can connect; auth still
///   applies when enabled — the auth-disabled case is refused by [`enforce_control_surface_bind`]).
pub fn validate_control_listen_runtime(
    public_addr: SocketAddr,
    control: Option<&ControlListenTarget>,
    others: &[(String, SocketAddr)],
    tls_enabled: bool,
) -> Result<()> {
    match control {
        None => {}
        Some(ControlListenTarget::Tcp(ctrl)) => {
            if addrs_collide(*ctrl, public_addr) {
                return Err(Error::ControlListenCollision {
                    control: *ctrl,
                    other: "the public `serve.addr`".to_string(),
                    other_addr: public_addr,
                });
            }
            for (other, other_addr) in others {
                if addrs_collide(*ctrl, *other_addr) {
                    return Err(Error::ControlListenCollision {
                        control: *ctrl,
                        other: other.clone(),
                        other_addr: *other_addr,
                    });
                }
            }
            if !tls_enabled && !ctrl.ip().is_loopback() {
                tracing::warn!(
                    control = %ctrl,
                    "the dedicated control listener is PLAINTEXT on a non-loopback address (`--tls off`): \
                     control-plane bearer tokens cross the network unencrypted — terminate TLS in front \
                     of it, bind a loopback/unix socket, or serve the node with TLS"
                );
            }
        }
        Some(ControlListenTarget::Unix { path, mode, .. }) if mode & 0o007 != 0 => {
            tracing::warn!(
                path = %path.display(),
                mode = format_args!("{mode:#o}"),
                "the control socket mode grants OTHER users access — any local user can reach the \
                 control surface (auth still applies); prefer \"0600\" or \"0660\" + `group`"
            );
        }
        Some(ControlListenTarget::Unix { .. }) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_core::security::SecurityProfile;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn unix(mode: u32) -> ControlListenTarget {
        ControlListenTarget::Unix {
            path: "/run/boatramp/api.sock".into(),
            mode,
            group: None,
        }
    }

    /// H1 regression: auth disabled + public `addr` on loopback + a NON-loopback Tcp control listener.
    /// The historical guard only checked the public `addr` (loopback ⇒ allowed), so the unauthenticated
    /// control surface on `0.0.0.0` slipped through. The control-surface guard refuses it.
    #[test]
    fn h1_unauthenticated_control_on_public_interface_is_refused() {
        let disabled = boatramp_server::Auth::disabled();
        let strict = SecurityProfile::MultiTenant.preset();
        let public = a("127.0.0.1:8080");
        let control = ControlListenTarget::Tcp(a("0.0.0.0:9000"));

        // The OLD wiring (guard on the public addr only) accepted this — the bug.
        assert!(crate::auth::enforce_auth_bind(public, &disabled, &strict).is_ok());
        // The fixed guard checks where the control surface lives and refuses.
        match enforce_control_surface_bind(public, Some(&control), &disabled, &strict) {
            Err(Error::UnauthenticatedPublicBind { addr }) => assert_eq!(addr, a("0.0.0.0:9000")),
            other => {
                panic!("expected UnauthenticatedPublicBind on the control addr, got {other:?}")
            }
        }
        // A loopback control listener is fine even though the public listener is public (the public
        // listener no longer carries the control surface).
        let lo = ControlListenTarget::Tcp(a("127.0.0.1:9000"));
        assert!(
            enforce_control_surface_bind(a("0.0.0.0:443"), Some(&lo), &disabled, &strict).is_ok()
        );
        // The posture opt-in permits it; auth ENABLED always passes.
        let dev = SecurityProfile::Dev.preset();
        assert!(enforce_control_surface_bind(public, Some(&control), &disabled, &dev).is_ok());
        // No split ⇒ unchanged behaviour (the public addr is checked).
        assert!(matches!(
            enforce_control_surface_bind(a("0.0.0.0:443"), None, &disabled, &strict),
            Err(Error::UnauthenticatedPublicBind { .. })
        ));
    }

    /// H1 (unix leg): with auth disabled, a control socket with group/other bits is refused unless the
    /// posture opts in; owner-only is allowed.
    // Unix-only: it sets real file modes (`std::os::unix`).
    #[cfg(unix)]
    #[test]
    fn h1_unauthenticated_control_socket_requires_owner_only_mode() {
        let disabled = boatramp_server::Auth::disabled();
        let strict = SecurityProfile::MultiTenant.preset();
        let public = a("0.0.0.0:443");
        for mode in [0o660, 0o606, 0o640, 0o666] {
            assert!(
                matches!(
                    enforce_control_surface_bind(public, Some(&unix(mode)), &disabled, &strict),
                    Err(Error::UnauthenticatedControlSocket { .. })
                ),
                "mode {mode:#o} must be refused with auth disabled"
            );
        }
        let dev = SecurityProfile::Dev.preset();
        assert!(enforce_control_surface_bind(public, Some(&unix(0o660)), &disabled, &dev).is_ok());

        // Owner-only mode in a PRIVATE (0700) directory is allowed.
        let private = tempfile::tempdir().unwrap();
        set_mode(private.path(), 0o700);
        let in_private = unix_at(private.path().join("api.sock"), 0o600);
        assert!(
            enforce_control_surface_bind(public, Some(&in_private), &disabled, &strict).is_ok()
        );
    }

    #[cfg(unix)]
    fn set_mode(p: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    fn unix_at(path: std::path::PathBuf, mode: u32) -> ControlListenTarget {
        ControlListenTarget::Unix {
            path,
            mode,
            group: None,
        }
    }

    /// H1 (leftover): with auth disabled, an owner-only (`0600`) socket is NOT enough on its own — some
    /// platforms don't enforce socket-file modes on `connect()`, so a socket whose whole directory chain
    /// is group/other-traversable (e.g. under `/tmp`) is refused unless the posture opts in. A private
    /// directory anywhere on the resolved chain makes it acceptable.
    // Unix-only: real directory modes under `/tmp`.
    #[cfg(unix)]
    #[test]
    fn h1_unauthenticated_socket_in_world_traversable_dir_is_refused() {
        let disabled = boatramp_server::Auth::disabled();
        let strict = SecurityProfile::MultiTenant.preset();
        let public = a("0.0.0.0:443");
        // A chain that is traversable all the way up: /tmp (1777) → our dir (0755) → sub (0755).
        let base = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
        set_mode(base.path(), 0o755);
        let open = base.path().join("open");
        std::fs::create_dir(&open).unwrap();
        set_mode(&open, 0o755);
        let exposed = unix_at(open.join("api.sock"), 0o600);
        assert!(
            matches!(
                enforce_control_surface_bind(public, Some(&exposed), &disabled, &strict),
                Err(Error::UnauthenticatedControlSocketDir { .. })
            ),
            "a 0600 socket in a world-traversable chain must be refused with auth disabled"
        );
        // The posture opt-in permits it; auth ENABLED never needs it.
        let dev = SecurityProfile::Dev.preset();
        assert!(enforce_control_surface_bind(public, Some(&exposed), &disabled, &dev).is_ok());
        let signer =
            boatramp_core::cose::LocalSigner::generate(boatramp_core::cose::TokenAlg::Es256);
        let enabled = boatramp_server::Auth::with_key(
            boatramp_core::cose::Signer::public_key(&signer),
            std::sync::Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        assert!(enforce_control_surface_bind(public, Some(&exposed), &enabled, &strict).is_ok());
        // Making the socket's own directory private (0700) closes the path.
        set_mode(&open, 0o700);
        assert!(enforce_control_surface_bind(public, Some(&exposed), &disabled, &strict).is_ok());
        // A missing directory fails closed.
        let missing = unix_at(base.path().join("nope/api.sock"), 0o600);
        assert!(enforce_control_surface_bind(public, Some(&missing), &disabled, &strict).is_err());
    }

    /// Item 2 (macOS): with auth disabled, a socket directory that is "private" by its mode (0700) but
    /// carries an extended ACL GRANTING access fails the traversal check (mode bits can't show the ACL);
    /// a DENY-only ACL is fine. The ACL is set in-process (no `chmod +a` child process).
    #[cfg(target_os = "macos")]
    #[test]
    fn item2_macos_granting_acl_defeats_a_private_mode() {
        use std::ffi::{CString, c_char, c_int, c_void};
        use std::os::unix::ffi::OsStrExt;
        unsafe extern "C" {
            fn acl_from_text(text: *const c_char) -> *mut c_void;
            fn acl_set_link_np(path: *const c_char, ty: c_int, acl: *mut c_void) -> c_int;
            fn acl_free(obj: *mut c_void) -> c_int;
        }
        // Returns false when the filesystem can't hold extended ACLs.
        fn set_acl(path: &std::path::Path, text: &str) -> bool {
            let p = CString::new(path.as_os_str().as_bytes()).unwrap();
            let t = CString::new(text).unwrap();
            // SAFETY: valid C strings; the ACL handle is freed after use.
            unsafe {
                let acl = acl_from_text(t.as_ptr());
                assert!(!acl.is_null(), "acl_from_text");
                let rc = acl_set_link_np(p.as_ptr(), 0x100, acl);
                acl_free(acl);
                rc == 0
            }
        }
        const EVERYONE: &str = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C";
        let disabled = boatramp_server::Auth::disabled();
        let strict = SecurityProfile::MultiTenant.preset();
        let public = a("0.0.0.0:443");

        let base = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
        set_mode(base.path(), 0o755);
        let granting = base.path().join("granting");
        let deny_only = base.path().join("deny-only");
        for d in [&granting, &deny_only] {
            std::fs::create_dir(d).unwrap();
            set_mode(d, 0o700);
        }
        if !(set_acl(
            &granting,
            &format!("!#acl 1\ngroup:{EVERYONE}:everyone:12:allow:read\n"),
        ) && set_acl(
            &deny_only,
            &format!("!#acl 1\ngroup:{EVERYONE}:everyone:12:deny:delete\n"),
        )) {
            eprintln!(
                "SKIP: no extended-ACL support here; the decision is unit-tested in boatramp-server \
                 (acl_gate_decision_is_fail_closed)"
            );
            return;
        }
        assert!(
            matches!(
                enforce_control_surface_bind(
                    public,
                    Some(&unix_at(granting.join("api.sock"), 0o600)),
                    &disabled,
                    &strict
                ),
                Err(Error::UnauthenticatedControlSocketDir { .. })
            ),
            "a granting ACL must defeat the private 0700 mode"
        );
        assert!(
            enforce_control_surface_bind(
                public,
                Some(&unix_at(deny_only.join("api.sock"), 0o600)),
                &disabled,
                &strict
            )
            .is_ok(),
            "a deny-only ACL keeps the directory private"
        );
    }

    /// L5: collisions are wildcard-aware and checked against every other listener.
    #[test]
    fn l5_control_listen_collisions_are_wildcard_aware() {
        assert!(addrs_collide(a("0.0.0.0:443"), a("10.0.0.2:443")));
        assert!(addrs_collide(a("10.0.0.2:443"), a("0.0.0.0:443")));
        assert!(addrs_collide(a("[::]:443"), a("0.0.0.0:443")));
        assert!(addrs_collide(a("[::]:443"), a("10.0.0.2:443")));
        assert!(addrs_collide(a("[::ffff:10.0.0.2]:443"), a("10.0.0.2:443")));
        assert!(!addrs_collide(a("10.0.0.3:443"), a("10.0.0.2:443")));
        assert!(!addrs_collide(a("0.0.0.0:9000"), a("0.0.0.0:443")));
        assert!(!addrs_collide(a("0.0.0.0:0"), a("0.0.0.0:0")));

        // Wildcard control on the public port (config-load equality would miss this one).
        let ctrl = ControlListenTarget::Tcp(a("0.0.0.0:443"));
        assert!(matches!(
            validate_control_listen_runtime(a("10.0.0.2:443"), Some(&ctrl), &[], true),
            Err(Error::ControlListenCollision { .. })
        ));
        // Against another listener.
        let ctrl = ControlListenTarget::Tcp(a("10.0.0.2:9000"));
        let others = vec![("`serve.s3_ingress_addr`".to_string(), a("0.0.0.0:9000"))];
        match validate_control_listen_runtime(a("0.0.0.0:443"), Some(&ctrl), &others, true) {
            Err(Error::ControlListenCollision { other, .. }) => {
                assert!(other.contains("s3_ingress"));
            }
            other => panic!("expected a collision with the s3 face, got {other:?}"),
        }
        // Distinct ⇒ fine (plaintext non-loopback only warns).
        assert!(validate_control_listen_runtime(a("0.0.0.0:443"), Some(&ctrl), &[], false).is_ok());
        // Unix never collides (other-bits only warn).
        assert!(
            validate_control_listen_runtime(a("0.0.0.0:443"), Some(&unix(0o666)), &[], true)
                .is_ok()
        );
    }
}
