//! A **secret reference** — the value of a `secrets` map entry, or a function webhook's
//! `secret_env` — parsed ONE way for every reader: the host's resolver and deploy-time posture
//! admission (`boatramp-server` `handler_dispatch`), and the declared-trigger checks
//! ([`crate::declared_trigger`]).
//!
//! A **colon-free** value is a bare host-env var name (back-compat). Otherwise the part before the
//! first `:` is a **scheme**: `env` is the explicit host-env form, `boatramp` the project-scoped
//! secret store; every other scheme is reserved (a future external secret manager) and is
//! surfaced as [`SecretRef::Unsupported`] rather than misread as a host var. Which forms a node
//! ADMITS is the host's secret-ref posture: a host-env ref reads the operator's environment, so it
//! is refused under the multi-tenant posture (`allow_env_secret_refs = false`); `boatramp:` refs
//! can never reach the host env or another tenant and are always admissible.

/// A parsed secret reference (see the [module docs](self)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretRef<'a> {
    /// A bare `HOST_VAR` or explicit `env:HOST_VAR` — the serve process's own environment.
    HostEnv(&'a str),
    /// `boatramp:NAME` — the project-scoped secret store (`boatramp secrets set NAME`).
    Project(&'a str),
    /// A reserved, unimplemented scheme (the scheme keyword, for the error message).
    Unsupported(&'a str),
}

/// Parse a secret reference (see the [module docs](self)).
#[must_use]
pub fn parse(secret_ref: &str) -> SecretRef<'_> {
    match secret_ref.split_once(':') {
        Some(("env", host_var)) => SecretRef::HostEnv(host_var),
        Some(("boatramp", name)) => SecretRef::Project(name),
        Some((scheme, _)) => SecretRef::Unsupported(scheme),
        None => SecretRef::HostEnv(secret_ref),
    }
}

/// Why `secret_ref` is not a well-formed reference (`None`: well-formed). A project secret name
/// follows the store's key grammar `[A-Za-z0-9._-]{1,128}` (not `.` / `..`); a host env var is
/// `[A-Za-z_][A-Za-z0-9_]*`; any other scheme is unsupported. (Whether the node ADMITS a
/// well-formed host-env ref is its posture, checked by the host.)
#[must_use]
pub fn malformed(secret_ref: &str) -> Option<String> {
    match parse(secret_ref) {
        SecretRef::Project(name) => {
            let ok = !name.is_empty()
                && name.len() <= 128
                && name != "."
                && name != ".."
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
            (!ok).then(|| {
                format!(
                    "secret ref {secret_ref:?}: a project secret name is [A-Za-z0-9._-]{{1,128}}"
                )
            })
        }
        SecretRef::HostEnv(var) => {
            let mut cs = var.chars();
            let ok = cs
                .next()
                .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
                && cs.all(|c| c == '_' || c.is_ascii_alphanumeric());
            (!ok).then(|| format!("secret ref {secret_ref:?}: not a valid host env var name"))
        }
        SecretRef::Unsupported(scheme) => Some(format!(
            "secret ref {secret_ref:?}: the {scheme:?} scheme is not supported — use \
             `boatramp:<name>` (the project secret store) or a host env var"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates() {
        assert_eq!(parse("boatramp:s"), SecretRef::Project("s"));
        assert_eq!(parse("S"), SecretRef::HostEnv("S"));
        assert_eq!(parse("env:S"), SecretRef::HostEnv("S"));
        assert_eq!(parse("vault:x"), SecretRef::Unsupported("vault"));
        for ok in [
            "boatramp:stripe-secret",
            "boatramp:a.b_c",
            "STRIPE_SECRET",
            "env:STRIPE",
        ] {
            assert!(malformed(ok).is_none(), "{ok}");
        }
        for bad in [
            "boatramp:",
            "boatramp:..",
            "boatramp:a/b",
            "9X",
            "env:",
            "vault:x",
            "env:a-b",
        ] {
            assert!(malformed(bad).is_some(), "{bad}");
        }
    }
}
