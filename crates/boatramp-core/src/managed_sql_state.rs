//! The control-plane keyspace that holds a project's **managed-database security state** — the
//! records that decide which physical database, roles and data a project may use.
//!
//! These records live outside the project's own `project/<name>/` prefix, and they outlive a
//! single project when the name is deleted and created again, so each one is tied to the project's
//! [incarnation](crate::project::INCARNATION_PREFIX):
//!
//! | prefix | what it holds | bound to the incarnation by |
//! |---|---|---|
//! | `managed-sql-cred/<p>/…` | sealed database passwords | the ownership marker beside it |
//! | `managed-sql-owned/<p>/…` | sealed ownership markers (incarnation + credential hash) | its own sealed content |
//! | `managed-sql-orphan/<p>/<incarnation>/…` | soft-deleted databases and failed teardowns, with the credentials moved out of the live keyspace | its key |
//! | `tenant-tombstone/<p>/…` | soft-delete records written by 0.77 and earlier (migrated into `managed-sql-orphan/`) | — |
//!
//! None of it is tenant data: it is never exported, an import never writes it (a bundle's copy is
//! dropped, and the target provisions its own), and a project can only be created under a name
//! that has none of it left.

/// Sealed managed-database credentials, `managed-sql-cred/<project>/<credential key>`.
pub const CRED_PREFIX: &str = "managed-sql-cred/";
/// Sealed ownership markers, `managed-sql-owned/<project>/<credential key>`: which incarnation
/// minted the credential beside it, and the hash of the sealed credential it vouches for.
pub const OWNED_PREFIX: &str = "managed-sql-owned/";
/// Leftovers bound to the incarnation that left them: `managed-sql-orphan/<project>/<incarnation>/<id>`.
pub const ORPHAN_PREFIX: &str = "managed-sql-orphan/";
/// Soft-delete tombstones as 0.77 and earlier wrote them, `tenant-tombstone/<project>/<db>`.
pub const LEGACY_TOMBSTONE_PREFIX: &str = "tenant-tombstone/";

/// Every security-state prefix of `project`, each ending in `/` (so `acme/` never matches
/// `acme2/`). A project can be created only when all of them are empty.
pub fn project_prefixes(project: &str) -> [String; 4] {
    [
        format!("{CRED_PREFIX}{project}/"),
        format!("{OWNED_PREFIX}{project}/"),
        format!("{ORPHAN_PREFIX}{project}/"),
        format!("{LEGACY_TOMBSTONE_PREFIX}{project}/"),
    ]
}

/// The prefixes a project delete removes with the project: the live credentials and their markers,
/// and any legacy tombstone (the node migrates those into `managed-sql-orphan/` before the purge).
/// `managed-sql-orphan/` is NOT here: those records are bound to the deleted incarnation and are
/// reaped (or recovered) on their own schedule.
pub fn purged_with_project(project: &str) -> [String; 3] {
    [
        format!("{CRED_PREFIX}{project}/"),
        format!("{OWNED_PREFIX}{project}/"),
        format!("{LEGACY_TOMBSTONE_PREFIX}{project}/"),
    ]
}

/// Whether `key` is managed-database security state of any project.
pub fn is_state_key(key: &str) -> bool {
    [
        CRED_PREFIX,
        OWNED_PREFIX,
        ORPHAN_PREFIX,
        LEGACY_TOMBSTONE_PREFIX,
    ]
    .iter()
    .any(|p| key.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_slash_terminated_per_project() {
        for p in project_prefixes("acme") {
            assert!(p.ends_with("acme/"), "{p}");
            assert!(!"managed-sql-cred/acme2/pg".starts_with(&p));
        }
        assert!(is_state_key("managed-sql-owned/acme/pg/x"));
        assert!(is_state_key("tenant-tombstone/acme/db"));
        assert!(!is_state_key("project/acme/secret/x"));
    }
}
