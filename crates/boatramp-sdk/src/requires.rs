//! The single table mapping **what a component uses** to the capability-feature tokens it must
//! `require` (ratified decision D3, PLAN-first-party-ergonomic-sdk §3.3).
//!
//! A component's `requires` is derived after the build, from:
//! - its **actual imports**, at interface level ([`Source::Import`]) and, where one function of an
//!   interface is a separately-advertised feature, at function level ([`Source::Function`]);
//! - its **exports** ([`Source::Export`]) for the export-shaped capabilities;
//! - **usage markers** ([`Source::Marker`]) for value-level needs that never appear as an import
//!   (WIT variant cases passed as parameters, e.g. an `orm` subquery node). Each SDK function that
//!   emits such a node references the marker string [`marker_string`]`(token)`; the derivation scans the
//!   built core module's data for it.
//!
//! The base interface grants (`sql`, `invoke`, `wasi:keyvalue`, ...) are not here: their absence on
//! a host is already a link-time refusal of the import. Consistency with the host's advertised
//! feature list is asserted by `boatramp-server`'s `sdk_requires_table_matches_host_features` test.

/// Where a token's need is observed in a built component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Source {
    /// The component imports this interface (`package/interface`, unversioned).
    Import(&'static str),
    /// The component imports this one function of an interface.
    Function {
        interface: &'static str,
        function: &'static str,
    },
    /// The component exports this interface.
    Export(&'static str),
    /// A value-level need, observed through the SDK usage marker for the token.
    Marker,
}

/// One table row: observing `source` means the component requires `token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    pub source: Source,
    pub token: &'static str,
}

const fn import(interface: &'static str, token: &'static str) -> Entry {
    Entry {
        source: Source::Import(interface),
        token,
    }
}

const fn marker(token: &'static str) -> Entry {
    Entry {
        source: Source::Marker,
        token,
    }
}

/// The derivation table.
pub const TABLE: &[Entry] = &[
    // Interface-level: importing the interface is the need.
    import("boatramp:handlers/messaging-stats", "messaging-stats"),
    import("boatramp:handlers/blob-upload", "blob-upload"),
    import("boatramp:handlers/blob-list", "blob-list"),
    import("boatramp:handlers/tenancy", "tenancy"),
    import("boatramp:handlers/session", "session"),
    import(
        "boatramp:handlers/tcp-connection-context",
        "tcp-connection-context",
    ),
    import("boatramp:handlers/tcp-egress", "tcp-egress"),
    import("boatramp:handlers/dns-resolve", "dns-resolve"),
    import("boatramp:handlers/http-egress", "http-egress"),
    import("boatramp:handlers/dns-publish", "dns-publish"),
    import("boatramp:handlers/egress-register", "egress-register"),
    import("boatramp:handlers/run", "run"),
    import("wasi:sockets/tcp", "wasi:sockets"),
    // Function-level: one function of an interface is its own feature.
    Entry {
        source: Source::Function {
            interface: "boatramp:handlers/tenancy",
            function: "current-principal",
        },
        token: "tenancy-persona",
    },
    // Export-level.
    Entry {
        source: Source::Export("boatramp:handlers/session-handler"),
        token: "session",
    },
    Entry {
        source: Source::Export("boatramp:handlers/tcp-connection-handler"),
        token: "tcp-listener",
    },
    // Value-level: only a usage marker can reveal these.
    marker("orm-subquery"),
    marker("orm-own-pref"),
    marker("count-distinct"),
    marker("orm-vector"),
    marker("sql-json"),
    marker("streaming"),
];

/// The prefix of every SDK usage marker string embedded in a guest's data.
pub const MARKER_PREFIX: &str = "\0BRREQ:";

/// The marker string for `token` as it appears in a core module's data: `"\0BRREQ:<token>\0"`.
#[must_use]
pub fn marker_string(token: &str) -> String {
    format!("{MARKER_PREFIX}{token}\0")
}

/// Every distinct token the table can derive, sorted.
#[must_use]
pub fn tokens() -> Vec<&'static str> {
    let mut t: Vec<_> = TABLE.iter().map(|e| e.token).collect();
    t.sort_unstable();
    t.dedup();
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_kebab_or_wasi_names() {
        for t in tokens() {
            assert!(
                t.chars()
                    .all(|c| c.is_ascii_lowercase() || c == '-' || c == ':'),
                "{t}"
            );
        }
    }

    #[test]
    fn marker_strings_are_nul_delimited() {
        assert_eq!(marker_string("orm-vector"), "\0BRREQ:orm-vector\0");
    }
}
