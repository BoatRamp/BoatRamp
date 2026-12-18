//! SDK ⇄ host-surface consistency tests (PLAN-first-party-ergonomic-sdk §3.5).
//!
//! These track the HOST and only the host: they parse the canonical WIT straight from the
//! neighbouring `crates/boatramp-handlers/wit` (no committed copy), so a host change that the SDK
//! has not acknowledged fails here in the same change. (Not packaged: `tests/` is outside the
//! crate's `include`.)

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use wit_parser::{Resolve, WorldItem};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn canonical_dir() -> PathBuf {
    crate_dir().join("../boatramp-handlers/wit")
}

/// `wasi:io/streams@0.2.10` → `wasi:io/streams`.
fn unversioned(id: &str) -> String {
    id.split('@').next().unwrap_or(id).to_string()
}

#[derive(Default, Debug)]
struct Surface {
    imports: BTreeSet<String>,
    exports: BTreeSet<String>,
}

/// Every named interface imported / exported by any world of `package` (by its `ns:name`).
fn surface(resolve: &Resolve, package: &str) -> Surface {
    let mut s = Surface::default();
    for (_, world) in &resolve.worlds {
        let Some(pkg) = world.package else { continue };
        let p = &resolve.packages[pkg].name;
        if format!("{}:{}", p.namespace, p.name) != package {
            continue;
        }
        for (set, items) in [
            (&mut s.imports, &world.imports),
            (&mut s.exports, &world.exports),
        ] {
            for item in items.values() {
                if let WorldItem::Interface { id, .. } = item
                    && let Some(name) = resolve.id_of(*id)
                {
                    set.insert(unversioned(&name));
                }
            }
        }
    }
    s
}

fn canonical() -> Resolve {
    let mut r = Resolve::default();
    r.push_dir(canonical_dir())
        .expect("parse the canonical host WIT (crates/boatramp-handlers/wit)");
    r
}

/// The SDK's resolve, exactly as `generate!` sees it: the canonical tree first, then `sdk-wit`.
fn sdk() -> Resolve {
    let mut r = Resolve::default();
    r.push_dir(canonical_dir()).expect("canonical WIT");
    r.push_dir(crate_dir().join("sdk-wit"))
        .expect("parse sdk-wit on top of the canonical WIT");
    r
}

/// The SDK's maximal `imports` world imports every interface any canonical host world imports,
/// and the SDK's export worlds export every interface a canonical host world exports. A new host
/// interface fails here until the SDK binds it.
#[test]
fn sdk_worlds_cover_every_canonical_import_and_export() {
    let host = surface(&canonical(), "boatramp:handlers");
    let sdk = surface(&sdk(), "boatramp:sdk");
    let missing_imports: Vec<_> = host.imports.difference(&sdk.imports).collect();
    assert!(
        missing_imports.is_empty(),
        "canonical imports missing from boatramp:sdk/imports: {missing_imports:?}"
    );
    let missing_exports: Vec<_> = host.exports.difference(&sdk.exports).collect();
    assert!(
        missing_exports.is_empty(),
        "canonical exports missing from the boatramp:sdk worlds: {missing_exports:?}"
    );
}

/// Ergonomic wrappers that exist, per interface. A wrapped interface must be wrapped in BOTH the
/// Rust and the TypeScript SDK before it moves here. Empty in P0.
const WRAPPED: &[&str] = &[];

/// Guest-facing interfaces deliberately not (yet) wrapped, each with its reason. P3 must leave
/// this empty or fully justified.
const UNWRAPPED: &[(&str, &str)] = &[
    // P1 (MVP). Wrapped in Rust (`orm`, `sql`, `#[handler]`/`#[http]`, `env`, `log`); they move to
    // WRAPPED once the TypeScript SDK wraps them too.
    (
        "boatramp:handlers/orm",
        "P1: Rust `orm` done; TypeScript pending",
    ),
    (
        "boatramp:handlers/sql-query",
        "P1: Rust `sql` done; TypeScript pending",
    ),
    (
        "boatramp:handlers/sql-types",
        "types-only; covered with sql-query (P1)",
    ),
    (
        "wasi:http/incoming-handler",
        "P1: Rust #[handler]/#[http] done; TypeScript pending",
    ),
    (
        "wasi:cli/environment",
        "P1: Rust `env` done; TypeScript pending",
    ),
    (
        "wasi:logging/logging",
        "P1: Rust `log` done; TypeScript pending",
    ),
    // P2 (data plane).
    ("boatramp:handlers/migrate-ddl", "P2: migrate module"),
    (
        "boatramp:handlers/migrate-ddl-types",
        "types-only; covered with migrate-ddl (P2)",
    ),
    ("boatramp:handlers/http-egress", "P2: http.dynamic module"),
    (
        "boatramp:handlers/http-egress-types",
        "types-only; covered with http-egress (P2)",
    ),
    (
        "boatramp:handlers/messaging-producer",
        "P2: messaging module",
    ),
    ("boatramp:handlers/messaging-handler", "P2: #[consumer]"),
    (
        "boatramp:handlers/messaging-types",
        "types-only; covered with messaging (P2)",
    ),
    ("boatramp:handlers/messaging-stats", "P2: messaging.stats"),
    (
        "boatramp:handlers/messaging-stats-types",
        "types-only; covered with messaging-stats (P2)",
    ),
    ("wasi:keyvalue/store", "P2: kv module"),
    ("wasi:keyvalue/atomics", "P2: kv module"),
    ("wasi:keyvalue/batch", "P2: kv module"),
    ("wasi:blobstore/blobstore", "P2: blob module"),
    ("wasi:blobstore/container", "P2: blob module"),
    ("wasi:blobstore/types", "types-only; covered with blob (P2)"),
    ("boatramp:handlers/blob-list", "P2: blob.listPage"),
    ("boatramp:handlers/email-sender", "P2: email module"),
    (
        "boatramp:handlers/email-types",
        "types-only; covered with email (P2)",
    ),
    ("boatramp:handlers/invoke", "P2: invoke module"),
    (
        "boatramp:handlers/invoke-types",
        "types-only; covered with invoke (P2)",
    ),
    ("boatramp:handlers/graphql", "P2: graphql module"),
    (
        "boatramp:handlers/graphql-types",
        "types-only; covered with graphql (P2)",
    ),
    // P3 (everything else).
    ("boatramp:handlers/run", "P3: run module"),
    (
        "boatramp:handlers/run-types",
        "types-only; covered with run (P3)",
    ),
    ("boatramp:handlers/session", "P3: session module"),
    ("boatramp:handlers/session-handler", "P3: #[session]"),
    (
        "boatramp:handlers/session-types",
        "types-only; covered with session (P3)",
    ),
    (
        "boatramp:handlers/tcp-connection-handler",
        "P3: #[tcp_connection]",
    ),
    (
        "boatramp:handlers/tcp-connection-types",
        "types-only; covered with tcp (P3)",
    ),
    ("boatramp:handlers/tcp-connection-context", "P3: tcp module"),
    ("boatramp:handlers/tcp-egress", "P3: tcp module"),
    (
        "boatramp:handlers/tcp-egress-types",
        "types-only; covered with tcp (P3)",
    ),
    ("boatramp:handlers/dns-resolve", "P3: dns module"),
    ("boatramp:handlers/dns-publish", "P3: dns module"),
    ("boatramp:handlers/tenant-secrets", "P3: secrets module"),
    (
        "boatramp:handlers/tenant-secrets-types",
        "types-only; covered with secrets (P3)",
    ),
    ("boatramp:handlers/sealed-state", "P3: sealed_state module"),
    (
        "boatramp:handlers/sealed-state-types",
        "types-only; covered with sealed_state (P3)",
    ),
    (
        "boatramp:handlers/capability-minter",
        "P3: capability module",
    ),
    (
        "boatramp:handlers/capability-types",
        "types-only; covered with capability (P3)",
    ),
    ("boatramp:handlers/blob-upload", "P3: blob_upload module"),
    (
        "boatramp:handlers/blob-upload-types",
        "types-only; covered with blob_upload (P3)",
    ),
    ("boatramp:handlers/admin", "P3: admin module"),
    (
        "boatramp:handlers/admin-types",
        "types-only; covered with admin (P3)",
    ),
    ("boatramp:handlers/egress-register", "P3: egress module"),
    (
        "boatramp:handlers/tenancy",
        "P3: tenancy module (Rust `caller::async_principal` reads current-principal, P1)",
    ),
    (
        "boatramp:handlers/target-context",
        "Rust `caller::target_context` (P1); TypeScript pending",
    ),
    // Foundational: reached through the wrappers above, never wrapped on their own.
    (
        "wasi:io/streams",
        "foundational; reached via http/kv/blob/tcp wrappers",
    ),
    (
        "wasi:io/poll",
        "foundational; reached via the stream wrappers",
    ),
    (
        "wasi:io/error",
        "foundational; reached via the stream wrappers",
    ),
];

/// Every guest-facing interface of the canonical host WIT — imported or exported by a canonical
/// world, plus the `wasi:http` handler export every SDK handler implements and the WASI
/// environment the `env` module wraps — is either wrapped or on the reasoned allowlist; and the
/// lists carry no stale or duplicate entry.
#[test]
fn every_guest_facing_interface_is_wrapped_or_listed() {
    let host = surface(&canonical(), "boatramp:handlers");
    let mut guest_facing: BTreeSet<String> = host.imports.union(&host.exports).cloned().collect();
    // Transitively `use`d interfaces (`*-types`, wasi:io) are imported by a component too.
    let r = canonical();
    let mut stack: Vec<_> = r
        .worlds
        .iter()
        .filter(|(_, w)| {
            w.package.is_some_and(|p| {
                let n = &r.packages[p].name;
                n.namespace == "boatramp" && n.name == "handlers"
            })
        })
        .flat_map(|(_, w)| w.imports.values().chain(w.exports.values()))
        .filter_map(|item| match item {
            WorldItem::Interface { id, .. } => Some(*id),
            _ => None,
        })
        .collect();
    let mut seen = BTreeSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(name) = r.id_of(id) {
            guest_facing.insert(unversioned(&name));
        }
        stack.extend(r.interface_direct_deps(id));
    }
    guest_facing.insert("wasi:http/incoming-handler".into());
    guest_facing.insert("wasi:cli/environment".into());

    let mut listed = BTreeSet::new();
    for name in WRAPPED
        .iter()
        .copied()
        .chain(UNWRAPPED.iter().map(|(n, _)| *n))
    {
        assert!(listed.insert(name.to_string()), "`{name}` is listed twice");
    }
    let unlisted: Vec<_> = guest_facing.difference(&listed).collect();
    assert!(
        unlisted.is_empty(),
        "guest-facing interfaces neither wrapped nor on UNWRAPPED (with a reason): {unlisted:?}"
    );
    let stale: Vec<_> = listed.difference(&guest_facing).collect();
    assert!(
        stale.is_empty(),
        "WRAPPED/UNWRAPPED name interfaces the host no longer has: {stale:?}"
    );
    for (name, reason) in UNWRAPPED {
        assert!(!reason.trim().is_empty(), "`{name}` needs a reason");
    }
}

/// Parse `HOST_HANDLERS_VERSION: (u64, u64, u64) = (a, b, c);` out of the host source.
fn host_handlers_version(src: &Path) -> (u64, u64, u64) {
    let text = std::fs::read_to_string(src).unwrap_or_else(|e| panic!("{}: {e}", src.display()));
    let decl = "HOST_HANDLERS_VERSION: (u64, u64, u64) = (";
    let start = text
        .find(decl)
        .unwrap_or_else(|| panic!("no `{decl}` in {} — update this sentinel", src.display()))
        + decl.len();
    let end = start + text[start..].find(')').expect("closing paren");
    let parts: Vec<u64> = text[start..end]
        .split(',')
        .map(|p| p.trim().parse().expect("a u64 component"))
        .collect();
    assert_eq!(parts.len(), 3, "HOST_HANDLERS_VERSION is a triple");
    (parts[0], parts[1], parts[2])
}

/// A `HOST_HANDLERS_VERSION` bump must be acknowledged by the SDK in the same change: review
/// whether the new surface needs a wrapper (or an UNWRAPPED entry), then bump
/// `boatramp_sdk::ACKNOWLEDGED_HOST_HANDLERS_VERSION`.
#[test]
fn host_handlers_version_is_acknowledged_by_the_sdk() {
    let host = host_handlers_version(&crate_dir().join("../boatramp/src/handler_validate.rs"));
    assert_eq!(
        host,
        boatramp_sdk::ACKNOWLEDGED_HOST_HANDLERS_VERSION,
        "the host's boatramp:handlers surface moved to {host:?}; review the SDK coverage and bump \
         boatramp_sdk::ACKNOWLEDGED_HOST_HANDLERS_VERSION"
    );
}

/// Every table row that names an interface or function names one the canonical WIT has.
#[test]
fn requires_table_rows_name_real_host_interfaces() {
    use boatramp_sdk::requires::{Source, TABLE};
    let mut r = canonical();
    // wasi:sockets is not vendored by the canonical tree; it comes from the SDK's deps.
    r.push_dir(crate_dir().join("sdk-wit")).expect("sdk-wit");
    let interface = |name: &str| {
        r.interfaces
            .iter()
            .find(|(id, _)| r.id_of(*id).is_some_and(|n| unversioned(&n) == name))
            .map(|(_, i)| i)
    };
    for entry in TABLE {
        match entry.source {
            Source::Import(name) | Source::Export(name) => assert!(
                interface(name).is_some(),
                "TABLE row for `{}` names unknown interface `{name}`",
                entry.token
            ),
            Source::Function {
                interface: name,
                function,
            } => {
                let iface = interface(name)
                    .unwrap_or_else(|| panic!("unknown interface `{name}` in TABLE"));
                assert!(
                    iface.functions.contains_key(function),
                    "`{name}` has no function `{function}`"
                );
            }
            Source::Marker => {}
            _ => panic!("unhandled Source variant"),
        }
    }
}
