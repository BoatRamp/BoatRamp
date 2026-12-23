//! Per-tenant managed-database provisioning: **pure** name derivation and DDL
//! generation, no IO and no async.
//!
//! boatramp can run one shared managed Postgres/MySQL server and give each
//! tenant — a project, or a site — its **own database plus its own login role**,
//! permission-isolated from every other tenant. This module is the security-
//! critical, side-effect-free half of that: it turns an arbitrary,
//! attacker-influenced project/site name into a safe SQL identifier and emits the
//! ordered, idempotent DDL to create / drop / rotate a tenant. The caller
//! ([`boatramp-node`], not this crate) runs the DDL server-side as the superuser
//! and owns credentials, connections, and the "already provisioned" bookkeeping.
//!
//! # Security model
//!
//! - **Identifier sanitization is the perimeter.** [`sanitize_ident`] maps any
//!   input to `[a-z0-9_]`, and — crucially — is **injective**: two distinct
//!   inputs can never collapse to the same identifier (that would silently let
//!   one tenant address another tenant's database). Injectivity is guaranteed by
//!   *unconditionally* appending a stable, wide (128-bit) SHA-256 digest of the
//!   *original* input to every identifier — so two distinct originals differ in
//!   the suffix with ~2^-128 (cryptographic) collision probability regardless of
//!   how the human-readable body was folded or truncated (see [`sanitize_ident`]).
//! - **Defense in depth in the DDL.** Even though the names reaching
//!   [`provision_ddl`] / [`deprovision_ddl`] / [`rotate_ddl`] are already
//!   sanitized and passwords are hex, every emitted statement quotes its
//!   identifiers ([`quote_ident`]) and string literals ([`quote_literal`])
//!   defensively, doubling any embedded quote char. There is no string
//!   interpolation of a raw name or password anywhere in the emitted SQL.
//! - **No IO.** Every function returns owned `String` / `Vec<String>`. Nothing
//!   here connects, queries, or blocks.
//!
//! # `CREATE DATABASE` already-exists contract
//!
//! Postgres `CREATE DATABASE` has no `IF NOT EXISTS` and cannot run inside a
//! transaction or a `DO` block, so [`provision_ddl`] emits it as its own bare
//! statement. **The caller MUST treat a "database already exists" error from
//! that one statement as success** (the tenant is already provisioned) and
//! continue with the remaining statements. Every other statement this module
//! emits is genuinely idempotent (guarded by `IF NOT EXISTS` / `DO $$ ... $$` /
//! `OR REPLACE`-style checks) and can be re-run freely.
//!
//! [`boatramp-node`]: https://docs.rs/boatramp-node

// Without a sql engine feature this module is never `mod`-ed in from `lib.rs`,
// so this attribute is belt-and-suspenders to match the crate's convention of
// keeping sql code quiet on a no-sql build.
#![cfg_attr(
    not(any(feature = "sql-postgres", feature = "sql-mysql")),
    allow(dead_code)
)]

use crate::ExternalSqlKind;
use boatramp_core::deploy::sha256_hex;

/// Width (chars) of the base-36 digest suffix that keeps sanitization injective:
/// **128 bits** of SHA-256 encoded in base-36 = ⌈128 / log2(36)⌉ = **25 chars**.
/// base-36 (`[0-9a-z]`) is the densest encoding that survives Postgres identifier
/// **case-folding** (an uppercase/base-62 alphabet would collapse to collisions),
/// and 25 chars leaves the *whole* digest inside even MySQL's 32-char user-name
/// limit — plain hex (32 chars) could not. Appended to every identifier so a pair
/// of distinct originals collides only with ~2^-128 probability.
const HASH_B36_LEN: usize = 25;

/// Maximum length of a general derived identifier — a **database** name. Postgres
/// truncates identifiers at 63 bytes (`NAMEDATALEN - 1`); MySQL allows 64 for a
/// schema. Cap at the tighter Postgres limit so it is valid on both.
const MAX_IDENT_LEN: usize = 63;

/// Maximum length of a per-tenant **login role / user** name. MySQL caps a user
/// name at **32** bytes — far tighter than its 64-char schema names or Postgres's
/// 63 — so a role (which may be provisioned on either engine) is capped here to be
/// valid on both. The 25-char base-36 digest still fits: `≤ 6` body + `_` + 25 = 32.
const MAX_ROLE_IDENT_LEN: usize = 32;

/// The leading 128 bits of the SHA-256 digest of `s`, base-36-encoded to
/// [`HASH_B36_LEN`] chars.
///
/// The digest is a **stable** (fixed by the SHA-256 standard, unlike `std`'s
/// [`DefaultHasher`], whose output is explicitly not guaranteed across builds or
/// platforms) and **cryptographically collision-resistant** disambiguator derived
/// from the *original*, pre-sanitization input. Truncating to 128 bits keeps the
/// full-input collision probability at ~2^-128; base-36 encoding (vs hex) is what
/// makes those 128 bits fit a 32-char MySQL user name while leaving room for a
/// human-readable body. Stability matters because a shift here would silently move
/// a tenant's database/role name between binary versions.
///
/// [`DefaultHasher`]: std::collections::hash_map::DefaultHasher
fn hash_suffix(s: &str) -> String {
    // `sha256_hex` yields 64 lowercase hex chars; take the leading 128 bits as a
    // u128 and re-encode in base-36 (denser than hex, case-fold-safe).
    let hex = sha256_hex(s.as_bytes());
    let n = u128::from_str_radix(&hex[..32], 16).expect("32 hex chars are a valid u128");
    to_base36(n)
}

/// Encode a `u128` in base-36 (`[0-9a-z]`), left-padded with `0` to [`HASH_B36_LEN`]
/// chars, so every digest is fixed-width. 128 bits needs at most 25 base-36 digits
/// (36^25 > 2^128), so it always fits.
fn to_base36(mut n: u128) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut buf = [b'0'; HASH_B36_LEN];
    let mut i = HASH_B36_LEN;
    while n > 0 && i > 0 {
        i -= 1;
        buf[i] = DIGITS[(n % 36) as usize];
        n /= 36;
    }
    debug_assert_eq!(n, 0, "128-bit digest overflowed the base-36 width");
    String::from_utf8(buf.to_vec()).expect("base-36 digits are ASCII")
}

/// The reserved prefix on every DERIVED managed-database **server workload** name.
///
/// Retained on [`derived_managed_db_workload`] for operator greppability and so a
/// static `compute` workload can be screened against it (an operator must not name a
/// static workload `bramp-db-…`). Public so the config loader can reuse the exact
/// prefix rather than hard-code a second copy.
pub const DERIVED_MANAGED_DB_PREFIX: &str = "bramp-db-";

/// Derive the per-project managed-database **server workload** name for a declared
/// binding from the `(project, name)` PAIR, **injectively**.
///
/// # Why the pair must be folded injectively
///
/// A `Shared` server workload (and its superuser credential) is registered under the
/// reserved default project — a node-global namespace — so two DISTINCT projects must
/// never derive the same workload name (they would land on ONE container and SHARE its
/// superuser credential, running superuser DDL on each other's server). A naive
/// hyphen-join `bramp-db-{project}-{name}` is **not** injective, because
/// [`validate_resource_name`](boatramp_core::project::validate_resource_name) permits
/// `-` in both segments: `("acme-app", "db")` and `("acme", "app-db")` both collapse to
/// `bramp-db-acme-app-db`.
///
/// # The injective scheme
///
/// The pair is first serialized with an **unambiguous length-prefixed encoding**
/// (`"<len(project)>:<project>:<name>"`) — a decimal byte-length of `project`, a `:`,
/// the two segments each separated by `:`. Because the parser can recover `project`
/// exactly from its declared length before consuming `name`, distinct `(project, name)`
/// pairs always yield distinct encodings regardless of how many `-`/`:` characters the
/// segments contain. That encoding is then folded through the codebase's existing
/// collision-resistant identifier digest ([`hash_suffix`] — the same 128-bit,
/// SHA-256-derived, base-36 disambiguator that keeps [`sanitize_ident`] injective), so
/// the derived name is `bramp-db-<25-char digest of the pair>`: **stable** across runs
/// and binary versions (fixed SHA-256), a safe resource name (`[a-z0-9]` body under the
/// `bramp-db-` prefix), and ≤ 63 bytes (`9 + 25 = 34`).
///
/// Two distinct pairs collide only with ~2⁻¹²⁸ (cryptographic) probability.
pub fn derived_managed_db_workload(project: &str, name: &str) -> String {
    // Length-prefixed, unambiguous pair encoding: `project` is recoverable by its
    // declared byte length before `name` is read, so the join is injective over the
    // pair even though either segment may itself contain `-`/`:`.
    let encoded = format!("{}:{project}:{name}", project.len());
    format!("{DERIVED_MANAGED_DB_PREFIX}{}", hash_suffix(&encoded))
}

/// Map an arbitrary project/site name to a **safe** SQL identifier.
///
/// Rules:
/// 1. Lowercase the input.
/// 2. Keep `[a-z0-9_]`; replace every other char (including `-`, whitespace,
///    quotes, and every SQL metacharacter) with `_`.
/// 3. If the result is empty or starts with a digit, prefix `t_`.
/// 4. Cap the human-readable body so the whole identifier fits `max_len` chars.
/// 5. **Injectivity:** *always* append `_` + a 25-char base-36 (128-bit) SHA-256
///    digest of the **original** input.
///
/// # Injectivity guarantee
///
/// Two distinct inputs must never produce the same identifier — otherwise one
/// tenant's derived database/role name could collide with another's, breaking
/// isolation. Every identifier ends in `_<digest-of-original>`, and the digest is
/// a cryptographic (SHA-256, 128-bit-truncated) hash of the *original* bytes, so:
///
/// - Two distinct originals yield the same 128-bit suffix only with ~2^-128
///   probability — a cryptographically negligible, adversary-resistant chance.
/// - Because the suffix is unconditional, there is no longer a "lossy" vs
///   "lossless" class split whose boundary an attacker could straddle: the body
///   is now purely cosmetic, and *all* disambiguation lives in the full-width
///   digest of the pre-sanitization input.
///
/// The suffix is derived from the pre-sanitization input, so it disambiguates
/// exactly the information that sanitization (case-folding, char replacement,
/// truncation) threw away.
pub fn sanitize_ident(name: &str) -> String {
    sanitize_ident_capped(name, MAX_IDENT_LEN)
}

/// [`sanitize_ident`] with an explicit maximum length, so a role/user name can be
/// held to the tighter [`MAX_ROLE_IDENT_LEN`] (MySQL's 32-char user limit) while a
/// database name uses [`MAX_IDENT_LEN`]. Same guarantees: safe charset, valid start
/// (never digit- or `pg_`-leading), and the full-width [`HASH_B36_LEN`] digest of the
/// original input (so injectivity holds regardless of `max_len` — only the cosmetic
/// body is truncated more aggressively for a tighter cap).
fn sanitize_ident_capped(name: &str, max_len: usize) -> String {
    let lower = name.to_ascii_lowercase();

    let mut cleaned = String::with_capacity(lower.len());
    for ch in lower.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' {
            cleaned.push(ch);
        } else {
            cleaned.push('_');
        }
    }

    // Empty or digit-leading ⇒ prefix `t_` so it's a valid identifier start.
    // Postgres additionally **reserves the `pg_` prefix** for system roles/schemas, so
    // any input that would yield a `pg_`-leading identifier (e.g. a compute workload
    // literally named `pg` — the natural name for a Postgres server, which becomes the
    // per-tenant *role* base) gets the same `t_` guard; otherwise `CREATE ROLE "pg_…"`
    // is rejected with "role name is reserved". Injectivity is unaffected — the digest
    // is of the *original* input, so `pg_x` and `t_pg_x` still get distinct suffixes.
    let reserved_pg = cleaned == "pg" || cleaned.starts_with("pg_");
    let mut body = if cleaned.is_empty() {
        String::from("t_")
    } else if cleaned.as_bytes()[0].is_ascii_digit() || reserved_pg {
        format!("t_{cleaned}")
    } else {
        cleaned
    };

    // Cap the human-readable body, leaving room for the mandatory `_<digest>`.
    // Truncation is harmless to injectivity now that the full-width digest of the
    // *original* input is always appended below.
    body.truncate(max_len.saturating_sub(HASH_B36_LEN + 1));

    // Always append the wide digest of the original input.
    format!("{body}_{}", hash_suffix(name))
}

/// Derive the per-tenant **database** name from the binding's own database name
/// (`base`, e.g. `appdb`) and an already-sanitized `tenant_ident` (the caller
/// passes `sanitize_ident(project_or_site_name)`).
///
/// Scheme: `<base>_<tenant_ident>`, then the whole thing is re-sanitized and
/// length-capped through [`sanitize_ident`] so the *combined* name is a valid,
/// bounded identifier carrying its own always-on digest. Because the combination
/// is deterministic and [`sanitize_ident`] is injective over its (combined)
/// input, distinct `(base, tenant_ident)` pairs stay distinct.
pub fn tenant_db_name(base: &str, tenant_ident: &str) -> String {
    sanitize_ident(&format!("{base}_{tenant_ident}"))
}

/// Postgres silently TRUNCATES a stored identifier to its first `NAMEDATALEN - 1`
/// (= [`MAX_IDENT_LEN`], 63) bytes; MySQL caps at 64. So a derived name that crosses
/// this limit is a correctness hazard, not just a cosmetic one.
pub const PG_NAMEDATALEN_MINUS_1: usize = MAX_IDENT_LEN;

/// Compose a transient **aside** database name `<base><marker><suffix>` (e.g. the
/// `__deleted_<ts>` soft-delete rename-aside, or the shadow-restore `__shadow_` / `__old_`
/// names) that NEVER exceeds Postgres's 63-byte identifier limit.
///
/// A per-tenant `base` ([`tenant_db_name`]) is already capped at [`MAX_IDENT_LEN`] and can
/// sit *at* the 63-byte limit, so the naive `format!("{base}{marker}{suffix}")` pushes the
/// identifier past `NAMEDATALEN`. Postgres then **truncates it back to its first 63 bytes**
/// — which, for a `base` already at the cap, collapses **right back to `base`**, so an
/// `ALTER DATABASE <base> RENAME TO <that>` renames the database to *itself* and fails with
/// `database "<base>" already exists`, orphaning the delete (the construens soft-deprovision
/// failure shape). This helper bounds the result so that can never happen.
///
/// Contract (identical to the shadow-restore bounding so both share one implementation):
/// - **Short names unchanged.** When `<base><marker><suffix>` already fits in 63 bytes the
///   result is byte-identical to `format!("{base}{marker}{suffix}")`.
/// - **Long names bounded.** Otherwise the `base` PREFIX is truncated (on a UTF-8 char
///   boundary, never splitting a multi-byte sequence) to whatever room is left, so the whole
///   name is ≤ 63 bytes while the FULL `{marker}{suffix}` distinguisher is preserved intact
///   and within the first 63 bytes. This guarantees the result is (a) ≤ 63 bytes; (b)
///   distinct from `base` truncated to 63 bytes (it ends in the `{marker}{suffix}` tail that a
///   plain truncation of `base` drops — the exact collapse that caused the bug); and (c)
///   collision-free across calls when `suffix` is per-call-unique (it is retained verbatim).
///   The `marker` (and `suffix`) are NEVER truncated — only the `base` prefix is.
pub fn bounded_aside_db_name(base: &str, marker: &str, suffix: &str) -> String {
    let tail_len = marker.len() + suffix.len();
    if base.len() + tail_len <= PG_NAMEDATALEN_MINUS_1 {
        return format!("{base}{marker}{suffix}");
    }
    // Keep the whole `{marker}{suffix}` distinguisher; give the base prefix whatever bytes are
    // left (possibly zero). Floor the cut at a UTF-8 char boundary so a multi-byte char is intact.
    let keep = PG_NAMEDATALEN_MINUS_1.saturating_sub(tail_len);
    let mut end = keep.min(base.len());
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{marker}{suffix}", &base[..end])
}

/// Derive the per-tenant **login role** name.
///
/// Scheme: `<base>_<tenant_ident>_role`, then re-sanitized and length-capped via
/// [`sanitize_ident`]. Because [`sanitize_ident`] digests the *whole* combined
/// input — including the trailing `_role` — this identifier's 128-bit digest
/// suffix always differs from [`tenant_db_name`]'s (whose input has no `_role`),
/// so the role and database names can never collide even when the human-readable
/// `role` marker is truncated out of the body for a very long tenant. The
/// distinctness is carried by the digest, not by the (cosmetic) marker.
pub fn tenant_role_name(base: &str, tenant_ident: &str) -> String {
    // Capped to MAX_ROLE_IDENT_LEN (32) so it is a valid MySQL *user* name as well as
    // a Postgres role; the full 25-char digest still fits, keeping it injective.
    sanitize_ident_capped(&format!("{base}_{tenant_ident}_role"), MAX_ROLE_IDENT_LEN)
}

/// Derive the per-tenant **owner/DDL role** name (Shared Postgres only).
///
/// Scheme: `<base>_<tenant_ident>_owner`, re-sanitized and length-capped. Distinct
/// from [`tenant_role_name`] (`_role`) and [`tenant_db_name`] (no suffix) by the same
/// whole-input digest, so the owner role can never collide with the runtime login role
/// or the database name even when the cosmetic marker is truncated for a long tenant.
///
/// This is the non-superuser role that **owns the tenant's schema objects** and runs
/// schema migrations (owner-authority DDL), kept separate from the cluster superuser so a
/// migration can never reach beyond this tenant's own database (the superuser only ever
/// provisions the shells).
///
/// Phase-2 posture note: the per-replica DYNAMIC runtime role is a member of THIS owner and
/// connects with `SET role = <owner>` (see [`mint_dynamic_role_ddl`]), so at RUNTIME the
/// session operates AS this owner. That is deliberate — it is how an ORM can auto-migrate on
/// its single DSN without orphaning object ownership across replica rotation. The consequence
/// is that the runtime session has the owner's DDL authority, and that PostgreSQL does NOT
/// enforce a table's `ENABLE ROW LEVEL SECURITY` policies against that table's owner — a
/// managed tenant table needs `FORCE ROW LEVEL SECURITY` for RLS to bind the runtime. (This
/// corrects an earlier claim here that the runtime stayed a non-owner with RLS enforced.)
pub fn tenant_owner_role_name(base: &str, tenant_ident: &str) -> String {
    sanitize_ident_capped(&format!("{base}_{tenant_ident}_owner"), MAX_ROLE_IDENT_LEN)
}

/// Derive the **STABLE non-superuser app login role** for a **superuser-owned managed-Postgres cell**
/// that opts into `rls_session` — a `Single`-isolation (dedicated-container) database, OR the reserved
/// `Shared` + default tenant (the shared server's own init database). Both are initialized with a
/// **bootstrap superuser** (`POSTGRES_USER`, `rolsuper`/`rolbypassrls`), which silently bypasses the
/// app's own `FORCE ROW LEVEL SECURITY` — so when the binding opts in, boatramp provisions THIS role,
/// a non-superuser / non-BYPASSRLS login the runtime is served as instead.
///
/// Scheme: `<database>_rlsapp`, re-sanitized + length-capped via [`sanitize_ident_capped`]'s
/// whole-input digest (so it is a valid, ≤ [`MAX_ROLE_IDENT_LEN`]-byte identifier and is injective
/// over the database name). It is **STABLE** — one fixed role per database, NOT a per-replica dynamic
/// role — which is deliberate: a stable role **owns nothing** (the superuser owns the schema; this
/// role gets only `GRANT` + `ALTER DEFAULT PRIVILEGES`), so it sidesteps the PG
/// object-ownership-orphaning constraint that forces the `Shared` non-default operate-as-owner path to
/// mint per-replica roles. On a shared server it is a cluster role confined to its own database by the
/// `CONNECT` grant + the non-superuser attribute (other tenants' databases `REVOKE CONNECT FROM
/// PUBLIC`). The digest keeps it distinct from the bootstrap superuser even when the two are derived
/// from the same base (e.g. `database == user == "postgres"`).
pub fn rls_app_role_name(database: &str) -> String {
    sanitize_ident_capped(&format!("{database}_rlsapp"), MAX_ROLE_IDENT_LEN)
}

/// Derive the actual cluster/server **principal name** for an operator-ensured login role
/// (`db ensure user <user>`) on a **Shared** binding, where many tenants share one
/// cluster. The operator's human `user` is only a label; the real role name MUST be
/// namespaced per-tenant or two tenants naming the same user would collide on one
/// cluster-global role (a cross-tenant password-reset + connect). Scheme:
/// `<compute>_<tenant_ident>_u_<user>`, re-sanitized + length-capped via
/// [`sanitize_ident`]'s digest. The collision-resistance that matters rides the
/// `tenant_ident` itself: it already carries an un-forgeable per-project SHA-256 digest,
/// so two tenants naming the same `user` get distinct roles (a tenant cannot forge
/// another's digest to collide). It also stays distinct from [`tenant_role_name`] (`_role`),
/// [`tenant_owner_role_name`] (`_owner`), and [`tenant_db_name`] — the `_u_` marker is
/// cosmetic; distinctness rides the digest. (Single / default-project bindings have a
/// dedicated cluster per tenant, so the caller uses the plain `user` there — no
/// qualification needed.)
pub fn ensure_user_role_name(compute: &str, tenant_ident: &str, user: &str) -> String {
    sanitize_ident_capped(
        &format!("{compute}_{tenant_ident}_u_{user}"),
        MAX_ROLE_IDENT_LEN,
    )
}

/// Quote a SQL **identifier** for `kind`, doubling the embedded quote char and
/// wrapping it: Postgres uses `"double quotes"`, MySQL uses `` `backticks` ``.
///
/// The names reaching this are pre-sanitized, but we quote defensively so no
/// identifier — however it was derived — can break out of its quoting.
///
/// Public so the node-side soft-deprovision path (which composes its own
/// `pg_terminate_backend` / `ALTER DATABASE … RENAME` statements) quotes
/// identifiers through the exact same routine as the pure DDL builders here,
/// rather than hand-rolling a second quoting rule.
pub fn quote_ident(kind: ExternalSqlKind, id: &str) -> String {
    match kind {
        ExternalSqlKind::Postgres => format!("\"{}\"", id.replace('"', "\"\"")),
        ExternalSqlKind::Mysql => format!("`{}`", id.replace('`', "``")),
    }
}

/// Quote a SQL **string literal**, doubling any embedded `'` AND making it
/// **backslash-safe** per engine.
///
/// Used for passwords (minted hex, but also a BYO operator secret via
/// [`ensure_login_role_ddl`]) and for the role-name literal in Postgres's `pg_roles`
/// existence check. A doubled `'` alone is NOT enough on every engine: MySQL (default
/// `sql_mode`) treats `\` as an escape *inside* a `'…'` literal, so a value ending in a
/// lone backslash (`p\`) would turn our closing quote into an escaped one and break out —
/// an injection vector for any non-hex literal. We therefore quote defensively for both:
///
/// * **MySQL** — double both `\` → `\\` and `'` → `''` inside a plain `'…'` literal.
/// * **Postgres** — with `standard_conforming_strings` (the default) a backslash is an
///   ordinary character, so a backslash-FREE literal (every minted/hex/sanitized value)
///   keeps the exact plain `'…'` form it always had (no behavior change, no corruption).
///   A literal that *does* carry a backslash (only a BYO secret can) is emitted as an
///   `E'…'` escape string doubling both `\` and `'`, so it is interpreted deterministically
///   even on a server with `standard_conforming_strings` off.
///
/// Replace `\` before `'` so neither pass can reintroduce the other's metacharacter.
fn quote_literal(kind: ExternalSqlKind, s: &str) -> String {
    match kind {
        ExternalSqlKind::Mysql => {
            format!("'{}'", s.replace('\\', "\\\\").replace('\'', "''"))
        }
        ExternalSqlKind::Postgres => {
            if s.contains('\\') {
                format!("E'{}'", s.replace('\\', "\\\\").replace('\'', "''"))
            } else {
                format!("'{}'", s.replace('\'', "''"))
            }
        }
    }
}

/// For MySQL, a user is `'name'@'host'`. We always scope to `@'%'` (any host);
/// the network boundary is the operator's (the managed server isn't publicly
/// reachable). The name goes through [`quote_literal`] (single-quoted) because
/// MySQL account names are string-literal-quoted, not identifier-quoted.
fn mysql_user(role: &str) -> String {
    format!("{}@'%'", quote_literal(ExternalSqlKind::Mysql, role))
}

// ---------------------------------------------------------------------------
// Opt-in **container RLS fencing** (v0.53.0) — Postgres only.
// ---------------------------------------------------------------------------

/// Opt-in **container RLS fencing** configuration, threaded into the Postgres credential DDL
/// builders when a managed-DB binding sets `rls_session` + a `tenant_guc`.
///
/// # Why
///
/// A managed-DB container's runtime DSN connects as a per-replica **dynamic role** that
/// `SET role = <owner>`s (operate-as-owner, so one DSN can auto-migrate). PostgreSQL does **not**
/// enforce a table's plain `ENABLE ROW LEVEL SECURITY` against the table's OWNER — only `FORCE ROW
/// LEVEL SECURITY` binds the owner. So a tenant app's plain-RLS tables would be silently
/// un-enforced under managed creds. RLS fencing closes that gap in two coordinated pieces, both
/// opt-in and both Postgres-only:
///
/// 1. **This struct → [`mint_dynamic_role_ddl`]** bakes the host-resolved tenant (and, if the
///    operator configured them, the session / principal-class axes) into the dynamic role as a
///    **role-default GUC** (`ALTER ROLE <dyn> SET "<guc>" = '<value>'`), so every session of the
///    operate-as-owner role carries the tenant even on a connection that does not set it
///    per-request (the ORM auto-migrate path, any raw connection).
/// 2. **[`force_rls_event_trigger_ddl`] → [`provision_ddl`]** installs a surgical event trigger
///    that upgrades a table whose owner opted into plain `ENABLE ROW LEVEL SECURITY` to `FORCE ROW
///    LEVEL SECURITY`, so RLS binds the owner the operate-as-owner role acts as.
///
/// # Two serving postures — the `rls_session` soundness contract
///
/// `rls_session` is sound iff the role a request is actually served by is SUBJECT to the app's
/// RLS on tenant tables. boatramp has two serving postures, with DIFFERENT requirements:
///
/// * **Handler / FaaS path** ([`NodeTenantSqlResolver::build_backend`](boatramp_node)) — connects
///   as the per-tenant runtime `_role`, a **NON-OWNER** ([`tenant_role_name`], distinct from
///   [`tenant_owner_role_name`]). PostgreSQL binds a plain `ENABLE ROW LEVEL SECURITY` table
///   against a non-owner, so RLS holds here with **NO `FORCE`** — this is the primary guarantee,
///   and it is why a tenant (e.g. `construens`) can legitimately run `ENABLE`-not-`FORCE` tables
///   and seed through an owner-authority migrator that `ENABLE` deliberately exempts.
/// * **Managed-compute path** (the per-replica dynamic role, operate-as-owner via `SET role`) —
///   the serving role acts AS the table owner, which `ENABLE` does NOT bind, so here `FORCE` is
///   **required** and is installed + re-asserted by [`force_rls_event_trigger_ddl`]. Its
///   tamper-resistance against the owner holds on **PG ≥ 15** only (see that fn's version note).
///
/// So `FORCE` is the backstop for the OWNER posture; the NON-OWNER invariant is what makes the
/// handler path sound. The two must not be crossed: an owner-posture role served against an
/// `ENABLE`-not-`FORCE` table leaks cross-tenant (proven in the `managed_rls_nonowner_runtime` and
/// `managed_rls_fencing` live gates). `build_backend` asserts the non-owner invariant fail-closed.
///
/// Both postures above are the **`Shared`, non-default** cell (the one with a per-tenant
/// owner/runtime role split). The **superuser-owned cells** — **`Single`** isolation (a dedicated
/// container per tenant, including the reserved `default` install) AND the reserved **`Shared` +
/// default** tenant (the shared server's own init database, superuser-owned, no per-tenant split) —
/// share one `rls_session` opt-in model with two cases:
///
/// * **un-opted** (`rls_session = false`, the default) — the serving identity IS the database's own
///   DB login, the stock-image **superuser** (`POSTGRES_USER`), which **bypasses RLS**, and NO app
///   role / force-trigger is installed. The cross-tenant boundary is the dedicated container (Single)
///   or the per-tenant database (Shared), so `rls_session` here would be a non-load-bearing in-DB
///   convenience — hence it is off by default.
/// * **opted-in** (`rls_session = true`) — boatramp provisions a **STABLE non-superuser app role**
///   ([`rls_app_role_name`] + [`ensure_login_role_ddl`]/[`grant_app_role_ddl`] +
///   [`force_rls_event_trigger_ddl`]) that OWNS NOTHING (the superuser owns the schema), and the
///   runtime serves AS that role. A plain `ENABLE ROW LEVEL SECURITY` table binds this non-owner,
///   so the app's within-DB RLS is now **load-bearing** — capability parity with the `Shared`
///   non-owner posture. The serving path refuses fail-closed if the resolved runtime role is still a
///   superuser / BYPASSRLS ([`RUNTIME_ROLE_RLS_PRIVILEGED_PROBE_SQL`]). For `Shared` + default this
///   is additive to the structural cross-tenant predicate (injected by the node query layer,
///   independent of the PG role), which is unchanged and still applies to the non-superuser role.
///
/// See `ExternalDatabaseConfig::rls_session`'s trust-model note in `boatramp-node`. On the `Shared`
/// non-default path the two owner/non-owner postures above apply.
///
/// Default **off**: a binding WITHOUT `rls_session` (+ `tenant_guc`) gets NEITHER, and the emitted
/// DDL is byte-identical to the pre-feature output.
///
/// Every value here is operator/host-derived (never guest input — the guest can never set these
/// GUCs, [`RlsGuc`](boatramp_core::sql::RlsGuc)), but each is still quoted defensively regardless:
/// the GUC name as an identifier ([`quote_ident`]), the value as a string literal
/// ([`quote_literal`]).
#[derive(Debug, Clone)]
pub struct RlsFencing {
    /// The operator-configured **tenant** GUC name (e.g. `app.tenant_id`) baked as a role-default.
    pub tenant_guc: String,
    /// The host-resolved **tenant** value baked into [`Self::tenant_guc`]'s role-default.
    pub tenant_value: String,
    /// An optional anonymous-**session** GUC name to bake. Usually unset for a dynamic role (the
    /// session axis is per-request, set by the handler, not a stable role-default); baked only when
    /// BOTH this and [`Self::session_value`] are `Some`.
    pub session_guc: Option<String>,
    /// The value for [`Self::session_guc`] (see its note).
    pub session_value: Option<String>,
    /// An optional principal-**class** GUC name to bake. Usually unset (the class is per-request);
    /// baked only when BOTH this and [`Self::kind_value`] are `Some`.
    pub kind_guc: Option<String>,
    /// The value for [`Self::kind_guc`] (see its note).
    pub kind_value: Option<String>,
}

/// `ALTER ROLE <role_id> SET "<guc>" = '<value>'` — a **role-default GUC**, the opt-in RLS tenant
/// fencing backstop baked into a per-replica dynamic role so it carries the resolved tenant into
/// every session. `role_id` is ALREADY quoted; the GUC NAME is quoted as an identifier
/// ([`quote_ident`] — a custom GUC like `app.tenant_id` becomes `"app.tenant_id"`, which Postgres
/// resolves to the same parameter, with any embedded `"` doubled defensively) and the VALUE as a
/// string literal ([`quote_literal`]). Both operator/host-derived; quoted regardless.
fn alter_role_set_guc(kind: ExternalSqlKind, role_id: &str, guc: &str, value: &str) -> String {
    let guc_id = quote_ident(kind, guc);
    let val_lit = quote_literal(kind, value);
    format!("ALTER ROLE {role_id} SET {guc_id} = {val_lit};")
}

/// The FIXED body of the `boatramp_force_rls()` event-trigger function. A verbatim constant — NO
/// value is ever interpolated into it (only `<owner>` into the companion `ALTER FUNCTION … OWNER
/// TO` line) — so the plpgsql is auditable as a single, unchanging unit. `SECURITY DEFINER` with a
/// pinned `search_path` (`pg_catalog, pg_temp`) so the definer's privileges cannot be redirected
/// through a mutable search path; it runs as the function's owner (set to the per-tenant owner),
/// which owns the tenant's tables and may therefore `FORCE` RLS on them. The `relrowsecurity AND
/// NOT relforcerowsecurity` guard makes it surgical (only tables that already enabled RLS) AND
/// idempotent under its own recursive fire (the inner `ALTER TABLE … FORCE` re-fires the trigger,
/// but the row now has `relforcerowsecurity` set, so the guard stops it).
const FORCE_RLS_FN_BODY: &str = r#"CREATE OR REPLACE FUNCTION boatramp_force_rls() RETURNS event_trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE r record;
BEGIN
  FOR r IN SELECT objid FROM pg_event_trigger_ddl_commands() WHERE object_type = 'table' LOOP
    IF EXISTS (SELECT 1 FROM pg_class
               WHERE oid = r.objid AND relrowsecurity AND NOT relforcerowsecurity) THEN
      EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', r.objid::regclass);
    END IF;
  END LOOP;
END $$;"#;

/// Ordered, **idempotent**, **Postgres-only** DDL that installs the opt-in **FORCE-on-ENABLE**
/// event trigger in a tenant database (part 2 of [`RlsFencing`]).
///
/// On every `CREATE TABLE` / `ALTER TABLE`, [`FORCE_RLS_FN_BODY`]'s `boatramp_force_rls()` upgrades
/// a table whose owner opted into plain `ENABLE ROW LEVEL SECURITY` to `FORCE ROW LEVEL SECURITY`,
/// so RLS binds the table's OWNER — which the per-replica dynamic role operates as — not merely
/// non-owners. It is **surgical**: only a table that already enabled RLS is touched, so a no-RLS
/// app (e.g. WordPress) is NOT broken by a blanket FORCE.
///
/// Statements, in order:
/// 1. `CREATE OR REPLACE FUNCTION boatramp_force_rls()` — the fixed `SECURITY DEFINER` function.
/// 2. `ALTER FUNCTION boatramp_force_rls() OWNER TO <owner>` — so the definer runs as the per-tenant
///    owner (the only `<owner>`-derived interpolation here, via [`quote_ident`]).
/// 3. `DROP EVENT TRIGGER IF EXISTS boatramp_force_rls_trg` — idempotent re-create.
/// 4. `CREATE EVENT TRIGGER boatramp_force_rls_trg ON ddl_command_end WHEN TAG IN ('ALTER TABLE',
///    'CREATE TABLE') EXECUTE FUNCTION boatramp_force_rls()`.
///
/// # Placement (database-local — read before wiring)
///
/// Event triggers are **per-database** objects and `CREATE EVENT TRIGGER` requires the bootstrap
/// **superuser**, so these statements MUST run connected to the **tenant database** (NOT the
/// maintenance database). The managed-provision path ([`provision_shared`](crate) in
/// `boatramp-node`) runs them on the same tenant-DB superuser connection it uses for
/// [`grant_app_role_ddl`]; a test / gate that runs the whole [`provision_ddl`] vec against a single
/// connection installs the trigger in THAT database, so it must connect to the tenant DB (or run
/// these four statements there separately).
///
/// # PostgreSQL version dependency (PG ≥ 15 — read before supporting an older managed image)
///
/// FORCE's **tamper-resistance against the tenant owner** relies on the owner being unable to
/// neutralize it — i.e. it cannot drop the (superuser-owned) event trigger and cannot create a new
/// table OUTSIDE the trigger's reach. That holds on **PG ≥ 15**, where `PUBLIC` lost its default
/// `CREATE` on schema `public` and the per-tenant owner is `NOCREATEROLE`/non-superuser. On **PG <
/// 15** an owner could create objects the operate-as-owner posture then serves un-FORCED, so a
/// guard (or refusing the older engine) would be needed there. The shipped managed image is
/// `pgvector/pgvector:pg16`, so this is not currently exposed — but any older PG managed image must
/// re-establish the guarantee before this trigger can be relied on.
///
/// # MySQL
///
/// Empty — RLS fencing is **Postgres-only** (MySQL has neither row-level security nor event
/// triggers; its per-schema `GRANT` is the whole isolation boundary).
pub fn force_rls_event_trigger_ddl(kind: ExternalSqlKind, owner_role: &str) -> Vec<String> {
    match kind {
        ExternalSqlKind::Postgres => {
            let owner_id = quote_ident(kind, owner_role);
            vec![
                FORCE_RLS_FN_BODY.to_string(),
                format!("ALTER FUNCTION boatramp_force_rls() OWNER TO {owner_id};"),
                "DROP EVENT TRIGGER IF EXISTS boatramp_force_rls_trg;".to_string(),
                "CREATE EVENT TRIGGER boatramp_force_rls_trg ON ddl_command_end \
                 WHEN TAG IN ('ALTER TABLE', 'CREATE TABLE') \
                 EXECUTE FUNCTION boatramp_force_rls();"
                    .to_string(),
            ]
        }
        ExternalSqlKind::Mysql => Vec::new(),
    }
}

/// The count query backing the **`serve_as: owner` FORCE-live invariant** (Security FINDING 1): the
/// number of ordinary tables whose RLS is `ENABLE`-but-NOT-`FORCE`. **Zero** ⇒ every RLS table is
/// `FORCE`-bound, so the owner identity the operate-as-owner serving role acts as cannot bypass any
/// table's row-level security. **Non-zero** ⇒ an owner-served table whose RLS the owner can bypass —
/// a within-app cross-tenant leak. Run on the TENANT database (per-tenant DB ⇒ every row is this
/// tenant's). Postgres-only; MySQL has no row-level security.
pub const RLS_ENABLE_NOT_FORCE_COUNT_SQL: &str = "SELECT count(*)::int FROM pg_catalog.pg_class \
     WHERE relkind = 'r' AND relrowsecurity AND NOT relforcerowsecurity";

/// The fail-closed **runtime-role non-privilege probe** backing the `rls_session` serving guard:
/// `1` iff the role the current connection authenticated as is a **SUPERUSER or has BYPASSRLS** —
/// either attribute silently bypasses EVERY table's row-level security (FORCE or not), so an app
/// served by such a role believes its RLS holds while it does not (a tenancy fail-open). The serving
/// path runs this as the resolved RUNTIME role whenever `rls_session` is on + Postgres, and REFUSES
/// fail-closed on `1` (and on any error / missing row — it must be able to PROVE the role is
/// unprivileged). `pg_catalog`-qualified so a mutated `search_path` cannot redirect it; `::int` so
/// the single cell is an `Integer` (`0` = unprivileged/OK, non-zero = refuse) regardless of the
/// driver's boolean mapping. Postgres-only (MySQL has no row-level security).
pub const RUNTIME_ROLE_RLS_PRIVILEGED_PROBE_SQL: &str =
    "SELECT (rolsuper OR rolbypassrls)::int FROM pg_catalog.pg_roles WHERE rolname = current_user";

/// A one-shot, **idempotent FORCE-sweep** (Postgres only): upgrade EVERY existing
/// `ENABLE ROW LEVEL SECURITY`-but-NOT-`FORCE` table in the connected database to `FORCE ROW LEVEL
/// SECURITY`. The retroactive companion to [`force_rls_event_trigger_ddl`].
///
/// # Why (Security FINDING 1)
///
/// The event trigger is **surgical / non-retroactive** — it upgrades only tables created/altered
/// AFTER it is installed. So a **posture flip** (`non-owner` → `owner`) onto a POPULATED database,
/// or a **cross-posture clone/sync** (a non-owner source's `ENABLE`-only tables landing in a
/// `serve_as: owner` target), leaves PRE-EXISTING `ENABLE`-only tables un-`FORCE`d; the owner-serving
/// role then serves them and plain `ENABLE` does NOT bind the owner ⇒ a within-app cross-tenant
/// leak the posture guard alone would permit. This sweep closes that window RETROACTIVELY, so
/// **owner-serving ⟺ `FORCE` actually live** (not merely posture-declared). The caller pairs it with
/// a fail-closed assert ([`RLS_ENABLE_NOT_FORCE_COUNT_SQL`] must read zero) as the backstop.
///
/// # Owner-posture ONLY — the caller MUST gate this on `serve_as: owner` (`install_force_rls`)
///
/// It must **NEVER** run on the non-owner / REPLICATE path: a non-owner tenant (e.g. `construens`)
/// deliberately runs `ENABLE`-not-`FORCE` tables seeded by an owner-authority migrator that `ENABLE`
/// exempts, and v0.59's REPLICATE restore mode must stay byte-identical for non-owner. `FORCE`-ing
/// those would break that model — so the sweep fires only under the owner posture.
///
/// Run as the superuser (or the table owner) on the **tenant** database. Idempotent: once every
/// table is `FORCE`, the loop finds nothing. Everything is `pg_catalog`-qualified so a mutated
/// `search_path` cannot redirect it. Empty for MySQL (no row-level security).
pub fn force_rls_sweep_ddl(kind: ExternalSqlKind) -> Vec<String> {
    match kind {
        ExternalSqlKind::Postgres => vec![
            "DO $$ DECLARE r record; BEGIN \
             FOR r IN SELECT oid FROM pg_catalog.pg_class \
             WHERE relkind = 'r' AND relrowsecurity AND NOT relforcerowsecurity LOOP \
             EXECUTE pg_catalog.format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', \
             r.oid::pg_catalog.regclass); \
             END LOOP; END $$;"
                .to_string(),
        ],
        ExternalSqlKind::Mysql => Vec::new(),
    }
}

/// A query listing which of a tenant's provisioning objects ALREADY EXIST on the shared server:
/// its database and its login / owner roles. One text column, one row per existing object (an
/// empty result means none exists). The adoption guard runs this BEFORE any provisioning DDL for
/// a tenant this node holds no credential for — so a database / role left behind by a previous
/// owner of the same derived name (a project deleted without a completed deprovision) is never
/// adopted: provisioning would otherwise re-password the old roles to the NEW tenant's
/// credentials and hand it the old tenant's data.
pub fn existing_tenant_objects_sql(
    kind: ExternalSqlKind,
    database: &str,
    role: &str,
    owner_role: &str,
) -> String {
    let (db, r, o) = (
        quote_literal(kind, database),
        quote_literal(kind, role),
        quote_literal(kind, owner_role),
    );
    match kind {
        ExternalSqlKind::Postgres => format!(
            "SELECT datname::text FROM pg_database WHERE datname = {db} \
             UNION ALL SELECT rolname::text FROM pg_roles WHERE rolname IN ({r}, {o})"
        ),
        ExternalSqlKind::Mysql => format!(
            "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = {db} \
             UNION ALL SELECT User FROM mysql.user WHERE User IN ({r}, {o})"
        ),
    }
}

/// Ordered, **idempotent** DDL to create a tenant's isolated database + login
/// role. `db` and `role` are already-derived names (see [`tenant_db_name`] /
/// [`tenant_role_name`]); `password` is the role's login password (hex in
/// practice, but quoted defensively regardless).
///
/// # Postgres
///
/// Emitted in order — role, then database, then PUBLIC lockdown:
/// 1. A `DO $$ ... $$` block that `CREATE ROLE ... LOGIN PASSWORD ...` **only if
///    the role doesn't already exist** (re-run safe).
/// 2. `ALTER ROLE ... WITH LOGIN PASSWORD ...` — always run, to keep the
///    password in sync on a re-provision.
/// 3. `CREATE DATABASE <db> OWNER <role>` — a **bare** statement (no
///    `IF NOT EXISTS`, no transaction, no `DO` block; the engine forbids all
///    three). Per the module-level contract, the caller treats an
///    "already exists" error here as success and moves on.
/// 4. `REVOKE CONNECT ON DATABASE <db> FROM PUBLIC` — strip the default
///    everyone-can-connect grant so *only* this tenant's role reaches the db.
/// 5. `GRANT CONNECT ON DATABASE <db> TO <role>`.
/// 6. `GRANT ALL PRIVILEGES ON DATABASE <db> TO <role>`.
///
/// The REVOKE-then-GRANT pair is the isolation core: without the REVOKE, any
/// role (every login is a member of `PUBLIC`) could connect to the new database.
///
/// # MySQL
///
/// 1. `CREATE DATABASE IF NOT EXISTS <db>`.
/// 2. `CREATE USER IF NOT EXISTS '<role>'@'%' IDENTIFIED BY '<pw>'`.
/// 3. `ALTER USER '<role>'@'%' IDENTIFIED BY '<pw>'` — keep the password in sync.
/// 4. `GRANT ALL PRIVILEGES ON <db>.* TO '<role>'@'%'` — scoped to *this*
///    database only (that `<db>.*` scope is the isolation boundary).
/// 5. `FLUSH PRIVILEGES`.
///
/// # Opt-in RLS fencing (`rls_session`, Postgres only)
///
/// When `rls_session` is set, the Postgres arm **APPENDS** the FORCE-on-ENABLE event-trigger
/// statements ([`force_rls_event_trigger_ddl`]) to the vec — unchanged lockdown DDL, then the
/// trigger tail. Those trailing statements are **database-local** (event triggers are per-database)
/// and MUST run connected to the **tenant** database, not the maintenance database; see
/// [`force_rls_event_trigger_ddl`] for the placement contract. When `rls_session` is `false` the
/// output is byte-identical to the pre-feature DDL, and MySQL is unaffected on both settings (RLS
/// fencing is Postgres-only).
pub fn provision_ddl(
    kind: ExternalSqlKind,
    db: &str,
    role: &str,
    password: &str,
    owner_role: &str,
    owner_password: &str,
    rls_session: bool,
) -> Vec<String> {
    let db_id = quote_ident(kind, db);
    let role_id = quote_ident(kind, role);
    let pw_lit = quote_literal(kind, password);

    match kind {
        ExternalSqlKind::Postgres => {
            let role_lit = quote_literal(kind, role);
            let owner_id = quote_ident(kind, owner_role);
            let owner_lit = quote_literal(kind, owner_role);
            let owner_pw_lit = quote_literal(kind, owner_password);
            let mut stmts = vec![
                // 1. Idempotent runtime-role create (CREATE ROLE has no IF NOT EXISTS).
                format!(
                    "DO $$ BEGIN \
                     IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = {role_lit}) THEN \
                     CREATE ROLE {role_id} LOGIN PASSWORD {pw_lit}; \
                     END IF; END $$;"
                ),
                // 2. Keep the runtime-role password in sync on re-provision.
                format!("ALTER ROLE {role_id} WITH LOGIN PASSWORD {pw_lit};"),
                // 3. Idempotent owner/DDL-role create. Explicitly NON-superuser and unable to
                //    create databases/roles — it owns THIS tenant's schema (so migrations can run
                //    owner-authority DDL) but Postgres denies it any cluster-level reach (no
                //    `DROP DATABASE other`, no `ALTER ROLE … SUPERUSER`, no `COPY … TO PROGRAM`, no
                //    untrusted `CREATE EXTENSION`) by privilege. Kept separate from the runtime role
                //    above so that role stays a non-owner and RLS is still enforced against it.
                format!(
                    "DO $$ BEGIN \
                     IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = {owner_lit}) THEN \
                     CREATE ROLE {owner_id} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD {owner_pw_lit}; \
                     END IF; END $$;"
                ),
                // 4. Re-assert the safe attributes + password every provision (heals a role that an
                //    older version created with different attributes).
                format!(
                    "ALTER ROLE {owner_id} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD {owner_pw_lit};"
                ),
                // 5. Bare CREATE DATABASE owned by the OWNER role — "already exists" is the caller's
                //    OK. The owner role owns the schema objects a migration creates; the runtime role
                //    (granted below) is a non-owner.
                format!("CREATE DATABASE {db_id} OWNER {owner_id};"),
                // 6. Lock the database down: strip the default everyone-can-connect grant, then admit
                //    only this tenant's two roles (owner for migrations, runtime for serving).
                format!("REVOKE CONNECT ON DATABASE {db_id} FROM PUBLIC;"),
                format!("GRANT CONNECT ON DATABASE {db_id} TO {owner_id};"),
                format!("GRANT CONNECT ON DATABASE {db_id} TO {role_id};"),
                // 7. The runtime role gets database-level privileges (CONNECT/TEMP; CREATE is unused —
                //    DDL is the owner role's job). Table privileges come from `grant_app_role_ddl`.
                format!("GRANT ALL PRIVILEGES ON DATABASE {db_id} TO {role_id};"),
            ];
            // 8. OPT-IN container RLS fencing: install the FORCE-on-ENABLE event trigger so a
            //    plain `ENABLE ROW LEVEL SECURITY` table actually binds the owner the dynamic
            //    role operates as. DATABASE-LOCAL — the caller MUST run these connected to the
            //    tenant database (see `force_rls_event_trigger_ddl`). Default off ⇒ byte-identical.
            if rls_session {
                stmts.extend(force_rls_event_trigger_ddl(kind, owner_role));
            }
            stmts
        }
        ExternalSqlKind::Mysql => {
            let user = mysql_user(role);
            vec![
                format!("CREATE DATABASE IF NOT EXISTS {db_id};"),
                format!("CREATE USER IF NOT EXISTS {user} IDENTIFIED BY {pw_lit};"),
                format!("ALTER USER {user} IDENTIFIED BY {pw_lit};"),
                format!("GRANT ALL PRIVILEGES ON {db_id}.* TO {user};"),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        }
    }
}

/// Ordered, **idempotent** DDL to ensure a single named **login role** exists on a
/// managed database's server, locked down (explicitly NON-superuser), with `CONNECT` on
/// `database`. Backs `boatramp db ensure user` — an operator-provisioned application login
/// role. `role`, `database`, and `password` are quoted defensively through
/// [`quote_ident`]/[`quote_literal`] (never interpolated raw). Unlike [`provision_ddl`]
/// this creates NO database and NO owner role — it provisions one login principal against
/// an already-existing database.
///
/// # Postgres
/// 1. `DO $$ … IF NOT EXISTS (pg_roles) THEN CREATE ROLE <role> LOGIN NOSUPERUSER
///    NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD …; END IF; END $$;`
/// 2. `ALTER ROLE <role> WITH LOGIN NOSUPERUSER … PASSWORD …;` (re-assert the safe
///    attributes + keep the password in sync on a re-ensure — heals a drifted role).
/// 3. `GRANT CONNECT ON DATABASE <db> TO <role>;`
///
/// # MySQL
/// 1. `CREATE USER IF NOT EXISTS '<role>'@'%' IDENTIFIED BY …;`
/// 2. `ALTER USER '<role>'@'%' IDENTIFIED BY …;` (keep the password in sync)
/// 3. `GRANT USAGE ON *.* TO '<role>'@'%';` (login only — no schema privileges by default)
/// 4. `FLUSH PRIVILEGES;`
pub fn ensure_login_role_ddl(
    kind: ExternalSqlKind,
    role: &str,
    password: &str,
    database: &str,
) -> Vec<String> {
    let role_id = quote_ident(kind, role);
    let db_id = quote_ident(kind, database);
    let pw_lit = quote_literal(kind, password);
    match kind {
        ExternalSqlKind::Postgres => {
            let role_lit = quote_literal(kind, role);
            vec![
                format!(
                    "DO $$ BEGIN \
                     IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = {role_lit}) THEN \
                     CREATE ROLE {role_id} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD {pw_lit}; \
                     END IF; END $$;"
                ),
                format!(
                    "ALTER ROLE {role_id} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD {pw_lit};"
                ),
                format!("GRANT CONNECT ON DATABASE {db_id} TO {role_id};"),
            ]
        }
        ExternalSqlKind::Mysql => {
            let user = mysql_user(role);
            vec![
                format!("CREATE USER IF NOT EXISTS {user} IDENTIFIED BY {pw_lit};"),
                format!("ALTER USER {user} IDENTIFIED BY {pw_lit};"),
                format!("GRANT USAGE ON *.* TO {user};"),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        }
    }
}

/// Ordered, **idempotent** DDL to DROP an operator-ensured login role (the inverse of
/// [`ensure_login_role_ddl`]). `role` is the ALREADY-DERIVED cluster principal (the plain
/// name for Single/default, the per-tenant-qualified [`ensure_user_role_name`] for Shared)
/// — NEVER an operator-supplied raw name. Run connected to the role's own tenant database
/// (where any objects it owns live), as the superuser.
///
/// # Postgres
/// 1. `REASSIGN OWNED BY <role> TO CURRENT_USER` — move any objects the role owns in this
///    database to the superuser (a login role granted only `CONNECT` owns nothing, so this
///    is a safety net), so the role can be dropped.
/// 2. `DROP OWNED BY <role>` — drop the role's privileges/defaults in this database.
/// 3. `DROP ROLE IF EXISTS <role>` — drop the cluster role (no-op if already gone).
///
/// Steps 1–2 error if the role does not exist; the caller treats a "role does not exist"
/// error on them as success (idempotent — the role is already gone), exactly as the
/// `CREATE DATABASE` already-exists contract. Step 3 is `IF EXISTS` and never errors on
/// absence.
///
/// # MySQL
/// `DROP USER IF EXISTS '<role>'@'%'` + `FLUSH PRIVILEGES` — privileges drop with the user.
pub fn drop_login_role_ddl(kind: ExternalSqlKind, role: &str) -> Vec<String> {
    let role_id = quote_ident(kind, role);
    match kind {
        ExternalSqlKind::Postgres => vec![
            format!("REASSIGN OWNED BY {role_id} TO CURRENT_USER;"),
            format!("DROP OWNED BY {role_id};"),
            format!("DROP ROLE IF EXISTS {role_id};"),
        ],
        ExternalSqlKind::Mysql => {
            let user = mysql_user(role);
            vec![
                format!("DROP USER IF EXISTS {user};"),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        }
    }
}

/// Ordered, **idempotent** DDL granting a tenant's login `role` the everyday
/// application privileges on the objects in its **own** database's `public` schema —
/// run (as the schema-owning superuser, `owner`) *inside the tenant database* after
/// [`provision_ddl`].
///
/// # Why this is needed (Postgres `Shared` only)
///
/// A `Shared` tenant's schema is loaded by the **superuser** (operator `sql exec`
/// connects as the server superuser, since one connection must be able to reach every
/// tenant's database). Those objects are therefore superuser-owned, and Postgres's
/// database-level `GRANT ALL PRIVILEGES ON DATABASE` confers only `CONNECT`/`CREATE`/
/// `TEMP` — **not** table privileges. So the tenant's non-superuser login role (kept
/// non-superuser precisely so the app's row-level security is enforced) can't read or
/// write the tables, and the first guest query fails with `permission denied`. This
/// grants the role the standard app rights and sets `ALTER DEFAULT PRIVILEGES` so
/// objects a later migration creates are covered too — handling either order (provision
/// before or after the schema load). Idempotent: every `GRANT`/`ALTER DEFAULT
/// PRIVILEGES` re-runs harmlessly.
///
/// - **`GRANT … ON ALL TABLES/SEQUENCES/FUNCTIONS IN SCHEMA public`** — existing objects
///   (a schema already loaded before this ran, or a re-provision).
/// - **`ALTER DEFAULT PRIVILEGES FOR ROLE <owner> IN SCHEMA public GRANT …`** — future
///   objects the `owner` (the migration superuser) creates.
///
/// Scoped to the tenant's own database + `public` schema, so it grants nothing
/// cross-tenant (the role can `CONNECT` only to its own database — [`provision_ddl`]'s
/// `REVOKE CONNECT … FROM PUBLIC`), and the role stays non-superuser (RLS still applies).
///
/// # MySQL
///
/// Empty — [`provision_ddl`]'s `GRANT ALL PRIVILEGES ON <db>.*` already covers every
/// current and future table in the tenant's database, so there is no gap.
pub fn grant_app_role_ddl(kind: ExternalSqlKind, role: &str, owner: &str) -> Vec<String> {
    match kind {
        ExternalSqlKind::Postgres => {
            let role_id = quote_ident(kind, role);
            let owner_id = quote_ident(kind, owner);
            vec![
                format!("GRANT USAGE ON SCHEMA public TO {role_id};"),
                format!(
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role_id};"
                ),
                format!(
                    "GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO {role_id};"
                ),
                format!("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO {role_id};"),
                format!(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {owner_id} IN SCHEMA public \
                     GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role_id};"
                ),
                format!(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {owner_id} IN SCHEMA public \
                     GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO {role_id};"
                ),
                format!(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {owner_id} IN SCHEMA public \
                     GRANT EXECUTE ON FUNCTIONS TO {role_id};"
                ),
            ]
        }
        ExternalSqlKind::Mysql => Vec::new(),
    }
}

/// Ordered, **idempotent** DDL that locks `CONNECT` on the **shared server's OWN init database**
/// (the reserved `Shared` + default cell) down to only the principals that legitimately reach it —
/// the belt-and-suspenders close of the Shared+default RLS review's INFO-1.
///
/// # The gap this closes (Postgres only)
///
/// Every per-tenant NON-default `Shared` database is created by [`provision_ddl`], which
/// `REVOKE CONNECT … FROM PUBLIC` then admits only that tenant's own roles — so a stray cluster
/// role can never reach it. The shared server's OWN default database, however, is created by the
/// container image's `initdb`, which leaves Postgres's default everyone-in-`PUBLIC`-can-connect
/// grant in place. A per-tenant cluster role (minted for some OTHER tenant's database) is a member
/// of `PUBLIC`, so it CAN `CONNECT` to the default database even though nothing there is granted to
/// it. That reads nothing today — there are no table grants, RLS binds the non-superuser app role,
/// and PG ≥ 15 ships no `PUBLIC` `CREATE` on schema `public` — so it is defense-in-depth, not a live
/// leak; but it is a gap in the isolation invariant the non-default path already enforces, so we run
/// the SAME `REVOKE`-then-admit lockdown on the default database.
///
/// # Who legitimately connects (so nothing is locked out)
///
/// Exactly two principals reach the shared server's default database:
/// - the **bootstrap superuser** (`POSTGRES_USER`) — it owns the cell and serves it when
///   `rls_session` is off (and runs migrations); a `rolsuper` bypasses the `CONNECT` check
///   regardless, but it is granted explicitly so the lockdown stays correct even if an operator
///   image somehow initialized with a non-superuser bootstrap user;
/// - when the cell opts into `rls_session`, the **STABLE non-superuser app role**
///   ([`rls_app_role_name`]) the runtime is served as (it already holds its own `CONNECT` grant from
///   [`ensure_login_role_ddl`]; re-asserted here so the lockdown is self-contained).
///
/// Per-tenant (non-default) roles connect to their OWN databases, NEVER this one, so they are
/// deliberately NOT admitted here — blocking them is the whole point. Both legitimate principals are
/// granted `CONNECT` BEFORE the `PUBLIC` revoke, so the revoke can never strip a live connector's
/// access (and the superuser connection this DDL runs on is unaffected either way).
///
/// # MySQL
///
/// Empty. MySQL has no cluster-wide `CONNECT ON DATABASE` / `PUBLIC` grant — a user reaches a schema
/// only through an explicit `db.*` grant — so there is no everyone-can-connect default on the shared
/// server's init database to strip. The gap is Postgres-specific.
pub fn shared_default_db_connect_lockdown_ddl(
    kind: ExternalSqlKind,
    database: &str,
    superuser: &str,
    rls_session: bool,
) -> Vec<String> {
    match kind {
        ExternalSqlKind::Postgres => {
            let db_id = quote_ident(kind, database);
            let superuser_id = quote_ident(kind, superuser);
            // Admit the legitimate connectors FIRST, THEN strip PUBLIC — so the revoke can never
            // leave a live connector without CONNECT.
            let mut stmts = vec![format!(
                "GRANT CONNECT ON DATABASE {db_id} TO {superuser_id};"
            )];
            // The app role exists only when the cell opts into rls_session (provisioned by
            // `provision_rls_app_role`); admit it so the serve-as-non-superuser runtime keeps
            // CONNECT after the PUBLIC revoke.
            if rls_session {
                let app_role_id = quote_ident(kind, &rls_app_role_name(database));
                stmts.push(format!(
                    "GRANT CONNECT ON DATABASE {db_id} TO {app_role_id};"
                ));
            }
            stmts.push(format!("REVOKE CONNECT ON DATABASE {db_id} FROM PUBLIC;"));
            stmts
        }
        ExternalSqlKind::Mysql => Vec::new(),
    }
}

/// Ordered DDL to drop a tenant cleanly. Every statement is `IF EXISTS`-guarded,
/// so deprovisioning a never-provisioned or already-deprovisioned tenant is a
/// no-op rather than an error.
///
/// - **Postgres:** `DROP DATABASE IF EXISTS <db>;` then
///   `DROP ROLE IF EXISTS <role>;`. Terminating live connections to the database
///   first (e.g. `pg_terminate_backend`) is the caller's concern — Postgres
///   refuses to drop a database with active sessions; we keep this pure and just
///   emit the drops.
/// - **MySQL:** `DROP DATABASE IF EXISTS <db>;`,
///   `DROP USER IF EXISTS '<role>'@'%';`, `FLUSH PRIVILEGES;`.
pub fn deprovision_ddl(kind: ExternalSqlKind, db: &str, role: &str) -> Vec<String> {
    let db_id = quote_ident(kind, db);
    let role_id = quote_ident(kind, role);
    match kind {
        ExternalSqlKind::Postgres => vec![
            format!("DROP DATABASE IF EXISTS {db_id};"),
            format!("DROP ROLE IF EXISTS {role_id};"),
        ],
        ExternalSqlKind::Mysql => {
            let user = mysql_user(role);
            vec![
                format!("DROP DATABASE IF EXISTS {db_id};"),
                format!("DROP USER IF EXISTS {user};"),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        }
    }
}

/// Ordered, **Postgres-only** DDL to *soft*-delete a tenant: rename its database
/// aside to `renamed` and disable its login role, so the tenant's data survives a
/// grace window (recoverable by [`recover_soft_deprovision_ddl`]) while the
/// **original** database name is freed immediately for a clean same-named re-create,
/// and nothing can reach the renamed-aside data in the meantime.
///
/// This is the recoverable half of the delete matrix — it exists for `Shared`
/// Postgres only, because Postgres can `ALTER DATABASE … RENAME`. MySQL has no
/// database rename, and `Single`'s unit is a whole container/volume, so those cells
/// keep the immediate, irreversible [`deprovision_ddl`] drop.
///
/// Emitted in order:
/// 1. `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname =
///    '<db>'` — evict every live session on the source database (Postgres refuses
///    to rename a database with open connections).
/// 2. `ALTER DATABASE "<db>" RENAME TO "<renamed>"` — move the data aside; this
///    frees `<db>` at once, so a fresh tenant re-created under the same name starts
///    clean and can never alias the renamed-aside data.
/// 3. `ALTER ROLE "<role>" NOLOGIN` — disable the tenant's login role so its sealed
///    credential (kept for recovery) can't reach the renamed database.
///
/// `db`, `renamed`, and `role` are already-derived, sanitized names; every one is
/// quoted through [`quote_ident`] (and the `datname` literal through
/// [`quote_literal`]) defensively.
pub fn soft_deprovision_ddl(db: &str, renamed: &str, role: &str) -> Vec<String> {
    let kind = ExternalSqlKind::Postgres;
    let db_id = quote_ident(kind, db);
    let renamed_id = quote_ident(kind, renamed);
    let role_id = quote_ident(kind, role);
    let db_lit = quote_literal(kind, db);
    vec![
        // 1. Evict live sessions so the RENAME can take the lock.
        format!("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = {db_lit};"),
        // 2. Move the data aside; frees the original name for a clean re-create.
        format!("ALTER DATABASE {db_id} RENAME TO {renamed_id};"),
        // 3. Disable the tenant's login role — nothing reaches the renamed data.
        format!("ALTER ROLE {role_id} NOLOGIN;"),
    ]
}

/// Ordered, **Postgres-only** DDL to *reverse* a [`soft_deprovision_ddl`] within the
/// grace window: rename the aside database `renamed` back to its `original` name and
/// re-enable the tenant's login role. The mirror of the soft delete, so an operator
/// (or a recovery hook) can restore a mistakenly-deleted tenant before the reaper
/// hard-drops it.
///
/// Emitted in order:
/// 1. `ALTER DATABASE "<renamed>" RENAME TO "<original>"` — restore the name.
/// 2. `ALTER ROLE "<role>" LOGIN` — re-enable the login role.
pub fn recover_soft_deprovision_ddl(renamed: &str, original: &str, role: &str) -> Vec<String> {
    let kind = ExternalSqlKind::Postgres;
    let renamed_id = quote_ident(kind, renamed);
    let original_id = quote_ident(kind, original);
    let role_id = quote_ident(kind, role);
    vec![
        format!("ALTER DATABASE {renamed_id} RENAME TO {original_id};"),
        format!("ALTER ROLE {role_id} LOGIN;"),
    ]
}

/// DDL to rotate a tenant role's login password (leaving its database and grants
/// untouched).
///
/// - **Postgres:** `ALTER ROLE <role> WITH LOGIN PASSWORD <pw>;`.
/// - **MySQL:** `ALTER USER '<role>'@'%' IDENTIFIED BY <pw>;` then
///   `FLUSH PRIVILEGES;`.
pub fn rotate_ddl(kind: ExternalSqlKind, role: &str, password: &str) -> Vec<String> {
    let role_id = quote_ident(kind, role);
    let pw_lit = quote_literal(kind, password);
    match kind {
        ExternalSqlKind::Postgres => {
            vec![format!(
                "ALTER ROLE {role_id} WITH LOGIN PASSWORD {pw_lit};"
            )]
        }
        ExternalSqlKind::Mysql => {
            let user = mysql_user(role);
            vec![
                format!("ALTER USER {user} IDENTIFIED BY {pw_lit};"),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        }
    }
}

// ---------------------------------------------------------------------------
// Ownership-safe DYNAMIC (per-replica) credentials — the PLAN-compute-managed-db
// phase-2 lifecycle. A compute workload that consumes a Shared managed database gets
// a short-lived login role minted at REPLICA launch and dropped at REPLICA stop,
// instead of sharing one long-lived tenant login role across every replica forever.
//
// # The ownership-orphaning hazard this is built to design out
//
// The naive "one distinct dynamic role per workload, let the app run DDL on its own
// connection" makes the EPHEMERAL role the OWNER of every object its app/ORM/migration
// tool creates (`CREATE TABLE` ⇒ owner = the creating role). Postgres then refuses to
// `DROP ROLE` a role that still owns objects (`role "…" cannot be dropped because some
// objects depend on it`), AND the next dynamic role can neither `ALTER` nor `DROP` the
// tables it does not own — so schema management breaks across rotations and the role
// leaks. (Verified live on pg16: see the `dynamic_creds_ownership_sqlx_live` gate.)
//
// # The design (verified live on pg16 — see the gate + the DESIGN note)
//
// The STABLE, persistent, boatramp-managed [`tenant_owner_role_name`] role — created at
// DB-provision time by [`provision_ddl`], owning the database + its schema, NEVER dropped
// — stays the one true owner. The per-replica dynamic role is minted as a **member of the
// owner role** and configured to **operate AS the owner** on every session via the `role`
// GUC (`ALTER ROLE <dyn> SET role = '<owner>'`). It is also minted **NOINHERIT** (Security
// MEDIUM-1): membership alone grants it NOTHING automatically — all owner-level authority
// flows through the explicit `SET role` GUC, which is unaffected by INHERIT. So an app that
// does `SET ROLE NONE` / `RESET ROLE` drops back to a raw role with no direct grants on the
// owner's schema and cannot create an owner-orphan object — the escape is closed
// structurally, not merely cleaned up after by the drop-time `REASSIGN OWNED` safety net.
// The verified consequences:
//
// - Anything the dynamic role creates (`CREATE TABLE`, the backing `serial` sequence, an
//   index, …) is owned by the STABLE OWNER, so the dynamic role **owns nothing**.
// - A fresh dynamic role on relaunch is another member operating as the same owner, so it
//   has **identical** access to every object the owner holds (reads prior data, ALTERs/
//   DROPs owner-owned tables).
// - Because the dynamic role owns nothing, [`drop_dynamic_role_ddl`] drops it **cleanly**:
//   `REASSIGN OWNED BY <dyn> TO <owner>` (a belt-and-suspenders no-op unless an app
//   escaped the GUC with `SET ROLE NONE` and created objects as the raw role — then it
//   moves them to the stable owner, no orphan, no data loss), then `DROP OWNED BY <dyn>`
//   (clears the role's privileges + default-privilege entries, INCLUDING the shared
//   database-level `CONNECT` grant when run connected to the tenant DB — verified), then
//   `DROP ROLE <dyn>` (succeeds, and auto-removes the owner→dyn membership — verified).
//
// `role` is a Postgres GUC name, not a reserved word here; its value is emitted as a
// **single-quoted string literal** of the owner role name (the safest, most portable
// form — verified that string-literal, bare-identifier, and double-quoted-identifier
// values all resolve, and the literal matches how this module already quotes a role-name
// literal in the `pg_roles` existence check).
//
// # MySQL
//
// MySQL has **no object ownership**, so the hazard does not exist: a dynamic user is
// granted `ALL PRIVILEGES ON <db>.*` (every current + future table, DDL included) and
// `DROP USER` drops it cleanly with nothing to orphan (the data outlives the user). No
// owner role is involved — the `owner` argument is inert, exactly as in [`provision_ddl`].

/// Derive the per-REPLICA **dynamic login role** name.
///
/// Scheme: `<base>_<tenant_ident>_d_<instance_id>`, re-sanitized + length-capped to the
/// tighter [`MAX_ROLE_IDENT_LEN`] (MySQL's 32-char user limit) via [`sanitize_ident_capped`].
/// `base` is the binding's compute/server workload (the SAME base [`tenant_role_name`] /
/// [`tenant_owner_role_name`] use, so a dynamic role sits in the tenant's own role family);
/// `tenant_ident` is the already-`sanitize_ident`-ed tenant; `instance_id` is the
/// replica identity ([`compute_instance_id`](boatramp_core::compute::compute_instance_id),
/// e.g. `acme-web-0`) so two replicas of one workload get two DISTINCT roles.
///
/// Distinct from [`tenant_role_name`] (`_role`), [`tenant_owner_role_name`] (`_owner`), and
/// [`ensure_user_role_name`] (`_u_`) by the `_d_` marker being part of the whole-input
/// digest — so even when the cosmetic body truncates away under the 32-char cap, the
/// 128-bit digest keeps every dynamic role distinct from the static roles, the owner role,
/// the database name, and every OTHER replica's dynamic role. Never digit- or `pg_`-leading
/// (the [`sanitize_ident_capped`] guards apply).
pub fn dynamic_role_name(base: &str, tenant_ident: &str, instance_id: &str) -> String {
    sanitize_ident_capped(
        &format!("{base}_{tenant_ident}_d_{instance_id}"),
        MAX_ROLE_IDENT_LEN,
    )
}

/// Ordered, **idempotent** DDL to MINT a per-replica dynamic login role that operates AS
/// the stable tenant owner (so anything it creates is owner-owned and it owns nothing).
///
/// `db` is the tenant database ([`tenant_db_name`]); `owner_role` is the stable owner
/// ([`tenant_owner_role_name`]) that already owns `db`; `dyn_role` is the per-replica role
/// ([`dynamic_role_name`]); `password` is its fresh login password (hex in practice, quoted
/// defensively). All names are pre-derived + sanitized; every statement quotes identifiers
/// and literals regardless.
///
/// # Postgres (run as the superuser on the MAINTENANCE database)
///
/// Every statement here is cluster-global or touches a shared object (the database-level
/// `CONNECT`), so none needs a connection to `db` itself:
/// 1. Idempotent `CREATE ROLE <dyn> LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
///    NOREPLICATION NOINHERIT PASSWORD …` (via `DO $$ … pg_roles … $$`), tolerating a
///    crash-relaunch where the prior stop's drop did not run. `NOINHERIT` means the role
///    does not automatically wield the owner's privileges by membership — its owner-level
///    access comes solely from the `SET role` GUC (step 4), so `SET ROLE NONE`/`RESET ROLE`
///    back to the raw role leaves it unable to create an owner-orphan object.
/// 2. `ALTER ROLE <dyn> WITH LOGIN … NOINHERIT PASSWORD …` — re-assert the locked-down
///    attributes + resync the fresh password.
/// 3. `GRANT <owner> TO <dyn>` — membership, so `<dyn>` may operate as `<owner>` (PG16's
///    default grant carries `SET TRUE`, permitting the session-start `SET ROLE`).
/// 4. `ALTER ROLE <dyn> SET role = '<owner>'` — every `<dyn>` session starts AS `<owner>`,
///    so objects it creates are owned by `<owner>` and `<dyn>` owns nothing.
/// 5. `GRANT CONNECT ON DATABASE <db> TO <dyn>` — `CONNECT` is checked against the
///    authenticated role (`<dyn>`) BEFORE the `role` GUC applies, so the dynamic role needs
///    its own grant (the database was `REVOKE CONNECT … FROM PUBLIC`-locked at provision).
///
/// # MySQL (run as the superuser)
/// `CREATE USER IF NOT EXISTS` + `ALTER USER` (resync password) + `GRANT ALL PRIVILEGES ON
/// <db>.*` (the tenant-scoped isolation boundary; DDL included) + `FLUSH PRIVILEGES`. No
/// owner role (no object ownership to transfer).
///
/// # Opt-in container RLS fencing (`fencing: Some`, Postgres only)
///
/// When `fencing` is `Some`, the Postgres arm inserts a **role-default GUC**
/// (`ALTER ROLE <dyn> SET "<guc>" = '<value>'`) **immediately after** the operate-as-owner
/// `SET role` (step 4) and before the `CONNECT` grant (step 5) — one for the tenant GUC always,
/// plus the session / principal-class GUCs iff the operator configured a name AND a value for
/// them (see [`RlsFencing`]). So every session of this operate-as-owner role carries the resolved
/// tenant even when a connection does not set it per-request (the ORM auto-migrate path), which
/// — paired with [`force_rls_event_trigger_ddl`]'s FORCE — makes RLS actually bind the owner.
/// `None` ⇒ nothing is emitted and the DDL is byte-identical to the pre-feature output. MySQL is
/// unaffected on both settings (RLS fencing is Postgres-only).
pub fn mint_dynamic_role_ddl(
    kind: ExternalSqlKind,
    db: &str,
    owner_role: &str,
    dyn_role: &str,
    password: &str,
    fencing: Option<&RlsFencing>,
) -> Vec<String> {
    let db_id = quote_ident(kind, db);
    let dyn_id = quote_ident(kind, dyn_role);
    let pw_lit = quote_literal(kind, password);
    match kind {
        ExternalSqlKind::Postgres => {
            let dyn_lit = quote_literal(kind, dyn_role);
            let owner_id = quote_ident(kind, owner_role);
            // The `role` GUC value is emitted as a single-quoted string literal of the owner
            // role name (verified: literal / bare / double-quoted all resolve; the literal is
            // the safest + matches this module's `pg_roles` role-name-literal convention).
            let owner_lit = quote_literal(kind, owner_role);
            let mut stmts = vec![
                // 1. Idempotent, locked-down create (tolerates a crash-relaunch leftover).
                // NOINHERIT (Security MEDIUM-1): the dynamic role must NOT automatically wield
                // the stable owner's privileges by mere membership. Its owner-level authority
                // comes ONLY from the explicit `SET role = '<owner>'` GUC applied at connect
                // (step 4) — which works regardless of INHERIT — so the happy path is
                // unaffected, while `SET ROLE NONE` / `RESET ROLE` back to the raw dynamic role
                // now leaves it with NO inherited CREATE on the owner's schema, structurally
                // closing the escape that could otherwise create an owner-orphan object.
                format!(
                    "DO $$ BEGIN \
                     IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = {dyn_lit}) THEN \
                     CREATE ROLE {dyn_id} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT PASSWORD {pw_lit}; \
                     END IF; END $$;"
                ),
                // 2. Re-assert the safe attributes (incl. NOINHERIT) + resync the fresh password.
                format!(
                    "ALTER ROLE {dyn_id} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT PASSWORD {pw_lit};"
                ),
                // 3. Membership so the dynamic role may SET ROLE to the stable owner.
                format!("GRANT {owner_id} TO {dyn_id};"),
                // 4. Operate AS the owner on every session (the ownership-transfer core).
                format!("ALTER ROLE {dyn_id} SET role = {owner_lit};"),
            ];
            // 4b. OPT-IN container RLS fencing: bake the resolved tenant (+ optional session /
            //     principal-class axes) as a role-default GUC, so every session of this
            //     operate-as-owner role carries the tenant even on a connection that never sets
            //     it per-request (the ORM auto-migrate path). AFTER `SET role`, before CONNECT.
            //     Default off ⇒ nothing emitted (byte-identical to the pre-feature DDL).
            if let Some(f) = fencing {
                stmts.push(alter_role_set_guc(
                    kind,
                    &dyn_id,
                    &f.tenant_guc,
                    &f.tenant_value,
                ));
                if let (Some(name), Some(val)) = (&f.session_guc, &f.session_value) {
                    stmts.push(alter_role_set_guc(kind, &dyn_id, name, val));
                }
                if let (Some(name), Some(val)) = (&f.kind_guc, &f.kind_value) {
                    stmts.push(alter_role_set_guc(kind, &dyn_id, name, val));
                }
            }
            // 5. Admit the dynamic role to the (PUBLIC-locked) tenant database.
            stmts.push(format!("GRANT CONNECT ON DATABASE {db_id} TO {dyn_id};"));
            stmts
        }
        ExternalSqlKind::Mysql => {
            let user = mysql_user(dyn_role);
            vec![
                format!("CREATE USER IF NOT EXISTS {user} IDENTIFIED BY {pw_lit};"),
                format!("ALTER USER {user} IDENTIFIED BY {pw_lit};"),
                format!("GRANT ALL PRIVILEGES ON {db_id}.* TO {user};"),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        }
    }
}

/// Ordered DDL to DROP a per-replica dynamic role **cleanly** (the inverse of
/// [`mint_dynamic_role_ddl`]). `dyn_role` is the pre-derived [`dynamic_role_name`];
/// `owner_role` is the stable [`tenant_owner_role_name`] the safety-net reassign targets.
///
/// # Postgres — run connected to the role's own TENANT database, as the superuser
///
/// `REASSIGN OWNED` / `DROP OWNED` act only on the CURRENT database (+ shared objects), so
/// they MUST run connected to the tenant DB, where all of the dynamic role's privileges and
/// any (escaped) objects live; `DROP ROLE` is cluster-global and runs fine from that same
/// connection:
/// 0. `SELECT pg_terminate_backend(pid) … WHERE usename = '<dyn>'` — **evict live sessions
///    first**: `DROP ROLE` does NOT close an existing connection, and a session that already
///    ran `SET role = <owner>` would otherwise retain owner authority after the drop. Targets
///    the dynamic role's own backends by its authenticating `usename`. Defense-in-depth
///    independent of the caller having stopped the container first.
/// 1. `REASSIGN OWNED BY <dyn> TO <owner>` — **safety net**: the dynamic role normally owns
///    nothing (it operates as `<owner>`), but if an app did `SET ROLE NONE` and created
///    objects as the raw role, this moves them to the STABLE OWNER — no orphan, no data
///    loss — so the drop is clean regardless. (Verified live on pg16.)
/// 2. `DROP OWNED BY <dyn>` — clear the role's privileges + default-privilege entries,
///    including the shared database-level `CONNECT` grant (verified cleared when run in the
///    tenant DB). Now the role is depended on by nothing.
/// 3. `DROP ROLE IF EXISTS <dyn>` — drop the cluster role; auto-removes the owner→dyn
///    membership (verified — no explicit `REVOKE` needed).
///
/// Steps 1–2 error if the role does not exist; the caller treats a "role does not exist"
/// error as success (idempotent — already gone), the same contract [`drop_login_role_ddl`]
/// uses. Step 3 is `IF EXISTS` and never errors on absence.
///
/// # MySQL
/// `DROP USER IF EXISTS '<dyn>'@'%'` + `FLUSH PRIVILEGES` — privileges drop with the user;
/// nothing to orphan (`owner_role` is inert).
pub fn drop_dynamic_role_ddl(
    kind: ExternalSqlKind,
    dyn_role: &str,
    owner_role: &str,
) -> Vec<String> {
    let dyn_id = quote_ident(kind, dyn_role);
    match kind {
        ExternalSqlKind::Postgres => {
            let owner_id = quote_ident(kind, owner_role);
            let dyn_lit = quote_literal(kind, dyn_role);
            vec![
                // Evict any live sessions this role still holds FIRST: `DROP ROLE` does NOT
                // close an existing connection, and a session that already ran `SET role =
                // <owner>` keeps owner authority after the drop. `usename` is the authenticating
                // (session) role — the dynamic role — so this terminates exactly its backends.
                // Defense-in-depth independent of the caller stopping the container first.
                format!(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = {dyn_lit};"
                ),
                format!("REASSIGN OWNED BY {dyn_id} TO {owner_id};"),
                format!("DROP OWNED BY {dyn_id};"),
                format!("DROP ROLE IF EXISTS {dyn_id};"),
            ]
        }
        ExternalSqlKind::Mysql => {
            let user = mysql_user(dyn_role);
            vec![
                format!("DROP USER IF EXISTS {user};"),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_tenant_objects_sql_probes_the_db_and_both_roles_quoted() {
        let pg = existing_tenant_objects_sql(
            ExternalSqlKind::Postgres,
            "appdb_acme",
            "pg_role'x",
            "owner",
        );
        assert!(
            pg.contains("FROM pg_database WHERE datname = 'appdb_acme'"),
            "{pg}"
        );
        assert!(pg.contains("rolname IN ('pg_role''x', 'owner')"), "{pg}");
        let my = existing_tenant_objects_sql(ExternalSqlKind::Mysql, "appdb_acme", "r", "o");
        assert!(my.contains("SCHEMA_NAME = 'appdb_acme'"), "{my}");
        assert!(my.contains("mysql.user WHERE User IN ('r', 'o')"), "{my}");
    }
    use std::collections::HashSet;

    // ---- escape-hatch containment (v0.7.0 name-allowlist gate G6) ---------

    /// G6: the derived managed-DB workload is a function of the `(project, name)` PAIR,
    /// so a legacy project name and a new project name derive DIFFERENT workloads —
    /// proving the escape-hatch `project rm <legacy>` uses the source only as a teardown
    /// key and can never silently "rename" (strand) data under a new project's workload.
    /// Mutation: make `derived_managed_db_workload` ignore the project ⇒ the two derive
    /// equal ⇒ this test FAILS.
    #[test]
    fn escape_hatch_workload_differs_by_project() {
        let n = "appdb";
        assert_ne!(
            derived_managed_db_workload("legacy-proj", n),
            derived_managed_db_workload("acme", n),
            "the derived workload must differ by project — no silent-strand rename"
        );
        // Deterministic (idempotent teardown key): same pair ⇒ same workload.
        assert_eq!(
            derived_managed_db_workload("legacy-proj", n),
            derived_managed_db_workload("legacy-proj", n)
        );
    }

    // ---- sanitize_ident --------------------------------------------------

    /// The safe charset + `t_` prefix rules hold, and outputs never exceed the
    /// length cap.
    #[test]
    fn sanitize_charset_and_bounds() {
        let long = "a".repeat(200);
        let inputs = [
            "acme-corp",
            "Foo",
            "1tenant",
            "",
            "hello_world",
            "x\"; DROP DATABASE y; --",
            long.as_str(),
        ];
        for input in inputs {
            let out = sanitize_ident(input);
            assert!(!out.is_empty(), "empty output for {input:?}");
            // Only [a-z0-9_].
            assert!(
                out.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "unsafe chars in {out:?} from {input:?}"
            );
            // Never starts with a digit.
            assert!(
                !out.as_bytes()[0].is_ascii_digit(),
                "digit-leading {out:?} from {input:?}"
            );
            // Within the cap.
            assert!(out.len() <= MAX_IDENT_LEN, "over cap: {out:?}");
        }
    }

    /// A clean, already-safe, short, lowercase name keeps its human-readable
    /// body verbatim, but — for injectivity — *always* carries the `_<digest>`
    /// suffix (the digest disambiguator is unconditional now).
    #[test]
    fn sanitize_clean_name_keeps_body_with_suffix() {
        let out = sanitize_ident("appdb");
        assert!(out.starts_with("appdb_"), "unexpected body: {out}");
        assert_eq!(out, format!("appdb_{}", hash_suffix("appdb")));

        let out2 = sanitize_ident("my_site_42");
        assert!(out2.starts_with("my_site_42_"), "unexpected body: {out2}");
        assert_eq!(out2, format!("my_site_42_{}", hash_suffix("my_site_42")));
    }

    /// A digit-leading but otherwise clean name gets the `t_` prefix, then the
    /// mandatory digest suffix.
    #[test]
    fn sanitize_digit_leading_prefixed() {
        assert_eq!(
            sanitize_ident("1tenant"),
            format!("t_1tenant_{}", hash_suffix("1tenant"))
        );
    }

    /// The disambiguating digest suffix is **always present** — even for a clean,
    /// lowercase, already-safe name — and every identifier stays within the
    /// engine cap (Postgres 63 / MySQL 64 bytes).
    #[test]
    fn sanitize_suffix_always_present_and_bounded() {
        for input in [
            "appdb",
            "my_site_42",
            "acme-corp",
            "Foo",
            "1tenant",
            "",
            "a".repeat(200).as_str(),
        ] {
            let out = sanitize_ident(input);
            // Suffix present: ends in `_` + exactly HASH_B36_LEN base-36 chars.
            assert!(out.len() > HASH_B36_LEN + 1, "too short: {out:?}");
            let (body, sep_hash) = out.split_at(out.len() - (HASH_B36_LEN + 1));
            assert!(sep_hash.starts_with('_'), "no `_<hash>` in {out:?}");
            let hash = &sep_hash[1..];
            assert_eq!(hash.len(), HASH_B36_LEN, "wrong hash width in {out:?}");
            assert!(
                hash.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
                "non-base36 suffix in {out:?}"
            );
            assert_eq!(hash, hash_suffix(input), "suffix must digest the original");
            let _ = body;
            // Within the Postgres cap (and thus MySQL's too).
            assert!(
                out.len() <= MAX_IDENT_LEN,
                "over cap ({}): {out:?}",
                out.len()
            );
        }
        // The cap must fit the tightest engine limit (Postgres NAMEDATALEN-1).
        const { assert!(MAX_IDENT_LEN <= 63) };
    }

    /// **Injectivity:** a battery of tricky, near-colliding inputs all map to
    /// distinct identifiers. This is the core tenant-isolation property. Includes
    /// the two security-review PoC collision classes (see the dedicated tests
    /// below), so a regression to the old 32-bit / conditional-suffix scheme is
    /// caught here too.
    #[test]
    fn sanitize_is_injective() {
        let long_a = "a".repeat(50);
        let long_b = format!("{}b", "a".repeat(49));
        // PoC class B: two 50-char names sharing a 31-char prefix.
        let prefix31 = "a".repeat(31);
        let poc_b1 = format!("{prefix31}{}", "x".repeat(19));
        let poc_b2 = format!("{prefix31}{}", "y".repeat(19));
        let inputs = [
            "acme-corp",
            "acme_corp",
            "Foo",
            "foo",
            "1tenant",
            "tenant",
            "",
            " ",
            long_a.as_str(),
            long_b.as_str(),
            "x\"; DROP DATABASE y; --",
            "x'; DROP DATABASE y; --",
            "hello world",
            "hello_world",
            // PoC class A: two all-metacharacter names that sanitize to the same
            // `______` body.
            "#//$&%",
            ".-!*%,",
            poc_b1.as_str(),
            poc_b2.as_str(),
        ];
        let mut seen: HashSet<String> = HashSet::new();
        for input in inputs {
            let out = sanitize_ident(input);
            assert!(
                seen.insert(out.clone()),
                "collision: {input:?} -> {out:?} already produced"
            );
        }
    }

    /// The two specifically-called-out near-collisions map apart.
    #[test]
    fn sanitize_named_near_collisions() {
        assert_ne!(sanitize_ident("acme-corp"), sanitize_ident("acme_corp"));
        assert_ne!(sanitize_ident("Foo"), sanitize_ident("foo"));
    }

    /// Security-review PoC class A: two distinct all-metacharacter names that both
    /// sanitize to the same `______` body must still map to distinct identifiers,
    /// because the digest is taken over the *original* bytes.
    #[test]
    fn sanitize_poc_metachar_bodies_distinct() {
        assert_ne!(
            sanitize_ident("#//$&%"),
            sanitize_ident(".-!*%,"),
            "distinct metachar-only names collided"
        );
    }

    /// Security-review PoC class B: two distinct names sharing a sanitized prefix
    /// longer than the body budget (so the truncated body is identical) must still
    /// differ, because the always-on digest disambiguates the full original. The
    /// prefix is `MAX_IDENT_LEN` chars — comfortably past any body budget — so this
    /// holds regardless of the digest width.
    #[test]
    fn sanitize_poc_shared_prefix_distinct() {
        let prefix = "a".repeat(MAX_IDENT_LEN);
        let a = format!("{prefix}{}", "b".repeat(20));
        let b = format!("{prefix}{}", "c".repeat(20));
        assert_ne!(a, b);
        let ia = sanitize_ident(&a);
        let ib = sanitize_ident(&b);
        // Bodies are identical after truncation to the body budget…
        let body_a = &ia[..ia.len() - (HASH_B36_LEN + 1)];
        let body_b = &ib[..ib.len() - (HASH_B36_LEN + 1)];
        assert_eq!(body_a, body_b, "truncated bodies should match");
        // …but the identifiers differ in the digest suffix.
        assert_ne!(ia, ib, "shared-prefix long names collided");
    }

    /// [`derived_managed_db_workload`] is **injective over the `(project, name)`
    /// PAIR** — the HIGH-1 fix. The prior hyphen-join `bramp-db-{project}-{name}` let
    /// the ambiguous pair `("acme-app", "db")` and `("acme", "app-db")` collapse onto
    /// one shared server + one superuser credential; the length-prefixed encoding + the
    /// 128-bit digest keeps every distinct pair distinct regardless of `-` placement.
    #[test]
    fn derived_managed_db_workload_is_injective_over_the_pair() {
        // The exact ambiguous pair from the Security-review HIGH-1 finding.
        assert_ne!(
            derived_managed_db_workload("acme-app", "db"),
            derived_managed_db_workload("acme", "app-db"),
            "the ambiguous hyphen pair must NOT collide onto one server"
        );
        // A battery of distinct pairs, including ones a hyphen-join would confuse.
        let pairs = [
            ("acme", "app"),
            ("acme-app", "db"),
            ("acme", "app-db"),
            ("acme-app-db", ""),
            ("", "acme-app-db"),
            ("a", "b-c"),
            ("a-b", "c"),
            ("globex", "app"),
            ("acme", "app2"),
            // colon-carrying-ish segments (the encoding delimiter) — still distinct.
            ("a:b", "c"),
            ("a", "b:c"),
        ];
        let mut seen: HashSet<String> = HashSet::new();
        for (p, n) in pairs {
            let out = derived_managed_db_workload(p, n);
            assert!(
                out.starts_with(DERIVED_MANAGED_DB_PREFIX),
                "{out:?} must keep the reserved prefix"
            );
            assert!(out.len() <= MAX_IDENT_LEN, "{out:?} must be <= 63 bytes");
            assert!(
                seen.insert(out.clone()),
                "collision: ({p:?}, {n:?}) -> {out:?} already produced"
            );
        }
    }

    /// The derivation is **stable** across calls (a fixed SHA-256 digest) — a shift
    /// would silently move a project's server workload between binary versions.
    #[test]
    fn derived_managed_db_workload_is_stable() {
        assert_eq!(
            derived_managed_db_workload("acme", "app"),
            derived_managed_db_workload("acme", "app"),
        );
    }

    /// The digest suffix is derived from the original input and is stable across
    /// calls (fixed SHA-256, no `DefaultHasher` run-to-run drift).
    #[test]
    fn sanitize_has_stable_digest_suffix() {
        let a = sanitize_ident("acme-corp");
        let b = sanitize_ident("acme-corp");
        assert_eq!(a, b, "digest suffix must be stable");
        // "acme-corp" -> body "acme_corp" plus `_` plus HASH_B36_LEN base-36 chars.
        assert!(a.starts_with("acme_corp_"), "unexpected body: {a}");
        assert_eq!(a.len(), "acme_corp_".len() + HASH_B36_LEN);
    }

    /// A name longer than the body budget is truncated, but two long names that
    /// share a body-length prefix still differ via the always-on digest.
    #[test]
    fn sanitize_truncation_stays_distinct() {
        let long_a = format!("{}_alpha", "z".repeat(60));
        let long_b = format!("{}_beta", "z".repeat(60));
        let a = sanitize_ident(&long_a);
        let b = sanitize_ident(&long_b);
        assert!(a.len() <= MAX_IDENT_LEN && b.len() <= MAX_IDENT_LEN);
        assert_ne!(a, b, "truncated long names collided");
    }

    // ---- tenant_db_name / tenant_role_name -------------------------------

    /// The db/role derivation is deterministic, role != db (carried by the
    /// digest, since the role's input has a trailing `_role` the db's lacks),
    /// both stay within the engine cap, and both are safe-charset.
    #[test]
    fn tenant_names_scheme() {
        let ident = sanitize_ident("acme");
        let db = tenant_db_name("appdb", &ident);
        let role = tenant_role_name("appdb", &ident);
        assert_ne!(db, role);
        assert!(db.contains("appdb"));
        assert!(role.contains("appdb"));
        // Both fit the tightest engine identifier limit.
        assert!(db.len() <= MAX_IDENT_LEN, "db over cap: {db}");
        // A role/user must fit the tighter MySQL 32-char user-name limit.
        assert!(role.len() <= MAX_ROLE_IDENT_LEN, "role over cap: {role}");
        // Deterministic.
        assert_eq!(db, tenant_db_name("appdb", &ident));
        // Safe charset.
        for name in [&db, &role] {
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            );
        }
    }

    /// `ensure_user_role_name` namespaces an operator-ensured login role per-tenant so the
    /// same human user on two Shared tenants can never collide on one cluster-global role
    /// (the HIGH-1 cross-tenant fix), and stays distinct from the auto-provisioned
    /// runtime/owner roles + the db name, within the MySQL user cap, safe-charset, and
    /// never the Postgres-reserved `pg_` prefix.
    #[test]
    fn ensure_user_role_name_is_per_tenant_and_distinct() {
        let a = sanitize_ident("acme");
        let b = sanitize_ident("globex");
        let ra = ensure_user_role_name("pg", &a, "reporting");
        // Same user, different tenants → distinct cluster roles.
        assert_ne!(
            ra,
            ensure_user_role_name("pg", &b, "reporting"),
            "the same user on two tenants must be two distinct cluster roles"
        );
        // Different users on the same tenant → distinct.
        assert_ne!(ra, ensure_user_role_name("pg", &a, "analytics"));
        // Distinct from the tenant runtime/owner roles + the db name (carried by the digest).
        assert_ne!(ra, tenant_role_name("pg", &a));
        assert_ne!(ra, tenant_owner_role_name("pg", &a));
        assert_ne!(ra, tenant_db_name("pg", &a));
        // Fits the MySQL user cap, safe charset, never the reserved pg_ prefix, deterministic.
        assert!(ra.len() <= MAX_ROLE_IDENT_LEN, "role over cap: {ra}");
        assert!(!ra.starts_with("pg_"), "reserved pg_ prefix: {ra}");
        assert!(
            ra.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        );
        assert_eq!(ra, ensure_user_role_name("pg", &a, "reporting"));
    }

    /// A compute workload named `pg` (the natural name for a Postgres server) is the
    /// role base, so the role must NOT come out `pg_…` — Postgres reserves that prefix
    /// for system roles and rejects `CREATE ROLE "pg_…"`. Regression for the live gate
    /// failure: `sanitize_ident` guards the `pg_` prefix like a digit-leading start.
    #[test]
    fn pg_reserved_prefix_is_guarded() {
        let ident = sanitize_ident("acme");
        let role = tenant_role_name("pg", &ident);
        assert!(
            !role.starts_with("pg_"),
            "role name must not use the Postgres-reserved pg_ prefix: {role}"
        );
        // The chokepoint itself: neither `pg` nor a `pg_`-leading input escapes.
        assert!(!sanitize_ident("pg").starts_with("pg_"));
        assert!(!sanitize_ident("pg_prod").starts_with("pg_"));
        // A non-reserved `pg`-*containing* name (no trailing `_`) is left alone.
        assert!(sanitize_ident("pgbouncer").starts_with("pgbouncer"));
        // Injectivity survives the guard: distinct inputs → distinct names.
        assert_ne!(sanitize_ident("pg_x"), sanitize_ident("t_pg_x"));
    }

    /// A role/user name must fit MySQL's 32-char user-name limit on ANY base +
    /// tenant, even a very long tenant — the digest (25 base-36 chars) still fits,
    /// injectivity holds, and it never digit-/`pg_`-leads. Regression for the live
    /// MySQL gate failure (`my_acme_… is too long for user name (max 32)`).
    #[test]
    fn role_name_fits_mysql_user_limit() {
        let cases = [
            ("my", "acme"),
            ("pg", "acme"),
            ("postgres", &"z".repeat(200) as &str),
            (
                "verylongworkloadname",
                "another-long-tenant-name-with-dashes",
            ),
        ];
        let mut seen = std::collections::HashSet::new();
        for (base, tenant) in cases {
            let role = tenant_role_name(base, &sanitize_ident(tenant));
            assert!(
                role.len() <= MAX_ROLE_IDENT_LEN,
                "role {role:?} ({} chars) exceeds the MySQL user limit {MAX_ROLE_IDENT_LEN}",
                role.len()
            );
            assert!(!role.starts_with("pg_"), "pg_-reserved role: {role}");
            assert!(
                !role.as_bytes()[0].is_ascii_digit(),
                "digit-leading: {role}"
            );
            assert!(seen.insert(role.clone()), "role name collision: {role}");
        }
    }

    /// Distinct tenants under the same base get distinct db + role names — and it
    /// holds for very long tenants too, where the human-readable body truncates
    /// away and only the always-on digest keeps them apart.
    #[test]
    fn tenant_names_distinct_across_tenants() {
        let a = sanitize_ident("alpha");
        let b = sanitize_ident("beta");
        assert_ne!(tenant_db_name("appdb", &a), tenant_db_name("appdb", &b));
        assert_ne!(tenant_role_name("appdb", &a), tenant_role_name("appdb", &b));

        // Long tenants sharing a body prefix stay distinct via the digest, and
        // the db/role of one long tenant never collide with each other.
        let long_a = sanitize_ident(&"z".repeat(80));
        let long_b = sanitize_ident(&format!("{}q", "z".repeat(79)));
        assert_ne!(
            tenant_db_name("appdb", &long_a),
            tenant_db_name("appdb", &long_b)
        );
        assert_ne!(
            tenant_role_name("appdb", &long_a),
            tenant_role_name("appdb", &long_b)
        );
        assert_ne!(
            tenant_db_name("appdb", &long_a),
            tenant_role_name("appdb", &long_a)
        );
        for n in [
            tenant_db_name("appdb", &long_a),
            tenant_role_name("appdb", &long_a),
        ] {
            assert!(n.len() <= MAX_IDENT_LEN, "over cap: {n}");
        }
    }

    // ---- grant_app_role_ddl ----------------------------------------------

    /// Postgres grants the role the app privileges on existing objects AND sets default
    /// privileges (owned by the schema-loading superuser) for future ones — so the
    /// tenant role can use a superuser-loaded schema regardless of provision/load order.
    #[test]
    fn grant_app_role_ddl_postgres_covers_existing_and_future() {
        let stmts = grant_app_role_ddl(ExternalSqlKind::Postgres, "t_pg_acme_role", "pgadmin");
        let all = stmts.join("\n");
        // Every statement targets the tenant role, quoted.
        assert!(stmts.iter().all(|s| s.contains("\"t_pg_acme_role\"")));
        // Existing objects: GRANT ON ALL … IN SCHEMA public.
        assert!(all.contains("GRANT USAGE ON SCHEMA public"));
        assert!(all.contains("ON ALL TABLES IN SCHEMA public"));
        assert!(all.contains("ON ALL SEQUENCES IN SCHEMA public"));
        // Future objects: ALTER DEFAULT PRIVILEGES FOR ROLE <owner>.
        assert!(all.contains("ALTER DEFAULT PRIVILEGES FOR ROLE \"pgadmin\" IN SCHEMA public"));
        // Read+write DML (the reported bug was an INSERT).
        assert!(all.contains("INSERT"));
        assert!(all.contains("UPDATE"));
        assert!(all.contains("DELETE"));
        // Least privilege: no superuser/ownership escalation, no TRUNCATE.
        assert!(!all.to_ascii_uppercase().contains("SUPERUSER"));
        assert!(!all.to_ascii_uppercase().contains("TRUNCATE"));
        assert!(!all.to_ascii_uppercase().contains("OWNER TO"));
    }

    /// MySQL has no gap — `provision_ddl`'s `db.*` grant already covers every current +
    /// future table — so the grant DDL is empty (nothing extra to run).
    #[test]
    fn grant_app_role_ddl_mysql_is_empty() {
        assert!(grant_app_role_ddl(ExternalSqlKind::Mysql, "role", "owner").is_empty());
    }

    /// `ensure_login_role_ddl` creates a locked-down (NON-superuser) login role, quotes
    /// the role/db/password, and creates NO database/owner. The anti-escalation asserts
    /// are the load-bearing ones (a mutation dropping NOSUPERUSER, or leaving the name
    /// unquoted, must fail this test).
    #[test]
    fn ensure_login_role_ddl_postgres_is_locked_down_and_quoted() {
        let stmts =
            ensure_login_role_ddl(ExternalSqlKind::Postgres, "app_role", "s3cr'et", "app_db");
        let all = stmts.join("\n");
        // The role is created + its attributes re-asserted, and granted CONNECT to the db.
        assert!(all.contains("CREATE ROLE \"app_role\" LOGIN"));
        assert!(all.contains("ALTER ROLE \"app_role\" WITH LOGIN"));
        assert!(all.contains("GRANT CONNECT ON DATABASE \"app_db\" TO \"app_role\""));
        // Locked down: explicitly non-superuser, no cluster-level reach, RLS-enforced.
        assert!(
            all.contains("NOSUPERUSER"),
            "role must be explicitly non-superuser"
        );
        assert!(all.contains("NOCREATEDB") && all.contains("NOCREATEROLE"));
        assert!(all.contains("NOBYPASSRLS"), "role must not bypass RLS");
        // Password is a single-quoted literal with the embedded quote doubled, never raw.
        assert!(
            all.contains("'s3cr''et'"),
            "password must be quoted, embedded quote doubled"
        );
        assert!(
            !all.contains("s3cr'et "),
            "the raw unescaped password must never appear"
        );
        // It provisions ONLY a login principal — no database/owner creation.
        assert!(!all.to_ascii_uppercase().contains("CREATE DATABASE"));
        assert!(!all.to_ascii_uppercase().contains("OWNER"));
    }

    /// `rls_app_role_name` (the single-mode RLS app role) is a valid, bounded identifier,
    /// DISTINCT from its base — even when the base equals the bootstrap superuser name
    /// (`database == user == "postgres"`), the digest keeps them apart so the runtime app role can
    /// never collide with the superuser it replaces.
    #[test]
    fn rls_app_role_name_is_bounded_and_distinct_from_base() {
        let r = rls_app_role_name("postgres");
        assert!(r.len() <= MAX_ROLE_IDENT_LEN, "over role cap: {r:?}");
        assert_ne!(
            r, "postgres",
            "must differ from the bootstrap superuser name"
        );
        // Deterministic + injective over the database name (distinct DBs ⇒ distinct roles).
        assert_eq!(r, rls_app_role_name("postgres"), "deterministic");
        assert_ne!(
            rls_app_role_name("appdb"),
            rls_app_role_name("other"),
            "distinct database names must yield distinct app roles"
        );
        // Valid identifier start (never digit-/pg_-leading; the superuser name `postgres` sanitizes
        // but the digest makes it distinct).
        assert!(
            !r.starts_with("pg_") && !r.as_bytes()[0].is_ascii_digit(),
            "valid identifier start: {r:?}"
        );
    }

    /// The MySQL path creates a locked `'<role>'@'%'` user with only `USAGE` (login, no
    /// schema rights), password quoted, and no database.
    #[test]
    fn ensure_login_role_ddl_mysql_is_login_only_and_quoted() {
        let stmts = ensure_login_role_ddl(ExternalSqlKind::Mysql, "app_role", "p'w", "app_db");
        let all = stmts.join("\n");
        assert!(all.contains("CREATE USER IF NOT EXISTS 'app_role'@'%'"));
        assert!(all.contains("GRANT USAGE ON *.* TO 'app_role'@'%'"));
        assert!(
            all.contains("'p''w'"),
            "password quoted, embedded quote doubled"
        );
        assert!(!all.to_ascii_uppercase().contains("ALL PRIVILEGES"));
        assert!(!all.to_ascii_uppercase().contains("CREATE DATABASE"));
    }

    /// `drop_login_role_ddl` reassigns/drops owned objects then `DROP ROLE IF EXISTS`
    /// (pg) / `DROP USER IF EXISTS` (mysql), all quoted — the idempotent inverse of ensure.
    #[test]
    fn drop_login_role_ddl_is_idempotent_and_quoted() {
        let pg = drop_login_role_ddl(ExternalSqlKind::Postgres, "app_role").join("\n");
        assert!(pg.contains("REASSIGN OWNED BY \"app_role\" TO CURRENT_USER"));
        assert!(pg.contains("DROP OWNED BY \"app_role\""));
        assert!(
            pg.contains("DROP ROLE IF EXISTS \"app_role\""),
            "role drop must be IF EXISTS (idempotent): {pg}"
        );
        let my = drop_login_role_ddl(ExternalSqlKind::Mysql, "app_role").join("\n");
        assert!(
            my.contains("DROP USER IF EXISTS 'app_role'@'%'"),
            "mysql user drop must be IF EXISTS + host-scoped: {my}"
        );
    }

    // ---- quoting ---------------------------------------------------------

    /// Identifier quoting doubles the embedded quote char and wraps, per engine.
    #[test]
    fn quote_ident_doubles_embedded_quote() {
        assert_eq!(quote_ident(ExternalSqlKind::Postgres, "a\"b"), "\"a\"\"b\"");
        assert_eq!(quote_ident(ExternalSqlKind::Postgres, "plain"), "\"plain\"");
        assert_eq!(quote_ident(ExternalSqlKind::Mysql, "a`b"), "`a``b`");
        assert_eq!(quote_ident(ExternalSqlKind::Mysql, "plain"), "`plain`");
    }

    /// Literal quoting doubles the embedded single quote and wraps. Backslash-free
    /// literals (every minted/hex value) keep the identical plain `'…'` form on both
    /// engines (no behavior change).
    #[test]
    fn quote_literal_doubles_embedded_quote() {
        for k in [ExternalSqlKind::Postgres, ExternalSqlKind::Mysql] {
            assert_eq!(quote_literal(k, "O'Brien"), "'O''Brien'");
            assert_eq!(quote_literal(k, "hex_pw"), "'hex_pw'");
            // The classic injection payload is neutralized (the closing quote is
            // doubled, so it stays inside the literal).
            assert_eq!(
                quote_literal(k, "'; DROP TABLE users; --"),
                "'''; DROP TABLE users; --'"
            );
        }
    }

    /// LOW-2: a backslash in a literal is made engine-safe so it can't escape the closing
    /// quote on MySQL (where `\` is a string escape by default). MySQL doubles the backslash
    /// inside a plain literal; Postgres switches to an `E'…'` escape string (doubling both),
    /// so the value is interpreted deterministically regardless of `standard_conforming_strings`.
    #[test]
    fn quote_literal_is_backslash_safe_per_engine() {
        // A value ending in a lone backslash — the MySQL break-out shape.
        assert_eq!(quote_literal(ExternalSqlKind::Mysql, "p\\"), "'p\\\\'");
        assert_eq!(quote_literal(ExternalSqlKind::Postgres, "p\\"), "E'p\\\\'");
        // Backslash + quote together: both are doubled, nothing escapes.
        assert_eq!(quote_literal(ExternalSqlKind::Mysql, "a\\'b"), "'a\\\\''b'");
        assert_eq!(
            quote_literal(ExternalSqlKind::Postgres, "a\\'b"),
            "E'a\\\\''b'"
        );
        // The adversarial MySQL break-out `\'; DROP ...` stays inside its literal (the
        // leading backslash is doubled, so the following quote is still a doubled data quote).
        let evil = "\\'; DROP TABLE users; --";
        let my = quote_literal(ExternalSqlKind::Mysql, evil);
        assert!(my.starts_with("'\\\\''") && my.ends_with('\''));
    }

    // ---- provision_ddl ---------------------------------------------------

    /// Postgres provisioning: correct ordering, the PUBLIC lockdown is present,
    /// the bare CREATE DATABASE is present, and names/passwords are quoted.
    #[test]
    fn provision_postgres_isolates_and_quotes() {
        let stmts = provision_ddl(
            ExternalSqlKind::Postgres,
            "appdb_acme",
            "appdb_acme_role",
            "deadbeef",
            "appdb_acme_owner",
            "0wnerpw",
            false,
        );
        let joined = stmts.join("\n");
        // The isolation core: PUBLIC stripped, both this tenant's roles admitted.
        assert!(
            joined.contains("REVOKE CONNECT ON DATABASE \"appdb_acme\" FROM PUBLIC"),
            "missing PUBLIC revoke:\n{joined}"
        );
        assert!(
            joined.contains("GRANT CONNECT ON DATABASE \"appdb_acme\" TO \"appdb_acme_owner\"")
        );
        assert!(joined.contains("GRANT CONNECT ON DATABASE \"appdb_acme\" TO \"appdb_acme_role\""));
        assert!(
            joined
                .contains("GRANT ALL PRIVILEGES ON DATABASE \"appdb_acme\" TO \"appdb_acme_role\"")
        );
        // Idempotent runtime-role create + password sync.
        assert!(joined.contains("pg_roles WHERE rolname = 'appdb_acme_role'"));
        assert!(joined.contains("CREATE ROLE \"appdb_acme_role\" LOGIN PASSWORD 'deadbeef'"));
        assert!(joined.contains("ALTER ROLE \"appdb_acme_role\" WITH LOGIN PASSWORD 'deadbeef'"));
        // The owner/DDL role is created NON-superuser and unable to create databases/roles, and
        // that posture is RE-asserted on ALTER (heals an older-version role). This is the load-
        // bearing confinement: a non-superuser owner cannot escape its own database.
        assert!(joined.contains("pg_roles WHERE rolname = 'appdb_acme_owner'"));
        assert!(joined.contains(
            "CREATE ROLE \"appdb_acme_owner\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD '0wnerpw'"
        ));
        assert!(joined.contains(
            "ALTER ROLE \"appdb_acme_owner\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD '0wnerpw'"
        ));
        // The database is owned by the OWNER role (not the runtime role), so migration-created
        // objects are owner-owned and the runtime role is a non-owner (RLS holds).
        assert!(joined.contains("CREATE DATABASE \"appdb_acme\" OWNER \"appdb_acme_owner\""));
        assert!(!joined.contains("CREATE DATABASE IF NOT EXISTS"));
        // Passwords are only ever quoted literals, never bare tokens.
        assert!(!joined.contains(" deadbeef"), "unquoted password leaked");
        assert!(
            !joined.contains(" 0wnerpw"),
            "unquoted owner password leaked"
        );
        // The owner role is never granted superuser anywhere in the provisioning DDL.
        for s in &stmts {
            if s.contains("appdb_acme_owner") {
                assert!(
                    !s.to_ascii_uppercase().contains(" SUPERUSER"),
                    "owner role must never be granted SUPERUSER: {s}"
                );
            }
        }

        // Ordering: runtime role, then owner role, then CREATE DATABASE, then the REVOKE lockdown.
        let idx = |needle: &str| stmts.iter().position(|s| s.contains(needle)).unwrap();
        assert!(idx("rolname = 'appdb_acme_role'") < idx("rolname = 'appdb_acme_owner'"));
        assert!(idx("rolname = 'appdb_acme_owner'") < idx("CREATE DATABASE"));
        assert!(idx("CREATE DATABASE") < idx("REVOKE CONNECT"));
    }

    /// MySQL provisioning: db-scoped GRANT (the isolation boundary), quoted
    /// user + password, and FLUSH PRIVILEGES present.
    #[test]
    fn provision_mysql_scoped_grant_and_quotes() {
        let stmts = provision_ddl(
            ExternalSqlKind::Mysql,
            "appdb_acme",
            "appdb_acme_role",
            "deadbeef",
            "appdb_acme_owner",
            "0wnerpw",
            false,
        );
        let joined = stmts.join("\n");
        assert!(joined.contains("CREATE DATABASE IF NOT EXISTS `appdb_acme`"));
        // MySQL Shared isolation is per-database `db.*` grants (no RLS owner/runtime split), so the
        // owner params are inert here — the tenant user already holds db-scoped DDL, bounded to its
        // own database (≤ project-owner). No separate owner role is created.
        assert!(
            !joined.contains("appdb_acme_owner"),
            "MySQL should not create an owner role"
        );
        assert!(
            joined.contains(
                "CREATE USER IF NOT EXISTS 'appdb_acme_role'@'%' IDENTIFIED BY 'deadbeef'"
            )
        );
        assert!(joined.contains("ALTER USER 'appdb_acme_role'@'%' IDENTIFIED BY 'deadbeef'"));
        // Grant is scoped to this database only.
        assert!(
            joined.contains("GRANT ALL PRIVILEGES ON `appdb_acme`.* TO 'appdb_acme_role'@'%'"),
            "missing db-scoped grant:\n{joined}"
        );
        assert!(joined.contains("FLUSH PRIVILEGES"));
        assert!(!joined.contains(" deadbeef"), "unquoted password leaked");
    }

    // ---- shared_default_db_connect_lockdown_ddl --------------------------

    /// The INFO-1 lockdown on the shared server's OWN default DB: PUBLIC is stripped, the
    /// superuser is re-admitted, the rls app role is re-admitted ONLY when the cell opts in, a
    /// stray role is NEVER admitted, and every admit precedes the revoke (no lock-out window).
    #[test]
    fn shared_default_connect_lockdown_admits_only_legitimate_roles() {
        // rls_session OFF: only the superuser is re-admitted, then PUBLIC is revoked. The rls app
        // role (which does not exist on an un-opted cell) is never referenced.
        let off = shared_default_db_connect_lockdown_ddl(
            ExternalSqlKind::Postgres,
            "shared_init_db",
            "postgres",
            false,
        );
        let joined = off.join("\n");
        assert!(
            joined.contains("GRANT CONNECT ON DATABASE \"shared_init_db\" TO \"postgres\""),
            "the bootstrap superuser must keep CONNECT:\n{joined}"
        );
        assert!(
            joined.contains("REVOKE CONNECT ON DATABASE \"shared_init_db\" FROM PUBLIC"),
            "PUBLIC's default connect grant must be stripped:\n{joined}"
        );
        assert!(
            !joined.contains("_rlsapp"),
            "an un-opted cell must not reference the rls app role (it does not exist):\n{joined}"
        );
        // Ordering: the superuser is admitted BEFORE PUBLIC is revoked (no lock-out window).
        let idx = |n: &str| off.iter().position(|s| s.contains(n)).unwrap();
        assert!(
            idx("GRANT CONNECT") < idx("REVOKE CONNECT"),
            "every admit must precede the PUBLIC revoke:\n{joined}"
        );

        // rls_session ON: the superuser AND the STABLE app role are both re-admitted before the
        // PUBLIC revoke, so the serve-as-non-superuser runtime keeps CONNECT.
        let on = shared_default_db_connect_lockdown_ddl(
            ExternalSqlKind::Postgres,
            "shared_init_db",
            "postgres",
            true,
        );
        let joined_on = on.join("\n");
        let app_role = rls_app_role_name("shared_init_db");
        assert!(
            joined_on.contains(&format!(
                "GRANT CONNECT ON DATABASE \"shared_init_db\" TO \"{app_role}\""
            )),
            "the opted-in cell must re-admit the rls app role:\n{joined_on}"
        );
        // Both admits precede the single revoke, which is last.
        assert_eq!(
            on.last().map(String::as_str),
            Some("REVOKE CONNECT ON DATABASE \"shared_init_db\" FROM PUBLIC;"),
            "the PUBLIC revoke must be the final statement:\n{joined_on}"
        );
        assert_eq!(
            on.iter().filter(|s| s.contains("REVOKE CONNECT")).count(),
            1,
            "exactly one PUBLIC revoke:\n{joined_on}"
        );

        // MySQL has no PUBLIC-connect default to strip → empty (no lockdown emitted).
        assert!(
            shared_default_db_connect_lockdown_ddl(
                ExternalSqlKind::Mysql,
                "shared_init_db",
                "root",
                true,
            )
            .is_empty(),
            "MySQL emits no CONNECT lockdown (no PUBLIC-connect default exists)"
        );
    }

    // ---- deprovision_ddl / rotate_ddl ------------------------------------

    /// Deprovision uses IF EXISTS guards on both engines.
    #[test]
    fn deprovision_is_guarded() {
        let pg = deprovision_ddl(ExternalSqlKind::Postgres, "appdb_acme", "appdb_acme_role");
        assert_eq!(
            pg,
            vec![
                "DROP DATABASE IF EXISTS \"appdb_acme\";".to_string(),
                "DROP ROLE IF EXISTS \"appdb_acme_role\";".to_string(),
            ]
        );
        let my = deprovision_ddl(ExternalSqlKind::Mysql, "appdb_acme", "appdb_acme_role");
        assert_eq!(
            my,
            vec![
                "DROP DATABASE IF EXISTS `appdb_acme`;".to_string(),
                "DROP USER IF EXISTS 'appdb_acme_role'@'%';".to_string(),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        );
    }

    /// Rotate emits only the password change (quoted), plus FLUSH on MySQL.
    #[test]
    fn rotate_changes_password_only() {
        let pg = rotate_ddl(ExternalSqlKind::Postgres, "appdb_acme_role", "cafef00d");
        assert_eq!(
            pg,
            vec!["ALTER ROLE \"appdb_acme_role\" WITH LOGIN PASSWORD 'cafef00d';".to_string()]
        );
        let my = rotate_ddl(ExternalSqlKind::Mysql, "appdb_acme_role", "cafef00d");
        assert_eq!(
            my,
            vec![
                "ALTER USER 'appdb_acme_role'@'%' IDENTIFIED BY 'cafef00d';".to_string(),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        );
    }

    /// The Postgres soft-delete DDL evicts sessions, renames the database aside
    /// (freeing the original name), and disables the role — in that order, quoted.
    #[test]
    fn soft_deprovision_renames_and_disables_in_order() {
        let stmts = soft_deprovision_ddl(
            "appdb_acme",
            "appdb_acme__deleted_1700000000",
            "appdb_acme_role",
        );
        assert_eq!(
            stmts,
            vec![
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'appdb_acme';".to_string(),
                "ALTER DATABASE \"appdb_acme\" RENAME TO \"appdb_acme__deleted_1700000000\";".to_string(),
                "ALTER ROLE \"appdb_acme_role\" NOLOGIN;".to_string(),
            ]
        );
        let joined = stmts.join("\n");
        // Soft delete NEVER drops — the data survives the grace window.
        assert!(
            !joined.to_ascii_uppercase().contains("DROP DATABASE"),
            "soft delete must not DROP the database:\n{joined}"
        );
        assert!(!joined.to_ascii_uppercase().contains("DROP ROLE"));
    }

    /// [`bounded_aside_db_name`]: a SHORT base is byte-identical to the naive join; a base AT the
    /// 63-byte cap is bounded by truncating the PREFIX while keeping the FULL `{marker}{suffix}`
    /// tail — so the result is ≤ 63 bytes AND distinct from the base (the collapse-to-live fix).
    #[test]
    fn bounded_aside_db_name_prevents_the_collapse() {
        // Short: unchanged.
        assert_eq!(
            bounded_aside_db_name("appdb_acme", "__deleted_", "1700000000"),
            "appdb_acme__deleted_1700000000",
        );
        // A base already AT the 63-byte cap — exactly what `tenant_db_name` can produce for a long
        // tenant. The naive `format!("{base}__deleted_{ts}")` would be > 63 bytes; Postgres would
        // truncate it back to its first 63 bytes = the base itself, so `ALTER DATABASE base RENAME
        // TO <that>` renames the db to ITSELF → `database "base" already exists`. The bounded name
        // must avoid that.
        let base = tenant_db_name(
            "appdb",
            &sanitize_ident("a-very-long-tenant-project-name-xyz"),
        );
        assert_eq!(
            base.len(),
            MAX_IDENT_LEN,
            "precondition: base is at the cap"
        );
        let aside = bounded_aside_db_name(&base, "__deleted_", "1700000000");
        assert!(
            aside.len() <= PG_NAMEDATALEN_MINUS_1,
            "aside must fit NAMEDATALEN, got {} bytes: {aside}",
            aside.len()
        );
        assert!(
            aside.ends_with("__deleted_1700000000"),
            "the distinguisher tail must be preserved intact: {aside}"
        );
        assert_ne!(
            aside, base,
            "the aside must never collapse back to the live name"
        );
        // Distinct per suffix (never collides across deletes).
        let other = bounded_aside_db_name(&base, "__deleted_", "1700000099");
        assert_ne!(
            aside, other,
            "distinct timestamps give distinct aside names"
        );
    }

    /// Recovery reverses the soft delete: rename back to the original + re-enable
    /// login, in that order.
    #[test]
    fn recover_soft_deprovision_reverses_rename_and_login() {
        let stmts = recover_soft_deprovision_ddl(
            "appdb_acme__deleted_1700000000",
            "appdb_acme",
            "appdb_acme_role",
        );
        assert_eq!(
            stmts,
            vec![
                "ALTER DATABASE \"appdb_acme__deleted_1700000000\" RENAME TO \"appdb_acme\";"
                    .to_string(),
                "ALTER ROLE \"appdb_acme_role\" LOGIN;".to_string(),
            ]
        );
    }

    /// A malicious password can't escape its literal in any emitted statement.
    #[test]
    fn malicious_password_is_neutralized() {
        let evil = "'; DROP DATABASE postgres; --";
        for stmts in [
            provision_ddl(
                ExternalSqlKind::Postgres,
                "appdb_x",
                "appdb_x_role",
                evil,
                "appdb_x_owner",
                evil,
                false,
            ),
            provision_ddl(
                ExternalSqlKind::Mysql,
                "appdb_x",
                "appdb_x_role",
                evil,
                "appdb_x_owner",
                evil,
                false,
            ),
            rotate_ddl(ExternalSqlKind::Postgres, "appdb_x_role", evil),
            rotate_ddl(ExternalSqlKind::Mysql, "appdb_x_role", evil),
        ] {
            for s in stmts {
                // If the payload appears at all, its leading quote must be
                // doubled (`''; DROP ...`), i.e. it stayed inside the literal.
                if s.contains("DROP DATABASE postgres") {
                    assert!(
                        s.contains("''; DROP DATABASE postgres; --"),
                        "password broke out of its literal: {s}"
                    );
                }
            }
        }
    }

    /// Pin the derived-identifier digest to a known SHA-256 vector so a refactor
    /// (e.g. swapping the hash or its truncation width) can't silently shift a
    /// tenant's database/role name between binary versions.
    #[test]
    fn digest_suffix_is_pinned() {
        // Full SHA-256("appdb") is
        // 6f6115c972bf4b6e742ac51d4a2329d0d2c2e4d6269400191d88007c48be798b; we keep
        // the leading 128 bits (0x6f6115c972bf4b6e742ac51d4a2329d0) and encode them in
        // base-36, left-padded to 25 chars.
        assert_eq!(hash_suffix("appdb"), "6ldpyd2wfh6vhvqhj6s5o6hg0");
        // Therefore the whole identifier for a clean name is fully determined.
        assert_eq!(sanitize_ident("appdb"), "appdb_6ldpyd2wfh6vhvqhj6s5o6hg0");
    }

    // ---- dynamic (per-replica) role name + mint/drop DDL -----------------

    /// A dynamic role name is derived from `(base, tenant_ident, instance_id)`, stays
    /// within the MySQL 32-char user cap, is safe-charset, never digit-/`pg_`-leads, and
    /// is DISTINCT from the static runtime role, the owner role, the ensure-user role, and
    /// the database name of the same tenant — the distinctness that keeps a dropped dynamic
    /// role from ever colliding with (and clobbering) a persistent identity.
    #[test]
    fn dynamic_role_name_is_bounded_distinct_and_safe() {
        let ident = sanitize_ident("acme");
        let d0 = dynamic_role_name("pg", &ident, "acme-web-0");
        // Fits the tightest engine (MySQL user) cap, safe charset, not reserved/digit-leading.
        assert!(d0.len() <= MAX_ROLE_IDENT_LEN, "dyn role over cap: {d0}");
        assert!(!d0.starts_with("pg_"), "reserved pg_ prefix: {d0}");
        assert!(!d0.as_bytes()[0].is_ascii_digit(), "digit-leading: {d0}");
        assert!(
            d0.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        );
        // Distinct from every persistent identity of the SAME tenant (carried by the digest).
        assert_ne!(d0, tenant_role_name("pg", &ident));
        assert_ne!(d0, tenant_owner_role_name("pg", &ident));
        assert_ne!(d0, ensure_user_role_name("pg", &ident, "web"));
        assert_ne!(d0, tenant_db_name("appdb", &ident));
        // Distinct PER REPLICA: a second replica of the same workload gets a different role.
        assert_ne!(d0, dynamic_role_name("pg", &ident, "acme-web-1"));
        // Deterministic for a given replica (idempotent mint/drop key).
        assert_eq!(d0, dynamic_role_name("pg", &ident, "acme-web-0"));
        // Even a long instance id (truncates the body) stays distinct via the digest.
        let long_a = dynamic_role_name("pg", &ident, &format!("{}-0", "z".repeat(60)));
        let long_b = dynamic_role_name("pg", &ident, &format!("{}-1", "z".repeat(60)));
        assert_ne!(long_a, long_b, "long instance ids collided");
        assert!(long_a.len() <= MAX_ROLE_IDENT_LEN);
    }

    /// Postgres mint DDL: the load-bearing ownership-transfer mechanism is present and in
    /// order — membership, then `SET role = '<owner>'`, then the CONNECT grant — the role
    /// is locked down (non-superuser, no cluster reach, RLS-subject), and names/passwords
    /// are quoted. MUTATION: dropping the `SET role` statement (so the dynamic role creates
    /// objects as ITSELF — the orphaning hazard) MUST fail this test.
    #[test]
    fn mint_dynamic_role_postgres_operates_as_owner_and_is_locked_down() {
        let stmts = mint_dynamic_role_ddl(
            ExternalSqlKind::Postgres,
            "appdb_acme",
            "appdb_acme_owner",
            "appdb_acme_d_acme_web_0",
            "deadbeef",
            None,
        );
        let joined = stmts.join("\n");
        // The ownership-transfer core: membership + operate-AS-owner via the `role` GUC, the
        // owner quoted as a STRING LITERAL (not an identifier) in the SET value.
        assert!(
            joined.contains("GRANT \"appdb_acme_owner\" TO \"appdb_acme_d_acme_web_0\""),
            "missing owner membership:\n{joined}"
        );
        assert!(
            joined.contains("ALTER ROLE \"appdb_acme_d_acme_web_0\" SET role = 'appdb_acme_owner'"),
            "missing the operate-AS-owner SET role GUC (string-literal owner):\n{joined}"
        );
        // Admitted to the PUBLIC-locked tenant database.
        assert!(
            joined.contains(
                "GRANT CONNECT ON DATABASE \"appdb_acme\" TO \"appdb_acme_d_acme_web_0\""
            )
        );
        // Locked down exactly like the owner/runtime roles: no cluster-level reach, RLS-subject.
        assert!(joined.contains("CREATE ROLE \"appdb_acme_d_acme_web_0\" LOGIN NOSUPERUSER"));
        assert!(joined.contains("NOCREATEDB") && joined.contains("NOCREATEROLE"));
        assert!(
            joined.contains("NOBYPASSRLS"),
            "dynamic role must not bypass RLS"
        );
        // MEDIUM-1: NOINHERIT on BOTH the create and the re-assert, so membership alone grants
        // the dynamic role nothing — owner authority flows only through the SET role GUC, and
        // `SET ROLE NONE` cannot create an owner-orphan. Present on the create AND the ALTER.
        assert!(
            joined.contains(
                "CREATE ROLE \"appdb_acme_d_acme_web_0\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT PASSWORD"
            ),
            "the dynamic role must be minted NOINHERIT:\n{joined}"
        );
        assert!(
            joined.contains(
                "ALTER ROLE \"appdb_acme_d_acme_web_0\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT PASSWORD"
            ),
            "the re-assert must also carry NOINHERIT:\n{joined}"
        );
        assert!(
            !joined.to_ascii_uppercase().contains(" SUPERUSER"),
            "dynamic role must never be SUPERUSER:\n{joined}"
        );
        // Password only ever a quoted literal, never a bare token.
        assert!(!joined.contains(" deadbeef"), "unquoted password leaked");
        assert!(joined.contains("PASSWORD 'deadbeef'"));
        // Ordering: create/alter, THEN membership, THEN SET role, THEN CONNECT.
        let idx = |needle: &str| stmts.iter().position(|s| s.contains(needle)).unwrap();
        assert!(idx("CREATE ROLE") < idx("GRANT \"appdb_acme_owner\" TO"));
        assert!(idx("GRANT \"appdb_acme_owner\" TO") < idx("SET role ="));
        assert!(idx("SET role =") < idx("GRANT CONNECT ON DATABASE"));
    }

    /// Postgres clean-drop DDL: evict the role's live sessions first
    /// (`pg_terminate_backend … WHERE usename = <dyn>`, so a session that already ran
    /// `SET role = <owner>` cannot retain owner access past the drop), then
    /// `REASSIGN OWNED … TO <owner>` (safety net, to the STABLE OWNER — NOT the superuser),
    /// then `DROP OWNED`, then `DROP ROLE IF EXISTS`, in that order, quoted. MUTATION: dropping
    /// the terminate or the REASSIGN step, or reassigning to the superuser instead of the
    /// owner, changes this structure and fails the ordering/owner asserts.
    #[test]
    fn drop_dynamic_role_postgres_reassigns_to_owner_then_drops_cleanly() {
        let stmts = drop_dynamic_role_ddl(
            ExternalSqlKind::Postgres,
            "appdb_acme_d_acme_web_0",
            "appdb_acme_owner",
        );
        assert_eq!(
            stmts,
            vec![
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                 WHERE usename = 'appdb_acme_d_acme_web_0';"
                    .to_string(),
                "REASSIGN OWNED BY \"appdb_acme_d_acme_web_0\" TO \"appdb_acme_owner\";"
                    .to_string(),
                "DROP OWNED BY \"appdb_acme_d_acme_web_0\";".to_string(),
                "DROP ROLE IF EXISTS \"appdb_acme_d_acme_web_0\";".to_string(),
            ]
        );
        // Live sessions are evicted FIRST (the role may already have `SET role = <owner>`).
        assert!(
            stmts[0].contains("pg_terminate_backend") && stmts[0].contains("usename ="),
            "must terminate the dynamic role's backends before dropping it"
        );
        // The safety net reassigns to the OWNER, never the superuser (CURRENT_USER) — so an
        // escaped object lands with the stable owner, not the cluster superuser.
        assert!(
            !stmts[1].contains("CURRENT_USER") && stmts[1].contains("REASSIGN OWNED"),
            "must reassign to the owner, not the superuser"
        );
    }

    /// MySQL mint/drop: grant-based, scoped to `<db>.*` (the isolation boundary, DDL
    /// included), NO owner role (no object ownership), dropped cleanly with `DROP USER`.
    #[test]
    fn mint_and_drop_dynamic_role_mysql_is_grant_based_and_scoped() {
        let mint = mint_dynamic_role_ddl(
            ExternalSqlKind::Mysql,
            "appdb_acme",
            "ignored_owner",
            "appdb_acme_d0",
            "deadbeef",
            None,
        )
        .join("\n");
        assert!(
            mint.contains("CREATE USER IF NOT EXISTS 'appdb_acme_d0'@'%' IDENTIFIED BY 'deadbeef'")
        );
        assert!(
            mint.contains("GRANT ALL PRIVILEGES ON `appdb_acme`.* TO 'appdb_acme_d0'@'%'"),
            "mysql dynamic grant must be scoped to the tenant db only:\n{mint}"
        );
        assert!(mint.contains("FLUSH PRIVILEGES"));
        // MySQL has no object ownership, so the owner role never appears + there is no SET ROLE.
        assert!(
            !mint.contains("ignored_owner"),
            "mysql mint must not reference an owner role"
        );
        assert!(!mint.to_ascii_uppercase().contains("SET ROLE"));
        assert!(!mint.contains(" deadbeef"), "unquoted password leaked");

        let drop = drop_dynamic_role_ddl(ExternalSqlKind::Mysql, "appdb_acme_d0", "ignored_owner");
        assert_eq!(
            drop,
            vec![
                "DROP USER IF EXISTS 'appdb_acme_d0'@'%';".to_string(),
                "FLUSH PRIVILEGES;".to_string(),
            ]
        );
    }

    /// A malicious password/owner can't escape its literal in any emitted dynamic-cred
    /// statement (defense-in-depth, mirroring the provision/rotate payload test).
    #[test]
    fn dynamic_role_ddl_neutralizes_injection() {
        let evil = "'; DROP DATABASE postgres; --";
        for stmts in [
            mint_dynamic_role_ddl(ExternalSqlKind::Postgres, "db", "own", "dyn", evil, None),
            mint_dynamic_role_ddl(ExternalSqlKind::Mysql, "db", "own", "dyn", evil, None),
        ] {
            for s in stmts {
                if s.contains("DROP DATABASE postgres") {
                    assert!(
                        s.contains("''; DROP DATABASE postgres; --"),
                        "password broke out of its literal: {s}"
                    );
                }
            }
        }

        // LOW-2 backslash case: a payload LEADING with a backslash is the MySQL break-out
        // shape (`\` escapes the quote that would otherwise double-close the literal). The
        // backslash must be doubled so the following quote stays a data quote — on BOTH
        // engines — and the injection text can never reach statement level.
        let evil_bs = "\\'; DROP DATABASE postgres; --";
        for (kind, pre) in [
            (ExternalSqlKind::Postgres, "E'\\\\''"),
            (ExternalSqlKind::Mysql, "'\\\\''"),
        ] {
            for s in mint_dynamic_role_ddl(kind, "db", "own", "dyn", evil_bs, None) {
                if s.contains("DROP DATABASE postgres") {
                    assert!(
                        s.contains(&format!("{pre}; DROP DATABASE postgres; --")),
                        "backslash payload broke out of its literal on {kind:?}: {s}"
                    );
                }
            }
        }
    }

    // ---- container RLS fencing (v0.53.0) ---------------------------------

    fn pg_provision(rls_session: bool) -> Vec<String> {
        provision_ddl(
            ExternalSqlKind::Postgres,
            "appdb_acme",
            "appdb_acme_role",
            "deadbeef",
            "appdb_acme_owner",
            "0wnerpw",
            rls_session,
        )
    }

    /// `provision_ddl` with `rls_session` APPENDS the FORCE-on-ENABLE event trigger (the
    /// `SECURITY DEFINER` function pinned + owned by the per-tenant owner, the idempotent
    /// re-create, the trigger on CREATE/ALTER TABLE) and ONLY appends — the lockdown DDL is
    /// unchanged. MUTATION: dropping the `stmts.extend(...)` leaves the trigger absent and fails
    /// the `CREATE EVENT TRIGGER` / `FORCE ROW LEVEL SECURITY` asserts.
    #[test]
    fn provision_postgres_rls_fencing_appends_force_event_trigger() {
        let off = pg_provision(false);
        let on = pg_provision(true);
        // OFF: no event-trigger DDL at all (default off ⇒ byte-identical to pre-feature output).
        let off_join = off.join("\n");
        assert!(
            !off_join.contains("boatramp_force_rls")
                && !off_join.to_ascii_uppercase().contains("EVENT TRIGGER"),
            "fencing OFF must emit NO event-trigger DDL:\n{off_join}"
        );
        // ON only APPENDS: the OFF statements are an unchanged prefix of ON.
        assert_eq!(
            &on[..off.len()],
            &off[..],
            "fencing must ONLY append — the lockdown DDL is unchanged"
        );
        let tail = on[off.len()..].join("\n");
        assert!(
            tail.contains("CREATE OR REPLACE FUNCTION boatramp_force_rls()"),
            "missing the SECURITY DEFINER function:\n{tail}"
        );
        assert!(
            tail.contains("SECURITY DEFINER SET search_path = pg_catalog, pg_temp"),
            "the definer's search_path must be pinned:\n{tail}"
        );
        assert!(
            tail.contains("FORCE ROW LEVEL SECURITY"),
            "the trigger must FORCE RLS:\n{tail}"
        );
        // The SECURITY DEFINER function runs as the PER-TENANT OWNER (the only interpolation).
        assert!(
            tail.contains("ALTER FUNCTION boatramp_force_rls() OWNER TO \"appdb_acme_owner\""),
            "the definer function must be owned by the per-tenant owner:\n{tail}"
        );
        assert!(tail.contains("DROP EVENT TRIGGER IF EXISTS boatramp_force_rls_trg"));
        assert!(
            tail.contains("CREATE EVENT TRIGGER boatramp_force_rls_trg ON ddl_command_end")
                && tail.contains("WHEN TAG IN ('ALTER TABLE', 'CREATE TABLE')"),
            "missing the event trigger:\n{tail}"
        );
        // Surgical, not blanket: the guard only touches a table that already enabled RLS.
        assert!(tail.contains("relrowsecurity AND NOT relforcerowsecurity"));
    }

    /// RLS fencing is Postgres-only: MySQL provisioning is identical on and off, and the
    /// event-trigger builder is empty for MySQL.
    #[test]
    fn provision_mysql_rls_fencing_is_noop() {
        let off = provision_ddl(
            ExternalSqlKind::Mysql,
            "appdb_acme",
            "appdb_acme_role",
            "deadbeef",
            "appdb_acme_owner",
            "0wnerpw",
            false,
        );
        let on = provision_ddl(
            ExternalSqlKind::Mysql,
            "appdb_acme",
            "appdb_acme_role",
            "deadbeef",
            "appdb_acme_owner",
            "0wnerpw",
            true,
        );
        assert_eq!(off, on, "RLS fencing must be a no-op on MySQL provision");
        assert!(force_rls_event_trigger_ddl(ExternalSqlKind::Mysql, "appdb_acme_owner").is_empty());
    }

    /// The retroactive FORCE-sweep (Security FINDING 1): Postgres emits a single idempotent DO block
    /// that FORCEs every `ENABLE`-not-`FORCE` table (fully `pg_catalog`-qualified so a mutated
    /// search_path can't redirect it); MySQL is a no-op. The count-query constant targets exactly
    /// the `relrowsecurity AND NOT relforcerowsecurity` population the sweep clears.
    #[test]
    fn force_rls_sweep_is_postgres_only_and_pg_catalog_qualified() {
        assert!(force_rls_sweep_ddl(ExternalSqlKind::Mysql).is_empty());
        let pg = force_rls_sweep_ddl(ExternalSqlKind::Postgres);
        assert_eq!(pg.len(), 1, "a single DO-block sweep statement");
        let s = &pg[0];
        assert!(s.contains("FORCE ROW LEVEL SECURITY"), "it FORCEs tables");
        assert!(
            s.contains("relrowsecurity AND NOT relforcerowsecurity"),
            "it targets exactly the ENABLE-not-FORCE population"
        );
        assert!(
            s.contains("pg_catalog.pg_class") && s.contains("pg_catalog.format"),
            "fully pg_catalog-qualified against search_path redirection: {s}"
        );
        assert!(
            RLS_ENABLE_NOT_FORCE_COUNT_SQL.contains("relrowsecurity AND NOT relforcerowsecurity"),
            "the assert backstop counts the same ENABLE-not-FORCE population"
        );
    }

    fn tenant_fencing() -> RlsFencing {
        RlsFencing {
            tenant_guc: "app.tenant_id".to_string(),
            tenant_value: "acme".to_string(),
            session_guc: None,
            session_value: None,
            kind_guc: None,
            kind_value: None,
        }
    }

    /// `mint_dynamic_role_ddl` with the fencing config bakes the tenant as a role-default GUC
    /// (`ALTER ROLE … SET "app.tenant_id" = 'acme'`) AFTER the operate-as-owner `SET role` and
    /// before the CONNECT grant; the optional session / class axes are baked only when a name
    /// AND value are both present. WITHOUT fencing the DDL is byte-identical to pre-feature.
    /// MUTATION: dropping the baked tenant GUC (so an unset `app.tenant_id` ⇒ FORCE RLS hides
    /// every row for the ORM/migrate connection) fails the `SET "app.tenant_id"` assert.
    #[test]
    fn mint_postgres_rls_fencing_bakes_role_default_gucs() {
        let off = mint_dynamic_role_ddl(
            ExternalSqlKind::Postgres,
            "appdb_acme",
            "appdb_acme_owner",
            "appdb_acme_d0",
            "deadbeef",
            None,
        );
        let fencing = tenant_fencing();
        let on = mint_dynamic_role_ddl(
            ExternalSqlKind::Postgres,
            "appdb_acme",
            "appdb_acme_owner",
            "appdb_acme_d0",
            "deadbeef",
            Some(&fencing),
        );
        // WITHOUT fencing: no baked GUC anywhere.
        assert!(
            !off.join("\n").contains("app.tenant_id"),
            "no fencing ⇒ no baked tenant GUC"
        );
        let on_join = on.join("\n");
        // WITH fencing: the tenant GUC is baked, name as a quoted identifier + value as a literal.
        assert!(
            on_join.contains("ALTER ROLE \"appdb_acme_d0\" SET \"app.tenant_id\" = 'acme'"),
            "missing the baked tenant role-default GUC:\n{on_join}"
        );
        // Ordering: SET role BEFORE the baked tenant GUC BEFORE the CONNECT grant.
        let idx = |needle: &str| on.iter().position(|s| s.contains(needle)).unwrap();
        assert!(idx("SET role =") < idx("SET \"app.tenant_id\" ="));
        assert!(idx("SET \"app.tenant_id\" =") < idx("GRANT CONNECT ON DATABASE"));
        // Removing ONLY the baked GUC line recovers the exact fencing-off output (pure insert).
        let on_wo_guc: Vec<String> = on
            .iter()
            .filter(|s| !s.contains("SET \"app.tenant_id\""))
            .cloned()
            .collect();
        assert_eq!(
            on_wo_guc, off,
            "fencing must ONLY insert the role-default GUC; every other statement is unchanged"
        );

        // The optional session / principal-class axes bake only when name AND value are present.
        let full = RlsFencing {
            session_guc: Some("app.session_id".to_string()),
            session_value: Some("sess-1".to_string()),
            kind_guc: Some("app.principal_kind".to_string()),
            kind_value: Some("tenant".to_string()),
            ..tenant_fencing()
        };
        let full_join = mint_dynamic_role_ddl(
            ExternalSqlKind::Postgres,
            "appdb_acme",
            "appdb_acme_owner",
            "appdb_acme_d0",
            "deadbeef",
            Some(&full),
        )
        .join("\n");
        assert!(full_join.contains("SET \"app.session_id\" = 'sess-1'"));
        assert!(full_join.contains("SET \"app.principal_kind\" = 'tenant'"));
        // A name without a value (or vice-versa) is NOT baked.
        let name_only = RlsFencing {
            session_guc: Some("app.session_id".to_string()),
            session_value: None,
            ..tenant_fencing()
        };
        let name_only_join = mint_dynamic_role_ddl(
            ExternalSqlKind::Postgres,
            "appdb_acme",
            "appdb_acme_owner",
            "appdb_acme_d0",
            "deadbeef",
            Some(&name_only),
        )
        .join("\n");
        assert!(
            !name_only_join.contains("app.session_id"),
            "a session GUC name with no value must not be baked:\n{name_only_join}"
        );
    }

    /// RLS fencing is Postgres-only: a MySQL mint with fencing is identical to one without.
    #[test]
    fn mint_mysql_rls_fencing_is_noop() {
        let fencing = tenant_fencing();
        let off = mint_dynamic_role_ddl(
            ExternalSqlKind::Mysql,
            "appdb_acme",
            "ignored",
            "appdb_acme_d0",
            "deadbeef",
            None,
        );
        let on = mint_dynamic_role_ddl(
            ExternalSqlKind::Mysql,
            "appdb_acme",
            "ignored",
            "appdb_acme_d0",
            "deadbeef",
            Some(&fencing),
        );
        assert_eq!(off, on, "RLS fencing must be a no-op on MySQL mint");
    }

    /// A malicious tenant VALUE stays inside its string literal, and a malicious GUC NAME stays a
    /// single quoted identifier (embedded `"` doubled) — the fencing values are operator/host-
    /// derived, but quoted defensively regardless.
    #[test]
    fn mint_rls_fencing_neutralizes_injection() {
        let evil_val = RlsFencing {
            tenant_value: "'; DROP DATABASE postgres; --".to_string(),
            ..tenant_fencing()
        };
        for s in mint_dynamic_role_ddl(
            ExternalSqlKind::Postgres,
            "db",
            "own",
            "dyn",
            "pw",
            Some(&evil_val),
        ) {
            if s.contains("DROP DATABASE postgres") {
                assert!(
                    s.contains("''; DROP DATABASE postgres; --"),
                    "tenant value broke out of its literal: {s}"
                );
            }
        }
        let evil_name = RlsFencing {
            tenant_guc: "app\".tenant".to_string(),
            ..tenant_fencing()
        };
        for s in mint_dynamic_role_ddl(
            ExternalSqlKind::Postgres,
            "db",
            "own",
            "dyn",
            "pw",
            Some(&evil_name),
        ) {
            if s.contains("SET \"app") {
                assert!(
                    s.contains("SET \"app\"\".tenant\" ="),
                    "GUC name must stay a single quoted identifier (embedded quote doubled): {s}"
                );
            }
        }
    }
}
