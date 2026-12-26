//! Projects (= **Workspaces**): the owning boundary for a set of sites,
//! functions, and compute workloads, plus shared config/secrets. A Project is
//! content-addressed and atomically activated exactly like a site deployment — an
//! immutable `projectver/<hash>` spec body, a mutable `projectmeta/<name>` pointer, and
//! a bounded history ring for rollback — so the CLI, control plane, and store agree on
//! one wire shape.
//!
//! Every site/function/compute resource lives under the `project/<name>/…` key prefix
//! (see [`resource_prefix`]) — that prefix *is* the authoritative membership statement,
//! and it is what every guard consults (e.g. `delete_project` refuses a non-empty
//! project by scanning the prefix).
//!
//! A global reverse index `owner/<kind>/<name>` → project (see [`owner_key`]) is
//! **built once by the migration** as a derived lookup hint. It is **not** currently
//! maintained on create/delete, and no code consults it for an authorization or
//! uniqueness decision — so it can drift and must **not** be treated as an enforced
//! single-membership guard. Make it a maintained derived index (written/deleted in the
//! same batch as each resource) before relying on it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::manifest::sha256_hex;

/// The reserved project every pre-project resource migrates into, and the default a
/// CLI user who never names a project targets. This is the **only** place the literal
/// is written (everything else references this constant).
pub const DEFAULT_PROJECT: &str = "default";

/// The reserved first scope segment of every FUNCTION's data-plane keyspace: a function's base is
/// `fn/<name>`, so its project-qualified keys are `{family}{project}/fn/<name>/…`.
pub const FUNCTION_SCOPE_PREFIX: &str = "fn";

/// The reserved first scope segment of the shared project-BUS keyspace: bus topics are
/// `project.qualified("bus")` → `{family}{project}/bus/<topic>/…` (bare `bus/<topic>` for the
/// pre-re-home default project).
pub const BUS_SCOPE_PREFIX: &str = "bus";

/// Every FIXED data-plane scope-prefix literal — a base segment written as a constant (not a dynamic
/// site/compute/function name) in a `ProjectRef::qualified(..)` call. Because each occupies the same
/// position as a PROJECT name in a bare (pre-re-home) default scope (`{family}{prefix}/…`), a tenant
/// project literally named like one would commingle with every project's `{prefix}/…` keyspace and,
/// pre-re-home, shadow the default project's own (Security LOW-1 / LOW-1b). So each is reserved as a
/// project name at project-create, exactly as [`DEFAULT_PROJECT`] is. SINGLE SOURCE OF TRUTH — both
/// the create-gate and the migration's collision scan iterate this, so they can't drift. Re-confirm
/// this set against the `.qualified("<literal>")` / `.qualified(&format!("<literal>/…"))` callers
/// whenever a new fixed base is introduced (currently exactly `fn` + `bus`).
pub const RESERVED_SCOPE_PREFIXES: &[&str] = &[FUNCTION_SCOPE_PREFIX, BUS_SCOPE_PREFIX];

/// Project names reserved because they are an internal-DNS label of their own: a compute
/// workload's internal name is `<workload>.<project>.<domain>`, so a project named like one of
/// these would have its workloads' names taken over. Currently exactly
/// [`SHARED_DB_LABEL`](crate::compute::SHARED_DB_LABEL) (`<alias>.shared.<domain>`, the database
/// relay's names for shared managed-database servers). Refused at project create and import.
pub const RESERVED_DNS_LABELS: &[&str] = &[crate::compute::SHARED_DB_LABEL];

/// Why `name` cannot be a new project's name (beyond the slug rule): `None` when it can.
/// The single gate both the create and the import surfaces call.
#[must_use]
pub fn reserved_project_name(name: &str) -> Option<String> {
    if name == DEFAULT_PROJECT {
        return Some(format!("project {name:?} is reserved"));
    }
    if RESERVED_SCOPE_PREFIXES.contains(&name) {
        return Some(format!(
            "project {name:?} is reserved (it is a reserved data-plane scope prefix `{name}/`)"
        ));
    }
    if RESERVED_DNS_LABELS.contains(&name) {
        return Some(format!(
            "project {name:?} is reserved (`<server>.{name}.<domain>` names shared managed \
             databases, so its workloads' internal names `<workload>.{name}.<domain>` would be \
             taken over)"
        ));
    }
    None
}

/// The reserved real name of the **default SQL database binding** — the binding a
/// guest opens as `sql.open("")` and an operator/CLI addresses as `--db default`.
///
/// Historically the default binding was keyed by the *empty string* (`""`), which is
/// not a valid URL path segment (it collapses `/api/sql//exec` to a `//` and cannot be
/// typed on the CLI). As of v0.5.0 the config `DEFAULT` env token and the CLI `--db`
/// default both resolve to this reserved name, so every db-name ingress carries a
/// non-empty, path-segment-safe identifier that passes
/// [`validate_resource_name`]`("database", …)`. The guest-facing empty-name contract
/// (`sql.open("")` = the default DB) is preserved by aliasing `""` ⇄ this name at the
/// backend-resolution boundary, so no guest change is required. This is the **only**
/// place the literal is written.
pub const DEFAULT_DB_NAME: &str = "default";

/// The one-line cure appended to an **empty** (`""`) db-name rejection, at every
/// surface that screens a db name (the CLI `--db`, the control-plane `{db}` body).
/// The empty name is the single most common v0.5.0 upgrade snag — the legacy default
/// binding was keyed by the empty string — so the rejection points straight at the
/// new name instead of leaving the operator to guess. Kept next to [`DEFAULT_DB_NAME`]
/// so the two never drift.
pub const EMPTY_DB_NAME_CURE: &str =
    "the default database is now named `default` — use `--db default`";

/// The one-line cure appended to a **non-conforming resource name** rejection at every
/// operator / CLI / config-load surface (never on a guest path). v0.7.0 tightened the
/// resource-name rule from a path-traversal denylist to a strict slug allowlist
/// ([`is_valid_resource_slug`]), so a name that used to load (e.g. `${PROJECT}`) is now
/// refused; this points the operator straight at the discovery + fix flow instead of
/// leaving them to guess. Kept next to [`EMPTY_DB_NAME_CURE`] so the two never drift.
pub const INVALID_NAME_CURE: &str = "this identifier is no longer accepted (v0.7.0 tightened name validation); run \
     'boatramp project doctor' to list non-conforming names and their fix";

/// Maximum length, in bytes, of a project/site/function/compute/workflow name.
/// Matches the tightest SQL identifier limit (Postgres `NAMEDATALEN - 1 = 63`)
/// so a name can be folded into a per-tenant database identifier without forcing
/// pathological truncation. Longer than any realistic human-chosen name.
///
/// Defined here (the lowest crate) so the slug rule ([`is_valid_resource_slug`]) can
/// reference it and both `boatramp-core`'s `validate_resource_name` and
/// `boatramp-types`'s authz-match backstop share the one bound. Re-exported from
/// `boatramp_core::project` (via `pub use boatramp_types::project::*`).
pub const MAX_RESOURCE_NAME_LEN: usize = 63;

/// The positive-rule reason for any name that is not a valid slug — a single
/// human-readable statement of the whole allowlist. Shared by
/// `boatramp_core::project::validate_resource_name` and the operator-facing surfaces.
pub const INVALID_NAME_REASON: &str = "must be a valid slug: start and end with a letter or digit; interior may add '_', '-'; 1-63 bytes";

/// The v0.7.0 **ASCII strict single-label slug** predicate: `true` IFF `value`
/// matches `^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?$` and is 1–[`MAX_RESOURCE_NAME_LEN`]
/// bytes.
///
/// This is the one canonical resource-identifier rule, defined in the lowest crate so
/// every layer shares it with no drift:
/// - `boatramp_core::project::validate_resource_name` wraps it with the `kind`/`reason`
///   error struct at every operator / control-plane / URL-path ingress;
/// - the authz-match backstop (`authz::target_matches`) uses it directly to fail closed
///   on a non-conforming token target that predates this change or was minted offline.
///
/// **Enforced with a byte loop** (`value.bytes()` + [`u8::is_ascii_alphanumeric`]),
/// NOT `char::is_alphanumeric` — a Unicode homoglyph (`аcme` Cyrillic, `acme１`
/// fullwidth, `café`) has non-ASCII bytes (each `>= 0x80`), so it fails the
/// byte-alphanumeric test and can never impersonate an ASCII slug. First AND last byte
/// must be ASCII-alphanumeric; interior bytes may additionally be `_`/`-`; a
/// single-char name must be alphanumeric. Mirror of `cedar.rs::is_safe_ident`.
pub fn is_valid_resource_slug(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_RESOURCE_NAME_LEN {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        let first_or_last = i == 0 || i == bytes.len() - 1;
        let ok = if first_or_last {
            b.is_ascii_alphanumeric()
        } else {
            b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Whether a **token role target** conforms to the v0.7.0 grammar and every segment is
/// a valid slug: a bare `<project>`, a `<project>/<site>`, a `<project>/<site>/<facet>`
/// (the facet-qualified handler-policy target, PLAN-egress-runtime-authz #12), or a project
/// wildcard `<project>/*`. Non-wildcard targets carry one, two, or three slug segments;
/// every non-wildcard segment must satisfy [`is_valid_resource_slug`].
///
/// This is the **fail-closed authz-match backstop** predicate (audit A8): a token role
/// scope is `<role>:<target>`, and the `<target>` string contains a `/` for site /
/// wildcard / facet scopes, so it must NOT be run through [`is_valid_resource_slug`] whole
/// (that rejects `/`). The four mint feeders reject a non-conforming target at issue
/// time, but a token minted before v0.7.0 — or offline — carries an unvalidated target;
/// `authz::target_matches` calls this so such a target matches NOTHING.
///
/// The three-segment form is the ONLY one above two segments: a `<project>/<site>/<facet>/…`
/// (four+ segments) is non-conforming, and a `<project>/<site>/*` (a site-wide-all-facets
/// wildcard) is deliberately NOT conforming — the only facet-spanning scopes are the project
/// (`<project>/*`) and global (`None`) wildcards (the deliberate `admin` span, #12). Target
/// MATCHING stays EXACT per segment, so a facet-qualified grant authorizes only that facet.
///
/// GRAIN NOTE (#12 review LOW-4): this 3-segment form is shared by BOTH `Resource::HandlerPolicy`
/// (`<project>/<site>/<facet>`) and `Resource::BlobUpload` (`<project>/<site>/<container>`), and the
/// Cedar authorizer keys target-scoped grants in a per-role `_sites` set SHARED across the role's
/// resources — so a single role combining `RoleTarget` templates for BOTH could alias a grant across
/// them. That combination is rejected at policy compile (`boatramp_core::cedar::CompiledCedar::compile`
/// → `CedarError::AliasedGrain`); this predicate itself stays resource-agnostic.
pub fn is_conforming_role_target(target: &str) -> bool {
    match target.split_once('/') {
        // A project wildcard `<project>/*`: the project segment must be a valid slug.
        Some((project, "*")) => is_valid_resource_slug(project),
        // `<project>/<site>` or `<project>/<site>/<facet>`.
        Some((project, rest)) => {
            is_valid_resource_slug(project)
                && match rest.split_once('/') {
                    // `<project>/<site>`: a valid site slug, no further `/`.
                    None => is_valid_resource_slug(rest),
                    // `<project>/<site>/<facet>`: both valid slugs, and NO deeper nesting
                    // (a 4th segment ⇒ non-conforming; `<facet>` of `*` ⇒ non-conforming, so a
                    // site-wide `<project>/<site>/*` wildcard is rejected — only project/global
                    // wildcards span facets).
                    Some((site, facet)) => {
                        !facet.contains('/')
                            && is_valid_resource_slug(site)
                            && is_valid_resource_slug(facet)
                    }
                }
        }
        // A bare `<project>`: a valid slug.
        None => is_valid_resource_slug(target),
    }
}

/// Validate a messaging **consumer group** name as a single clean key segment (M-A). A non-empty
/// group keys `mqgstate/{topic}/{group}` (and the group's DLQ / payload pins), so a group that
/// carried a `/` would COLLIDE a victim group's per-topic keyspace AND cross the per-topic authz grain
/// (a token scoped to topic `orders` could corrupt the `orders/created` group state of a victim
/// confined to that subtopic). `validate_object_key` is INSUFFICIENT — it is a `/`-separated PATH
/// validator and deliberately permits `/`.
///
/// This is the single, shared rule enforced fail-closed in the durable core
/// (`boatramp_core::messaging` `claim_grouped` / `ack` / `nack` / `nack_after`) AND loudly-early at
/// every registration surface (the long-poll / stream query params, `WebhookSink::validate`, and
/// `DeployConfig::compile_check`). A group, like a tenant / container value, is a DATA-PLANE segment,
/// so it keeps the `.`/`@`-tolerant **key-safety denylist** (the exact character class of
/// `boatramp_core::project::validate_key_segment`, pinned equal by a drift test there) rather than the
/// stricter operator slug: it rejects the empty string, a name over [`MAX_RESOURCE_NAME_LEN`] bytes,
/// `.`/`..`, and any `/`, `\`, `*`, whitespace, or control byte — nothing that could reshape the key or
/// traverse — while still admitting an ordinary dotted / `@`-bearing lane name. Returns the offending
/// reason; the caller maps it to its own error type.
pub fn validate_consumer_group(group: &str) -> Result<(), &'static str> {
    if group.is_empty() {
        return Err("must not be empty");
    }
    if group.len() > MAX_RESOURCE_NAME_LEN {
        return Err("must not exceed 63 bytes");
    }
    if group == "." || group == ".." {
        return Err("must not be '.' or '..'");
    }
    for c in group.chars() {
        match c {
            '/' | '\\' => return Err("must not contain a path separator ('/' or '\\')"),
            '*' => return Err("must not contain '*'"),
            c if c.is_whitespace() => return Err("must not contain whitespace"),
            c if c.is_control() => return Err("must not contain control characters"),
            _ => {}
        }
    }
    Ok(())
}

/// KV prefix for the mutable pointer `projectmeta/<name>` → active spec hash.
pub const POINTER_PREFIX: &str = "projectmeta/";
/// KV prefix for the immutable, content-addressed project spec body.
pub const SPEC_PREFIX: &str = "projectver/";
/// KV prefix for the global reverse ownership index `owner/<kind>/<name>` → project.
pub const OWNER_PREFIX: &str = "owner/";

/// The mutable pointer key for a project (→ its active spec hash).
pub fn pointer_key(project: &str) -> String {
    format!("{POINTER_PREFIX}{project}")
}

/// The immutable spec-body key for a content hash.
pub fn spec_key(hash: &str) -> String {
    format!("{SPEC_PREFIX}{hash}")
}

/// The rollback-history key for a project.
pub fn history_key(project: &str) -> String {
    format!("project-history/{project}")
}

/// KV prefix for a project's **incarnation** id (`projectinc/<name>` → id).
///
/// A project NAME can be deleted and created again; the incarnation tells the two apart. It is a
/// random id minted when the project is created, never reused, and deleted with the project. Every
/// piece of security state a project accrues outside its own `project/<name>/` prefix (a managed
/// database's ownership proof, its soft-delete recovery material) is bound to the incarnation, so
/// a later project of the same name can never inherit it. It lives beside the project record, not
/// inside it, so a mixed-version cluster's older nodes (whose `Project` decoder refuses unknown
/// fields) keep reading the record.
pub const INCARNATION_PREFIX: &str = "projectinc/";

/// The response header `GET /api/projects/{proj}` reports the project's incarnation in (the body
/// stays the plain project record): what an offline-minted role token for the project binds to
/// (`boatramp token mint --incarnation <project>=<id>`).
pub const INCARNATION_HEADER: &str = "x-boatramp-project-incarnation";

/// The incarnation of the reserved `default` project, which can never be deleted or re-created.
pub const DEFAULT_INCARNATION: &str = "default";

/// The incarnation of a project that has no project record (a pre-0.2 project that exists only as
/// resource keys, or a name whose record was deleted). Never matches a created project's id.
pub const IMPLICIT_INCARNATION: &str = "implicit";

/// The incarnation reported for a project whose stored incarnation was minted for a DIFFERENT
/// project record than the live one — the name was deleted and created again by a node that does
/// not maintain incarnations (0.77 and earlier, during a rolling upgrade or after a rollback). It
/// never equals a minted id, and every managed-database path REFUSES it until an operator
/// resolves the name's leftovers (`boatramp db leftovers`).
pub const STALE_INCARNATION: &str = "stale";

/// The incarnation key for a project.
pub fn incarnation_key(project: &str) -> String {
    format!("{INCARNATION_PREFIX}{project}")
}

/// The incarnation of a project created before incarnations existed (0.77 and earlier): derived
/// from its record's creation time — what tells a RE-CREATED project apart from an updated one (an
/// update keeps `created_at`; a re-create stamps a new one). A 0.77 node updating the project (a new
/// record hash, the same `created_at`) therefore keeps the id. Two projects of the same name created
/// within the same second by a 0.77 node are indistinguishable (see the upgrade guide).
pub fn legacy_incarnation(created_at: u64) -> String {
    format!("legacy-{created_at}")
}

/// Whether managed-database state may be minted or served under `incarnation`: never for a
/// record-less name ([`IMPLICIT_INCARNATION`]) or a stale one ([`STALE_INCARNATION`]).
pub fn incarnation_admits_managed_db(incarnation: &str) -> bool {
    incarnation != IMPLICIT_INCARNATION && incarnation != STALE_INCARNATION
}

/// Whether `incarnation` is a project's own (a created project, legacy or not, or the reserved
/// `default`): not [`IMPLICIT_INCARNATION`] (no such project) nor [`STALE_INCARNATION`].
pub fn is_live_incarnation(incarnation: &str) -> bool {
    incarnation_admits_managed_db(incarnation)
}

/// Whether `incarnation` is a [`legacy_incarnation`] — a project created by 0.77 or earlier.
pub fn is_legacy_incarnation(incarnation: &str) -> bool {
    incarnation.starts_with("legacy-")
}

/// What a project-bound credential (a role grant, an S3 session, a run or target capability, …)
/// says about the project incarnation it was minted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialIncarnation<'a> {
    /// Minted for this incarnation.
    Bound(&'a str),
    /// Minted by this version but carrying no binding for the project (it did not exist then).
    Missing,
    /// Minted before incarnations existed (0.77 and earlier): no binding at all.
    PreIncarnation,
}

/// THE rule every project-bound credential is admitted by: whether a credential minted for project
/// `project` with binding `minted` still holds now that the project's incarnation is `current`.
/// - the reserved `default` project can never be deleted or re-created: always;
/// - no such project, or a stale incarnation: never;
/// - a bound credential: only for the very incarnation it names;
/// - a pre-incarnation credential: only while the project is itself pre-incarnation (`legacy-*`),
///   so a project created — or re-created — by this version never honours one.
pub fn credential_incarnation_holds(
    project: &str,
    current: &str,
    minted: CredentialIncarnation<'_>,
) -> bool {
    if project == DEFAULT_PROJECT {
        return true;
    }
    if !is_live_incarnation(current) {
        return false;
    }
    match minted {
        CredentialIncarnation::Bound(inc) => inc == current,
        CredentialIncarnation::Missing => false,
        CredentialIncarnation::PreIncarnation => is_legacy_incarnation(current),
    }
}

/// Whether `incarnation` predates incarnation tracking (a `legacy-*` record, the reserved
/// `default` project, or a record-less project). State written by an older version under such a
/// project carries no incarnation binding; it is adopted on first use unless a soft-delete
/// tombstone shows it belonged to an earlier project of the same name.
pub fn is_legacy_class_incarnation(incarnation: &str) -> bool {
    incarnation == DEFAULT_INCARNATION
        || incarnation == IMPLICIT_INCARNATION
        || is_legacy_incarnation(incarnation)
}

/// Mint a fresh, never-reused incarnation id (128 random bits, hex).
pub fn mint_incarnation() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("system RNG");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The prefix under which **all** of a project's owned resources live (sites,
/// functions, compute, …). A single-project sweep is `list_prefix(resource_prefix(p))`.
pub fn resource_prefix(project: &str) -> String {
    format!("project/{project}/")
}

/// The reverse-index key naming which project owns `<kind>/<name>` (see [`owner_kind`]).
pub fn owner_key(kind: &str, name: &str) -> String {
    format!("{OWNER_PREFIX}{kind}/{name}")
}

/// The resource kinds recorded in the reverse ownership index.
pub mod owner_kind {
    /// A site.
    pub const SITE: &str = "site";
    /// A function.
    pub const FUNCTION: &str = "function";
    /// A compute workload.
    pub const COMPUTE: &str = "compute";
}

/// Human-facing project metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectMeta {
    /// Display name (defaults to the slug).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display: String,
    /// Free-text description.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Arbitrary labels.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// Project-level shared defaults its sites/functions/compute inherit unless overridden.
/// Kept small; grows as needs surface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectConfig {
    /// Default region for the project's compute/replicas (FA-8); `None` = agnostic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

/// An immutable, content-addressed project version — the analogue of a site deployment
/// manifest. Stored at `projectver/<hash>`; the mutable `projectmeta/<name>` points at
/// the active one (atomic activation + rollback, same model as a site).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    /// Pinned schema discriminant (`v1`).
    #[serde(default = "crate::schema_version")]
    pub version: u32,
    /// The project's slug — its stable identity (unique, immutable, no `/`).
    pub name: String,
    /// Creation time (unix secs).
    pub created_at: u64,
    /// Human metadata.
    #[serde(default)]
    pub meta: ProjectMeta,
    /// Shared defaults.
    #[serde(default)]
    pub config: ProjectConfig,
    /// Hash of the project's sealed shared-secrets body (content-addressed like
    /// `siteconfig`); `None` ⇒ no shared secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_ref: Option<String>,
}

impl Project {
    /// The content hash of this project version — its `projectver/<hash>` id. Computed
    /// over canonical JSON so identical projects dedupe (like a deployment id).
    pub fn id(&self) -> String {
        let canonical = serde_json::to_vec(self).expect("Project serializes");
        sha256_hex(&canonical)
    }
}

/// The owner recorded in a **global** domain-routing index value (`domain/<host>`,
/// `wildcard/<suffix>`, `httpchallenge/<host>/<token>`). Serializes as `{project,
/// site}`; a **bare string** deserializes as `(DEFAULT_PROJECT, <string>)` so a
/// not-yet-migrated (layout-1) index still reads correctly while the migration runs.
///
/// Note the two host-normalization schemes that key into this shared value type:
/// `domain/`/`wildcard/` keys canonicalize the host via `Host::routing_key`, while
/// `httpchallenge/`/`domainverify/` keys use `Host::verification`. They must not be
/// crossed — a lookup keyed under one normalization must be read under the same one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainOwner {
    /// The owning project.
    pub project: String,
    /// The site within the project.
    pub site: String,
    /// An opaque per-domain **tenant context tag** — the value the host binds as the in-site
    /// tenant when a function/site resolves "own" via [`crate::tenancy::TenantSource::Domain`]
    /// (storefronts: 1 domain : 1 tenant). Set at domain attach via the domain admin API;
    /// wildcards/aliases inherit the base's tag. `None` ⇒ this domain carries no tenant context
    /// (a domain source then fails closed). Omitted from the serialized form when absent, so a
    /// pre-existing `{project, site}` value still reads (and round-trips) unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

impl DomainOwner {
    /// A `(project, site)` owner with no tenant context tag.
    pub fn new(project: impl Into<String>, site: impl Into<String>) -> Self {
        Self {
            project: project.into(),
            site: site.into(),
            context: None,
        }
    }

    /// Attach an opaque tenant context tag (the [`TenantSource::Domain`](crate::tenancy::TenantSource::Domain)
    /// value). An empty tag is treated as none.
    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        let c = context.into();
        self.context = (!c.is_empty()).then_some(c);
        self
    }

    /// Whether two owners are the **same owner** — `(project, site)` only. The `context` tag is
    /// per-host *metadata* the same owner attaches, NOT part of ownership, so it must never gate
    /// claimability: a host that gains a context tag would otherwise conflict with *itself* the
    /// moment its stored index value carries the tag but a claim-check passes a bare owner (the
    /// v0.4.22 cooperative-apply 409 regression). Use this for every hijack/claim comparison; keep
    /// full [`PartialEq`] (context included) for exact value round-trip checks.
    #[must_use]
    pub fn same_owner(&self, other: &Self) -> bool {
        self.project == other.project && self.site == other.site
    }

    /// The canonical stored form of a domain-index value: the `{project, site}`
    /// JSON object.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("DomainOwner serializes")
    }

    /// Read a domain-index value, tolerant of **three** on-disk forms so a reader
    /// never breaks mid-migration:
    /// 1. the current `{project, site}` JSON object;
    /// 2. a JSON bare string `"blog"` → `(default, "blog")`;
    /// 3. a **raw, unquoted** site name `blog` (the pre-0.2.0 layout, written as
    ///    `site.as_bytes()` — not valid JSON) → `(default, "blog")`.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        if let Ok(owner) = serde_json::from_slice::<Self>(bytes) {
            return owner;
        }
        // Legacy layout-1 value: the bare site name stored as raw bytes.
        Self::new(DEFAULT_PROJECT, String::from_utf8_lossy(bytes).into_owned())
    }
}

impl<'de> Deserialize<'de> for DomainOwner {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            /// Layout 1: a bare site name.
            Bare(String),
            /// Layout 2: `{project, site}` (+ optional `context`, appended in v0.4.0).
            Full {
                project: String,
                site: String,
                #[serde(default)]
                context: Option<String>,
            },
        }
        Ok(match Raw::deserialize(deserializer)? {
            Raw::Bare(site) => Self {
                project: DEFAULT_PROJECT.to_string(),
                site,
                context: None,
            },
            Raw::Full {
                project,
                site,
                context,
            } => Self {
                project,
                site,
                context,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conforming_role_target_accepts_facet_and_rejects_overreach() {
        // PLAN-egress-runtime-authz (#12): the facet-qualified `<project>/<site>/<facet>` target is
        // conforming (so a facet grant enters the authz match set), alongside the pre-existing
        // `<project>`, `<project>/<site>`, and `<project>/*` forms.
        assert!(is_conforming_role_target("acme"));
        assert!(is_conforming_role_target("acme/web"));
        assert!(is_conforming_role_target("acme/*"));
        assert!(is_conforming_role_target("acme/web/egress"));
        // Rejected: a 4th segment, a site-wide-all-facets `<p>/<s>/*` wildcard (only project/global
        // wildcards span facets), an invalid slug anywhere, and the non-conforming backstop strings.
        assert!(!is_conforming_role_target("acme/web/egress/extra"));
        assert!(!is_conforming_role_target("acme/web/*"));
        assert!(!is_conforming_role_target("acme/../egress"));
        assert!(!is_conforming_role_target("acme//egress"));
        assert!(!is_conforming_role_target("${PROJECT}"));
    }

    fn sample() -> Project {
        Project {
            version: crate::SCHEMA_VERSION,
            name: "acme".into(),
            created_at: 1_700_000_000,
            meta: ProjectMeta {
                display: "Acme Corp".into(),
                ..Default::default()
            },
            config: ProjectConfig {
                region: Some("eu-west".into()),
            },
            secrets_ref: None,
        }
    }

    #[test]
    fn project_id_is_stable_and_content_addressed() {
        let a = sample();
        let mut b = sample();
        assert_eq!(a.id(), b.id(), "identical projects share an id");
        b.name = "other".into();
        assert_ne!(a.id(), b.id(), "a changed field changes the id");
        assert_eq!(a.id().len(), 64);
    }

    #[test]
    fn key_builders() {
        assert_eq!(pointer_key("acme"), "projectmeta/acme");
        assert_eq!(spec_key("deadbeef"), "projectver/deadbeef");
        assert_eq!(history_key("acme"), "project-history/acme");
        assert_eq!(resource_prefix("acme"), "project/acme/");
        assert_eq!(owner_key(owner_kind::SITE, "blog"), "owner/site/blog");
    }

    #[test]
    fn domain_owner_reads_bare_and_full() {
        // Layout 1: a bare string → the default project.
        let bare: DomainOwner = serde_json::from_str("\"blog\"").unwrap();
        assert_eq!(bare, DomainOwner::new(DEFAULT_PROJECT, "blog"));
        // Layout 2: a {project, site} object, verbatim.
        let full: DomainOwner =
            serde_json::from_str(r#"{"project":"acme","site":"shop"}"#).unwrap();
        assert_eq!(full, DomainOwner::new("acme", "shop"));
        // Serializes as the object form + round-trips.
        let round: DomainOwner =
            serde_json::from_slice(&serde_json::to_vec(&full).unwrap()).unwrap();
        assert_eq!(round, full);
    }

    #[test]
    fn domain_owner_from_bytes_tolerates_all_layouts() {
        // Current object form round-trips.
        let owner = DomainOwner::new("acme", "shop");
        assert_eq!(DomainOwner::from_bytes(&owner.to_bytes()), owner);
        // JSON bare string → default project.
        assert_eq!(
            DomainOwner::from_bytes(b"\"blog\""),
            DomainOwner::new(DEFAULT_PROJECT, "blog")
        );
        // Pre-0.2.0 raw (unquoted) site name, not valid JSON → default project.
        assert_eq!(
            DomainOwner::from_bytes(b"blog"),
            DomainOwner::new(DEFAULT_PROJECT, "blog")
        );
        // A raw site name that looks like a JSON scalar still reads as a site name.
        assert_eq!(
            DomainOwner::from_bytes(b"123"),
            DomainOwner::new(DEFAULT_PROJECT, "123")
        );
    }

    #[test]
    fn domain_owner_context_tag_round_trips_and_stays_back_compatible() {
        // A pre-v0.4.0 value with no context reads with context None and re-serializes WITHOUT a
        // context key (so it stays byte-compatible with old readers).
        let legacy: DomainOwner =
            serde_json::from_str(r#"{"project":"acme","site":"shop"}"#).unwrap();
        assert_eq!(legacy.context, None);
        assert_eq!(
            String::from_utf8(legacy.to_bytes()).unwrap(),
            r#"{"project":"acme","site":"shop"}"#
        );
        // A tagged value round-trips the tenant context.
        let tagged = DomainOwner::new("acme", "shop").with_context("acme-store");
        assert_eq!(tagged.context.as_deref(), Some("acme-store"));
        assert_eq!(DomainOwner::from_bytes(&tagged.to_bytes()), tagged);
        // An empty tag is treated as none (never binds an empty-string tenant).
        assert_eq!(
            DomainOwner::new("acme", "shop").with_context("").context,
            None
        );
    }
}
