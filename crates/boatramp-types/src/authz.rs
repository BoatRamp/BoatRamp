//! Control-plane **authorization** vocabulary and RBAC policy.
//!
//! This is the wasm-clean, pure core of authorization: the `action × resource`
//! right vocabulary, the request → required-[`Right`] mapping (the analogue of
//! the old `required_scope`), the RBAC [`AuthzPolicy`] (roles → right
//! templates) with its built-in default, and the pure [`RightSet::allows`]
//! decision. The COSE/Cedar engine (`boatramp_core::cose` + `::cedar`) reuses these types
//! and mirrors [`RightSet::allows`]; keeping the semantics
//! here means the server, CLI, and tests can't drift from the token format.
//!
//! No IO, no async, no authz-engine dependency — so it compiles to the edge target
//! and is exhaustively unit-testable.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// What a principal may *do* to a resource. [`Action::Admin`] is the superuser
/// action: holding it on a resource satisfies any other action there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Read/list (GET endpoints).
    Read,
    /// Mutate configuration (site config, aliases, domain verification, cache).
    Write,
    /// Ship content: create + activate deployments, upload blobs.
    Deploy,
    /// Full control of the resource (implies read/write/deploy).
    Admin,
}

/// A class of control-plane resource a [`Right`] governs. Four are **target-scoped**:
/// [`Resource::Site`] (target = `"<project>/<site>"`, the 0.2.0 project-qualified
/// form), [`Resource::Project`] (target = `"<project>"`, governing the project's
/// **own** resources — functions, compute, workflows, and the project entity itself),
/// [`Resource::Secrets`] (target = `"<project>"`, the project's sealed secret
/// store), and [`Resource::BlobUpload`] (target = `"<project>"` at the mint route —
/// the project derived from the request path, mirroring repair/migrate — while a
/// *grant* may narrow to `"<project>/<site>/<container>"`; minting an S3-ingress
/// upload credential for a container). The rest are global.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Resource {
    /// A single site (`target` = `"<project>/<site>"`): deployments, config, aliases, …
    Site,
    /// A project (`target` = `"<project>"`): its functions, compute, workflows, and
    /// project-level config/CRUD. The owning + tenant boundary above a site.
    Project,
    /// A project's internal secret store (`target` = `"<project>"`): the sealed
    /// `boatramp:<name>` values. Separate from [`Resource::Project`] so managing
    /// credentials is a distinct, admin-gated right, auditable on its own.
    Secrets,
    /// Content-addressed blob uploads (`PUT /api/blobs/<hash>`).
    Blobs,
    /// **Minting a scoped S3-ingress upload credential** for a blob container. The
    /// *required* right at the mint route is `BlobUpload·Write` scoped to the
    /// **project** the request path names (`target` = `"<project>"`, derived from the
    /// path — mirroring the repair/migrate precedent), so a project-scoped
    /// `BlobUpload·Write` grant can mint for its OWN project, a DIFFERENT project's
    /// grant is refused, and a global `admin` / global `BlobUpload·Write` (target
    /// `None`) still satisfies it. A *grant* may be narrower — a
    /// `"<project>/<site>/<container>"` target — but that finer resolution is enforced
    /// by the handler's host-forcing, not by this route mapping. This gates the *mint*
    /// verb (the operator `boatramp blob mint-upload` route + the guest `blob-upload`
    /// binding's control-plane authorization), NOT the S3 ingress PUT itself — an
    /// upload is authorized by the short-lived temp credential it carries, never by
    /// this control-plane right. Deliberately **separate** from [`Resource::Blobs`]
    /// (content-addressed control-plane artifact uploads, a `deploy`-grade action a
    /// publisher holds): minting an external-ingress credential is a distinct,
    /// admin-gated capability, so it is granted only to `admin` (via
    /// [`Resource::ALL`]) — never to the default `publisher`/`deployer`/`project_*`
    /// roles, which would otherwise let a site publisher hand out ingress creds.
    BlobUpload,
    /// API token management (`/api/tokens`).
    Tokens,
    /// TLS certificate status (`/api/certs`).
    Certs,
    /// Cache invalidation (`/api/cache/invalidate`).
    Cache,
    /// Node/system operations: metrics, prune, scrub, site listing.
    System,
    /// Overlay forward-flow directory + dial/publish minting (`/api/overlay/*`), three tiers:
    /// `Overlay·Read` lists/resolves the service directory; `Overlay·Write` mints a holder-bound
    /// DIAL capability (self-serve `boatramp forward svc/<name>`); `Overlay·Admin` mints a holder-
    /// bound PUBLISH capability (self-serve `boatramp expose --server`) — strictly higher, because
    /// publishing CLAIMS a service name that cluster-side forward clients trust and pin.
    Overlay,
    /// The **project-bus consumer surface** (PLAN-messaging-consumer-delivery): the external,
    /// authenticated long-poll / durable-stream / webhook delivery of a project's `{project}/bus/`
    /// topics. Two tiers: `Messaging·Read` on `"<project>/<topic>"` (or the project-wildcard
    /// `"<project>/*"`) gates claim / subscribe / ack / nack — a DATA-plane consumer, deliberately
    /// NOT a project admin; `Messaging·Admin` on `"<project>"` gates webhook-sink registration (a
    /// sink is an egress grant, strictly higher). Target-scoped on the project-qualified topic key
    /// (`"<project>/<topic>"`), parsed from the `{proj}` request-path segment — so a token scoped to
    /// project P reaches ONLY P's bus (fail-closed; `Right::satisfies` does wildcard-or-equal target
    /// matching). Separate from [`Resource::Project`] (the `_boatramp/bus` OPERATOR surface uses
    /// `Project·Admin`): a routine consumer must never hold project-admin.
    Messaging,
    /// **Runtime-editable handler-policy facets** (PLAN-egress-runtime-authz, #12): the
    /// control-plane edit of a site's runtime handler policy that opens a capability-grade surface
    /// but is NOT the full deploy manifest. The target is **facet-qualified and MANDATORY**:
    /// `"<project>/<site>/<facet>"`, facet ∈ {`egress`} today (`secrets` / `imports` reserved for
    /// later — NO new `Resource` variant needed). `HandlerPolicy·Write` on `"<project>/<site>/egress"`
    /// gates editing the per-workload runtime egress overlay (`HandlersSiteConfig.egress_allow`),
    /// which widens WHICH outbound `host:port`s a handler/consumer may dial — deploy-grade authority
    /// (it is what the deploy manifest's `egress_allowlist` grants), so a pure `Site·Write` holder
    /// (e.g. a console editor) must NOT be able to open a network path. **MANDATORY-FACET / no
    /// catch-all:** a grant must name a specific facet to authorize that facet's edit (exact target
    /// match); a facet-LESS `HandlerPolicy` grant (`"<project>/<site>"` / `"<project>"`) matches no
    /// facet requirement, so it authorizes NOTHING; and a FUTURE facet never retroactively widens an
    /// existing facet-specific grant (a different exact target). The ONLY grant that may span facets
    /// is a deliberate project (`"<project>/*"`) or global (`None`) wildcard — i.e. `admin`. The
    /// dial-time `is_global_ip` SSRF floor is unchanged and remains authoritative regardless.
    HandlerPolicy,
}

impl Resource {
    /// Every resource variant — used to expand the `admin` role to "all rights".
    pub const ALL: [Self; 12] = [
        Self::Site,
        Self::Project,
        Self::Secrets,
        Self::Blobs,
        Self::BlobUpload,
        Self::Tokens,
        Self::Certs,
        Self::Cache,
        Self::System,
        Self::Overlay,
        Self::Messaging,
        Self::HandlerPolicy,
    ];

    /// The serde term for this resource (matches `rename_all`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Site => "site",
            Self::Project => "project",
            Self::Secrets => "secrets",
            Self::Blobs => "blobs",
            Self::BlobUpload => "blob_upload",
            Self::Tokens => "tokens",
            Self::Certs => "certs",
            Self::Cache => "cache",
            Self::System => "system",
            Self::Overlay => "overlay",
            Self::Messaging => "messaging",
            Self::HandlerPolicy => "handler_policy",
        }
    }
}

impl Action {
    /// The serde term for this action (matches `rename_all`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Deploy => "deploy",
            Self::Admin => "admin",
        }
    }
}

impl std::fmt::Display for Resource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single grant or requirement: an `action` on a `resource`, optionally scoped
/// to a `target` (a site name for [`Resource::Site`]). A `target` of `None` on a
/// *granted* right is a wildcard ("all targets"); a required right for a site
/// always carries `Some(site)`.
///
/// `#[non_exhaustive]`: construct via [`Right::new`] so a future right field stays a
/// non-breaking change for downstream crates (uchron / luigi build against these types).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Right {
    /// The resource class this right governs.
    pub resource: Resource,
    /// The site name for [`Resource::Site`]; `None` (wildcard/global) otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The permitted action.
    pub action: Action,
}

impl Right {
    /// Construct a right.
    pub fn new(resource: Resource, target: Option<String>, action: Action) -> Self {
        Self {
            resource,
            target,
            action,
        }
    }

    /// The target term: the site name, or `*` for a wildcard/global right.
    pub fn target_term(&self) -> &str {
        self.target.as_deref().unwrap_or("*")
    }

    /// Whether holding `self` (a *granted* right) satisfies a `required` right:
    /// same resource, the granted action matches or is [`Action::Admin`], and the
    /// granted target is a wildcard (`None`/`*`) or equals the required target.
    pub fn satisfies(&self, required: &Self) -> bool {
        self.resource == required.resource
            && (self.action == required.action || self.action == Action::Admin)
            && target_matches(self.target.as_deref(), required.target.as_deref())
    }

    /// Map an HTTP `method` + request `path` to the single right it requires, or
    /// `None` for endpoints not gated by a right (the OIDC→token exchange).
    ///
    /// This is the authoritative request→right table. Unknown
    /// `/api/sites/<s>/…` subpaths fall through to the most restrictive
    /// `system · admin` so a narrow token can never reach an unmapped action.
    ///
    /// The path alone carries the target for every PATH-scoped endpoint; the two
    /// native project export/import endpoints are the exception — their target
    /// project is the `?project=` QUERY param, so their right can only be scoped
    /// through [`required_for`](Self::required_for). This path-only entry point
    /// therefore returns a target-less `Project·Admin` for them (a scoped per-project
    /// admin never satisfies a target-less requirement — fail-closed — so an in-handler
    /// re-check MUST re-derive with the query; see the admin API).
    pub fn required(method: &str, path: &str) -> Option<Self> {
        Self::required_for(method, path, None)
    }

    /// Like [`required`](Self::required) but also given the request's `query` string, so an
    /// endpoint whose TARGET lives in a query param (scoped by `?project=`) resolves to a
    /// per-project `Project·Admin` on that exact target — binding the authorization to the specific
    /// project a Project·Admin may act on (a Project·Admin for X must never reach Y). `query` is
    /// consulted ONLY for the query-scoped family — `/api/project-export`, `/api/project-import`,
    /// `/api/project-prune`, and `/api/project-kv-stratum`; every other mapping is path-only.
    pub fn required_for(method: &str, path: &str, query: Option<&str>) -> Option<Self> {
        let m = method.to_ascii_uppercase();
        let get = m == "GET";

        // Self-service endpoints gated only by holding *some* valid token, not a
        // right: the OIDC→token exchange (carries an IdP JWT) and `whoami`
        // (a principal reading its own identity). The handlers verify the token.
        if path == "/api/auth/exchange" || path == "/api/auth/whoami" {
            return None;
        }

        // Mesh join: the joiner presents a single-use *join
        // token* (verified by the handler), not an admin bearer — so this exact
        // path is unauthenticated at the RBAC layer. Note the `==`: the sibling
        // `/api/cluster/join-token` (minting) stays admin-scoped via the default.
        if path == "/api/cluster/join" {
            return None;
        }

        // Overlay enrollment redemption: the enrollee presents a single-use *overlay-enroll
        // invitation* (verified by the handler via `verify_overlay_enroll` + a possession proof),
        // not an admin bearer — so this exact path is unauthenticated at the RBAC layer, exactly
        // like `/api/cluster/join`. Note the `==`: the sibling `/api/overlay/invite` (minting) stays
        // `Overlay·Admin` below.
        if path == "/api/overlay/enroll" {
            return None;
        }

        // Overlay pairing SHORT-CODE relay-topology lookup (overlay follow-up #2 inc3): the dialer
        // redeeming a human-typeable short code has NO credential at all yet (the short code itself
        // carries no topology, unlike a `bropair1…` code, which embeds it) — so this read is
        // UNAUTHENTICATED at the RBAC layer, exactly like `/api/overlay/enroll` above. SECURITY
        // REVIEW NOTE: this is a NEW unauthenticated endpoint — it returns only the relay socket +
        // relay identity (the same relay topology every `expose`/`pair-code` client already learns
        // from an authenticated mint response), never a secret, so exposing it to an unauthenticated
        // caller is a deliberate, narrow disclosure, not a capability grant. Note the `==`: the
        // sibling `/api/overlay/pair-code` (minting) stays `Overlay·Admin` below.
        if path == "/api/overlay/pair-relay" {
            return None;
        }

        // First-token bootstrap: the caller presents a single-use, operator-set
        // *bootstrap secret* (verified by the handler), not an admin bearer — so
        // this exact path is unauthenticated at the RBAC layer. Note the `==`: the
        // sibling `/api/tokens` (minting) stays admin-scoped via the default below.
        if path == "/api/tokens/bootstrap" {
            return None;
        }

        // Content blobs are content-addressed (not site-specific); uploading is
        // a deploy-grade action.
        if path.starts_with("/api/blobs/") {
            return Some(Self::new(Resource::Blobs, None, Action::Deploy));
        }

        // Overlay reverse-ingress PUBLISH (the self-serve `boatramp expose --server` path): minting an
        // overlay-PUBLISH capability CLAIMS a service NAME that cluster-side `forward` clients will
        // trust and PIN as their E2EE peer, so it is gated STRICTLY HIGHER than dial's `Overlay·Write`
        // — `Overlay·Admin`. Publishing a name others rely on is an owner-grade act; dialing an
        // already-published service is not. `Action::Admin` also satisfies the lower read/write
        // (`Right::satisfies`), and the built-in `admin` role covers it via `Resource::ALL`. Checked
        // ABOVE the dial/services arms, and re-derived defense-in-depth in-handler
        // (`assert_overlay_expose_is_overlay_admin`) so a route-table refactor can't silently drop the
        // Admin gate down to Write.
        if path == "/api/overlay/expose" {
            return Some(Self::new(Resource::Overlay, None, Action::Admin));
        }
        // Overlay enrollment INVITE (the online mint of a single-use `overlay-enroll` invitation,
        // the analog of `/api/cluster/join-token`): minting an invitation admits a NEW identity into
        // the overlay's live trust set once redeemed, so — like `expose`'s name claim — it is gated
        // `Overlay·Admin`, the owner-grade tier strictly above dial's `Overlay·Write`. `Action::Admin`
        // also satisfies the lower read/write (`Right::satisfies`), and the built-in `admin` role
        // covers it via `Resource::ALL`. Re-derived defense-in-depth in-handler
        // (`assert_overlay_invite_is_overlay_admin`) so a route-table refactor can't silently drop it.
        if path == "/api/overlay/invite" {
            return Some(Self::new(Resource::Overlay, None, Action::Admin));
        }
        // Overlay pairing-rendezvous MINT (the self-serve `boatramp overlay pair-code` path, overlay
        // follow-up #2 inc2): minting a single-use `bropair1` code stands up a relay rendezvous keyed
        // to this cluster's ingress relay, so — like `expose`'s name claim and `invite`'s admission —
        // it is gated `Overlay·Admin`, the owner-grade tier strictly above dial's `Overlay·Write`
        // (redemption itself is unauthenticated by design — the SAS backstops it — and happens at the
        // relay, never here). `Action::Admin` also satisfies the lower read/write (`Right::satisfies`),
        // and the built-in `admin` role covers it via `Resource::ALL`. Re-derived defense-in-depth
        // in-handler (`assert_overlay_pair_code_is_overlay_admin`) so a route-table refactor can't
        // silently drop it to the dial tier.
        if path == "/api/overlay/pair-code" {
            return Some(Self::new(Resource::Overlay, None, Action::Admin));
        }
        // Overlay forward-flow discovery. Minting a dial capability (the self-serve
        // `boatramp forward svc/<name>` path) is `Overlay·Write` — it grants a holder-bound,
        // scope-checked capability the egress still verifies; listing/resolving the service
        // directory is `Overlay·Read`. An explicit right (not the deny-safe System·Admin default)
        // so an operator role can self-serve without full node-admin.
        if path == "/api/overlay/dial" {
            return Some(Self::new(Resource::Overlay, None, Action::Write));
        }
        if path == "/api/overlay/services" || path.starts_with("/api/overlay/services/") {
            return Some(Self::new(Resource::Overlay, None, Action::Read));
        }
        // Overlay flow-policy administration (overlay follow-up #3): the operator-authored Cedar
        // policy that gates the dial/publish-cap mint. ALL THREE verbs — `GET`/`PUT`
        // `/api/overlay/policy` and `POST /api/overlay/policy/test` — are gated **`System·Admin`**,
        // NOT an `Overlay·*` tier (REQUIRED #6): editing the gate is a node-admin act, and the
        // `GET`/`test` surfaces are a policy-enumeration oracle, so they must sit with `PUT` at the
        // highest tier rather than a readable `Overlay·Read`. An explicit arm (above the deny-safe
        // `_` default that resolves the same) so a route/table regression is visible, and each
        // handler re-derives it defense-in-depth (`assert_overlay_policy_is_system_admin`). The
        // exact `==` paths cannot collide with the `/api/overlay/services/` prefix matcher above.
        if path == "/api/overlay/policy" || path == "/api/overlay/policy/test" {
            return Some(Self::new(Resource::System, None, Action::Admin));
        }

        // Attaching a host **without** an ownership proof (`domain add
        // --unverified`) is an admin-only override: it asserts ownership of an
        // arbitrary hostname, so a site-scoped publisher must never reach it
        // (that would let them claim someone else's domain). Gate it at
        // `system·admin` explicitly, above the per-site branch that would
        // otherwise map it to the site-write right.
        if m == "POST" && path.contains("/domains/") && path.ends_with("/attach-unverified") {
            return Some(Self::new(Resource::System, None, Action::Admin));
        }

        // The generic multi-record DNS verifier (`domain verify-records`) is an
        // operator-only diagnostic that resolves ARBITRARY record names over DNS —
        // not confined to a host the site owns. Like `attach-unverified`, it must
        // never be reachable by a site-scoped publisher, so gate it at `system·admin`
        // explicitly, above the per-site branch that would otherwise map a
        // `/domains/` POST to the site-write right. (Matches both the direct and the
        // project-scoped `/api/projects/<p>/sites/…` path forms.)
        if m == "POST" && path.contains("/domains/") && path.ends_with("/verify-records") {
            return Some(Self::new(Resource::System, None, Action::Admin));
        }

        // Persistent-**volume** management (`compute volume ls/rm`) is a NODE-GLOBAL
        // operator tool: it lists/removes volume directories across *every*
        // project/tenant on the node (keyed by bare volume name, not scoped to a
        // project). It must therefore be gated at `system·admin` — never reachable by a
        // project-scoped grant. Both the general `/api/compute/*` branch and the
        // project-scoped `.../compute/*` catch-all below would otherwise map it to a
        // per-project `Project·Read/Deploy` right, which a `project_admin`/`_publisher`
        // (delete) or even a `project_viewer` (list) token on *any* project satisfies —
        // letting that tenant enumerate and irreversibly destroy *another* tenant's
        // volumes. Gate it explicitly, above both branches, matching both the direct
        // (`/api/compute/volumes…`) and project-scoped (`/api/projects/<p>/compute/
        // volumes…`) path forms (`require_auth` authorizes the original, project-
        // qualified path, so both can appear here).
        if is_compute_volumes_path(path) {
            return Some(Self::new(Resource::System, None, Action::Admin));
        }

        // Compute **maintenance/diagnostic** tools (`compute ipam|dns|reconcile|restart|
        // set-health|netdiag|reap` + the dev-bind/registry-auth affordances) are
        // NODE-GLOBAL operator instruments: they observe *and* override the reconcile
        // plane across *every* tenant on the node (all replicas' health/state/IP, the
        // shared IP pool, the internal-DNS fleet, and forcing/kicking replicas). Like
        // `compute volumes`, they must be gated at `system·admin` — the general
        // `/api/compute/*` branch and the project-scoped catch-all below would otherwise
        // map them to a per-project `Project·Read/Deploy` right that any tenant's token
        // satisfies, leaking cross-tenant state or letting one tenant flip another's
        // health. Gate explicitly, above both branches, matching both the direct and the
        // project-scoped forms. The ONE exception is `status`: only its DIRECT form
        // (`/api/compute/status`, the node-global X-ray) is matched here; the
        // project-scoped `/api/projects/<p>/compute/status` is a tenant's read of its OWN
        // workloads' serving health, so it falls through to the per-project `Project·Read`
        // catch-all below (handler-scoped to that one tenant) — never `system·admin`.
        if is_compute_maintenance_path(path) {
            return Some(Self::new(Resource::System, None, Action::Admin));
        }

        // The EXTERNAL run door's token-authenticated ATTACH + CANCEL (PLAN-run-streaming P2):
        // `GET /api/projects/<p>/runs/<id>/events` and `POST /api/projects/<p>/runs/<id>/cancel` are
        // authenticated by a RUN-SCOPED capability token the handler verifies fail-closed (fleet-signed,
        // bound to EXACTLY this run + tenant + the needed right) — NOT a project RBAC right — exactly
        // like the single-use `/api/cluster/join` / `/api/overlay/enroll` tokens above. So they are
        // UNGATED at the RBAC layer (`None`): `require_auth` only confirms a bearer is present, and the
        // handler is the sole authority on the run token. START (`POST /api/projects/<p>/runs`) is NOT
        // matched here — creating a run INVOKES the target, so it falls through to the project-scoped
        // `runs` arm below (`Project·Deploy` — the invoke right). The exact-shape match can never widen
        // another `runs` subpath.
        if is_run_token_path(&m, path) {
            return None;
        }

        // Project-scoped endpoints: `/api/projects/<proj>/<rest...>` (0.2.0). Parsed
        // through the shared `project_api_path` so this and the request-scoping
        // middleware agree on the tenant segment.
        if let Some((proj, sub)) = project_api_path(path) {
            if proj.is_empty() {
                // `/api/projects/` (trailing slash) or a malformed `//…` — listing.
                return Some(Self::new(Resource::System, None, Action::Read));
            }
            let sub: Vec<&str> = sub.split('/').filter(|s| !s.is_empty()).collect();
            return Some(match sub.split_first() {
                // The project entity itself: read, or manage (admin).
                None => Self::new(
                    Resource::Project,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Admin },
                ),
                // A site within the project: `.../sites/<site>/<site-sub...>`.
                Some((&"sites", tail)) => {
                    let site = tail.first().copied().unwrap_or("");
                    if site.is_empty() {
                        return Some(Self::new(
                            Resource::Project,
                            Some(proj.to_string()),
                            Action::Read,
                        ));
                    }
                    let site_sub: Vec<&str> = tail.iter().skip(1).copied().collect();
                    match site_subpath_action(&m, get, &site_sub) {
                        Some(a) => Self::new(Resource::Site, Some(format!("{proj}/{site}")), a),
                        // Unknown subpath — deny-safe.
                        None => Self::new(Resource::System, None, Action::Admin),
                    }
                }
                // The project's internal secret store: sensitive (sealed credentials),
                // so gated above the general project-owned mapping with its own
                // `Resource::Secrets` — list with `Read`, mutate with `Write` (both
                // satisfied by a `Secrets·Admin` grant); target = the project.
                Some((&"secrets", _)) => Self::new(
                    Resource::Secrets,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Write },
                ),
                // The project's SMTP email profiles are credential config (a sealed
                // password + relay config), so — like `secrets` — they are gated with
                // `Resource::Secrets` rather than the general project mapping: list/show
                // with `Read`, set/delete with `Write` (both satisfied by a
                // `Secrets·Admin` grant); target = the project.
                Some((&"email", _)) => Self::new(
                    Resource::Secrets,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Write },
                ),
                // The project's tenancy schema defines the tenant-isolation boundary
                // that scopes **every** guest query — which column keys each table,
                // and deny-by-default on undeclared tables. Weakening it (marking a
                // sensitive table `Unscoped`, or repointing a tenant key) would expose
                // cross-tenant rows, so it is an owner-level act: read with
                // `Project·Read`, but **mutate with `Project·Admin`** — never the
                // deploy-grade publisher right the general project-owned mapping below
                // would grant (a publisher who can ship code must not be able to
                // redraw the isolation boundary). Gated explicitly, above that
                // catch-all, so a `project_publisher` token cannot reach it.
                Some((&"tenancy", _)) => Self::new(
                    Resource::Project,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Admin },
                ),
                // Owner-gated schema migrations (`/api/projects/<proj>/migrate/…`) apply
                // owner-authority DDL — at least as boundary-critical as the tenancy schema — so the
                // mutating verbs (apply/dry-run) gate at **`Project·Admin`**, never the deploy-grade
                // publisher the general project-owned catch-all below would grant; read-only status is
                // `Project·Read`. Gated explicitly here, above that catch-all, so a `project_publisher`
                // can never migrate a project's schema.
                Some((&"migrate", _)) => Self::new(
                    Resource::Project,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Admin },
                ),
                // Owner-gated provisioning DRIFT-REPAIR (`/api/projects/<proj>/repair/…`) runs
                // host-derived privileged provisioning DDL (role create, `ALTER DATABASE OWNER`,
                // `REASSIGN OWNED`) — an escalation risk at least as boundary-critical as the
                // migrate surface. BOTH forms (apply = `POST …/repair/<db>`, dry-run = `POST
                // …/repair/<db>/dry-run`) gate at **`Project·Admin`** on THIS project, never the
                // deploy-grade publisher the general project catch-all below would grant. Gated
                // explicitly here, above that catch-all, so a `project_publisher` can never run
                // the superuser repair DDL. (`repair` is read-free — every verb is a POST — so
                // even the dry-run stays Admin; the `get` branch is unreachable but harmless.)
                Some((&"repair", _)) => {
                    Self::new(Resource::Project, Some(proj.to_string()), Action::Admin)
                }
                // Owner-gated DECLARATIVE managed-database front door
                // (`/api/projects/<proj>/databases/…`, #501 Stage B): a `PUT` (declare) /
                // `POST …/ensure` provisions owner-role identities (CREATE ROLE / owner-role
                // DDL as superuser, exactly like migrate/repair), so the mutating verbs gate at
                // **`Project·Admin`** — never the deploy-grade publisher the general project
                // catch-all below would grant; read-only `GET` (ls/get/status) is
                // `Project·Read`. Gated explicitly here, ABOVE that catch-all, so a
                // `project_publisher`/deployer can NEVER declare a database (mirrors the
                // migrate/repair placement — the `/api/repair` escalation lesson).
                Some((&"databases", _)) => Self::new(
                    Resource::Project,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Admin },
                ),
                // Operator S3 upload-credential minting (`POST /api/projects/<proj>/blob-mint-upload`,
                // M3): gated with the DEDICATED `Resource::BlobUpload` scoped to THIS project (target
                // `Some(<proj>)`, derived from the path — mirroring the repair/migrate precedent), NOT
                // the deploy-grade publisher the general project catch-all below would grant. Scoping
                // to the project (rather than a global `None`) lets a project-scoped `BlobUpload·Write`
                // grant mint for ITS OWN project while a DIFFERENT project's grant is refused; a global
                // `admin` / global `BlobUpload·Write` (target `None`) still satisfies it (the global
                // wildcard covers every target). The concrete `<project>/<site>/<container>` is still
                // host-forced from this project + the body at the handler. `BlobUpload` is
                // admin/explicit-grant only (never the default publisher/deployer/project_* roles), so
                // this surface stays operator-only. A POST-only surface ⇒ always `Action::Write`. Gated
                // explicitly, above that catch-all, so a `project_publisher` can never mint a credential.
                Some((&"blob-mint-upload", _)) => {
                    Self::new(Resource::BlobUpload, Some(proj.to_string()), Action::Write)
                }
                // The project-bus operator surface (`/api/projects/<proj>/_boatramp/bus/…`):
                // dead-letter + work-queue inspection/management for the **shared project
                // bus** (the `{project}/bus/{topic}` keyspace a `bus:<topic>` publish routes
                // to, common to every site in the project). Because the bus is a
                // project-wide shared resource — one operator managing it affects every
                // site — the destructive ops are gated ABOVE the deploy-grade publisher
                // right: read (`ls`/`show`/`peek`/`replay`/`groups`) with `Project·Read`,
                // but the destructive POSTs (`dlq` purge/redrive/discard, `queue/group`
                // reset/delete, `queue/pause`) with **`Project·Admin`** — stronger than the
                // per-SITE `Site·Write` the site bus surface uses, and never satisfied by a
                // `project_publisher`. The `proj` segment is the tenant boundary (parsed via
                // the shared `project_api_path`), so a token scoped to project P can reach
                // ONLY P's bus. Gated explicitly, above the general project-owned catch-all,
                // so a publisher cannot redrive/purge the shared bus.
                Some((&"_boatramp", _)) => Self::new(
                    Resource::Project,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Admin },
                ),
                // The project's per-tenant sealed-secret store (`/api/projects/<proj>/
                // tenant-secrets/<tenant>/<name>`, task #493) — sealed per-tenant credentials (each
                // firm's OWN third-party OAuth `client_secret`), at least as sensitive as the
                // project `secrets/` store. Gated with the DEDICATED `Resource::Secrets` (list/show
                // with `Read`, set/delete with `Write` — both satisfied by a `Secrets·Admin` grant,
                // matching `/api/secrets`), NOT the general project mapping below. This mirrors the
                // `secrets`/`email` arms and is placed ABOVE the `Some(_)` catch-all so a
                // `project_publisher` (whose deploy-grade right the catch-all would grant) can NEVER
                // write a firm's OAuth secret (Security HIGH-1 — the `/api/repair` escalation
                // lesson). Target = the project.
                Some((&"tenant-secrets", _)) => Self::new(
                    Resource::Secrets,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Write },
                ),
                // Streaming project CLONE (PLAN-project-clone, increment 1):
                // `/api/projects/<proj>/clone/{manifest,stream,from}`. A clone MOVES a whole
                // project's data (blobs + managed DBs + the control-plane KV slice) between nodes —
                // the export-/import-grade act — so BOTH the SOURCE surfaces (`manifest` read +
                // `stream` export) AND the TARGET orchestrator (`from`) gate at **`Project·Admin`**,
                // the owner tier, NEVER the deploy-grade publisher the general project catch-all
                // below would grant (even `manifest`'s GET is Admin: it enumerates every blob ref,
                // an export-grade disclosure). This is the accepted-decision authz (PLAN §5): clone
                // is self-serve for a Project Admin and carries NO node-global `System·Admin`
                // anywhere — two Project-Admin authorizations (export on the source, import on the
                // target). Gated explicitly here, ABOVE the `Some(_)` catch-all, so a
                // `project_publisher`/deployer can never drive a clone (the `/api/repair` escalation
                // lesson). Mutation witness: drop this arm and `clone/stream` falls to
                // `Project·Deploy`, which a publisher token satisfies.
                Some((&"clone", _)) => {
                    Self::new(Resource::Project, Some(proj.to_string()), Action::Admin)
                }
                // The EXTERNAL project-bus CONSUMER surface (`/api/projects/<proj>/bus/…`,
                // PLAN-messaging-consumer-delivery): the authenticated long-poll / durable-stream /
                // webhook delivery of the shared project bus (`{project}/bus/{topic}`), DISTINCT from
                // the `_boatramp/bus` operator surface above. Gated with the DEDICATED
                // `Resource::Messaging` — NEVER the deploy-grade publisher right the general
                // project-owned catch-all below would grant (a routine data-plane consumer must not be
                // able to ship code, and must not be a project admin). Verb-prefixed, mirroring the
                // messaging-shim's `{*topic}` tail so a topic containing `/` (e.g. `orders/created`)
                // rides the path without colliding with the `ack`/`nack`/`sinks` verbs:
                //   - `claim`/`subscribe` carry the topic in the PATH tail → `Messaging·Read` on the
                //     exact `"<project>/<topic>"` key (fail-closed: no `Messaging·Read` on that key ⇒
                //     refused; a project-wide `"<project>/*"` grant or global `admin` satisfies it).
                //   - `ack`/`nack` carry the topic in the OPAQUE handle (body), NOT the path, so the
                //     route cannot bind an exact topic — they require `Messaging·Read` on the
                //     project-wildcard `"<project>/*"` (a project-wide consumer grant, or `admin`).
                //     The handler recomposes the full key from THIS path's project (never the handle),
                //     so a tampered/stale handle can never reach another project; the full token
                //     verify + revocation + right check runs on EVERY ack/nack via `require_auth`.
                //   - `sinks` (webhook registration, increment d) is an EGRESS grant → `Messaging·Admin`
                //     on `"<project>"`, strictly higher. (Reserved here; the sink route is increment d.)
                // The `proj` segment is the tenant boundary (parsed via the shared `project_api_path`),
                // so a token scoped to project P reaches ONLY P's bus. An UNMAPPED bus subpath (or a
                // verb with no topic) falls through to the deny-safe `System·Admin` default — never a
                // silent allow. Gated explicitly, ABOVE the general project-owned catch-all.
                Some((&"bus", tail)) => messaging_consumer_right(proj, get, tail),
                // The EXTERNAL run door's START (`POST /api/projects/<proj>/runs`, PLAN-run-streaming
                // P2): creating a run INVOKES the target agent — a deploy-grade act — so it gates with
                // `Project·Deploy` on THIS project (the invoke right, the SAME as
                // `/api/functions/<name>/invoke`), never a project admin. The token-authenticated
                // ATTACH/CANCEL subpaths (`runs/<id>/events`, `runs/<id>/cancel`) returned `None` at the
                // top of `required_for` (handler-verified run token), so they never reach here — this
                // arm sees only START (a `GET …/runs` read, if ever added, is deny-safe `Project·Read`).
                // Placed ABOVE the `Some(_)` catch-all (which resolves the SAME `Project·Deploy` for a
                // POST) as a visibility/intent pin — not a behavior change for START.
                Some((&"runs", _)) => Self::new(
                    Resource::Project,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Deploy },
                ),
                // Project-owned resources (functions/compute/workflows/config/…):
                // read with `Project·Read`, mutate with `Project·Deploy`.
                Some(_) => Self::new(
                    Resource::Project,
                    Some(proj.to_string()),
                    if get { Action::Read } else { Action::Deploy },
                ),
            });
        }

        // Legacy per-site endpoints: `/api/sites/<site>/<sub...>`. The site lives in
        // the `default` project post-migration, so the target is project-qualified.
        if let Some(rest) = path.strip_prefix("/api/sites/") {
            let mut segs = rest.split('/');
            let site = segs.next().unwrap_or("");
            if site.is_empty() {
                // `/api/sites/` (trailing slash) — listing.
                return Some(Self::new(Resource::System, None, Action::Read));
            }
            let target = Some(format!("{}/{site}", crate::project::DEFAULT_PROJECT));
            let sub: Vec<&str> = segs.filter(|s| !s.is_empty()).collect();
            let action = site_subpath_action(&m, get, &sub);
            return Some(match action {
                Some(a) => Self::new(Resource::Site, target, a),
                // Unknown subpath — deny-safe.
                None => Self::new(Resource::System, None, Action::Admin),
            });
        }

        // Exact, non-site endpoints.
        let default_project = crate::project::DEFAULT_PROJECT.to_string();
        let right = match path {
            "/api/sites" => Self::new(Resource::System, None, Action::Read),
            // Node-level instance-lifecycle + memory observability (an
            // instance-observability request): read-only telemetry over the node's shared wasm engine
            // (warm/cold/evict + RSS). A NODE-global read, gated `System·Read` EXPLICITLY (never a
            // per-project mapping) — it reveals resident component hashes + memory across every project
            // on the node, so a project-scoped role must not reach it.
            "/api/instance-stats" => Self::new(Resource::System, None, Action::Read),
            // Node-global health snapshot (a node-health-alerting request): `/data` filesystem
            // headroom + (later) managed-SQL health. A NODE-global read gated `System·Read`
            // EXPLICITLY — never a per-project mapping (it reveals node-wide disk/health, and the
            // disk-full incident it guards is a node fault, not a project one).
            "/api/node-health" => Self::new(Resource::System, None, Action::Read),
            // Listing projects is a node-level read; creating one is a node-admin act
            // (only `/api/projects` exactly — a specific project is handled above).
            "/api/projects" => {
                let action = if get { Action::Read } else { Action::Admin };
                Self::new(Resource::System, None, action)
            }
            // Functions (FA-1/FA-2) are **project-owned** (0.2.0): read the view with
            // `project·read`, mutate (deploy a version, alias, rollback, delete) with
            // `project·deploy`, scoped to the default project for the legacy path.
            p if p == "/api/functions" || p.starts_with("/api/functions/") => {
                let action = if get { Action::Read } else { Action::Deploy };
                Self::new(Resource::Project, Some(default_project.clone()), action)
            }
            // Workflows (FA-6) are project-owned too; same shape as `/api/functions`.
            p if p == "/api/workflows" || p.starts_with("/api/workflows/") => {
                let action = if get { Action::Read } else { Action::Deploy };
                Self::new(Resource::Project, Some(default_project.clone()), action)
            }
            // Compute workloads (project-owned): read/deploy within the default project.
            p if p == "/api/compute" || p.starts_with("/api/compute/") => {
                let action = if get { Action::Read } else { Action::Deploy };
                Self::new(Resource::Project, Some(default_project.clone()), action)
            }
            // The owner-gated **schema-migration** surface (`/api/migrate/{db}/{apply,dry-run,
            // status}`): boatramp applies an ordered migration set as the project's non-superuser
            // OWNER role (owner-authority DDL — CREATE/ALTER/DROP tables, RLS policies, allowlisted
            // extensions). Because DDL redraws the schema — at least as boundary-critical as the
            // tenancy schema above — the mutating verbs are gated at **`Project·Admin`**, NEVER the
            // deploy-grade publisher right the `/api/sql/` path below uses (a ship-only CI token must
            // not be able to migrate the schema). Read-only `status` needs only `Project·Read`.
            // Gated explicitly ABOVE the `/api/sql/` catch-all so a publisher cannot reach it.
            // Control-plane STORE-layout migration (the default-scope re-home — the console wizard's
            // back end). NODE-DESTRUCTIVE, so node-global `System·Admin` for the mutating verbs and
            // `System·Read` for status — NEVER the per-project `Project·Admin(default)` the
            // `/api/migrate/` SQL-schema arm below resolves to. The SINGULAR-HYPHEN path
            // `/api/store-migrate/…` cannot match `starts_with("/api/migrate/")`, and these explicit
            // arms sit ABOVE that arm as defense-in-depth (a store-migration token must never be a
            // per-project right). Re-checked in-handler via `assert_store_migrate_is_system_admin`.
            "/api/store-migrate/status" => Self::new(Resource::System, None, Action::Read),
            p if p.starts_with("/api/store-migrate/") => {
                Self::new(Resource::System, None, Action::Admin)
            }
            p if p.starts_with("/api/migrate/") => Self::new(
                Resource::Project,
                Some(default_project.clone()),
                if get { Action::Read } else { Action::Admin },
            ),
            // The owner-gated provisioning DRIFT-REPAIR surface (`POST /api/repair/{db}` +
            // `/api/repair/{db}/dry-run`): repair runs host-derived privileged provisioning DDL
            // (role create, `ALTER DATABASE OWNER`, `REASSIGN OWNED`). Because `/api/repair/…`
            // would OTHERWISE be swept by the `/api/sql/` catch-all below — which resolves to
            // `Project·Deploy`, a right a ship-only publisher token holds — nesting it under `sql`
            // would be an ESCALATION (a publisher could run the superuser repair DDL). So it gets
            // its OWN prefix, gated at **`Project·Admin`** for BOTH apply and dry-run, placed
            // ABOVE the `/api/sql/` arm. (Every repair verb is a POST, so the dry-run stays Admin
            // too; the `get` branch is unreachable but kept uniform.)
            p if p.starts_with("/api/repair/") => Self::new(
                Resource::Project,
                Some(default_project.clone()),
                Action::Admin,
            ),
            // The owner-gated DECLARATIVE managed-database front door (`/api/databases`,
            // `/api/databases/{name}`, `/api/databases/{name}/{ensure,status}`, #501 Stage B).
            // A `PUT` (declare) / `POST …/ensure` mints owner-role identities as the superuser
            // (CREATE ROLE / owner-role DDL), so — exactly like `/api/migrate/` and
            // `/api/repair/` above — the mutating verbs gate at **`Project·Admin`**, NEVER the
            // deploy-grade publisher right the project-owned catch-all arms use (a ship-only
            // publisher must not be able to provision a database). Read-only `GET` (ls/get/
            // status) needs only `Project·Read`. Its OWN prefix, gated explicitly, so a
            // publisher can never reach the declare/provision path (the escalation lesson).
            p if p == "/api/databases" || p.starts_with("/api/databases/") => Self::new(
                Resource::Project,
                Some(default_project.clone()),
                if get { Action::Read } else { Action::Admin },
            ),
            // The project's internal SEALED secret store — the LEGACY default-project form of
            // `/api/projects/<proj>/secrets{,/{name}}` (`secrets set/ls/rm` with no `--project`,
            // the CLI `secrets` command's path). `project_scope` does NOT rewrite this bare path,
            // so the `set_secret`/`list_secrets`/`delete_secret` handlers read the DEFAULT project
            // from the injected `ProjectContext` and operate ONLY on the default project's sealed
            // store — never node-globally or across projects (verified). So — exactly like the
            // project-scoped `secrets` arm above — it gets the dedicated `Resource::Secrets` scoped
            // to the DEFAULT project: list with `Read`, mutate (set/delete) with `Write` (both
            // satisfied by a `Secrets·Admin` grant). This is a LOOSENING off the deny-safe
            // `_`→`System·Admin` default below (mailroom #33: that default demanded a node-global
            // admin, refusing a least-privilege `project_admin:default` holding `Secrets·Admin` on
            // the default project). No cross-project widening: the target is host-forced to
            // `default`, so a `project_admin` on ANOTHER project — and a `publisher`/`deployer` —
            // still cannot reach it (secrets stays admin-gated).
            p if p == "/api/secrets" || p.starts_with("/api/secrets/") => Self::new(
                Resource::Secrets,
                Some(default_project.clone()),
                if get { Action::Read } else { Action::Write },
            ),
            // The project's SMTP email profiles — the LEGACY default-project form of
            // `/api/projects/<proj>/email/profiles{,/{name}}` (`email set/ls/rm` with no
            // `--project`). Credential config (a sealed password + relay config), default-project
            // -scoped exactly like the bare secrets store above: `project_scope` does NOT rewrite
            // this bare path, so the `set_email_profile`/`list_email_profiles`/`show_email_profile`/
            // `delete_email_profile` handlers read the DEFAULT project from `ProjectContext` and
            // operate ONLY on the default project's store (verified). Same `Resource::Secrets`
            // mapping as the project-scoped `email` arm above: list/show with `Read`, set/delete
            // with `Write` (both satisfied by a `Secrets·Admin` grant). The same LOOSENING off the
            // deny-safe `_`→`System·Admin` default, with no cross-project widening (target
            // host-forced to `default`).
            p if p == "/api/email" || p.starts_with("/api/email/") => Self::new(
                Resource::Secrets,
                Some(default_project.clone()),
                if get { Action::Read } else { Action::Write },
            ),
            // Operator S3 upload-credential minting (`POST /api/blob-mint-upload`, PLAN-blob-s3-ingress
            // §6 / M3): mint a short-lived, scoped S3 upload credential for a project+site's blob
            // container. Gated with the DEDICATED `Resource::BlobUpload` scoped to the DEFAULT project
            // (target `Some(default_project)` — this global path is the legacy default-project form, so
            // it mirrors the sibling `/api/repair/` and `/api/migrate/` arms which likewise scope to the
            // default project; the concrete `<project>/<site>/<container>` is host-forced from the
            // token's project + the request body at the handler). A project-scoped `BlobUpload·Write`
            // grant for the default project satisfies it; a global `admin` / global `BlobUpload·Write`
            // (target `None`) still does too. Placed ABOVE the `/api/blobs` arm (which resolves to
            // `Blobs·Deploy`, a right a ship-only publisher holds — nesting under it would be an
            // ESCALATION, letting a publisher mint upload credentials). `BlobUpload` is NOT granted to
            // the default publisher/deployer/project_* roles (only via `admin` / an explicit grant), so
            // this surface stays operator-only. A POST-only surface ⇒ always `Action::Write`.
            "/api/blob-mint-upload" => Self::new(
                Resource::BlobUpload,
                Some(default_project.clone()),
                Action::Write,
            ),
            // Operator SQL to a managed database (project-owned): migrations + queries
            // are operator tools scoped to the default project. `project·deploy` (they
            // are POST bodies that mutate or read the project's managed DB); the
            // `compute exec`-style risk on writes is additionally posture-gated.
            p if p.starts_with("/api/sql/") => Self::new(
                Resource::Project,
                Some(default_project.clone()),
                Action::Deploy,
            ),
            // GraphQL administration — subgraph registration, the operation safelist,
            // and the composed supergraph — is project-owned (0.2.0), the same as
            // functions/compute/workflows: read the surface with `project·read`, mutate
            // it with `project·deploy`, scoped to the default project for this global
            // path (the project-scoped `/api/projects/<proj>/graphql/…` form is handled
            // above).
            p if p == "/api/graphql" || p.starts_with("/api/graphql/") => {
                let action = if get { Action::Read } else { Action::Deploy };
                Self::new(Resource::Project, Some(default_project.clone()), action)
            }
            "/api/blobs" => Self::new(Resource::Blobs, None, Action::Deploy),
            "/api/certs" => Self::new(Resource::Certs, None, Action::Read),
            "/api/cache/invalidate" => Self::new(Resource::Cache, None, Action::Write),
            "/api/metrics" => Self::new(Resource::System, None, Action::Read),
            // Prune/scrub are node-level destructive maintenance ops; so is a libsql
            // database relocation (`sql move`, which vacuums a copy and removes the
            // source file). All three gate at `system·admin`.
            "/api/prune" | "/api/scrub" | "/api/sql-move" => {
                Self::new(Resource::System, None, Action::Admin)
            }
            p if p == "/api/tokens" || p.starts_with("/api/tokens/") => {
                Self::new(Resource::Tokens, None, Action::Admin)
            }
            p if p == "/api/authz/policy" || p.starts_with("/api/authz/") => {
                Self::new(Resource::System, None, Action::Admin)
            }
            // The daemon-mediated blob drain (`POST /api/blob-drain`, v0.6.3): the running node
            // drains its OWN configured `[serve.blob_fallback]` secondary → primary. This is a
            // NODE-level maintenance op (like prune/scrub/sql-move) — it touches every tenant's
            // objects on the node's blob store and is not scoped to a project — so it is gated at
            // `system·admin`, never a per-project right a tenant token satisfies. The SINGULAR,
            // HYPHENATED path is deliberate: it does NOT match the `/api/blobs/` (Blobs·Deploy)
            // prefix matcher above (that requires a literal `/api/blobs/` — a ship-only publisher
            // holds `Blobs·Deploy`, so a collision would be an ESCALATION), nor the exact
            // `/api/blobs` / `/api/blob-mint-upload` arms. Gated explicitly here (above the
            // deny-safe `_` default that resolves the same, so a routing/table regression is
            // visible) and re-checked defense-in-depth at the handler.
            "/api/blob-drain" => {
                // GATE MUTATION SEAM (D4, the crux): under `blob-drain-gate-mutation` +
                // `BOATRAMP_BLOBDRAIN_MUTATE_LOWER_AUTHZ`, downgrade this node-level op to a
                // project-scoped `Deploy` right — the exact escalation a bad routing/table change
                // would introduce (a ship-only Deploy token could then trigger the drain). The
                // gate proves the check is load-bearing: a Deploy/Project·Admin token must NOT
                // satisfy the required right, so the mutation FAILS the gate. Compiled OUT of every
                // real build.
                #[cfg(feature = "blob-drain-gate-mutation")]
                if std::env::var("BOATRAMP_BLOBDRAIN_MUTATE_LOWER_AUTHZ")
                    .map(|v| !v.is_empty() && v != "0")
                    .unwrap_or(false)
                {
                    return Some(Self::new(
                        Resource::Project,
                        Some(default_project.clone()),
                        Action::Deploy,
                    ));
                }
                Self::new(Resource::System, None, Action::Admin)
            }
            // The general blob purge (`POST /api/blob-purge`, v0.6.4): a PROVABLY-SAFE-only reclaim —
            // `unreferenced` GC (blobs no live manifest references) or the `drained_source`
            // decommission (delete a migration-source key only once byte-confirmed in the primary).
            // Like the blob DRAIN (and prune/scrub/sql-move), it is a NODE-level DESTRUCTIVE op that
            // touches every tenant's objects on the node's blob store and is not scoped to a project,
            // so it is gated at `system·admin`, never a per-project right a tenant token satisfies.
            // The SINGULAR, HYPHENATED path is deliberate: it does NOT match the `/api/blobs/`
            // (Blobs·Deploy) prefix matcher above (that requires a literal `/api/blobs/` — a
            // ship-only publisher holds `Blobs·Deploy`, so a collision would be an ESCALATION), nor
            // the exact `/api/blobs` / `/api/blob-mint-upload` / `/api/blob-drain` arms. Gated
            // explicitly here (above the deny-safe `_` default that resolves the same, so a
            // routing/table regression is visible) and re-checked defense-in-depth at the handler.
            "/api/blob-purge" => Self::new(Resource::System, None, Action::Admin),
            // Guarded blob reconcile (`POST /api/blob-reconcile`, PLAN-clone-robustness #4): repair an
            // index↔object size drift by re-writing (blessing) each in-scope object's stored bytes —
            // a NODE-level DESTRUCTIVE op touching every tenant's blobs on the node's store, not
            // scoped to a project, so `system·admin` (never a per-project right), exactly like
            // `/api/blob-purge`. Same SINGULAR, HYPHENATED path discipline (does NOT match the
            // `/api/blobs/` Blobs·Deploy prefix matcher — a collision would be an escalation). Gated
            // explicitly here above the deny-safe `_` default (so a table regression is visible) and
            // re-checked defense-in-depth at the handler.
            "/api/blob-reconcile" => Self::new(Resource::System, None, Action::Admin),
            // The on-demand LIVE control-plane KV checkpoint (`POST /api/kv-checkpoint`, v0.9.0
            // KV-recovery, #3): a node-level MUTATING op (freeze WAL→L0, advance the durable
            // frontier) not scoped to a project, so `system·admin` — never a per-project right.
            // Explicit (above the deny-safe `_` default that resolves the same, so a routing/table
            // regression is visible) and re-checked defense-in-depth at the handler.
            "/api/kv-checkpoint" => Self::new(Resource::System, None, Action::Admin),
            // The portable control-plane KV dump/restore (`GET /api/kv-export` / `POST
            // /api/kv-import`, kv-sql WS7): a node-GLOBAL op over the WHOLE control plane — sealed
            // secrets, config, RBAC. Both are gated `System·Admin` EXPLICITLY (never a per-project
            // right): an export streams the whole control plane, and an import can REPLACE/overlay
            // it. Gated here above the deny-safe `_` default that resolves the same (so a
            // routing/table regression is visible), and re-checked defense-in-depth at each handler.
            // The SINGULAR, HYPHENATED paths deliberately do NOT match any `/api/<family>/*`
            // project-scoped matcher, so a project-scoped token can never satisfy them.
            "/api/kv-export" => Self::new(Resource::System, None, Action::Admin),
            "/api/kv-import" => Self::new(Resource::System, None, Action::Admin),
            // Native project export/import (env-clone, `POST /api/project-export` / `POST
            // /api/project-import`): moves ONE project's LIVE tenant data — managed-DB dumps, the
            // control-plane KV slice, blobs — in/out. Gated **`Project·Admin` on the TARGET project**
            // (the accepted-decision authz, PLAN-project-clone §5 — self-serve for a Project Admin,
            // NO node-global `System·Admin`, uniform with the `clone` family). The target is the
            // `?project=` query param, so the right is scoped THROUGH `query` here; a Project·Admin
            // for project X thus can export/import ONLY X (a target-less fallback when the query is
            // absent is satisfied by no scoped grant → fail-closed, and the handler 400s an empty
            // project anyway). Re-checked defense-in-depth at each handler, bound to the same target.
            // NB this is the PROJECT's own data only — the whole-control-plane `/api/kv-*` arms above
            // (sealed secrets / RBAC / routing across every tenant) stay `System·Admin`.
            "/api/project-export" | "/api/project-import" => Self::new(
                Resource::Project,
                project_from_query(query).map(str::to_string),
                Action::Admin,
            ),
            // `boatramp project prune` (`GET /api/project-prune` dry-run report + `POST
            // /api/project-prune` apply): GC the `?project=` target's PROVABLY-orphaned control-plane
            // state (stale per-site routing/config leftovers + foreign-domain verification/auto-DNS
            // records a `--force` clone commingle left). A destructive op over ONE project's OWN
            // keyspace — gated **`Project·Admin` on the TARGET project** (scoped THROUGH `query`,
            // uniform with the export/import/clone family: a Project·Admin for X may prune ONLY X,
            // never node-global `System·Admin` and never another tenant). The GET report reads the
            // same project-owned keyspace it would delete, so it carries the same scope (not a
            // weaker Read grade). A target-less fallback (query absent) is satisfied by no scoped
            // grant → fail-closed, and the handler 400s an empty project. Re-checked defense-in-depth
            // at each handler, bound to the same target. NB global content-addressed reclamation
            // (deploy blobs/manifests) stays the node-global `/api/prune` (`System·Admin`) — it is
            // NOT folded into this per-project, project-scoped verb.
            "/api/project-prune" => Self::new(
                Resource::Project,
                project_from_query(query).map(str::to_string),
                Action::Admin,
            ),
            // `project sync` selective control-plane KV transport (`GET`/`POST
            // /api/project-kv-stratum`): carries ONE project's NON-SECRET control-plane KV strata
            // (settings / graphql / history) in/out, one piece at a time. Moves the SAME grade of
            // state the project's own `apply`/CLI writes — gated **`Project·Admin` on the TARGET
            // project** (scoped THROUGH `query`, uniform with the export/import/prune/clone family:
            // a Project·Admin for X may sync ONLY X, never node-global `System·Admin` and never
            // another tenant). The GET read scans only the project-owned, piece-scoped keyspace it
            // returns; the POST write lands only the target's own piece prefixes (both enforced
            // structurally in-handler). A target-less fallback (query absent) is satisfied by no
            // scoped grant → fail-closed, and the handler 400s an empty project. Re-checked
            // defense-in-depth at the handler, bound to the same target. NB sealed-secret families
            // (`secret/`/`tenant-secret/`/`email/`/`managed-sql-cred/`) can never cross — the
            // handler refuses the `secrets` piece — so this per-project admin grant never widens to
            // KEK-sealed material.
            "/api/project-kv-stratum" => Self::new(
                Resource::Project,
                project_from_query(query).map(str::to_string),
                Action::Admin,
            ),
            // The structured blob transition-mode state (`GET /api/blob-status`, v0.6.4): whether a
            // read-fallback secondary is attached (the node is mid-migration). A READ-only node
            // status — the same grade as `/api/sites` / `/api/metrics` — so `system·read` (never a
            // per-project right). Same hyphen-path collision-avoidance as the sibling `blob-*` arms.
            "/api/blob-status" => Self::new(Resource::System, None, Action::Read),
            "/api/blob-verify" => Self::new(Resource::System, None, Action::Read),
            // The control-plane KV degraded state (`GET /api/kv-status`, v0.9.0 KV-recovery, C6):
            // whether a self-heal-on-open quarantined a torn WAL tail. A READ-only node status
            // (the same grade as `/api/blob-status` / `/api/metrics`) exposing NO secrets — only the
            // quarantined ids + loss window — so `system·read`, NEVER a per-project right. Explicit
            // (not the deny-safe `_` default, which would over-gate a read to `system·admin`).
            "/api/kv-status" => Self::new(Resource::System, None, Action::Read),
            // The running node's boatramp version (`GET /api/version`): the exact package version of
            // the binary serving this request. Deliberately an OPERATOR-only read — the same grade as
            // `/api/metrics` / `/api/blob-status`, so `system·read` (never a per-project right a tenant
            // token satisfies, and — crucially — NEVER `None`: unlike `/healthz`/`/readyz`, the version
            // is NOT on the unauthenticated public router, so a client cannot fingerprint the release
            // without an operator token). Returning `Some(System, Read)` here (rather than leaning on
            // the deny-safe `_` default, which would over-gate it to `system·admin`) is the whole
            // point — an explicit READ arm keeps it reachable by a read-only operator token yet closed
            // to the public. A regression that makes this `None` (public) or a `Project` right (tenant
            // -reachable) is exactly what the `version_endpoint_is_operator_read_gated` gate catches.
            "/api/version" => Self::new(Resource::System, None, Action::Read),
            // Any other `/api/*` path: deny-safe (must hold system·admin).
            _ => Self::new(Resource::System, None, Action::Admin),
        };
        Some(right)
    }
}

/// The action a per-site subpath requires, or `None` if the subpath is unknown.
fn site_subpath_action(method: &str, get: bool, sub: &[&str]) -> Option<Action> {
    match sub.first().copied() {
        // `deployments`, `deployments/<id>`, `deployments/<id>/activate`.
        Some("deployments") => {
            let activate = sub.last() == Some(&"activate");
            if activate || method == "POST" {
                Some(Action::Deploy) // activate, or create a deployment
            } else if get {
                Some(Action::Read)
            } else {
                None
            }
        }
        Some("current") if get => Some(Action::Read),
        Some("config") => {
            if get {
                Some(Action::Read)
            } else if method == "PUT" {
                Some(Action::Write)
            } else {
                None
            }
        }
        // `domains/<host>/verification[/check]`, `domain-verifications`.
        Some("domains") => {
            let check = sub.last() == Some(&"check"); // a status check (POST, but read-grade)
            if get || check {
                Some(Action::Read)
            } else if method == "POST" || method == "DELETE" {
                Some(Action::Write)
            } else {
                None
            }
        }
        Some("domain-verifications" | "domain-ondemand") if get => Some(Action::Read),
        Some("aliases") => {
            if get {
                Some(Action::Read)
            } else if method == "PUT" || method == "DELETE" {
                Some(Action::Write)
            } else {
                None
            }
        }
        // `_boatramp/handlers`, `_boatramp/logs`, `_boatramp/queue/{peek,replay,groups}` (per-site
        // observability, read); `_boatramp/dlq` purge/redrive/discard and
        // `_boatramp/queue/group` reset/delete are destructive site-scoped writes.
        Some("_boatramp") => {
            let write_sub = matches!(sub.get(1).copied(), Some("dlq") | Some("queue"));
            if method == "POST" && write_sub {
                Some(Action::Write)
            } else if get {
                Some(Action::Read)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The required [`Right`] for a `/api/projects/<proj>/bus/<verb>[/<topic…>]` EXTERNAL consumer
/// request (PLAN-messaging-consumer-delivery). `tail` is the path after the `bus` segment (the verb
/// and, for `claim`/`subscribe`, the topic). The ENFORCED mapping, fail-closed:
/// - `claim` / `subscribe` → `Messaging·Read` on the exact `"<project>/<topic>"` key (the topic is
///   the path tail after the verb — it may contain `/`, e.g. `orders/created`). A verb with NO topic
///   is malformed → the deny-safe `System·Admin` default.
/// - `ack` / `nack` → `Messaging·Read` on the project-wildcard `"<project>/*"` (the topic rides the
///   opaque handle, not the path, so the route cannot bind an exact topic; a project-wide consumer
///   grant — or global `admin` — satisfies it, and the handler recomposes the key from THIS project).
/// - `sinks` → `Messaging·Admin` on `"<project>"` (webhook registration is an egress grant, strictly
///   higher; the sink route is increment d — the mapping is reserved here).
/// - any OTHER (unmapped) verb → the deny-safe node-global `System·Admin`, never a silent allow.
///
/// `get` is unused for now (every consumer verb is a POST — `claim`/`ack`/`nack` lease or mutate; a
/// future read-only introspection verb would branch on it) but kept in the signature for symmetry
/// with [`site_subpath_action`].
fn messaging_consumer_right(proj: &str, _get: bool, tail: &[&str]) -> Right {
    let deny_safe = || Right::new(Resource::System, None, Action::Admin);
    match tail.split_first() {
        Some((&"claim", topic_segs)) | Some((&"subscribe", topic_segs)) => {
            let topic = topic_segs.join("/");
            if topic.is_empty() {
                // A `claim`/`subscribe` with no topic in the path is malformed → deny-safe.
                deny_safe()
            } else {
                Right::new(
                    Resource::Messaging,
                    Some(format!("{proj}/{topic}")),
                    Action::Read,
                )
            }
        }
        // ack/nack: the topic is in the opaque handle (body), not the path — require a project-wide
        // `Messaging·Read` (`"<project>/*"`); the handler re-binds the exact topic under THIS project.
        Some((&"ack", _)) | Some((&"nack", _)) => {
            Right::new(Resource::Messaging, Some(format!("{proj}/*")), Action::Read)
        }
        // Webhook-sink registration (increment d): an egress grant → `Messaging·Admin` on the project.
        Some((&"sinks", _)) => {
            Right::new(Resource::Messaging, Some(proj.to_string()), Action::Admin)
        }
        // No verb, or an unmapped one → deny-safe (never a silent allow).
        _ => deny_safe(),
    }
}

/// The project segment of a `"<project>/<site>"` target (the part before the first
/// `/`), or the whole string when it carries no `/` (a bare project target).
pub fn project_of(target: &str) -> &str {
    target.split_once('/').map_or(target, |(p, _)| p)
}

/// Extract the `project=<value>` parameter from a raw request `query` string, for the
/// query-scoped project export/import endpoints (see [`Right::required_for`]). Returns the
/// FIRST `project=` value as a raw, un-decoded slice. A conforming project slug (the only kind
/// the handler accepts) carries no `%`/`+` escapes, so no percent-decoding is needed; an
/// escaped/garbled value is returned verbatim and simply fails to match any conforming grant
/// ([`target_matches`] rejects a non-conforming granted target) — fail-closed, never a bypass.
/// `None` when the query is absent or carries no `project=` key.
pub fn project_from_query(query: Option<&str>) -> Option<&str> {
    query?.split('&').find_map(|kv| kv.strip_prefix("project="))
}

/// Split an `/api/projects/<proj>/<sub…>` request path into its tenant project
/// segment and the remaining sub-path, or `None` when the path is not
/// project-scoped. `proj` is the first path segment after the prefix (possibly
/// empty for a malformed `//…` or a trailing-slash `/api/projects/`); `sub` is
/// everything after the first `/` (empty for the bare `/api/projects/<proj>` entity
/// path).
///
/// Both the request-scoping middleware (`project_scope::scope_of`) and
/// [`Right::required`] resolve the tenant through this one function, so the two can
/// never disagree on which project a request targets — a confused-deputy hazard if
/// they parsed it differently (each still applies its own policy to an empty
/// segment: the middleware carries the default tenant, `Right::required` treats it
/// as the listing/System right; both fail closed).
pub fn project_api_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/api/projects/")?;
    Some(rest.split_once('/').unwrap_or((rest, "")))
}

/// Whether `method`+`path` is the external run door's token-authenticated ATTACH
/// (`GET /api/projects/<p>/runs/<id>/events`) or CANCEL (`POST /api/projects/<p>/runs/<id>/cancel`)
/// (PLAN-run-streaming P2). These two routes are authenticated by a RUN-SCOPED capability token the
/// handler verifies fail-closed — bound to EXACTLY this run + tenant + the needed right — NOT a
/// project RBAC right, so [`Right::required_for`] returns `None` for them (like `/api/cluster/join`).
/// START (`POST /api/projects/<p>/runs`) is deliberately NOT matched here: it keeps the project-scoped
/// invoke right. The exact-shape match (`runs/<id>/events` GET / `runs/<id>/cancel` POST) can never
/// widen another `runs` subpath to ungated.
fn is_run_token_path(method: &str, path: &str) -> bool {
    let Some((proj, sub)) = project_api_path(path) else {
        return false;
    };
    if proj.is_empty() {
        return false;
    }
    let segs: Vec<&str> = sub.split('/').filter(|s| !s.is_empty()).collect();
    match segs.as_slice() {
        ["runs", _id, "events"] => method == "GET",
        ["runs", _id, "cancel"] => method == "POST",
        _ => false,
    }
}

/// Whether `path` targets the node-global persistent-**volume** management surface
/// (`compute volume ls/rm`) — `GET`/`DELETE` on `.../compute/volumes[/<name>]`, in
/// either the direct (`/api/compute/volumes…`) or the project-scoped
/// (`/api/projects/<proj>/compute/volumes…`) form. These endpoints operate across
/// every tenant on the node, so [`Right::required`] gates them at `system·admin`
/// rather than the per-project right the surrounding `/api/compute/*` mappings give.
fn is_compute_volumes_path(path: &str) -> bool {
    // The `compute/` segment after either `/api/` or `/api/projects/<proj>/`.
    let after_compute = path.strip_prefix("/api/compute/").or_else(|| {
        project_api_path(path)
            .and_then(|(proj, sub)| (!proj.is_empty()).then_some(sub)?.strip_prefix("compute/"))
    });
    matches!(after_compute, Some(rest) if rest == "volumes" || rest.starts_with("volumes/"))
}

/// Whether `path` targets the node-global compute **maintenance/diagnostic** surface
/// (`compute ipam|dns|reconcile` and the `compute/maintenance/*` mutators — `restart`,
/// `set-health`, `netdiag`, `reap` — plus the `dev-bind-*`/`registry-auth` operator
/// affordances), in either the direct (`/api/compute/…`) or the project-scoped
/// (`/api/projects/<proj>/compute/…`) form. These instruments read and override the
/// reconcile plane across every tenant on the node, so [`Right::required`] gates them
/// at `system·admin` rather than the per-project right the surrounding `/api/compute/*`
/// mappings give.
///
/// **`status` is the deliberate exception.** The DIRECT `/api/compute/status` is the
/// node-global X-ray (every tenant), so it stays `system·admin`. The PROJECT-SCOPED
/// `/api/projects/<p>/compute/status` is NOT a node-global instrument — it is a
/// tenant's read of its OWN workloads' serving health, so it is *not* matched here and
/// instead falls through to the per-project catch-all (`Project·Read`), the whole point
/// of letting a `project_admin` poll readiness without a node-global token. The handler
/// scopes that read to the one project's keyspace, so it surfaces no other tenant. Every
/// OTHER maintenance segment is node-global in BOTH forms. The reserved first segments
/// therefore shadow any workload of the same name on these routes — the same trade-off
/// `volumes` already makes.
fn is_compute_maintenance_path(path: &str) -> bool {
    // Resolve the `compute/<rest>` segment and WHICH form carried it: the direct global
    // path, or the project-scoped `/api/projects/<proj>/compute/<rest>` path.
    let (rest, project_scoped) = if let Some(rest) = path.strip_prefix("/api/compute/") {
        (rest, false)
    } else if let Some(rest) = project_api_path(path)
        .and_then(|(proj, sub)| (!proj.is_empty()).then_some(sub)?.strip_prefix("compute/"))
    {
        (rest, true)
    } else {
        return false;
    };
    // `status` is node-global ONLY in its direct form; its project-scoped form falls
    // through to the per-project `Project·Read` (a tenant reading its own workloads).
    if rest == "status" {
        return !project_scoped;
    }
    rest == "ipam"
            || rest == "dns"
            || rest.starts_with("dns/")
            || rest == "reconcile"
            || rest == "maintenance"
            || rest.starts_with("maintenance/")
            // The dev/CI blob-bind affordance (`compute bind-blob`) mints a site-scoped
            // blob-shim credential for a NON-managed process for ANY project/site on the
            // node — node-global like the tools above, so `system·admin`, never a
            // per-project grant (the general `/api/compute/*` catch-all would otherwise map
            // it to a `Project` right any tenant's token satisfies). Posture-gated
            // (`allow_dev_blob_bind`) at the handler too.
            || rest == "dev-bind-blob"
            // The dev/CI messaging-bind affordance (`compute bind-messaging`) mints a
            // project-bus-scoped messaging-shim credential for a NON-managed process for ANY
            // project on the node — node-global like the tools above, so `system·admin`, never a
            // per-project grant. Posture-gated (`allow_dev_messaging_bind`) at the handler too.
            || rest == "dev-bind-messaging"
            // Operator node-wide registry pull credentials (`compute registry-auth
            // --operator`): set/list/remove a sealed `{username,password}` in the reserved,
            // tenant-unreachable operator keyspace (PLAN-compute-registry-auth). NODE-GLOBAL
            // operator authority — `system·admin`, never a per-project grant the general
            // `/api/compute/*` catch-all would otherwise give. The project-scoped sibling
            // (`compute registry-auth set`, no `--operator`) uses the ordinary
            // `/api/projects/<p>/secrets` surface (Project·Admin), NOT this path.
            || rest == "registry-auth"
            || rest.starts_with("registry-auth/")
            // Per-project operator BACKEND POLICY (`compute policy set/get/clear <project>`,
            // v0.67.0): the operator-set allow/forbid/prefer record composed with the node
            // `[compute.policy]` at placement. NODE-GLOBAL operator authority — `system·admin`,
            // never a per-project grant the general `/api/compute/*` catch-all would give (a
            // tenant must not set its OWN backend policy; operator policy is the outer bound).
            || rest == "policy"
            || rest.starts_with("policy/")
            // Per-project guest-log REDACTION opt-out (`/api/compute/log-redaction/<project>`,
            // v0.70.0 two-tier opt-out): the System·Admin per-project opt-out tier, honored by a
            // backend only under the node-global admission gate. NODE-GLOBAL operator authority
            // — `system·admin`, never a per-project grant the general `/api/compute/*` catch-all
            // would give (a tenant must not disable redaction of its OWN — or any — logs).
            || rest == "log-redaction"
            || rest.starts_with("log-redaction/")
}

/// Whether a granted target covers a required target:
/// - `None` — the global wildcard (an untargeted grant), covers everything;
/// - `"<project>/*"` — a project wildcard, covers any `"<project>/<site>"` (the
///   required target's project segment must equal `<project>`);
/// - anything else — an exact string match.
///
/// A grant target of the literal string `"*"` is **not** a global wildcard: the
/// wildcard is the *absence* of a target (`None`), so a `"*"` target matches only
/// a resource literally named `*`. This keeps the pure oracle faithful to the
/// Cedar authorizer, which likewise matches `"*"` as a literal set member — and a
/// resource named `*` cannot be created (`validate_resource_name` rejects it).
///
/// **Fail-closed A8 backstop (v0.7.0).** Before any positive match, a *present* grant
/// target that is not a conforming role target (`<seg>` / `<seg>/<seg>` / `<seg>/*`
/// with every segment a valid slug — [`is_conforming_role_target`]) matches NOTHING.
/// The four mint feeders reject a non-conforming target at issue time, but a token
/// minted before v0.7.0 — or offline — carries an unvalidated target; this screen
/// makes such a target inert at authorization time without a token-format migration.
/// A `required` target is host-derived and always conforming, so it is not re-screened
/// here (a required `*` is a legitimate literal-`*` resource lookup, which no real
/// resource can be — it simply won't match a real grant).
fn target_matches(granted: Option<&str>, required: Option<&str>) -> bool {
    match granted {
        None => true,
        // A non-conforming grant target is inert — it can never cover a required right.
        Some(g) if !crate::project::is_conforming_role_target(g) => false,
        Some(g) => match g.strip_suffix("/*") {
            Some(project) => required.is_some_and(|r| project_of(r) == project),
            None => required == Some(g),
        },
    }
}

/// A set of granted [`Right`]s with the pure authorization decision. This is the
/// pure-Rust reference decision: the differential oracle the Cedar authorizer is
/// tested against, and used by issuance code that needs to reason about a role's
/// effective rights.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RightSet {
    rights: Vec<Right>,
}

impl RightSet {
    /// An empty set (grants nothing).
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a right (de-duplicated).
    pub fn insert(&mut self, right: Right) {
        if !self.rights.contains(&right) {
            self.rights.push(right);
        }
    }

    /// Whether any held right satisfies `required`.
    pub fn allows(&self, required: &Right) -> bool {
        self.rights.iter().any(|g| g.satisfies(required))
    }

    /// Whether the set grants nothing.
    pub fn is_empty(&self) -> bool {
        self.rights.is_empty()
    }

    /// The held rights.
    pub fn rights(&self) -> &[Right] {
        &self.rights
    }
}

impl FromIterator<Right> for RightSet {
    fn from_iter<I: IntoIterator<Item = Right>>(iter: I) -> Self {
        let mut set = Self::new();
        for r in iter {
            set.insert(r);
        }
        set
    }
}

/// What a target-scoped role's grant target names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// A per-site role: target is `"<project>/<site>"`.
    Site,
    /// A per-project role: target is a bare `"<project>"`.
    Project,
}

/// A role granted to a principal: a role `name` from the [`AuthzPolicy`], plus an
/// optional `target` for target-scoped roles — a `"<project>/<site>"` for a site
/// role, or a bare `"<project>"` for a project role.
///
/// `#[non_exhaustive]`: construct via [`GrantedRole::global`] / [`GrantedRole::scoped`] /
/// [`GrantedRole::parse`] so a future field stays a non-breaking change downstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GrantedRole {
    /// The role name (a key in [`AuthzPolicy::roles`]).
    pub name: String,
    /// The site this instance is scoped to, for target-scoped roles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

impl GrantedRole {
    /// A global role (no target).
    pub fn global(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            target: None,
        }
    }

    /// A target-scoped role (e.g. `publisher` on a site).
    pub fn scoped(name: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            target: Some(target.into()),
        }
    }

    /// Parse a role spec: `"<role>"` (global) or `"<role>:<target>"`
    /// (target-scoped). Used by the CLI `--role`, the API token-create body, and
    /// the OIDC claim→roles mapping, so they agree on the format.
    pub fn parse(spec: &str) -> Self {
        match spec.split_once(':') {
            Some((name, target)) if !target.trim().is_empty() => {
                Self::scoped(name.trim(), target.trim())
            }
            _ => Self::global(spec.trim()),
        }
    }
}

/// How a [`RightTemplate`] derives its target when expanding a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetScope {
    /// Wildcard/global: the expanded right has `target = None`.
    AnyTarget,
    /// Bind to the granted role instance's target verbatim (a site role's
    /// `"<project>/<site>"`, or a project role's `"<project>"`).
    RoleTarget,
    /// A **project role** granting a per-site right over *every* site in its project:
    /// the granted target is a bare project name `"<project>"` and the expanded right
    /// gets the project-wildcard target `"<project>/*"`, which
    /// [`target_matches`](Right::satisfies) treats as covering any `"<project>/<site>"`.
    ProjectWildcard,
}

impl TargetScope {
    /// Whether this scope binds a target (so its role is target-scoped).
    pub fn is_targeted(self) -> bool {
        matches!(self, Self::RoleTarget | Self::ProjectWildcard)
    }
}

/// One right a role grants, before binding to a concrete target.
///
/// `#[non_exhaustive]`: construct via [`RightTemplate::any`] / [`RightTemplate::scoped`] /
/// [`RightTemplate::project_wildcard`] so a future field stays a non-breaking change downstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RightTemplate {
    /// The resource the right governs.
    pub resource: Resource,
    /// The action granted.
    pub action: Action,
    /// How the target is derived when the role is expanded.
    pub scope: TargetScope,
}

impl RightTemplate {
    /// A global right template (`AnyTarget`).
    pub fn any(resource: Resource, action: Action) -> Self {
        Self {
            resource,
            action,
            scope: TargetScope::AnyTarget,
        }
    }

    /// A target-scoped right template (`RoleTarget`).
    pub fn scoped(resource: Resource, action: Action) -> Self {
        Self {
            resource,
            action,
            scope: TargetScope::RoleTarget,
        }
    }

    /// A project-wildcard right template (`ProjectWildcard`): a per-site right a
    /// project role confers over every site in the project.
    pub fn project_wildcard(resource: Resource, action: Action) -> Self {
        Self {
            resource,
            action,
            scope: TargetScope::ProjectWildcard,
        }
    }
}

/// The RBAC policy: roles → the rights they grant. Stored at KV `authz/policy`
/// (schema v1); when absent the server uses [`AuthzPolicy::default_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzPolicy {
    /// Pinned schema discriminant (`v1`).
    #[serde(default = "crate::schema_version")]
    pub version: u32,
    /// Role name → the right templates it grants.
    pub roles: BTreeMap<String, Vec<RightTemplate>>,
}

impl Default for AuthzPolicy {
    fn default() -> Self {
        Self::default_policy()
    }
}

impl AuthzPolicy {
    /// The built-in default policy: the site/global roles `admin`, `publisher`,
    /// `deployer`, `viewer`, `operator`; the project tiers `project_admin`,
    /// `project_publisher`, `project_viewer`; and the resource-scoped
    /// `messaging_consumer` (least-privilege project-bus consume).
    pub fn default_policy() -> Self {
        let mut roles: BTreeMap<String, Vec<RightTemplate>> = BTreeMap::new();

        // admin — every (resource, action). Expanded as one Admin right per
        // resource with a wildcard target.
        roles.insert(
            "admin".to_string(),
            Resource::ALL
                .iter()
                .map(|&r| RightTemplate::any(r, Action::Admin))
                .collect(),
        );

        // publisher (site) — full control of its site + blob uploads.
        roles.insert(
            "publisher".to_string(),
            vec![
                RightTemplate::scoped(Resource::Site, Action::Read),
                RightTemplate::scoped(Resource::Site, Action::Write),
                RightTemplate::scoped(Resource::Site, Action::Deploy),
                RightTemplate::any(Resource::Blobs, Action::Deploy),
            ],
        );

        // deployer (site) — ship + read, but not edit config.
        roles.insert(
            "deployer".to_string(),
            vec![
                RightTemplate::scoped(Resource::Site, Action::Read),
                RightTemplate::scoped(Resource::Site, Action::Deploy),
                RightTemplate::any(Resource::Blobs, Action::Deploy),
            ],
        );

        // viewer (site) — read-only on its site.
        roles.insert(
            "viewer".to_string(),
            vec![RightTemplate::scoped(Resource::Site, Action::Read)],
        );

        // operator — node-level read + cache control, no site access.
        roles.insert(
            "operator".to_string(),
            vec![
                RightTemplate::any(Resource::System, Action::Read),
                RightTemplate::any(Resource::Certs, Action::Read),
                RightTemplate::any(Resource::Cache, Action::Write),
            ],
        );

        // project-admin (project) — full control of the project: its own resources
        // (functions/compute/workflows/config, via `Project·Admin`) AND every site in
        // it (`Site·Admin` over the project wildcard) + blob uploads.
        roles.insert(
            "project_admin".to_string(),
            vec![
                RightTemplate::scoped(Resource::Project, Action::Admin),
                // Managing the project's sealed secrets is an admin-level right
                // (reading/rotating credentials), granted to the project admin only —
                // not to publishers, who merely *reference* a `boatramp:<name>`.
                RightTemplate::scoped(Resource::Secrets, Action::Admin),
                RightTemplate::project_wildcard(Resource::Site, Action::Admin),
                RightTemplate::any(Resource::Blobs, Action::Deploy),
            ],
        );

        // project-publisher (project) — ship + configure any site in the project and
        // manage its functions/compute (write + deploy + read), but not admin the
        // project entity (no membership/role changes).
        roles.insert(
            "project_publisher".to_string(),
            vec![
                RightTemplate::scoped(Resource::Project, Action::Read),
                RightTemplate::scoped(Resource::Project, Action::Write),
                RightTemplate::scoped(Resource::Project, Action::Deploy),
                RightTemplate::project_wildcard(Resource::Site, Action::Read),
                RightTemplate::project_wildcard(Resource::Site, Action::Write),
                RightTemplate::project_wildcard(Resource::Site, Action::Deploy),
                RightTemplate::any(Resource::Blobs, Action::Deploy),
            ],
        );

        // project-viewer (project) — read-only across the whole project.
        roles.insert(
            "project_viewer".to_string(),
            vec![
                RightTemplate::scoped(Resource::Project, Action::Read),
                RightTemplate::project_wildcard(Resource::Site, Action::Read),
            ],
        );

        // messaging-consumer (project, resource-scoped) — the least-privilege way to grant
        // external **project-bus consume** access: EXACTLY `Messaging·Read` over the project
        // wildcard (`"<project>/*"`), and NOTHING else. Unlike the broad `project_*` tiers (which
        // span Project/Site/Secrets/Blobs), this role is scoped to a SINGLE resource, so a holder can
        // claim / subscribe / ack / nack EVERY topic on its own project's `{project}/bus/` — the
        // `"<project>/*"` grain (not a per-exact-topic grant) is required because ack/nack reference
        // the opaque lease handle, not a per-topic path — WITHOUT holding project-admin or the
        // webhook-sink registration right (`Messaging·Admin`, an egress grant strictly higher). It
        // reaches no non-messaging right and no other project's bus (the `{proj}` path segment is the
        // tenant boundary). This is the first non-Site use of the project-wildcard scope; the Cedar
        // mapping already keys `Messaging` with a `project` attribute, so it authorizes unchanged.
        roles.insert(
            "messaging_consumer".to_string(),
            vec![RightTemplate::project_wildcard(
                Resource::Messaging,
                Action::Read,
            )],
        );

        Self {
            version: crate::SCHEMA_VERSION,
            roles,
        }
    }

    /// Whether `role` is target-scoped (any of its templates binds the target).
    pub fn role_takes_target(&self, role: &str) -> bool {
        self.roles
            .get(role)
            .is_some_and(|ts| ts.iter().any(|t| t.scope.is_targeted()))
    }

    /// What kind of target a role's grant carries: a per-site `"<project>/<site>"`
    /// ([`TargetKind::Site`], a role with a Site `RoleTarget` template) or a bare
    /// `"<project>"` ([`TargetKind::Project`], a role with a `ProjectWildcard` or a
    /// non-Site `RoleTarget` template). `None` for a global role. Used to normalize a
    /// legacy site-only grant to the `default` project ([`normalize_grants`]).
    ///
    /// [`normalize_grants`]: Self::normalize_grants
    pub fn role_target_kind(&self, role: &str) -> Option<TargetKind> {
        let templates = self.roles.get(role)?;
        let mut site = false;
        let mut project = false;
        for t in templates {
            match t.scope {
                TargetScope::RoleTarget if t.resource == Resource::Site => site = true,
                TargetScope::RoleTarget => project = true,
                TargetScope::ProjectWildcard => project = true,
                TargetScope::AnyTarget => {}
            }
        }
        // A Site `RoleTarget` role is per-site; a project role (ProjectWildcard, or a
        // `RoleTarget` on the Project resource) is per-project.
        if site {
            Some(TargetKind::Site)
        } else if project {
            Some(TargetKind::Project)
        } else {
            None
        }
    }

    /// Normalize legacy grants for 0.2.0: a **site** role granted a bare target with
    /// no project segment (a pre-project token, e.g. `publisher:blog`) is read as the
    /// `default` project (`publisher:default/blog`). Project and global roles, and any
    /// already-qualified `"<project>/<site>"` target, pass through unchanged. Run once
    /// at token→roles ingestion, before either [`rights_for`](Self::rights_for) or the
    /// Cedar authorizer, so both decide on the same normalized grants.
    pub fn normalize_grants(&self, roles: &[GrantedRole]) -> Vec<GrantedRole> {
        roles
            .iter()
            .map(|g| match (&g.target, self.role_target_kind(&g.name)) {
                (Some(t), Some(TargetKind::Site)) if !t.contains('/') => {
                    GrantedRole::scoped(&g.name, format!("{}/{t}", crate::project::DEFAULT_PROJECT))
                }
                _ => g.clone(),
            })
            .collect()
    }

    /// Expand a principal's granted roles into the concrete [`RightSet`] they
    /// confer under this policy. A target-scoped template on a role granted
    /// without a target contributes nothing (defensive). This is the pure RBAC
    /// expansion the Cedar authorizer reproduces as a policy set. Callers pass
    /// grants already normalized by [`normalize_grants`](Self::normalize_grants).
    pub fn rights_for(&self, roles: &[GrantedRole]) -> RightSet {
        let mut set = RightSet::new();
        for granted in roles {
            let Some(templates) = self.roles.get(&granted.name) else {
                continue;
            };
            for t in templates {
                let target = match t.scope {
                    TargetScope::AnyTarget => None,
                    TargetScope::RoleTarget => match &granted.target {
                        Some(x) => Some(x.clone()),
                        None => continue,
                    },
                    // A project role's per-site right covers every site in its
                    // project: expand the bare project target to `"<project>/*"`.
                    TargetScope::ProjectWildcard => match &granted.target {
                        Some(x) => Some(format!("{x}/*")),
                        None => continue,
                    },
                };
                set.insert(Right::new(t.resource, target, t.action));
            }
        }
        set
    }
}

/// KV key for the RBAC policy document (`authz/policy`); absent ⇒ the built-in
/// [`AuthzPolicy::default_policy`].
pub const POLICY_KEY: &str = "authz/policy";

/// KV key for the operator-authored **overlay flow policy** (overlay follow-up #3): a Cedar
/// policy (TEXT, the `Overlay` namespace) that gates the overlay dial/publish-cap mint, separate
/// from the RBAC policy at [`POLICY_KEY`]. **Four states, NOT three** — absent OR confirmed-empty
/// ⇒ the gate is OFF (allow, preserving pre-feature behavior); a present policy ⇒ evaluate it
/// (Cedar default-deny within); present but corrupt ⇒ fail-closed deny-all; a KV read ERROR /
/// partition ⇒ fail-closed deny (NEVER treated as absent→allow). The distinction between an
/// absent key and an unreadable store is load-bearing and MUST be preserved at the load path.
pub const OVERLAY_FLOW_POLICY_KEY: &str = "overlay/flow-policy";

/// KV key prefix for revocation markers — presence of `authz/revoked/<id>`
/// means the token with authority revocation id `<id>` (and its attenuations)
/// is revoked.
pub const REVOKED_PREFIX: &str = "authz/revoked/";

/// KV key prefix for issued-token metadata (`authz/tokens/<id>`). The token
/// itself is never stored — only this metadata, for `token ls`.
pub const TOKEN_META_PREFIX: &str = "authz/tokens/";

/// The project a role-grant target names (`X`, `X/<site>`, `X/*` → `X`).
pub fn target_project(target: &str) -> &str {
    target.split('/').next().unwrap_or(target)
}

/// The projects the scoped grants in `roles` target — every one but the reserved `default` project
/// (which can never be deleted or re-created, so its grants need no incarnation binding).
pub fn bound_grant_projects(roles: &[GrantedRole]) -> std::collections::BTreeSet<String> {
    roles
        .iter()
        .filter_map(|r| r.target.as_deref())
        .map(target_project)
        .filter(|p| *p != crate::project::DEFAULT_PROJECT)
        .map(str::to_string)
        .collect()
}

/// Keep only the grants that are still for the project INCARNATION they were minted for — a
/// project deleted and created again under the same name is a different project, and a token
/// minted for the earlier one grants nothing on it:
///
/// - a global grant, or a grant on the reserved `default` project, is kept;
/// - a token that carries incarnation bindings (`bindings` = `Some`, every token minted by this
///   version): a grant on project `P` is kept only when `bindings[P]` equals `current[P]`, the
///   project's current incarnation, and that is a live one (not
///   [`IMPLICIT_INCARNATION`](crate::project::IMPLICIT_INCARNATION) — no such project — nor
///   [`STALE_INCARNATION`](crate::project::STALE_INCARNATION));
/// - a token minted before incarnations existed (`bindings` = `None`, 0.77 and earlier), while
///   `honour_unbound` (the `honour_unbound_tokens` posture knob): a grant on `P` is kept only while
///   `P` is itself a project of that era (its incarnation is a
///   [`legacy_incarnation`](crate::project::legacy_incarnation)); a project created by this version
///   — including a re-creation of the name — never honours it.
///
/// `current` maps each project in [`bound_grant_projects`] to its current incarnation; a project
/// missing from it is treated as nonexistent.
pub fn retain_current_incarnation_grants(
    roles: &[GrantedRole],
    bindings: Option<&std::collections::BTreeMap<String, String>>,
    current: &std::collections::BTreeMap<String, String>,
    honour_unbound: bool,
) -> Vec<GrantedRole> {
    roles
        .iter()
        .filter(|r| {
            let Some(target) = r.target.as_deref() else {
                return true;
            };
            use crate::project::CredentialIncarnation;
            let project = target_project(target);
            let minted = match bindings {
                // `honour_unbound` off: an unbound token binds nothing (void on every project but
                // `default`).
                None if !honour_unbound => CredentialIncarnation::Missing,
                None => CredentialIncarnation::PreIncarnation,
                Some(b) => match b.get(project) {
                    Some(inc) => CredentialIncarnation::Bound(inc),
                    None => CredentialIncarnation::Missing,
                },
            };
            let now = current
                .get(project)
                .map_or(crate::project::IMPLICIT_INCARNATION, String::as_str);
            crate::project::credential_incarnation_holds(project, now, minted)
        })
        .cloned()
        .collect()
}

/// The revocation-marker key for an authority revocation id.
pub fn revoked_key(revocation_id: &str) -> String {
    format!("{REVOKED_PREFIX}{revocation_id}")
}

/// KV key prefix for extra trusted **root anchors** added by `auth rotate-root`
/// (`auth/root/{alg:hex}`). Each is a `TokenPublicKey` trusted alongside the
/// configured primary root during a make-before-break root rotation.
pub const ROOT_ANCHOR_PREFIX: &str = "auth/root/";

/// The root-anchor key trusting `pubkey` (an `alg:hex`-encoded `TokenPublicKey`).
pub fn root_anchor_key(pubkey: &str) -> String {
    format!("{ROOT_ANCHOR_PREFIX}{pubkey}")
}

/// The metadata key for an issued token (keyed by its authority revocation id).
pub fn token_meta_key(id: &str) -> String {
    format!("{TOKEN_META_PREFIX}{id}")
}

/// The single-use marker key for a redeemed first-token bootstrap secret
/// (keyed by the secret's SHA-256 hex).
pub fn bootstrap_key(secret_hash: &str) -> String {
    format!("authz/bootstrap/{secret_hash}")
}

/// Metadata for an issued token (`authz/tokens/<id>`). The token itself is
/// shown once at creation and never stored; this is what `token ls` reports and
/// what `token rm` needs to find the revocation id. Schema v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMeta {
    /// Pinned schema discriminant (`v1`).
    #[serde(default = "crate::schema_version")]
    pub version: u32,
    /// Human label for the token.
    pub label: String,
    /// The roles the token grants.
    pub roles: Vec<GrantedRole>,
    /// Unix timestamp (seconds) of creation.
    pub created_at: u64,
    /// Unix timestamp (seconds) of expiry, if the token carries a TTL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// The authority revocation id (hex) — also the `authz/tokens/<id>` key and
    /// the argument to `token rm`.
    pub revocation_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_satisfies_every_action_on_its_resource() {
        let admin_site = Right::new(Resource::Site, None, Action::Admin);
        for action in [Action::Read, Action::Write, Action::Deploy, Action::Admin] {
            let required = Right::new(Resource::Site, Some("blog".into()), action);
            assert!(
                admin_site.satisfies(&required),
                "admin must satisfy {action:?}"
            );
        }
        // …but not a different resource.
        assert!(!admin_site.satisfies(&Right::new(Resource::Tokens, None, Action::Read)));
    }

    /// G3 (A8 fail-closed authz-match backstop): a right whose grant target is not a
    /// conforming role target (a token minted before v0.7.0, or offline, carrying
    /// `publisher:${PROJECT}` / `acme/../evil` / a literal `*`) must match NOTHING —
    /// even a required right that names the identical string. This is the load-bearing
    /// screen for already-issued tokens without a token-format migration.
    ///
    /// Mutation witness: delete the `is_conforming_role_target` guard in
    /// `target_matches` and this test fails — the `${PROJECT}` grant would then satisfy
    /// a required `Some("${PROJECT}")` (self-match) and authorize.
    #[test]
    fn nonconforming_grant_target_matches_nothing() {
        // NOTE: `acme/a/b` is NO LONGER non-conforming — a 3-segment `<project>/<site>/<facet>` is a
        // valid facet-qualified target (PLAN-egress-runtime-authz #12). A 4-segment target still is.
        for bad in [
            "${PROJECT}",
            "acme/../evil",
            "*",
            "a b",
            "acme/a/b/c",
            "café",
        ] {
            let granted = Right::new(Resource::Site, Some(bad.to_string()), Action::Write);
            // Even a required right naming the exact same string does not match.
            let required_same = Right::new(Resource::Site, Some(bad.to_string()), Action::Write);
            assert!(
                !granted.satisfies(&required_same),
                "a non-conforming grant target {bad:?} must match nothing, even itself"
            );
            // And it does not cover an ordinary site either.
            let required_site = Right::new(Resource::Site, Some("blog".to_string()), Action::Write);
            assert!(
                !granted.satisfies(&required_site),
                "a non-conforming grant target {bad:?} must not cover an ordinary target"
            );
        }
        // A conforming grant still works (the backstop is not a blanket deny).
        let ok = Right::new(Resource::Site, Some("acme/blog".to_string()), Action::Write);
        assert!(ok.satisfies(&Right::new(
            Resource::Site,
            Some("acme/blog".to_string()),
            Action::Write
        )));
        let wild = Right::new(Resource::Site, Some("acme/*".to_string()), Action::Write);
        assert!(wild.satisfies(&Right::new(
            Resource::Site,
            Some("acme/blog".to_string()),
            Action::Write
        )));
    }

    /// The `is_conforming_role_target` grammar itself (the segment-aware predicate the
    /// backstop and the feeders share): valid singles/pairs/wildcards accept; anything
    /// with a bad segment, a homoglyph, an extra `/`, or the injection class rejects.
    #[test]
    fn conforming_role_target_grammar() {
        use crate::project::is_conforming_role_target;
        // `acme/blog/egress` and the generic `a/b/c` triple are the facet-qualified form (#12).
        for ok in [
            "acme",
            "acme/blog",
            "acme/*",
            "a",
            "a1_b-2/c-3_d",
            "acme/blog/egress",
            "acme/a/b",
        ] {
            assert!(is_conforming_role_target(ok), "{ok:?} should conform");
        }
        for bad in [
            "",
            "*",
            "/blog",
            "acme/",
            "acme//blog",
            "acme/a/b/c",  // four segments ⇒ non-conforming (facet is the deepest level)
            "acme/blog/*", // a site-wide-all-facets wildcard is NOT allowed (only project/global)
            "acme/../evil",
            "${PROJECT}",
            "{tenant}/blog",
            "-acme",
            "acme/-blog",
            "аcme/blog", // Cyrillic homoglyph in the project segment
            "acme/*/x",
        ] {
            assert!(!is_conforming_role_target(bad), "{bad:?} must NOT conform");
        }
    }

    #[test]
    fn target_scoping_is_exact_unless_wildcard() {
        let blog = Right::new(Resource::Site, Some("blog".into()), Action::Write);
        assert!(blog.satisfies(&Right::new(
            Resource::Site,
            Some("blog".into()),
            Action::Write
        )));
        assert!(!blog.satisfies(&Right::new(
            Resource::Site,
            Some("api".into()),
            Action::Write
        )));
        // A wildcard grant covers any site.
        let any = Right::new(Resource::Site, None, Action::Write);
        assert!(any.satisfies(&Right::new(
            Resource::Site,
            Some("api".into()),
            Action::Write
        )));
    }

    #[test]
    fn distinct_actions_do_not_imply_each_other() {
        let write = Right::new(Resource::Site, Some("blog".into()), Action::Write);
        let deploy_req = Right::new(Resource::Site, Some("blog".into()), Action::Deploy);
        assert!(
            !write.satisfies(&deploy_req),
            "write must not imply deploy (only admin does)"
        );
    }

    /// Every row of the request→right table.
    #[test]
    fn required_right_table() {
        let cases: &[(&str, &str, Option<Right>)] = &[
            ("POST", "/api/auth/exchange", None),
            ("GET", "/api/auth/whoami", None),
            // Minting a mesh join token is admin-scoped (deny-safe default for
            // `/api/cluster/*`) — an operator issues it.
            (
                "POST",
                "/api/cluster/join-token",
                Some(Right::new(Resource::System, None, Action::Admin)),
            ),
            // Presenting a join token to join is gated by the token itself, not
            // an admin bearer (the handler verifies it) — exact-path `None`.
            ("POST", "/api/cluster/join", None),
            // Rotating this node's mesh key is an operator action → admin-scoped.
            (
                "POST",
                "/api/cluster/rotate-key",
                Some(Right::new(Resource::System, None, Action::Admin)),
            ),
            // Revoking a node from the mesh is an operator action → admin-scoped.
            (
                "POST",
                "/api/cluster/revoke",
                Some(Right::new(Resource::System, None, Action::Admin)),
            ),
            (
                "PUT",
                "/api/blobs/abc123",
                Some(Right::new(Resource::Blobs, None, Action::Deploy)),
            ),
            (
                "GET",
                "/api/sites",
                Some(Right::new(Resource::System, None, Action::Read)),
            ),
            (
                "POST",
                "/api/sites/blog/deployments",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Deploy,
                )),
            ),
            (
                "GET",
                "/api/sites/blog/deployments",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "GET",
                "/api/sites/blog/deployments/d1",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "POST",
                "/api/sites/blog/deployments/d1/activate",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Deploy,
                )),
            ),
            (
                "GET",
                "/api/sites/blog/current",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "GET",
                "/api/sites/blog/config",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "PUT",
                "/api/sites/blog/config",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Write,
                )),
            ),
            (
                "GET",
                "/api/sites/blog/domains/x.example.com/verification",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "POST",
                "/api/sites/blog/domains/x.example.com/verification",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Write,
                )),
            ),
            (
                "DELETE",
                "/api/sites/blog/domains/x.example.com/verification",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Write,
                )),
            ),
            // Atomic domain DETACH (`boatramp domain rm`): site-scoped `Write`, the SAME gate as the
            // verification DELETE — never node-global, never unauthorized.
            (
                "DELETE",
                "/api/sites/blog/domains/x.example.com",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Write,
                )),
            ),
            (
                "POST",
                "/api/sites/blog/domains/x.example.com/verification/check",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "GET",
                "/api/sites/blog/domain-verifications",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "GET",
                "/api/sites/blog/domain-ondemand",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "PUT",
                "/api/sites/blog/aliases/www",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Write,
                )),
            ),
            (
                "GET",
                "/api/sites/blog/aliases",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "GET",
                "/api/sites/blog/_boatramp/handlers",
                Some(Right::new(
                    Resource::Site,
                    Some("default/blog".into()),
                    Action::Read,
                )),
            ),
            (
                "POST",
                "/api/tokens",
                Some(Right::new(Resource::Tokens, None, Action::Admin)),
            ),
            (
                "DELETE",
                "/api/tokens/t1",
                Some(Right::new(Resource::Tokens, None, Action::Admin)),
            ),
            (
                "GET",
                "/api/prune",
                Some(Right::new(Resource::System, None, Action::Admin)),
            ),
            (
                "POST",
                "/api/scrub",
                Some(Right::new(Resource::System, None, Action::Admin)),
            ),
            // Relocating a libsql database is a node-level destructive maintenance
            // op → `system·admin`, alongside prune/scrub.
            (
                "POST",
                "/api/sql-move",
                Some(Right::new(Resource::System, None, Action::Admin)),
            ),
            (
                "GET",
                "/api/certs",
                Some(Right::new(Resource::Certs, None, Action::Read)),
            ),
            (
                "POST",
                "/api/cache/invalidate",
                Some(Right::new(Resource::Cache, None, Action::Write)),
            ),
            (
                "GET",
                "/api/metrics",
                Some(Right::new(Resource::System, None, Action::Read)),
            ),
            // GraphQL administration is project-owned (default project for the global
            // path): read the surface with `project·read`, mutate it with
            // `project·deploy` — the same shape as functions/compute/workflows.
            (
                "GET",
                "/api/graphql/supergraph",
                Some(Right::new(
                    Resource::Project,
                    Some("default".into()),
                    Action::Read,
                )),
            ),
            (
                "PUT",
                "/api/graphql/subgraphs/catalog",
                Some(Right::new(
                    Resource::Project,
                    Some("default".into()),
                    Action::Deploy,
                )),
            ),
            (
                "POST",
                "/api/graphql/safelist",
                Some(Right::new(
                    Resource::Project,
                    Some("default".into()),
                    Action::Deploy,
                )),
            ),
            // Project-scoped internal secrets: the dedicated `Resource::Secrets`
            // (target = the project), listed with Read, mutated with Write — NOT the
            // general project-owned `Project·Deploy` mapping.
            (
                "GET",
                "/api/projects/acme/secrets",
                Some(Right::new(
                    Resource::Secrets,
                    Some("acme".into()),
                    Action::Read,
                )),
            ),
            (
                "POST",
                "/api/projects/acme/secrets",
                Some(Right::new(
                    Resource::Secrets,
                    Some("acme".into()),
                    Action::Write,
                )),
            ),
            (
                "DELETE",
                "/api/projects/acme/secrets/db-password",
                Some(Right::new(
                    Resource::Secrets,
                    Some("acme".into()),
                    Action::Write,
                )),
            ),
            // Project-scoped SMTP email profiles are credential config → the same
            // `Resource::Secrets` mapping as secrets (list/show Read, set/delete Write).
            (
                "GET",
                "/api/projects/acme/email/profiles",
                Some(Right::new(
                    Resource::Secrets,
                    Some("acme".into()),
                    Action::Read,
                )),
            ),
            (
                "PUT",
                "/api/projects/acme/email/profiles/default",
                Some(Right::new(
                    Resource::Secrets,
                    Some("acme".into()),
                    Action::Write,
                )),
            ),
            (
                "DELETE",
                "/api/projects/acme/email/profiles/default",
                Some(Right::new(
                    Resource::Secrets,
                    Some("acme".into()),
                    Action::Write,
                )),
            ),
            // Per-tenant sealed secrets (task #493): the SAME dedicated `Resource::Secrets`
            // mapping (list/show Read, set/delete Write), NOT the deploy-grade project catch-all —
            // so a `project_publisher` can never write a firm's OAuth secret (Security HIGH-1). The
            // `<tenant>`/`<name>` path segments do not change the resource/action.
            (
                "GET",
                "/api/projects/acme/tenant-secrets/firm-42",
                Some(Right::new(
                    Resource::Secrets,
                    Some("acme".into()),
                    Action::Read,
                )),
            ),
            (
                "PUT",
                "/api/projects/acme/tenant-secrets/firm-42/oauth_secret",
                Some(Right::new(
                    Resource::Secrets,
                    Some("acme".into()),
                    Action::Write,
                )),
            ),
            (
                "DELETE",
                "/api/projects/acme/tenant-secrets/firm-42/oauth_secret",
                Some(Right::new(
                    Resource::Secrets,
                    Some("acme".into()),
                    Action::Write,
                )),
            ),
        ];
        for (method, path, expected) in cases {
            assert_eq!(
                &Right::required(method, path),
                expected,
                "required({method}, {path})"
            );
        }
    }

    #[test]
    fn unknown_site_subpath_is_deny_safe() {
        // An unmapped subpath must require system·admin, not the site's action.
        assert_eq!(
            Right::required("PATCH", "/api/sites/blog/frobnicate"),
            Some(Right::new(Resource::System, None, Action::Admin))
        );
    }

    #[test]
    fn blob_reconcile_is_system_admin_only() {
        // A reconcile MUTATES blob bytes across every tenant on the node's store, so it must be gated
        // System·Admin — the SAME node-destructive grade as `/api/blob-purge`, never a per-project
        // right a tenant token could satisfy.
        let required = Right::required("POST", "/api/blob-reconcile").expect("route is gated");
        assert_eq!(required, Right::new(Resource::System, None, Action::Admin));
        // A Project·Admin on some project does NOT satisfy the node-global admin gate.
        let proj_admin = Right::new(Resource::Project, Some("acme".into()), Action::Admin);
        assert!(!proj_admin.satisfies(&required));
        assert!(Right::new(Resource::System, None, Action::Admin).satisfies(&required));
        // It is the same grade as the sibling destructive blob purge.
        assert_eq!(
            required,
            Right::required("POST", "/api/blob-purge").unwrap()
        );
        // The hyphen path must NOT collide with the `/api/blobs/` Blobs·Deploy prefix matcher (a
        // ship-only publisher holds Blobs·Deploy — a collision would be an escalation).
        let blobs_deploy = Right::new(Resource::Blobs, Some("acme".into()), Action::Deploy);
        assert!(!blobs_deploy.satisfies(&required));
    }

    #[test]
    fn attach_unverified_is_admin_only() {
        // Attaching a host without a proof (`domain add --unverified`) must need
        // system·admin — a site-write right must NOT satisfy it, so a scoped
        // publisher can't claim an arbitrary host.
        let required = Right::required(
            "POST",
            "/api/sites/blog/domains/evil.example.com/attach-unverified",
        )
        .expect("route is gated");
        assert_eq!(required, Right::new(Resource::System, None, Action::Admin));
        // A publisher's site-write right does not satisfy the admin gate.
        let site_write = Right::new(Resource::Site, Some("blog".into()), Action::Write);
        assert!(!site_write.satisfies(&required));
        // A system-admin right does.
        assert!(Right::new(Resource::System, None, Action::Admin).satisfies(&required));
    }

    #[test]
    fn verify_records_is_admin_only() {
        // The generic multi-record DNS verifier (`domain verify-records`) resolves
        // arbitrary record names, so it must need system·admin in BOTH path forms —
        // never the site-write right the per-site `/domains/` mapping would give a
        // scoped publisher.
        let admin = Right::new(Resource::System, None, Action::Admin);
        for path in [
            "/api/sites/blog/domains/example.com/verify-records",
            "/api/projects/acme/sites/blog/domains/example.com/verify-records",
        ] {
            let required = Right::required("POST", path).expect("route is gated");
            assert_eq!(required, admin, "{path} must need system·admin");
            // A publisher's site-write right does not satisfy the admin gate.
            let site_write = Right::new(Resource::Site, Some("acme/blog".into()), Action::Write);
            assert!(!site_write.satisfies(&required));
            assert!(admin.satisfies(&required));
        }
    }

    #[test]
    fn compute_volume_management_is_node_admin_only() {
        // `compute volume ls/rm` lists/removes volume directories across EVERY tenant
        // on the node, so it must require system·admin in both path forms — never the
        // per-project right the general `/api/compute/*` mapping gives. Otherwise a
        // project-scoped token could enumerate/destroy another tenant's volumes.
        let admin = Right::new(Resource::System, None, Action::Admin);
        for (method, path) in [
            // Direct (global) form.
            ("GET", "/api/compute/volumes"),
            ("DELETE", "/api/compute/volumes/pg-globex"),
            // Project-scoped form (the `project_scope` rewrite's original path).
            ("GET", "/api/projects/acme/compute/volumes"),
            ("DELETE", "/api/projects/acme/compute/volumes/pg-globex"),
        ] {
            let required = Right::required(method, path).expect("route is gated");
            assert_eq!(required, admin, "{method} {path} must need system·admin");
            // A cross-tenant project grant must NOT satisfy it — not even the target
            // project's own admin/publisher/viewer.
            for role in ["project_admin", "project_publisher", "project_viewer"] {
                let granted =
                    AuthzPolicy::default_policy().rights_for(&[GrantedRole::scoped(role, "acme")]);
                assert!(
                    !granted.allows(&required),
                    "{role}:acme must be refused on {method} {path}"
                );
            }
            // A node admin does satisfy it.
            assert!(admin.satisfies(&required));
        }
        // A sibling compute path that is NOT the volumes surface keeps its per-project
        // right (so this special-case didn't over-reach).
        assert_eq!(
            Right::required("GET", "/api/compute/volumesnap"),
            Some(Right::new(
                Resource::Project,
                Some(crate::project::DEFAULT_PROJECT.to_string()),
                Action::Read
            ))
        );
    }

    #[test]
    fn compute_maintenance_tools_are_node_admin_only() {
        // The compute maintenance/diagnostic surface (status/ipam/dns/reconcile +
        // maintenance mutators) observes and overrides the reconcile plane across EVERY
        // tenant, so it must require system·admin in both path forms — never the
        // per-project right the general `/api/compute/*` mapping gives. Otherwise a
        // project-scoped token could read another tenant's replica state or flip its
        // health.
        let admin = Right::new(Resource::System, None, Action::Admin);
        for (method, path) in [
            // Direct (global) form.
            ("GET", "/api/compute/status"),
            ("GET", "/api/compute/ipam"),
            ("GET", "/api/compute/dns"),
            ("POST", "/api/compute/dns/resolve"),
            ("POST", "/api/compute/reconcile"),
            ("POST", "/api/compute/maintenance/restart"),
            ("POST", "/api/compute/maintenance/set-health"),
            ("POST", "/api/compute/maintenance/netdiag"),
            // The DESTRUCTIVE orphan-replica reaper (node-health-alerting Stage 2): it
            // reaps replicas across EVERY tenant, so — like the other maintenance
            // mutators — it must be node-global System·Admin, never a per-project right.
            ("POST", "/api/compute/maintenance/reap"),
            ("POST", "/api/projects/acme/compute/maintenance/reap"),
            // The dev/CI blob-bind affordance mints a site-scoped blob credential for ANY
            // project/site — node-global, so system·admin in both forms (NOT the per-project
            // right the general `/api/compute/*` mapping would otherwise give).
            ("POST", "/api/compute/dev-bind-blob"),
            ("POST", "/api/compute/dev-bind-messaging"),
            // Operator node-wide registry pull credentials — node-global operator authority,
            // so system·admin, never a per-project grant (the project-scoped sibling uses
            // the ordinary `/api/projects/<p>/secrets` surface instead).
            ("GET", "/api/compute/registry-auth"),
            ("POST", "/api/compute/registry-auth"),
            ("DELETE", "/api/compute/registry-auth/ghcr"),
            // Per-project operator BACKEND POLICY (v0.67.0): operator-set allow/forbid/prefer,
            // node-global authority — so system·admin, NEVER the per-project right the general
            // `/api/compute/*` mapping would give. A tenant must not set its OWN backend
            // policy (operator policy is the outer bound of the authority split), so a
            // project token — even the target project's own admin — must be refused here.
            ("GET", "/api/compute/policy/acme"),
            ("PUT", "/api/compute/policy/acme"),
            ("DELETE", "/api/compute/policy/acme"),
            // Per-project guest-log REDACTION opt-out (v0.70.0): the System·Admin per-project
            // opt-out tier. A security control's DISABLE — node-global authority, so
            // system·admin, NEVER a per-project grant; a tenant (even the target project's own
            // admin) must not be able to disable redaction of its own logs.
            ("GET", "/api/compute/log-redaction/acme"),
            ("PUT", "/api/compute/log-redaction/acme"),
            ("DELETE", "/api/compute/log-redaction/acme"),
            // Project-scoped form (the `project_scope` rewrite's original path). NOTE:
            // `status` is DELIBERATELY ABSENT from this node-admin-only list — its
            // project-scoped form is per-project `Project·Read` (asserted separately
            // below). Every OTHER maintenance tool stays node-global in both forms.
            ("POST", "/api/projects/acme/compute/maintenance/set-health"),
            ("POST", "/api/projects/acme/compute/dev-bind-blob"),
            ("POST", "/api/projects/acme/compute/dev-bind-messaging"),
        ] {
            let required = Right::required(method, path).expect("route is gated");
            assert_eq!(required, admin, "{method} {path} must need system·admin");
            // No project grant — not even the target project's own admin — satisfies it.
            for role in ["project_admin", "project_publisher", "project_viewer"] {
                let granted =
                    AuthzPolicy::default_policy().rights_for(&[GrantedRole::scoped(role, "acme")]);
                assert!(
                    !granted.allows(&required),
                    "{role}:acme must be refused on {method} {path}"
                );
            }
            assert!(admin.satisfies(&required));
        }
        // The DIRECT `/api/compute/status` is the node-global X-ray — still system·admin.
        assert_eq!(
            Right::required("GET", "/api/compute/status"),
            Some(admin.clone()),
            "the node-global /api/compute/status must stay system·admin"
        );
        // But the PROJECT-SCOPED `/api/projects/<p>/compute/status` is a tenant's read of
        // its OWN workloads' serving health: per-project `Project·Read`, NOT system·admin
        // (the token-tightening fix — a project_admin can poll readiness without a
        // node-global token).
        let project_status = Right::required("GET", "/api/projects/acme/compute/status")
            .expect("project-scoped status is gated");
        assert_eq!(
            project_status,
            Right::new(Resource::Project, Some("acme".to_string()), Action::Read),
            "/api/projects/acme/compute/status must be Project(acme)·Read"
        );
        // Its OWN project's admin (or any read-granting role) satisfies it.
        for role in ["project_admin", "project_publisher", "project_viewer"] {
            let granted =
                AuthzPolicy::default_policy().rights_for(&[GrantedRole::scoped(role, "acme")]);
            assert!(
                granted.allows(&project_status),
                "{role}:acme must be allowed to poll its own /api/projects/acme/compute/status"
            );
        }
        // A DIFFERENT tenant's token — even its admin — must be refused (cross-tenant),
        // and so must the node-global path.
        let beta_admin = AuthzPolicy::default_policy()
            .rights_for(&[GrantedRole::scoped("project_admin", "beta")]);
        assert!(
            !beta_admin.allows(&project_status),
            "project_admin:beta must be refused on acme's project-scoped compute status"
        );
        assert!(
            !AuthzPolicy::default_policy()
                .rights_for(&[GrantedRole::scoped("project_admin", "acme")])
                .allows(&admin),
            "project_admin:acme must be refused on the node-global /api/compute/status"
        );
        // A workload whose name merely STARTS WITH a reserved word (e.g. `statuspage`)
        // is not the maintenance surface — it keeps its per-project right.
        assert_eq!(
            Right::required("GET", "/api/compute/statuspage"),
            Some(Right::new(
                Resource::Project,
                Some(crate::project::DEFAULT_PROJECT.to_string()),
                Action::Read
            ))
        );
        // The dev-bind match is EXACT: a workload named `dev-bind-blobby` is not the
        // affordance and keeps its per-project right (the gate never over-matches a prefix).
        assert_eq!(
            Right::required("GET", "/api/compute/dev-bind-blobby"),
            Some(Right::new(
                Resource::Project,
                Some(crate::project::DEFAULT_PROJECT.to_string()),
                Action::Read
            ))
        );
    }

    #[test]
    fn project_bus_operator_surface_is_project_scoped_and_admin_gated() {
        // The project-bus operator surface (`/api/projects/<proj>/_boatramp/bus/…`)
        // manages the SHARED project bus (`{project}/bus/{topic}`), so:
        //   - reads (`ls`/`show`/`peek`/`replay`/`groups`) grade as `Project·Read`;
        //   - destructive writes (dlq purge/redrive/discard, queue group reset/delete,
        //     pause) grade as `Project·Admin` — stronger than the per-site `Site·Write`
        //     the site bus surface uses — because one operator's redrive/purge affects
        //     every site in the project.
        let read = |proj: &str| Right::new(Resource::Project, Some(proj.to_string()), Action::Read);
        let admin =
            |proj: &str| Right::new(Resource::Project, Some(proj.to_string()), Action::Admin);
        let reads = [
            ("GET", "/api/projects/acme/_boatramp/bus/dlq"),
            ("GET", "/api/projects/acme/_boatramp/bus/queue/peek"),
            ("GET", "/api/projects/acme/_boatramp/bus/queue/replay"),
            ("GET", "/api/projects/acme/_boatramp/bus/queue/groups"),
        ];
        for (method, path) in reads {
            assert_eq!(
                Right::required(method, path),
                Some(read("acme")),
                "{method} {path} must be Project·Read"
            );
        }
        let writes = [
            ("POST", "/api/projects/acme/_boatramp/bus/dlq"),
            ("POST", "/api/projects/acme/_boatramp/bus/queue/group"),
            ("POST", "/api/projects/acme/_boatramp/bus/queue/pause"),
            // v0.4.24 per-topic operator policy on the shared project bus.
            ("POST", "/api/projects/acme/_boatramp/bus/queue/policy"),
            // The DESTRUCTIVE work-queue RECOVERY purge on the shared project bus.
            ("POST", "/api/projects/acme/_boatramp/bus/queue/purge"),
        ];
        for (method, path) in writes {
            assert_eq!(
                Right::required(method, path),
                Some(admin("acme")),
                "{method} {path} must be Project·Admin"
            );
        }
        // The per-SITE policy/purge POSTs grade at Site·Write (the same `_boatramp/queue/*` write arm
        // as pause/group), not Project·Admin — verified via the site-scoped paths. A destructive
        // work-queue purge on a site is `Site·Write`, never a silent `None` nor the deny-safe default.
        let site_write = Right::new(Resource::Site, Some("default/blog".into()), Action::Write);
        for op in ["policy", "pause", "purge"] {
            assert_eq!(
                Right::required("POST", &format!("/api/sites/blog/_boatramp/queue/{op}")),
                Some(site_write.clone()),
                "site queue/{op} must grade Site·Write"
            );
        }

        // The destructive project-bus POST needs `Project·Admin`: a `project_admin`
        // token on the SAME project satisfies it; a `project_publisher` (deploy-grade)
        // and `project_viewer` do NOT — they can ship code / read, but must never be
        // able to redrive/purge the shared bus.
        let policy = AuthzPolicy::default_policy();
        let purge = Right::required("POST", "/api/projects/acme/_boatramp/bus/dlq")
            .expect("route is gated");
        assert!(
            policy
                .rights_for(&[GrantedRole::scoped("project_admin", "acme")])
                .allows(&purge),
            "project_admin:acme must be able to purge its own project bus"
        );
        for role in ["project_publisher", "project_viewer"] {
            assert!(
                !policy
                    .rights_for(&[GrantedRole::scoped(role, "acme")])
                    .allows(&purge),
                "{role}:acme must NOT be able to purge the shared project bus"
            );
        }

        // Cross-project isolation (the security-critical property): a token scoped to a
        // DIFFERENT project — even a `project_admin` on it — must be refused on acme's
        // bus, for both the read and the destructive-write grades. The `proj` path
        // segment is the tenant boundary.
        let peek = Right::required("GET", "/api/projects/acme/_boatramp/bus/queue/peek")
            .expect("route is gated");
        for role in ["project_admin", "project_publisher", "project_viewer"] {
            let other = policy.rights_for(&[GrantedRole::scoped(role, "globex")]);
            assert!(
                !other.allows(&purge),
                "{role}:globex must be refused on acme's project bus (write)"
            );
            assert!(
                !other.allows(&peek),
                "{role}:globex must be refused on acme's project bus (read)"
            );
        }
        // A node admin (global) satisfies both, as for every project resource.
        let node_admin = policy.rights_for(&[GrantedRole::global("admin")]);
        assert!(node_admin.allows(&purge) && node_admin.allows(&peek));

        // Fail-closed, specifically on the DESTRUCTIVE work-queue purge endpoints (both scopes): a
        // project_publisher/viewer and a cross-project admin are refused; only the project's own admin
        // (or node admin) may purge. The bus purge is a Project·Admin right (proven in `writes`
        // above); confirm the role semantics directly on its path too.
        let bus_purge = Right::required("POST", "/api/projects/acme/_boatramp/bus/queue/purge")
            .expect("bus queue/purge is gated");
        assert!(
            policy
                .rights_for(&[GrantedRole::scoped("project_admin", "acme")])
                .allows(&bus_purge),
            "project_admin:acme may purge its own bus work-queue"
        );
        for role in ["project_publisher", "project_viewer"] {
            assert!(
                !policy
                    .rights_for(&[GrantedRole::scoped(role, "acme")])
                    .allows(&bus_purge),
                "{role}:acme must NOT purge the shared bus work-queue"
            );
            assert!(
                !policy
                    .rights_for(&[GrantedRole::scoped(role, "globex")])
                    .allows(&bus_purge),
                "{role}:globex must be refused on acme's bus purge (cross-project)"
            );
        }
    }

    /// The external RUN door's authz mapping (PLAN-run-streaming P2): START gates with the project
    /// INVOKE right (`Project·Deploy`), while token-authenticated ATTACH/CANCEL are UNGATED at the RBAC
    /// layer (`None`) — the handler verifies the run-scoped capability token instead.
    #[test]
    fn run_door_authz_mapping() {
        let deploy = |p: &str| Right::new(Resource::Project, Some(p.to_string()), Action::Deploy);

        // START (`POST …/runs`) = invoke rights on the target → `Project·Deploy` on the project — the
        // SAME grade as `/api/functions/<name>/invoke`, never a project admin.
        assert_eq!(
            Right::required("POST", "/api/projects/acme/runs"),
            Some(deploy("acme")),
            "START must gate with Project·Deploy (the invoke right)"
        );
        assert_eq!(
            Right::required("POST", "/api/functions/handler/invoke"),
            Some(Right::new(
                Resource::Project,
                Some(crate::project::DEFAULT_PROJECT.to_string()),
                Action::Deploy
            )),
            "START's grade matches the function invoke right"
        );

        // ATTACH + CANCEL carry the RUN-SCOPED token (verified in-handler) → UNGATED (`None`), exactly
        // like `/api/cluster/join`. If this regressed to a project right, an external MCP client holding
        // only the run token would be rejected by the RBAC middleware before the handler ran.
        assert_eq!(
            Right::required("GET", "/api/projects/acme/runs/1700-abc/events"),
            None,
            "ATTACH is ungated at the RBAC layer (handler verifies the run token)"
        );
        assert_eq!(
            Right::required("POST", "/api/projects/acme/runs/1700-abc/cancel"),
            None,
            "CANCEL is ungated at the RBAC layer (handler verifies the run token)"
        );

        // A topic/run id containing `-`/digits is matched exactly; a DIFFERENT run subpath is NOT
        // ungated (it falls to the `runs` arm / catch-all), so the `None` can never widen.
        assert_eq!(
            Right::required("GET", "/api/projects/acme/runs/rid/status"),
            Some(Right::new(
                Resource::Project,
                Some("acme".into()),
                Action::Read
            )),
            "an unknown runs subpath keeps a project right, never ungated"
        );
        // The WRONG method on an attach/cancel shape is not silently ungated either.
        assert_eq!(
            Right::required("POST", "/api/projects/acme/runs/rid/events"),
            Some(deploy("acme")),
            "a non-GET on the events shape keeps the project right (not ungated)"
        );

        // Cross-tenant isolation of START: a token scoped to another project can never START on acme.
        let policy = AuthzPolicy::default_policy();
        let start = Right::required("POST", "/api/projects/acme/runs").unwrap();
        assert!(
            policy
                .rights_for(&[GrantedRole::scoped("project_publisher", "acme")])
                .allows(&start),
            "a deploy-grade publisher on acme can START (it holds the invoke right)"
        );
        assert!(
            !policy
                .rights_for(&[GrantedRole::scoped("project_viewer", "acme")])
                .allows(&start),
            "a read-only viewer cannot START (no invoke right)"
        );
        assert!(
            !policy
                .rights_for(&[GrantedRole::scoped("project_admin", "other")])
                .allows(&start),
            "a DIFFERENT project's admin cannot START on acme"
        );
    }

    #[test]
    fn default_policy_publisher_can_deploy_and_write_its_site_only() {
        let policy = AuthzPolicy::default_policy();
        let rights = policy.rights_for(&[GrantedRole::scoped("publisher", "blog")]);
        // Can read/write/deploy blog + upload blobs…
        assert!(rights.allows(&Right::new(
            Resource::Site,
            Some("blog".into()),
            Action::Deploy
        )));
        assert!(rights.allows(&Right::new(
            Resource::Site,
            Some("blog".into()),
            Action::Write
        )));
        assert!(rights.allows(&Right::new(Resource::Blobs, None, Action::Deploy)));
        // …but not another site, nor token management.
        assert!(!rights.allows(&Right::new(
            Resource::Site,
            Some("api".into()),
            Action::Read
        )));
        assert!(!rights.allows(&Right::new(Resource::Tokens, None, Action::Admin)));
    }

    #[test]
    fn default_policy_deployer_cannot_edit_config() {
        let policy = AuthzPolicy::default_policy();
        let rights = policy.rights_for(&[GrantedRole::scoped("deployer", "blog")]);
        assert!(rights.allows(&Right::new(
            Resource::Site,
            Some("blog".into()),
            Action::Deploy
        )));
        assert!(rights.allows(&Right::new(
            Resource::Site,
            Some("blog".into()),
            Action::Read
        )));
        assert!(
            !rights.allows(&Right::new(
                Resource::Site,
                Some("blog".into()),
                Action::Write
            )),
            "deployer must not edit config"
        );
    }

    #[test]
    fn default_policy_admin_can_do_anything() {
        let policy = AuthzPolicy::default_policy();
        let rights = policy.rights_for(&[GrantedRole::global("admin")]);
        for resource in Resource::ALL {
            for action in [Action::Read, Action::Write, Action::Deploy, Action::Admin] {
                let target = matches!(resource, Resource::Site).then(|| "any".to_string());
                assert!(
                    rights.allows(&Right::new(resource, target, action)),
                    "admin must allow {resource:?}·{action:?}"
                );
            }
        }
    }

    #[test]
    fn admin_expands_to_blob_upload_but_default_publisher_roles_do_not() {
        // The S3-ingress mint right is admin-gated: `admin` (via `Resource::ALL`)
        // holds it on any container; the default site/deploy/project roles that CAN
        // deploy content blobs must NOT be able to mint an ingress credential — that
        // would let a publisher hand out scoped write access to the store.
        let policy = AuthzPolicy::default_policy();
        let container = || Some("acme/blog/uploads".to_string());
        let mint = |t: Option<String>, a: Action| Right::new(Resource::BlobUpload, t, a);

        // admin can mint on any container, at every action.
        let admin = policy.rights_for(&[GrantedRole::global("admin")]);
        for action in [Action::Read, Action::Write, Action::Deploy, Action::Admin] {
            assert!(
                admin.allows(&mint(container(), action)),
                "admin must allow BlobUpload·{action:?}"
            );
        }

        // None of the default site/project roles expand to BlobUpload — check every
        // action so no arm leaks. `has_blob_deploy` records whether the role still
        // holds the DISTINCT content-blob deploy right (proving BlobUpload is a
        // genuinely separate resource, not a blanket blob denial).
        for (role, grant, has_blob_deploy) in [
            (
                "publisher",
                GrantedRole::scoped("publisher", "acme/blog"),
                true,
            ),
            (
                "deployer",
                GrantedRole::scoped("deployer", "acme/blog"),
                true,
            ),
            (
                "project_admin",
                GrantedRole::scoped("project_admin", "acme"),
                true,
            ),
            (
                "project_publisher",
                GrantedRole::scoped("project_publisher", "acme"),
                true,
            ),
            (
                "project_viewer",
                GrantedRole::scoped("project_viewer", "acme"),
                false, // read-only: holds no deploy right at all
            ),
        ] {
            let rights = policy.rights_for(&[grant]);
            for action in [Action::Read, Action::Write, Action::Deploy, Action::Admin] {
                assert!(
                    !rights.allows(&mint(container(), action)),
                    "{role} must NOT expand to BlobUpload·{action:?}"
                );
                // …with a wildcard (no-target) required right either, so the
                // deny isn't just a target mismatch.
                assert!(
                    !rights.allows(&mint(None, action)),
                    "{role} must NOT hold a wildcard BlobUpload·{action:?}"
                );
            }
            assert_eq!(
                rights.allows(&Right::new(Resource::Blobs, None, Action::Deploy)),
                has_blob_deploy,
                "{role} content-blob deploy right unchanged (BlobUpload is separate)"
            );
        }
    }

    #[test]
    fn blob_upload_is_in_resource_all_so_admin_covers_it() {
        assert!(
            Resource::ALL.contains(&Resource::BlobUpload),
            "BlobUpload must be in Resource::ALL so `admin` expands to it"
        );
        // Its serde term is stable + distinct (routing/authz greppability).
        assert_eq!(Resource::BlobUpload.as_str(), "blob_upload");
    }

    #[test]
    fn instance_stats_endpoint_is_node_global_system_read() {
        // An instance-observability request: `/api/instance-stats` is a NODE-global read (the
        // engine is shared across every project), gated `System·Read` — NOT a per-project right, so a
        // project-scoped role (even that project's admin) must NOT reach it. The `operator`/node-read
        // role does. Guards the node-global-authz discipline (a per-project mapping would leak every
        // project's resident component hashes + memory to a single-project caller).
        let required = Right::required("GET", "/api/instance-stats").expect("route is gated");
        assert_eq!(required, Right::new(Resource::System, None, Action::Read));
        // A project-scoped admin is refused.
        let proj_admin = AuthzPolicy::default_policy()
            .rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        assert!(
            !proj_admin.allows(&required),
            "a project-scoped admin must not reach the node-global instance stats"
        );
        // A node operator (System·Read) is allowed; a global admin covers it too.
        let operator = AuthzPolicy::default_policy().rights_for(&[GrantedRole::global("operator")]);
        assert!(
            operator.allows(&required),
            "an operator (System·Read) may read node stats"
        );
        let admin = AuthzPolicy::default_policy().rights_for(&[GrantedRole::global("admin")]);
        assert!(admin.allows(&required), "a node admin may read node stats");
    }

    #[test]
    fn node_health_endpoint_is_node_global_system_read() {
        // A node-health-alerting request: `/api/node-health` is a NODE-global read (disk headroom /
        // health are node faults, not project ones), gated `System·Read` EXPLICITLY — a project-scoped
        // role (even that project's admin) must NOT reach it (a per-project mapping would leak node-wide
        // state + invert the node-global-authz discipline [[node-global-endpoint-authz]]).
        let required = Right::required("GET", "/api/node-health").expect("route is gated");
        assert_eq!(required, Right::new(Resource::System, None, Action::Read));
        let proj_admin = AuthzPolicy::default_policy()
            .rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        assert!(
            !proj_admin.allows(&required),
            "a project-scoped admin must not reach the node-global health endpoint"
        );
        let operator = AuthzPolicy::default_policy().rights_for(&[GrantedRole::global("operator")]);
        assert!(
            operator.allows(&required),
            "an operator (System·Read) may read node health"
        );
        let admin = AuthzPolicy::default_policy().rights_for(&[GrantedRole::global("admin")]);
        assert!(admin.allows(&required), "a node admin may read node health");
    }

    #[test]
    fn bare_default_project_secrets_and_email_are_secrets_scoped_not_system_admin() {
        // mailroom #33: the LEGACY default-project forms `/api/secrets{,/<name>}` and
        // `/api/email/profiles{,/<name>}` (the CLI `secrets`/`email` commands with no `--project`)
        // are handler-scoped to the DEFAULT project (`ProjectContext` defaults to `default`; the
        // bare path is never rewritten by `project_scope`), so they resolve to the dedicated
        // `Resource::Secrets` on the DEFAULT project — list/show with `Read`, set/delete with
        // `Write` — NOT the deny-safe `_`→`System·Admin` default that demanded a node-global admin.
        let policy = AuthzPolicy::default_policy();

        // Every bare verb resolves to Secrets(default): Read for GET, Write for the mutating verbs.
        let cases: &[(&str, &str, Action)] = &[
            ("GET", "/api/secrets", Action::Read),
            ("POST", "/api/secrets", Action::Write),
            ("DELETE", "/api/secrets/db-password", Action::Write),
            ("GET", "/api/email/profiles", Action::Read),
            ("PUT", "/api/email/profiles/default", Action::Write),
            ("DELETE", "/api/email/profiles/default", Action::Write),
        ];
        let proj_admin_default =
            policy.rights_for(&[GrantedRole::scoped("project_admin", "default")]);
        let proj_admin_acme = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        let admin = policy.rights_for(&[GrantedRole::global("admin")]);
        for (method, path, action) in cases {
            let required = Right::required(method, path).expect("route is gated");
            assert_eq!(
                required,
                Right::new(Resource::Secrets, Some("default".into()), *action),
                "required({method}, {path}) must be Secrets(default)·{action:?}, not System·Admin"
            );
            // (a) a least-privilege `project_admin:default` (holds `Secrets·Admin` on `default`) is
            // authorized for BOTH the Read and the Write verbs.
            assert!(
                proj_admin_default.allows(&required),
                "project_admin:default must be allowed on {method} {path}"
            );
            // (b) a `project_admin` on a DIFFERENT project must NOT — the tenant boundary, so the
            // loosening is not a cross-project widening.
            assert!(
                !proj_admin_acme.allows(&required),
                "project_admin:acme must be refused on the default project's {method} {path}"
            );
            // (c) a global `admin` still covers it (`Secrets` ∈ `Resource::ALL`).
            assert!(
                admin.allows(&required),
                "global admin must be allowed on {method} {path}"
            );
            // (d) a site `publisher`/`deployer` holds no `Secrets` right, so secrets stay
            // admin-gated even on the default project.
            for role in ["publisher", "deployer"] {
                let site_role = policy.rights_for(&[GrantedRole::scoped(role, "default/blog")]);
                assert!(
                    !site_role.allows(&required),
                    "{role}:default/blog must be refused on {method} {path} (secrets stay admin-gated)"
                );
            }
        }
    }

    #[test]
    fn site_role_without_target_grants_nothing_site_scoped() {
        let policy = AuthzPolicy::default_policy();
        // `publisher` granted globally (no target) — the site templates are
        // RoleTarget, so they contribute nothing; only the AnyTarget blobs right.
        let rights = policy.rights_for(&[GrantedRole::global("publisher")]);
        assert!(rights.allows(&Right::new(Resource::Blobs, None, Action::Deploy)));
        assert!(!rights.allows(&Right::new(
            Resource::Site,
            Some("blog".into()),
            Action::Read
        )));
    }

    #[test]
    fn role_takes_target_classifies_roles() {
        let policy = AuthzPolicy::default_policy();
        assert!(policy.role_takes_target("publisher"));
        assert!(policy.role_takes_target("viewer"));
        assert!(!policy.role_takes_target("admin"));
        assert!(!policy.role_takes_target("operator"));
    }

    #[test]
    fn policy_round_trips_through_json() {
        let policy = AuthzPolicy::default_policy();
        let json = serde_json::to_string(&policy).unwrap();
        let back: AuthzPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(policy, back);
        assert_eq!(back.version, crate::SCHEMA_VERSION);
    }

    #[test]
    fn unknown_role_is_ignored() {
        let policy = AuthzPolicy::default_policy();
        let rights = policy.rights_for(&[GrantedRole::global("nonesuch")]);
        assert!(rights.is_empty());
    }

    // ---- 0.2.0 project scoping ---------------------------------------------

    #[test]
    fn legacy_site_grant_normalizes_to_default_project() {
        let policy = AuthzPolicy::default_policy();
        // A pre-project token `publisher:blog` reads as the default project.
        let n = policy.normalize_grants(&[GrantedRole::scoped("publisher", "blog")]);
        assert_eq!(n, vec![GrantedRole::scoped("publisher", "default/blog")]);
        // An already-qualified site grant, a project grant, and a global grant pass
        // through untouched (a project name must NOT gain a `default/` prefix).
        let untouched = [
            GrantedRole::scoped("publisher", "acme/blog"),
            GrantedRole::scoped("project_admin", "acme"),
            GrantedRole::global("admin"),
        ];
        assert_eq!(policy.normalize_grants(&untouched), untouched);
    }

    #[test]
    fn project_admin_covers_its_project_but_not_another() {
        let policy = AuthzPolicy::default_policy();
        let rights = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        // Every site in acme, at every action.
        for action in [Action::Read, Action::Write, Action::Deploy, Action::Admin] {
            assert!(
                rights.allows(&Right::new(
                    Resource::Site,
                    Some("acme/blog".into()),
                    action
                )),
                "project-admin:acme covers acme/blog·{action:?}"
            );
        }
        // The project's own resources (functions/compute via Project).
        assert!(rights.allows(&Right::new(
            Resource::Project,
            Some("acme".into()),
            Action::Deploy
        )));
        assert!(rights.allows(&Right::new(
            Resource::Project,
            Some("acme".into()),
            Action::Admin
        )));
        // But NOT another project's sites or project resource — the tenant boundary.
        assert!(!rights.allows(&Right::new(
            Resource::Site,
            Some("shop/blog".into()),
            Action::Read
        )));
        assert!(!rights.allows(&Right::new(
            Resource::Project,
            Some("shop".into()),
            Action::Read
        )));
        // A bare/global site target is not covered by a project-scoped grant.
        assert!(!rights.allows(&Right::new(
            Resource::Site,
            Some("blog".into()),
            Action::Read
        )));
    }

    #[test]
    fn secrets_are_managed_by_project_admin_only_and_project_scoped() {
        let policy = AuthzPolicy::default_policy();

        // project_admin:acme manages acme's secrets (list + mutate, via Secrets·Admin)…
        let admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        for action in [Action::Read, Action::Write, Action::Admin] {
            assert!(
                admin.allows(&Right::new(Resource::Secrets, Some("acme".into()), action)),
                "project-admin:acme manages acme secrets·{action:?}"
            );
        }
        // …but NOT another project's secrets — the tenant boundary.
        assert!(!admin.allows(&Right::new(
            Resource::Secrets,
            Some("globex".into()),
            Action::Read
        )));

        // A project publisher ships + configures but must NOT manage secrets
        // (credentials are admin-gated; a publisher only *references* boatramp:<name>).
        let publisher = policy.rights_for(&[GrantedRole::scoped("project_publisher", "acme")]);
        assert!(!publisher.allows(&Right::new(
            Resource::Secrets,
            Some("acme".into()),
            Action::Read
        )));
        assert!(!publisher.allows(&Right::new(
            Resource::Secrets,
            Some("acme".into()),
            Action::Write
        )));

        // A project viewer can't even list secret names.
        let viewer = policy.rights_for(&[GrantedRole::scoped("project_viewer", "acme")]);
        assert!(!viewer.allows(&Right::new(
            Resource::Secrets,
            Some("acme".into()),
            Action::Read
        )));

        // The global admin manages every project's secrets (via Resource::ALL).
        let root = policy.rights_for(&[GrantedRole::global("admin")]);
        assert!(root.allows(&Right::new(
            Resource::Secrets,
            Some("acme".into()),
            Action::Admin
        )));
        assert!(root.allows(&Right::new(
            Resource::Secrets,
            Some("globex".into()),
            Action::Write
        )));
    }

    /// Task #493 (Security HIGH-1, the `/api/repair` escalation lesson): the per-tenant sealed-secret
    /// routes gate on the dedicated `Resource::Secrets` (Read to list, Write to mutate), NOT the
    /// deploy-grade project catch-all — so a `project_publisher` cannot write a firm's OAuth secret.
    /// Drives the WHOLE route→required-right→role-allows path, both the global and project-scoped
    /// role forms, so it fails if the `tenant-secrets` arm is removed and the route falls to the
    /// catch-all (which a publisher WOULD satisfy).
    #[test]
    fn tenant_secrets_routes_gate_on_secrets_not_publisher() {
        let policy = AuthzPolicy::default_policy();

        let list = Right::required("GET", "/api/projects/acme/tenant-secrets/firm-42")
            .expect("route is gated");
        let write = Right::required(
            "PUT",
            "/api/projects/acme/tenant-secrets/firm-42/oauth_secret",
        )
        .expect("route is gated");
        let del = Right::required(
            "DELETE",
            "/api/projects/acme/tenant-secrets/firm-42/oauth_secret",
        )
        .expect("route is gated");

        // Each maps to the dedicated Resource::Secrets on the project (NOT Resource::Project).
        assert_eq!(list.resource, Resource::Secrets);
        assert_eq!(write.resource, Resource::Secrets);
        assert_eq!(del.resource, Resource::Secrets);
        assert_eq!(write.action, Action::Write);
        assert_eq!(list.action, Action::Read);

        // A `project_publisher` (deploy-grade) does NOT satisfy the write — the whole point.
        let publisher = policy.rights_for(&[GrantedRole::scoped("project_publisher", "acme")]);
        assert!(
            !publisher.allows(&write),
            "a publisher must NOT write a tenant secret"
        );
        assert!(
            !publisher.allows(&list),
            "a publisher must NOT even list tenant-secret names"
        );

        // A `Secrets·Admin` (project_admin) DOES — via both the scoped and global admin forms.
        let admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        assert!(admin.allows(&write) && admin.allows(&list) && admin.allows(&del));
        let root = policy.rights_for(&[GrantedRole::global("admin")]);
        assert!(root.allows(&write) && root.allows(&list) && root.allows(&del));

        // The tenant boundary holds: acme's project-admin cannot write globex's tenant secrets.
        let globex_write =
            Right::required("PUT", "/api/projects/globex/tenant-secrets/firm-9/k").unwrap();
        assert!(!admin.allows(&globex_write));
    }

    #[test]
    fn project_viewer_is_read_only_across_the_project() {
        let policy = AuthzPolicy::default_policy();
        let rights = policy.rights_for(&[GrantedRole::scoped("project_viewer", "acme")]);
        assert!(rights.allows(&Right::new(
            Resource::Site,
            Some("acme/blog".into()),
            Action::Read
        )));
        assert!(rights.allows(&Right::new(
            Resource::Project,
            Some("acme".into()),
            Action::Read
        )));
        // No writes/deploys anywhere.
        assert!(!rights.allows(&Right::new(
            Resource::Site,
            Some("acme/blog".into()),
            Action::Write
        )));
        assert!(!rights.allows(&Right::new(
            Resource::Project,
            Some("acme".into()),
            Action::Deploy
        )));
    }

    #[test]
    fn project_publisher_ships_but_cannot_admin_the_project() {
        let policy = AuthzPolicy::default_policy();
        let rights = policy.rights_for(&[GrantedRole::scoped("project_publisher", "acme")]);
        assert!(rights.allows(&Right::new(
            Resource::Site,
            Some("acme/blog".into()),
            Action::Deploy
        )));
        assert!(rights.allows(&Right::new(
            Resource::Project,
            Some("acme".into()),
            Action::Deploy
        )));
        assert!(rights.allows(&Right::new(Resource::Blobs, None, Action::Deploy)));
        // Admin of the project entity (membership/roles) is reserved for project-admin.
        assert!(!rights.allows(&Right::new(
            Resource::Project,
            Some("acme".into()),
            Action::Admin
        )));
    }

    #[test]
    fn required_maps_project_paths() {
        // A site within a project.
        assert_eq!(
            Right::required("POST", "/api/projects/acme/sites/blog/deployments"),
            Some(Right::new(
                Resource::Site,
                Some("acme/blog".into()),
                Action::Deploy
            ))
        );
        // A project-owned resource (a function): read vs mutate.
        assert_eq!(
            Right::required("GET", "/api/projects/acme/functions/resize"),
            Some(Right::new(
                Resource::Project,
                Some("acme".into()),
                Action::Read
            ))
        );
        assert_eq!(
            Right::required("POST", "/api/projects/acme/functions/resize/versions"),
            Some(Right::new(
                Resource::Project,
                Some("acme".into()),
                Action::Deploy
            ))
        );
        // The project entity itself.
        assert_eq!(
            Right::required("DELETE", "/api/projects/acme"),
            Some(Right::new(
                Resource::Project,
                Some("acme".into()),
                Action::Admin
            ))
        );
        // Listing/creating projects is node-level.
        assert_eq!(
            Right::required("GET", "/api/projects"),
            Some(Right::new(Resource::System, None, Action::Read))
        );
        assert_eq!(
            Right::required("POST", "/api/projects"),
            Some(Right::new(Resource::System, None, Action::Admin))
        );
        // Legacy top-level functions map to the default project now.
        assert_eq!(
            Right::required("GET", "/api/functions"),
            Some(Right::new(
                Resource::Project,
                Some("default".into()),
                Action::Read
            ))
        );
    }

    /// The project tenancy schema is the tenant-isolation boundary: reading it is a
    /// `Project·Read`, but **mutating it demands `Project·Admin`** — never the
    /// deploy-grade publisher right the general project-owned catch-all would grant.
    /// A `project_publisher` (who holds `Project·Deploy`) must therefore be refused,
    /// while a `project_admin` is allowed — so a code-shipping role cannot redraw the
    /// isolation boundary out from under the tenants.
    #[test]
    fn tenancy_schema_read_is_project_read_but_write_is_project_admin() {
        assert_eq!(
            Right::required("GET", "/api/projects/acme/tenancy"),
            Some(Right::new(
                Resource::Project,
                Some("acme".into()),
                Action::Read
            ))
        );
        for method in ["PUT", "POST", "DELETE"] {
            assert_eq!(
                Right::required(method, "/api/projects/acme/tenancy"),
                Some(Right::new(
                    Resource::Project,
                    Some("acme".into()),
                    Action::Admin
                )),
                "{method} /tenancy must require Project·Admin, not Deploy",
            );
        }
        // A publisher (Project·Deploy on acme) can ship code but MUST NOT rewrite the
        // isolation boundary; an admin can.
        let put_tenancy = Right::required("PUT", "/api/projects/acme/tenancy").unwrap();
        let policy = AuthzPolicy::default_policy();
        let publisher = policy.rights_for(&[GrantedRole::scoped("project_publisher", "acme")]);
        assert!(
            !publisher.allows(&put_tenancy),
            "a project_publisher must not be able to PUT the tenancy schema",
        );
        let admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        assert!(
            admin.allows(&put_tenancy),
            "a project_admin must be able to PUT the tenancy schema",
        );
    }

    /// The owner-gated schema-migration surface (`/api/migrate/…`) applies owner-authority DDL,
    /// so — like the tenancy schema — its mutating verbs require `Project·Admin`, never the
    /// deploy-grade publisher right the sibling `/api/sql/` path uses. A `project_publisher` (who
    /// can ship code) must be REFUSED; a `project_admin` allowed. Read-only `status` is `Project·Read`.
    #[test]
    fn migrate_surface_write_is_project_admin_not_publisher() {
        // The path maps to the default project (a global operator path, like /api/sql).
        let default_admin = Right::new(Resource::Project, Some("default".into()), Action::Admin);
        for path in ["/api/migrate/appdb/apply", "/api/migrate/appdb/dry-run"] {
            assert_eq!(
                Right::required("POST", path),
                Some(default_admin.clone()),
                "POST {path} must require Project·Admin",
            );
        }
        // Read-only status is a Project·Read.
        assert_eq!(
            Right::required("GET", "/api/migrate/appdb/status"),
            Some(Right::new(
                Resource::Project,
                Some("default".into()),
                Action::Read
            )),
        );
        // A publisher on the default project ships code but MUST NOT migrate the schema; an admin can.
        let apply = Right::required("POST", "/api/migrate/appdb/apply").unwrap();
        let policy = AuthzPolicy::default_policy();
        let publisher = policy.rights_for(&[GrantedRole::scoped("project_publisher", "default")]);
        assert!(
            !publisher.allows(&apply),
            "a project_publisher must not be able to run migrations",
        );
        let admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "default")]);
        assert!(
            admin.allows(&apply),
            "a project_admin must be able to run migrations",
        );

        // The PROJECT-SCOPED form (`/api/projects/<p>/migrate/…`, the one a non-default tenant uses)
        // must ALSO gate mutate at Project·Admin on THAT project — never the deploy-grade publisher.
        for path in [
            "/api/projects/acme/migrate/appdb/apply",
            "/api/projects/acme/migrate/appdb/dry-run",
        ] {
            assert_eq!(
                Right::required("POST", path),
                Some(Right::new(
                    Resource::Project,
                    Some("acme".into()),
                    Action::Admin
                )),
                "POST {path} must require Project·Admin on acme",
            );
        }
        let acme_apply = Right::required("POST", "/api/projects/acme/migrate/appdb/apply").unwrap();
        let acme_pub = policy.rights_for(&[GrantedRole::scoped("project_publisher", "acme")]);
        assert!(
            !acme_pub.allows(&acme_apply),
            "a project_publisher on acme must not be able to migrate acme's schema",
        );
        let acme_admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        assert!(
            acme_admin.allows(&acme_apply),
            "a project_admin on acme must be able to migrate acme's schema",
        );
    }

    /// The owner-gated provisioning DRIFT-REPAIR surface (`/api/repair/…`) runs host-derived
    /// privileged provisioning DDL (role create, `ALTER DATABASE OWNER`, `REASSIGN OWNED`). It must
    /// NOT be reachable at the `Project·Deploy` grade the sibling `/api/sql/` catch-all grants (which
    /// a ship-only publisher holds) — that would be an escalation. BOTH the apply (`POST
    /// /api/repair/{db}`) AND the dry-run (`POST /api/repair/{db}/dry-run`) gate at `Project·Admin`;
    /// a `project_publisher` is REFUSED, a `project_admin` ALLOWED, for the global + project-scoped
    /// forms alike.
    #[test]
    fn repair_surface_is_project_admin_not_publisher() {
        let policy = AuthzPolicy::default_policy();

        // ---- Global (default-project) form: apply + dry-run both map to default-project Admin. ----
        let default_admin = Right::new(Resource::Project, Some("default".into()), Action::Admin);
        for path in ["/api/repair/appdb", "/api/repair/appdb/dry-run"] {
            assert_eq!(
                Right::required("POST", path),
                Some(default_admin.clone()),
                "POST {path} must require Project·Admin (never the /api/sql Deploy grade)",
            );
        }
        // A publisher on the default project ships code but MUST NOT run the repair DDL; an admin can.
        let publisher = policy.rights_for(&[GrantedRole::scoped("project_publisher", "default")]);
        let admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "default")]);
        for path in ["/api/repair/appdb", "/api/repair/appdb/dry-run"] {
            let req = Right::required("POST", path).unwrap();
            assert!(
                !publisher.allows(&req),
                "a project_publisher must NOT be able to run repair ({path})",
            );
            assert!(
                admin.allows(&req),
                "a project_admin must be able to run repair ({path})",
            );
        }

        // ---- Project-scoped form (the one a non-default tenant uses). ----
        for path in [
            "/api/projects/acme/repair/appdb",
            "/api/projects/acme/repair/appdb/dry-run",
        ] {
            assert_eq!(
                Right::required("POST", path),
                Some(Right::new(
                    Resource::Project,
                    Some("acme".into()),
                    Action::Admin
                )),
                "POST {path} must require Project·Admin on acme",
            );
        }
        let acme_apply = Right::required("POST", "/api/projects/acme/repair/appdb").unwrap();
        let acme_dry = Right::required("POST", "/api/projects/acme/repair/appdb/dry-run").unwrap();
        let acme_pub = policy.rights_for(&[GrantedRole::scoped("project_publisher", "acme")]);
        let acme_admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        for req in [&acme_apply, &acme_dry] {
            assert!(
                !acme_pub.allows(req),
                "a project_publisher on acme must NOT be able to repair acme's provisioning",
            );
            assert!(
                acme_admin.allows(req),
                "a project_admin on acme must be able to repair acme's provisioning",
            );
        }
        // Cross-tenant: an acme admin grant does NOT satisfy repairing globex's provisioning.
        let globex_apply = Right::required("POST", "/api/projects/globex/repair/appdb").unwrap();
        assert!(
            !acme_admin.allows(&globex_apply),
            "an acme grant must not reach globex's repair surface",
        );
    }

    /// PLAN-project-clone §5 (accepted-decision authz): the streaming-clone surfaces move a whole
    /// project's data between nodes, so BOTH the SOURCE (`clone/manifest` read, `clone/stream`
    /// export) AND the TARGET orchestrator (`clone/from`) gate at **`Project·Admin`** — never the
    /// deploy-grade publisher the general project catch-all would grant, and NEVER node-global
    /// `System·Admin`. A `project_publisher` is refused; a `project_admin` is allowed; a grant on
    /// one tenant never reaches another's clone surface. Mutation witness: the `Some((&"clone", _))`
    /// arm — drop it and `clone/stream`/`clone/from` fall to `Project·Deploy`, which the publisher
    /// assertions below would then (wrongly) allow.
    #[test]
    fn clone_surface_is_project_admin_not_publisher_and_never_system_admin() {
        let policy = AuthzPolicy::default_policy();
        let acme_admin_right = Right::new(Resource::Project, Some("acme".into()), Action::Admin);

        // Every clone verb (GET manifest, POST stream, POST from) maps to Project·Admin on acme —
        // even the GET manifest, which enumerates every blob ref (an export-grade disclosure).
        for (method, path) in [
            ("GET", "/api/projects/acme/clone/manifest"),
            ("POST", "/api/projects/acme/clone/stream"),
            ("POST", "/api/projects/acme/clone/from"),
        ] {
            assert_eq!(
                Right::required(method, path),
                Some(acme_admin_right.clone()),
                "{method} {path} must require Project·Admin on acme (never Deploy, never System)",
            );
            // It is a PROJECT right, not the node-global System·Admin.
            let req = Right::required(method, path).unwrap();
            assert_eq!(req.resource, Resource::Project, "clone is a Project right");
            assert_ne!(
                req,
                Right::new(Resource::System, None, Action::Admin),
                "clone must NOT be gated node-global System·Admin",
            );
        }

        let acme_pub = policy.rights_for(&[GrantedRole::scoped("project_publisher", "acme")]);
        let acme_admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        for (method, path) in [
            ("GET", "/api/projects/acme/clone/manifest"),
            ("POST", "/api/projects/acme/clone/stream"),
            ("POST", "/api/projects/acme/clone/from"),
        ] {
            let req = Right::required(method, path).unwrap();
            assert!(
                !acme_pub.allows(&req),
                "a project_publisher on acme must NOT drive a clone ({method} {path})",
            );
            assert!(
                acme_admin.allows(&req),
                "a project_admin on acme must drive a clone ({method} {path})",
            );
        }
        // Cross-tenant: an acme admin grant never reaches globex's clone surface.
        let globex_stream = Right::required("POST", "/api/projects/globex/clone/stream").unwrap();
        assert!(
            !acme_admin.allows(&globex_stream),
            "an acme grant must not reach globex's clone surface",
        );
    }

    #[test]
    fn project_from_query_extracts_the_target() {
        assert_eq!(
            project_from_query(Some("project=acme&data_only=true")),
            Some("acme")
        );
        assert_eq!(
            project_from_query(Some("data_only=true&project=acme")),
            Some("acme")
        );
        assert_eq!(project_from_query(Some("project=acme")), Some("acme"));
        assert_eq!(project_from_query(Some("data_only=true")), None);
        assert_eq!(project_from_query(Some("")), None);
        assert_eq!(project_from_query(None), None);
    }

    /// PLAN-project-clone §5 re-gate (owner-approved): the native project export/import endpoints
    /// move ONE project's live data, so they are gated **`Project·Admin` on the TARGET project**
    /// (the `?project=` query param) — NOT the old node-global `System·Admin`, uniform with the
    /// clone family. A Project·Admin for X may export/import X but NEVER Y (the cross-tenant
    /// data-move hole this binding closes). The whole-control-plane `/api/kv-*` endpoints stay
    /// `System·Admin`. Mutation witness: the query-scoped export/import arm — revert it to
    /// `System·Admin` and the per-project `allows`/refusal assertions below fail.
    #[test]
    fn project_export_import_is_project_admin_on_the_query_target_not_system() {
        let policy = AuthzPolicy::default_policy();
        let acme_admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        let globex_admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "globex")]);

        for path in ["/api/project-export", "/api/project-import"] {
            // The required right is Project·Admin scoped to the `?project=` target.
            let req_acme =
                Right::required_for("POST", path, Some("project=acme&data_only=true")).unwrap();
            assert_eq!(
                req_acme,
                Right::new(Resource::Project, Some("acme".into()), Action::Admin),
                "{path}?project=acme must require Project·Admin on acme",
            );
            assert_ne!(
                req_acme,
                Right::new(Resource::System, None, Action::Admin),
                "{path} must NOT be node-global System·Admin",
            );

            // A Project·Admin on acme may export/import acme, but NOT globex.
            assert!(
                acme_admin.allows(&req_acme),
                "acme admin exports/imports acme ({path})"
            );
            let req_globex = Right::required_for("POST", path, Some("project=globex")).unwrap();
            assert!(
                !acme_admin.allows(&req_globex),
                "an acme Project·Admin must NOT export/import globex ({path}) — cross-tenant hole",
            );
            assert!(
                globex_admin.allows(&req_globex),
                "globex admin handles globex ({path})"
            );

            // Fail-closed when the target is absent (a malformed request with no ?project=):
            // target-less Project·Admin, which NO scoped per-project grant satisfies.
            let req_none = Right::required_for("POST", path, None).unwrap();
            assert_eq!(
                req_none.target, None,
                "{path} with no query ⇒ target-less (fail-closed)"
            );
            assert!(
                !acme_admin.allows(&req_none),
                "a scoped project admin must NOT satisfy a target-less export/import ({path})",
            );
            // The path-only `required` wrapper agrees (it is `required_for(.., None)`).
            assert_eq!(Right::required("POST", path), Some(req_none));
        }

        // REGRESSION GUARD: the whole-control-plane kv-export/kv-import stay System·Admin (NOT
        // re-gated) — they carry every tenant's sealed secrets / RBAC / routing.
        for path in ["/api/kv-export", "/api/kv-import"] {
            assert_eq!(
                Right::required("POST", path),
                Some(Right::new(Resource::System, None, Action::Admin)),
                "{path} must remain node-global System·Admin",
            );
            assert!(
                !acme_admin.allows(&Right::required("POST", path).unwrap()),
                "a project admin must NOT reach the whole-control-plane {path}",
            );
        }
    }

    /// `boatramp project prune` (`GET`/`POST /api/project-prune`): a destructive GC of ONE project's
    /// OWN control-plane keyspace, gated **`Project·Admin` on the `?project=` target** for BOTH the
    /// dry-run report (GET) and the apply (POST) — uniform with export/import/clone. A Project·Admin
    /// for X may prune ONLY X (never Y), never node-global `System·Admin`, and a scoped grant never
    /// satisfies a target-less (malformed, no `?project=`) request. The node-global `/api/prune`
    /// (deploy-blob/manifest CAS reclamation) stays `System·Admin` — a Project·Admin must NOT reach it.
    #[test]
    fn project_prune_is_project_admin_on_the_query_target_not_system() {
        let policy = AuthzPolicy::default_policy();
        let acme_admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        let globex_admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "globex")]);

        for method in ["GET", "POST"] {
            let req_acme =
                Right::required_for(method, "/api/project-prune", Some("project=acme")).unwrap();
            assert_eq!(
                req_acme,
                Right::new(Resource::Project, Some("acme".into()), Action::Admin),
                "{method} /api/project-prune?project=acme must require Project·Admin on acme",
            );
            assert_ne!(
                req_acme,
                Right::new(Resource::System, None, Action::Admin),
                "project prune must NOT be node-global System·Admin ({method})",
            );
            assert!(
                acme_admin.allows(&req_acme),
                "acme admin prunes acme ({method})"
            );
            let req_globex =
                Right::required_for(method, "/api/project-prune", Some("project=globex")).unwrap();
            assert!(
                !acme_admin.allows(&req_globex),
                "an acme Project·Admin must NOT prune globex ({method}) — cross-tenant hole",
            );
            assert!(
                globex_admin.allows(&req_globex),
                "globex admin prunes globex ({method})"
            );
            // Target-less (no `?project=`) ⇒ fail-closed.
            let req_none = Right::required_for(method, "/api/project-prune", None).unwrap();
            assert_eq!(
                req_none.target, None,
                "no query ⇒ target-less (fail-closed)"
            );
            assert!(
                !acme_admin.allows(&req_none),
                "a scoped project admin must NOT satisfy a target-less prune ({method})",
            );
        }

        // REGRESSION GUARD: the node-global deploy-blob/manifest GC stays System·Admin — a
        // Project·Admin must NOT reach it via the per-project prune's lower gate.
        let node_prune = Right::required("POST", "/api/prune").unwrap();
        assert_eq!(
            node_prune,
            Right::new(Resource::System, None, Action::Admin)
        );
        assert!(
            !acme_admin.allows(&node_prune),
            "a project admin must NOT reach the node-global /api/prune",
        );
    }

    /// #501 Stage B — the DECLARATIVE managed-database front door (`/api/databases/…`) mints
    /// owner-role identities (CREATE ROLE / owner-role DDL as superuser, exactly like
    /// migrate/repair), so the mutating verbs (`PUT` declare, `POST …/ensure`) MUST gate at
    /// `Project·Admin` — never the `Project·Deploy` grade a ship-only publisher holds (that would
    /// be an escalation). Read-only `GET` (ls/get/status) is `Project·Read`. A `project_publisher`
    /// is REFUSED the mutating verbs; a `project_admin` is ALLOWED — for the global (default-project)
    /// AND the project-scoped forms alike. Cross-tenant grants do not leak.
    ///
    /// This is the mutation-sensitive assertion for the authz condition: a mutation that gated the
    /// declare at `Project·Deploy` (nesting it under the general project catch-all) would let the
    /// publisher `allows(&put)` — which this test asserts must be FALSE.
    #[test]
    fn databases_surface_is_project_admin_not_publisher() {
        let policy = AuthzPolicy::default_policy();

        // ---- Global (default-project) form. ----
        let default_admin = Right::new(Resource::Project, Some("default".into()), Action::Admin);
        let default_read = Right::new(Resource::Project, Some("default".into()), Action::Read);
        // Mutating verbs (declare + ensure) → Admin.
        for (method, path) in [
            ("PUT", "/api/databases/appdb"),
            ("POST", "/api/databases/appdb/ensure"),
        ] {
            assert_eq!(
                Right::required(method, path),
                Some(default_admin.clone()),
                "{method} {path} must require Project·Admin (never the Deploy grade)",
            );
        }
        // Read verbs (ls/get/status) → Read.
        for path in [
            "/api/databases",
            "/api/databases/appdb",
            "/api/databases/appdb/status",
        ] {
            assert_eq!(
                Right::required("GET", path),
                Some(default_read.clone()),
                "GET {path} must require Project·Read",
            );
        }
        let publisher = policy.rights_for(&[GrantedRole::scoped("project_publisher", "default")]);
        let admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "default")]);
        let put = Right::required("PUT", "/api/databases/appdb").unwrap();
        let ensure = Right::required("POST", "/api/databases/appdb/ensure").unwrap();
        for req in [&put, &ensure] {
            assert!(
                !publisher.allows(req),
                "a project_publisher must NOT be able to declare/provision a database",
            );
            assert!(
                admin.allows(req),
                "a project_admin must be able to declare/provision a database",
            );
        }

        // ---- Project-scoped form (a non-default tenant). ----
        let acme_admin_right = Right::new(Resource::Project, Some("acme".into()), Action::Admin);
        assert_eq!(
            Right::required("PUT", "/api/projects/acme/databases/appdb"),
            Some(acme_admin_right.clone()),
            "PUT on acme's databases must require Project·Admin on acme",
        );
        assert_eq!(
            Right::required("POST", "/api/projects/acme/databases/appdb/ensure"),
            Some(acme_admin_right),
            "POST ensure on acme's databases must require Project·Admin on acme",
        );
        let acme_put = Right::required("PUT", "/api/projects/acme/databases/appdb").unwrap();
        let acme_pub = policy.rights_for(&[GrantedRole::scoped("project_publisher", "acme")]);
        let acme_admin = policy.rights_for(&[GrantedRole::scoped("project_admin", "acme")]);
        assert!(
            !acme_pub.allows(&acme_put),
            "a project_publisher on acme must NOT declare acme's databases",
        );
        assert!(
            acme_admin.allows(&acme_put),
            "a project_admin on acme must declare acme's databases",
        );
        // Cross-tenant: an acme admin grant does NOT satisfy declaring globex's databases.
        let globex_put = Right::required("PUT", "/api/projects/globex/databases/appdb").unwrap();
        assert!(
            !acme_admin.allows(&globex_put),
            "an acme grant must not reach globex's databases surface",
        );
    }

    /// The operator S3 upload-credential mint surface (`POST /api/blob-mint-upload`, M3) must gate at
    /// the DEDICATED `BlobUpload·Write` right — NOT the `Blobs·Deploy` grade the sibling `/api/blobs`
    /// path grants (which a ship-only publisher holds). A publisher/deployer must be REFUSED; only an
    /// `admin` (which expands to `BlobUpload` via `Resource::ALL`) reaches it.
    #[test]
    fn blob_mint_upload_surface_is_blobupload_write_not_publisher() {
        // MEDIUM-1 (M3 security review): the route maps to BlobUpload·Write scoped to the PROJECT the
        // path names — the global form to the default project, the project-scoped form to `<proj>` —
        // mirroring the repair/migrate precedent, so a project-scoped grant can reach its OWN project.
        assert_eq!(
            Right::required("POST", "/api/blob-mint-upload"),
            Some(Right::new(
                Resource::BlobUpload,
                Some(crate::project::DEFAULT_PROJECT.to_string()),
                Action::Write
            )),
            "POST /api/blob-mint-upload must require BlobUpload·Write scoped to the default project",
        );
        assert_eq!(
            Right::required("POST", "/api/projects/acme/blob-mint-upload"),
            Some(Right::new(
                Resource::BlobUpload,
                Some("acme".to_string()),
                Action::Write
            )),
            "POST /api/projects/acme/blob-mint-upload must require BlobUpload·Write scoped to acme",
        );
        let req = Right::required("POST", "/api/blob-mint-upload").unwrap();
        let policy = AuthzPolicy::default_policy();
        // The default content-shipping roles must NOT reach it (no escalation from Blobs·Deploy).
        for role in ["publisher", "deployer"] {
            let rights = policy.rights_for(&[GrantedRole::scoped(role, "acme/blog")]);
            assert!(
                !rights.allows(&req),
                "a {role} must NOT be able to mint an upload credential (Blobs·Deploy is not BlobUpload)",
            );
        }
        for role in ["project_publisher", "project_admin"] {
            let rights = policy.rights_for(&[GrantedRole::scoped(role, "acme")]);
            assert!(
                !rights.allows(&req),
                "a {role} must NOT expand to BlobUpload (it is admin/explicit-grant only)",
            );
        }
        // An `admin` (via Resource::ALL) reaches it.
        let admin = policy.rights_for(&[GrantedRole::global("admin")]);
        assert!(
            admin.allows(&req),
            "an admin must be able to mint an upload credential",
        );
    }

    /// MEDIUM-1 (M3 security review): a **project-scoped** `BlobUpload·Write` grant can mint for ITS
    /// OWN project but NOT another's — the whole point of scoping the route to `Some(<project>)`
    /// (the pre-fix global `None`-target made this impossible: only a global grant could ever mint,
    /// so a per-project grant was dead). A global `BlobUpload·Write` / `admin` still reaches every
    /// project; the default ship-only roles never reach any.
    #[test]
    fn blob_mint_upload_is_reachable_by_a_project_scoped_grant_for_its_own_project_only() {
        let acme_mint = Right::required("POST", "/api/projects/acme/blob-mint-upload").unwrap();
        let other_mint = Right::required("POST", "/api/projects/other/blob-mint-upload").unwrap();

        // A `BlobUpload·Write` grant scoped to `acme` can mint for acme, but NOT for `other`.
        let acme_grant: RightSet = std::iter::once(Right::new(
            Resource::BlobUpload,
            Some("acme".to_string()),
            Action::Write,
        ))
        .collect();
        assert!(
            acme_grant.allows(&acme_mint),
            "a BlobUpload·Write grant scoped to acme must mint for acme",
        );
        assert!(
            !acme_grant.allows(&other_mint),
            "a BlobUpload·Write grant scoped to acme must NOT mint for a DIFFERENT project",
        );

        // A GLOBAL `BlobUpload·Write` grant (target None) reaches every project.
        let global_grant: RightSet =
            std::iter::once(Right::new(Resource::BlobUpload, None, Action::Write)).collect();
        assert!(global_grant.allows(&acme_mint) && global_grant.allows(&other_mint));

        // A global `admin` reaches every project (via Resource::ALL).
        let policy = AuthzPolicy::default_policy();
        let admin = policy.rights_for(&[GrantedRole::global("admin")]);
        assert!(admin.allows(&acme_mint) && admin.allows(&other_mint));

        // The default ship-only / project roles reach NEITHER project's mint surface.
        for (role, target) in [
            ("publisher", "acme/blog"),
            ("deployer", "acme/blog"),
            ("project_publisher", "acme"),
            ("project_admin", "acme"),
        ] {
            let rights = policy.rights_for(&[GrantedRole::scoped(role, target)]);
            assert!(
                !rights.allows(&acme_mint) && !rights.allows(&other_mint),
                "a {role} must NOT reach any blob-mint-upload surface",
            );
        }
    }

    /// A function's captured-guest-logs endpoint is a project-owned READ — it reuses the
    /// `/api/functions/*` mapping (no dedicated right), so a project token reaches only
    /// its own functions' logs. Both the legacy default-project form and the
    /// project-scoped form resolve to `Project·Read` on the right project.
    #[test]
    fn function_logs_are_a_project_read() {
        // Legacy/default-project form.
        assert_eq!(
            Right::required("GET", "/api/functions/identity/_boatramp/logs"),
            Some(Right::new(
                Resource::Project,
                Some("default".into()),
                Action::Read
            ))
        );
        // Project-scoped form (the request the CLI sends under `--project acme`, before
        // `project_scope` rewrites it).
        assert_eq!(
            Right::required(
                "GET",
                "/api/projects/acme/functions/identity/_boatramp/logs"
            ),
            Some(Right::new(
                Resource::Project,
                Some("acme".into()),
                Action::Read
            ))
        );
        // Multi-tenant boundary: an `acme` project grant does not satisfy reading
        // `globex`'s function logs.
        let acme_read = AuthzPolicy::default_policy()
            .rights_for(&[GrantedRole::scoped("project_viewer", "acme")]);
        let globex_fn_logs = Right::required(
            "GET",
            "/api/projects/globex/functions/identity/_boatramp/logs",
        )
        .expect("gated");
        assert!(
            !acme_read.allows(&globex_fn_logs),
            "acme token must not read globex fn logs"
        );
    }

    /// GATE (v0.7.4) — `GET /api/version` is an OPERATOR-only read, never a public/tenant surface.
    /// The whole security value of the version endpoint is that a client cannot fingerprint the
    /// release without an operator token. This asserts the load-bearing arm and is mutation-verified:
    /// a regression that makes `/api/version` unauthenticated (`None`, like `/healthz`), or a
    /// per-project/tenant right, or anything other than the `system·read` tier, turns it red.
    #[test]
    fn version_endpoint_is_operator_read_gated() {
        let req = Right::required("GET", "/api/version");
        // NOT unauthenticated — unlike `/healthz`/`/readyz`, the auth layer MUST demand a token.
        assert!(
            req.is_some(),
            "GET /api/version must require a token (never the unauthenticated `None` path) — else it \
             is a public release fingerprint",
        );
        let req = req.unwrap();
        // Exactly the operator system·read tier — the SAME grade as `/api/metrics` / `/api/blob-status`,
        // never a per-project right a tenant token could satisfy.
        assert_eq!(
            req,
            Right::new(Resource::System, None, Action::Read),
            "GET /api/version must be gated at system·read (operator-only, not tenant-scoped)",
        );
        assert_eq!(
            Right::required("GET", "/api/version"),
            Right::required("GET", "/api/metrics"),
            "the version read must be the same grade as /api/metrics",
        );
        // A read tier: a system·read token reaches it, but it is NOT the mutating system·admin tier.
        assert_ne!(
            req,
            Right::new(Resource::System, None, Action::Admin),
            "the version READ must not require the mutating system·admin tier",
        );
    }

    /// `GET /api/kv-status` (v0.9.0 KV-recovery, C6) is operator `system·read` — the SAME grade as
    /// `/api/version` / `/api/blob-status`, never `None` (public) and never `system·admin`. A
    /// regression to the deny-safe `_` default (system·admin) would lock a read-only operator out;
    /// a regression to `None` would leak the degraded state publicly.
    #[test]
    fn kv_status_endpoint_is_operator_read_gated() {
        let req = Right::required("GET", "/api/kv-status");
        assert!(
            req.is_some(),
            "GET /api/kv-status must require a token (never the unauthenticated `None` path)"
        );
        assert_eq!(
            req.unwrap(),
            Right::new(Resource::System, None, Action::Read),
            "GET /api/kv-status must be gated at system·read (operator-only, not tenant-scoped)"
        );
        assert_eq!(
            Right::required("GET", "/api/kv-status"),
            Right::required("GET", "/api/blob-status"),
            "the kv-status read must be the same grade as /api/blob-status",
        );
    }

    /// kv-sql WS7 — `GET /api/kv-export` and `POST /api/kv-import` are gated `System·Admin`
    /// EXPLICITLY (node-global: the WHOLE control plane incl. sealed secrets). A NON-admin right —
    /// `System·Read`, or ANY project-scoped right — must NOT satisfy them; a regression that made
    /// either `None` (public) or a `Project` right (tenant-reachable) is what this gate catches.
    #[test]
    fn kv_export_import_require_system_admin() {
        let admin = Right::new(Resource::System, None, Action::Admin);
        for (method, path) in [("GET", "/api/kv-export"), ("POST", "/api/kv-import")] {
            let req = Right::required(method, path)
                .unwrap_or_else(|| panic!("{method} {path} must require a token (never public)"));
            assert_eq!(
                req, admin,
                "{method} {path} must be gated System·Admin (node-global control-plane dump)"
            );
            // A read-only operator right must NOT satisfy it.
            assert!(
                !Right::new(Resource::System, None, Action::Read).satisfies(&req),
                "System·Read must NOT satisfy the {path} System·Admin gate"
            );
            // A project-scoped admin right must NOT satisfy it (it is node-global, not per-project).
            assert!(
                !Right::new(Resource::Project, Some("acme".to_string()), Action::Admin)
                    .satisfies(&req),
                "a project-scoped right must NOT satisfy the node-global {path} gate"
            );
            // And over the real default policy: NO ordinary tenant role (publisher/deployer/
            // project_admin) is refused-not — none satisfies the dump gate; only `admin` reaches it.
            let policy = AuthzPolicy::default_policy();
            for grant in [
                GrantedRole::scoped("publisher", "default/site"),
                GrantedRole::scoped("deployer", "default/site"),
                GrantedRole::scoped("project_admin", "default"),
            ] {
                let role = grant.name.clone();
                assert!(
                    !policy.rights_for(&[grant]).allows(&req),
                    "a non-admin principal (role {role}) must be REFUSED {path}"
                );
            }
            assert!(
                policy
                    .rights_for(&[GrantedRole::global("admin")])
                    .allows(&req),
                "System·Admin (operator) must reach {path}"
            );
        }
    }

    /// Overlay expose (reverse-ingress PUBLISH, self-serve `boatramp expose --server`) is gated
    /// `Overlay·Admin` — STRICTLY HIGHER than dial's `Overlay·Write` — because publishing CLAIMS a
    /// service name that cluster-side forward clients trust and pin. The three overlay tiers must
    /// stand in the Read < Write < Admin relation, and a token holding only `Overlay·Write` (enough
    /// to dial) must NOT be able to publish. Admins reach it via `Resource::ALL`.
    #[test]
    fn overlay_expose_requires_overlay_admin_strictly_above_dial_write() {
        let expose = Right::required("POST", "/api/overlay/expose")
            .expect("POST /api/overlay/expose must require a token (never public)");
        let dial = Right::required("POST", "/api/overlay/dial").unwrap();
        let services = Right::required("GET", "/api/overlay/services").unwrap();

        assert_eq!(
            expose,
            Right::new(Resource::Overlay, None, Action::Admin),
            "POST /api/overlay/expose must be gated Overlay·Admin",
        );
        assert_eq!(dial, Right::new(Resource::Overlay, None, Action::Write));
        assert_eq!(services, Right::new(Resource::Overlay, None, Action::Read));

        // The crux: a grant that only lets you DIAL (Overlay·Write) must NOT let you PUBLISH.
        assert!(
            !Right::new(Resource::Overlay, None, Action::Write).satisfies(&expose),
            "Overlay·Write (dial) must NOT satisfy the Overlay·Admin publish gate — publishing is \
             strictly higher",
        );
        assert!(
            !Right::new(Resource::Overlay, None, Action::Read).satisfies(&expose),
            "Overlay·Read must NOT satisfy the Overlay·Admin publish gate",
        );
        // But Overlay·Admin satisfies ALL three tiers (Admin ≥ Write ≥ Read).
        let admin = Right::new(Resource::Overlay, None, Action::Admin);
        assert!(admin.satisfies(&expose) && admin.satisfies(&dial) && admin.satisfies(&services));

        // Over the real default policy: only the `admin` role reaches publish (no tenant role does).
        let policy = AuthzPolicy::default_policy();
        assert!(
            policy
                .rights_for(&[GrantedRole::global("admin")])
                .allows(&expose),
            "the admin role must reach Overlay·Admin via Resource::ALL",
        );
        for grant in [
            GrantedRole::scoped("publisher", "default/site"),
            GrantedRole::scoped("project_admin", "default"),
            GrantedRole::global("operator"),
        ] {
            let role = grant.name.clone();
            assert!(
                !policy.rights_for(&[grant]).allows(&expose),
                "a non-admin principal (role {role}) must be REFUSED overlay publish",
            );
        }
    }

    /// Overlay enrollment: minting an invitation (`/api/overlay/invite`) is `Overlay·Admin` (an
    /// owner-grade act — redeeming it admits a new identity), and a dial-only (`Overlay·Write`)
    /// principal must NOT reach it; redeeming (`/api/overlay/enroll`) is token-gated (no RBAC right,
    /// `None`) exactly like `/api/cluster/join` — the handler verifies the invitation.
    #[test]
    fn overlay_invite_is_admin_and_enroll_is_token_gated() {
        let invite = Right::required("POST", "/api/overlay/invite")
            .expect("POST /api/overlay/invite must require a token (never public)");
        assert_eq!(
            invite,
            Right::new(Resource::Overlay, None, Action::Admin),
            "POST /api/overlay/invite must be gated Overlay·Admin",
        );
        // A dial-only grant must NOT be able to mint an enrollment invitation.
        assert!(
            !Right::new(Resource::Overlay, None, Action::Write).satisfies(&invite),
            "Overlay·Write (dial) must NOT satisfy the Overlay·Admin invite gate",
        );
        assert!(Right::new(Resource::Overlay, None, Action::Admin).satisfies(&invite));

        // Redemption is RBAC-unauthenticated (token-gated) — the exact `None` of `/api/cluster/join`.
        assert_eq!(
            Right::required("POST", "/api/overlay/enroll"),
            None,
            "POST /api/overlay/enroll must be token-gated (no RBAC right), like /api/cluster/join",
        );

        // Over the real default policy: only the `admin` role reaches invite (no tenant role does).
        let policy = AuthzPolicy::default_policy();
        assert!(
            policy
                .rights_for(&[GrantedRole::global("admin")])
                .allows(&invite),
            "the admin role must reach Overlay·Admin via Resource::ALL",
        );
        for grant in [
            GrantedRole::scoped("publisher", "default/site"),
            GrantedRole::global("operator"),
        ] {
            let role = grant.name.clone();
            assert!(
                !policy.rights_for(&[grant]).allows(&invite),
                "a non-admin principal (role {role}) must be REFUSED overlay invite",
            );
        }
    }

    /// Overlay pairing-rendezvous mint (`/api/overlay/pair-code`, follow-up #2 inc2) is `Overlay·Admin`
    /// — the owner-grade tier strictly above dial's `Overlay·Write` — and a dial-only principal must
    /// NOT reach it; only the `admin` role does over the real default policy. (Mutation-RED: dropping
    /// the route arm to the deny-safe `System·Admin` default, or weakening it to `Overlay·Write`, trips
    /// this.)
    #[test]
    fn overlay_pair_code_requires_overlay_admin_not_dial_write() {
        let pair_code = Right::required("POST", "/api/overlay/pair-code")
            .expect("POST /api/overlay/pair-code must require a token (never public)");
        assert_eq!(
            pair_code,
            Right::new(Resource::Overlay, None, Action::Admin),
            "POST /api/overlay/pair-code must be gated Overlay·Admin",
        );
        // A dial-only grant must NOT be able to mint a pairing rendezvous code.
        assert!(
            !Right::new(Resource::Overlay, None, Action::Write).satisfies(&pair_code),
            "Overlay·Write (dial) must NOT satisfy the Overlay·Admin pair-code gate",
        );
        assert!(Right::new(Resource::Overlay, None, Action::Admin).satisfies(&pair_code));

        // Over the real default policy: only the `admin` role reaches pair-code.
        let policy = AuthzPolicy::default_policy();
        assert!(
            policy
                .rights_for(&[GrantedRole::global("admin")])
                .allows(&pair_code),
            "the admin role must reach Overlay·Admin via Resource::ALL",
        );
        for grant in [
            GrantedRole::scoped("publisher", "default/site"),
            GrantedRole::global("operator"),
        ] {
            let role = grant.name.clone();
            assert!(
                !policy.rights_for(&[grant]).allows(&pair_code),
                "a non-admin principal (role {role}) must be REFUSED overlay pair-code",
            );
        }
    }

    /// Overlay pairing SHORT-CODE relay-topology lookup (`/api/overlay/pair-relay`, overlay follow-up
    /// #2 inc3) is RBAC-unauthenticated — the exact `None` of `/api/overlay/enroll`/`/api/cluster/join`
    /// — distinct from its sibling MINT path (`/api/overlay/pair-code`), which stays `Overlay·Admin`.
    #[test]
    fn overlay_pair_relay_topology_lookup_is_unauthenticated() {
        assert_eq!(
            Right::required("GET", "/api/overlay/pair-relay"),
            None,
            "GET /api/overlay/pair-relay must be RBAC-unauthenticated (no right), like /api/overlay/enroll",
        );
        // The sibling MINT path is UNCHANGED — still Overlay·Admin.
        assert_eq!(
            Right::required("POST", "/api/overlay/pair-code"),
            Some(Right::new(Resource::Overlay, None, Action::Admin)),
            "the sibling pair-code MINT path must stay Overlay·Admin",
        );
    }

    // ---- PLAN-messaging-consumer-delivery: the `Resource::Messaging` right -----------------------

    #[test]
    fn messaging_is_in_resource_all_for_admin() {
        // The global `admin` role must reach every `Messaging·*` via `Resource::ALL` (10→11).
        assert!(
            Resource::ALL.contains(&Resource::Messaging),
            "Messaging must be in Resource::ALL so `admin` expands to it",
        );
        let admin = AuthzPolicy::default_policy().rights_for(&[GrantedRole::global("admin")]);
        for action in [Action::Read, Action::Write, Action::Deploy, Action::Admin] {
            assert!(
                admin.allows(&Right::new(
                    Resource::Messaging,
                    Some("acme/orders/created".to_string()),
                    action,
                )),
                "admin must reach Messaging·{action:?} on any topic",
            );
        }
    }

    #[test]
    fn messaging_consumer_right_mapping() {
        // claim → Messaging·Read on the EXACT `<project>/<topic>` (a slashed topic rides the path).
        assert_eq!(
            Right::required("POST", "/api/projects/acme/bus/claim/orders/created"),
            Some(Right::new(
                Resource::Messaging,
                Some("acme/orders/created".to_string()),
                Action::Read,
            )),
        );
        // A single-segment topic is a conforming `<project>/<topic>` target.
        assert_eq!(
            Right::required("POST", "/api/projects/acme/bus/claim/deliver"),
            Some(Right::new(
                Resource::Messaging,
                Some("acme/deliver".to_string()),
                Action::Read,
            )),
        );
        // subscribe (increment b) → the SAME Read mapping (topic in the path).
        assert_eq!(
            Right::required("GET", "/api/projects/acme/bus/subscribe/orders/created"),
            Some(Right::new(
                Resource::Messaging,
                Some("acme/orders/created".to_string()),
                Action::Read,
            )),
        );
        // ack / nack → Messaging·Read on the project-WILDCARD (the topic is in the opaque handle,
        // not the path, so the route can't bind an exact topic; the handler re-binds under the path's
        // project).
        for path in ["/api/projects/acme/bus/ack", "/api/projects/acme/bus/nack"] {
            assert_eq!(
                Right::required("POST", path),
                Some(Right::new(
                    Resource::Messaging,
                    Some("acme/*".to_string()),
                    Action::Read,
                )),
                "{path} must require Messaging·Read on the project wildcard",
            );
        }
        // sinks (increment d) → Messaging·Admin on the project (egress grant, strictly higher).
        assert_eq!(
            Right::required("PUT", "/api/projects/acme/bus/sinks/orders-fulfillment"),
            Some(Right::new(
                Resource::Messaging,
                Some("acme".to_string()),
                Action::Admin,
            )),
        );
    }

    #[test]
    fn messaging_consumer_unmapped_subpath_is_deny_safe() {
        // An UNMAPPED bus verb falls through to the deny-safe node-global System·Admin — never a
        // silent allow (the fail-closed default the whole `/api/*` table shares).
        let deny_safe = Some(Right::new(Resource::System, None, Action::Admin));
        assert_eq!(
            Right::required("POST", "/api/projects/acme/bus/frobnicate"),
            deny_safe,
            "an unmapped bus verb must be deny-safe",
        );
        // A claim/subscribe with NO topic in the path is malformed → deny-safe.
        assert_eq!(
            Right::required("POST", "/api/projects/acme/bus/claim"),
            deny_safe,
            "a claim with no topic must be deny-safe",
        );
        assert_eq!(
            Right::required("GET", "/api/projects/acme/bus/subscribe"),
            deny_safe,
        );
        // Bare `/api/projects/acme/bus` (no verb) is likewise deny-safe.
        assert_eq!(Right::required("POST", "/api/projects/acme/bus"), deny_safe);
    }

    #[test]
    fn messaging_consumer_grant_is_project_and_topic_scoped_fail_closed() {
        let read = |t: &str| Right::new(Resource::Messaging, Some(t.to_string()), Action::Read);
        let claim_acme_orders =
            Right::required("POST", "/api/projects/acme/bus/claim/orders/created")
                .expect("claim maps to a right");

        // A PROJECT-WIDE consumer grant (`acme/*`) reaches every topic in acme …
        let project_wide: RightSet = [read("acme/*")].into_iter().collect();
        assert!(project_wide.allows(&claim_acme_orders));
        assert!(project_wide.allows(&read("acme/anything/else")));
        assert!(
            project_wide.allows(&Right::required("POST", "/api/projects/acme/bus/ack").unwrap()),
            "a project-wide grant must satisfy the ack side-channel (project wildcard)",
        );
        // … but NEVER another project's bus (the `{proj}` path segment is the tenant boundary).
        let other_project = Right::required("POST", "/api/projects/other/bus/claim/orders/created")
            .expect("other project's claim maps to a right");
        assert!(
            !project_wide.allows(&other_project),
            "a token scoped to project `acme` must not reach project `other`'s bus",
        );
        // A reader can consume but NOT register a sink (sinks need Messaging·Admin — strictly higher).
        let sinks = Right::required("PUT", "/api/projects/acme/bus/sinks/x").unwrap();
        assert!(
            !project_wide.allows(&sinks),
            "a Messaging·Read consumer must not reach the Admin-gated sink registration",
        );

        // A SINGLE-SEGMENT per-topic grant is expressible (`acme/deliver`) and confined to that topic.
        let one_topic: RightSet = [read("acme/deliver")].into_iter().collect();
        assert!(
            one_topic
                .allows(&Right::required("POST", "/api/projects/acme/bus/claim/deliver").unwrap())
        );
        assert!(
            !one_topic.allows(&read("acme/other")),
            "a single-topic grant must not reach a sibling topic",
        );
        // A global `admin` (Messaging·Admin, target None) reaches everything.
        let admin: RightSet = [Right::new(Resource::Messaging, None, Action::Admin)]
            .into_iter()
            .collect();
        assert!(admin.allows(&claim_acme_orders));
        assert!(admin.allows(&sinks));
        assert!(admin.allows(&other_project));
    }

    #[test]
    fn messaging_consumer_role_grants_exactly_project_bus_read() {
        let policy = AuthzPolicy::default_policy();

        // The role expands to EXACTLY one right: `Messaging·Read` on the project wildcard
        // (`"<project>/*"`), and nothing else — the least-privilege consume grant.
        let rights = policy.rights_for(&[GrantedRole::scoped("messaging_consumer", "acme")]);
        let expected: RightSet = [Right::new(
            Resource::Messaging,
            Some("acme/*".to_string()),
            Action::Read,
        )]
        .into_iter()
        .collect();
        assert_eq!(
            rights, expected,
            "messaging_consumer:acme must grant EXACTLY Messaging·Read on acme/*",
        );

        // It authorizes the whole consume surface on its OWN project: claim/subscribe on the exact
        // `"<project>/<topic>"` key …
        for path in [
            "/api/projects/acme/bus/claim/orders/created",
            "/api/projects/acme/bus/claim/deliver",
        ] {
            assert!(
                rights.allows(&Right::required("POST", path).unwrap()),
                "messaging_consumer must authorize claim ({path})",
            );
        }
        assert!(
            rights.allows(
                &Right::required("GET", "/api/projects/acme/bus/subscribe/orders/created").unwrap()
            ),
            "messaging_consumer must authorize subscribe",
        );
        // … and the ack/nack side-channel on the project wildcard (the topic rides the opaque handle).
        for path in ["/api/projects/acme/bus/ack", "/api/projects/acme/bus/nack"] {
            assert!(
                rights.allows(&Right::required("POST", path).unwrap()),
                "messaging_consumer must authorize the ack/nack side-channel ({path})",
            );
        }

        // It must NOT reach the Admin-gated webhook-sink registration (an egress grant, strictly
        // higher — needs `Messaging·Admin`).
        assert!(
            !rights.allows(&Right::required("PUT", "/api/projects/acme/bus/sinks/x").unwrap()),
            "messaging_consumer must NOT reach sink registration (needs Messaging·Admin)",
        );

        // It must NOT reach ANOTHER project's bus (the `{proj}` path segment is the tenant boundary).
        assert!(
            !rights.allows(
                &Right::required("POST", "/api/projects/other/bus/claim/orders/created").unwrap()
            ),
            "messaging_consumer:acme must not reach another project's bus",
        );

        // And NOTHING outside the messaging family — no Project/Site/Secrets/System/… right, at any
        // action or target (least-privilege: a bus consumer can do ONLY that).
        for resource in Resource::ALL {
            if resource == Resource::Messaging {
                continue;
            }
            for action in [Action::Read, Action::Write, Action::Deploy, Action::Admin] {
                for target in [
                    None,
                    Some("acme".to_string()),
                    Some("acme/blog".to_string()),
                ] {
                    assert!(
                        !rights.allows(&Right::new(resource, target.clone(), action)),
                        "messaging_consumer must not grant {resource:?}·{action:?} on {target:?}",
                    );
                }
            }
        }
    }

    #[test]
    fn messaging_consumer_does_not_widen_existing_roles() {
        // Adding `messaging_consumer` must leave every OTHER default role's Messaging reach exactly
        // where it was: only the global `admin` touches Messaging by default.
        let policy = AuthzPolicy::default_policy();
        let probe = Right::new(
            Resource::Messaging,
            Some("acme/orders".to_string()),
            Action::Read,
        );
        for role in [
            "publisher",
            "deployer",
            "viewer",
            "operator",
            "project_admin",
            "project_publisher",
            "project_viewer",
        ] {
            assert!(
                !policy
                    .rights_for(&[GrantedRole::scoped(role, "acme")])
                    .allows(&probe),
                "{role} must not grant Messaging·Read (only messaging_consumer + admin do)",
            );
        }
        assert!(
            policy
                .rights_for(&[GrantedRole::global("admin")])
                .allows(&probe),
            "admin must still reach Messaging·Read",
        );
    }

    /// MEDIUM-1 (round 5): a project-scoped grant authorizes only the project INCARNATION it was
    /// minted for. A bound token loses its grant when the name is re-created (a new incarnation) or
    /// deleted; an unbound (pre-0.78) token keeps grants only on a pre-0.78 (`legacy-*`) project;
    /// global and `default` grants are untouched.
    #[test]
    fn grants_follow_the_project_incarnation() {
        use std::collections::BTreeMap;
        let roles = vec![
            GrantedRole::global("admin"),
            GrantedRole::scoped("publisher", "default/blog"),
            GrantedRole::scoped("publisher", "acme/web"),
            GrantedRole::scoped("project_admin", "old/*"),
        ];
        assert_eq!(
            bound_grant_projects(&roles).into_iter().collect::<Vec<_>>(),
            vec!["acme".to_string(), "old".to_string()]
        );
        let names = |kept: Vec<GrantedRole>| -> Vec<String> {
            kept.into_iter()
                .map(|r| r.target.unwrap_or(r.name))
                .collect()
        };
        let current: BTreeMap<String, String> = [
            ("acme".to_string(), "a1".to_string()),
            ("old".to_string(), crate::project::legacy_incarnation(7)),
        ]
        .into();
        let bound: BTreeMap<String, String> = [
            ("acme".to_string(), "a1".to_string()),
            ("old".to_string(), crate::project::legacy_incarnation(7)),
        ]
        .into();
        // Bound to the current incarnations: everything kept.
        assert_eq!(
            names(retain_current_incarnation_grants(
                &roles,
                Some(&bound),
                &current,
                true
            )),
            vec!["admin", "default/blog", "acme/web", "old/*"]
        );
        // `acme` re-created (a new incarnation): its grant is gone, nothing else.
        let mut recreated = current.clone();
        recreated.insert("acme".into(), "a2".into());
        assert_eq!(
            names(retain_current_incarnation_grants(
                &roles,
                Some(&bound),
                &recreated,
                true
            )),
            vec!["admin", "default/blog", "old/*"]
        );
        // `acme` deleted (no project) or stale: gone too.
        for gone in [
            crate::project::IMPLICIT_INCARNATION,
            crate::project::STALE_INCARNATION,
        ] {
            let mut now = current.clone();
            now.insert("acme".into(), gone.into());
            assert_eq!(
                names(retain_current_incarnation_grants(
                    &roles,
                    Some(&bound),
                    &now,
                    true
                )),
                vec!["admin", "default/blog", "old/*"],
                "{gone}"
            );
            // Even a token claiming that very value.
            let mut claims = bound.clone();
            claims.insert("acme".into(), gone.into());
            assert_eq!(
                names(retain_current_incarnation_grants(
                    &roles,
                    Some(&claims),
                    &now,
                    true
                )),
                vec!["admin", "default/blog", "old/*"],
                "{gone} claimed"
            );
        }
        // A project missing from the lookup is treated as nonexistent.
        let mut missing = current.clone();
        missing.remove("acme");
        assert_eq!(
            names(retain_current_incarnation_grants(
                &roles,
                Some(&bound),
                &missing,
                true
            )),
            vec!["admin", "default/blog", "old/*"]
        );
        // A bound token without a binding for a targeted project: that grant is void.
        let mut partial = bound.clone();
        partial.remove("old");
        assert_eq!(
            names(retain_current_incarnation_grants(
                &roles,
                Some(&partial),
                &current,
                true
            )),
            vec!["admin", "default/blog", "acme/web"]
        );
        // An unbound (pre-0.78) token: honoured only on the pre-0.78 project…
        assert_eq!(
            names(retain_current_incarnation_grants(
                &roles, None, &current, true
            )),
            vec!["admin", "default/blog", "old/*"]
        );
        // …and nowhere once `honour_unbound_tokens` is off (global + `default` grants stay).
        assert_eq!(
            names(retain_current_incarnation_grants(
                &roles, None, &current, false
            )),
            vec!["admin", "default/blog"]
        );
        // The switch never touches a bound token.
        assert_eq!(
            names(retain_current_incarnation_grants(
                &roles,
                Some(&bound),
                &current,
                false
            )),
            vec!["admin", "default/blog", "acme/web", "old/*"]
        );
    }
}
