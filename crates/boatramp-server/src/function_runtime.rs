//! The function runtime surface (FA-3..FA-5): synchronous and asynchronous
//! invocation, the durable async-queue drain, per-function metering and quota
//! admission, trigger configuration, and the webhook/queue/blob event dispatch
//! that fans incoming events into invocations. `handlers`-gated; pulls the
//! serve-pipeline scope in via `use super::*`.

use super::*;

use boatramp_core::project::ProjectRef;

/// How the in-site tenant is sourced for one function invocation (Stage 0). Chosen by the entry
/// point: an HTTP invoke trusts its inbound request; an in-project invoke inherits the caller's
/// host-resolved tenant (never the guest's invoke request); background triggers have no trusted
/// source (an `own` op then fails closed).
#[cfg(feature = "handlers")]
pub(super) enum FnTenant {
    /// A trusted inbound HTTP request — resolve from its verified bearer + routed domain tag.
    Request,
    /// Inherit the caller's host-resolved **principal** (the axis-tagged fact set) down an
    /// in-project invoke chain — so an inherited `Session`/`TargetTenant` fact keeps its axis, not
    /// just the `Tenant` value. Empty ⇒ no inherited principal. In-process only; never serialized.
    ///
    /// The second field carries the caller's host-verified **sealed principal** (PLAN-async-persona):
    /// when a consumer's `graphql::run` fans out to a subgraph sub-fetch, the subgraph inherits the
    /// same `{tenant, persona}` the host verified from the `signed_context` seal, so the subgraph's
    /// `sealed-principal()` returns the same value the consumer sees. `None` ⇒ no sealed principal to
    /// inherit (the sync lane, or a caller that carries no verified seal). Host-carried, never
    /// guest-supplied.
    Inherited(
        Vec<boatramp_handlers::ScopeFact>,
        Option<boatramp_handlers::SealedPrincipal>,
        // Gateway-level `on_unresolved: "pass"`: when the inherited caller facts are empty
        // (unresolved) and the /graphql gateway opts into pass, the callee's OWN read confines to
        // zero rows instead of fail-closing. Read-axis-only; inert once facts resolve; writes deny.
        bool,
    ),
    /// The **durable async lane** (Stage 4): a queue/bus drain carrying an optional host-minted
    /// [signed-context envelope](boatramp_core::cose::mint_context) stamped at publish from the
    /// producer's own-tenant. A consumer declaring `sources: [signed_context]` resolves that tenant
    /// (verified against the fleet anchor); `None` (or a forged/expired envelope) ⇒ no own tenant,
    /// so an "own" op fails closed. The value crosses the durability boundary **only** as this
    /// signed, host-issued envelope — never a guest-named tenant.
    Durable(Option<String>),
    /// A **host-forced target-tenant** binding (R4/D8 wasm-plane, Gap 1): the federation gateway
    /// resolved another tenant `B`'s public-subset confinement for a `Target`-class fetch and forces
    /// it onto this (wasm subgraph) invocation. The provided [`HostTenancy`] already has the project
    /// schema baked into its `PerTableTarget` keys, so it is used verbatim (no `with_schema`) — the
    /// callee's own declared tenancy is bypassed (the SDL field's class is the authority). `B` is
    /// host-derived (domain / verified capability / handle), NEVER guest input. In-process only.
    ForcedTarget(boatramp_handlers::HostTenancy),
    /// No trusted source (cron / webhook / SDL introspection) and no durable context.
    Background,
}

/// SECURITY (S1/S2): the capability context for a **migration step** invocation. Its presence is the
/// HARD structural gate that (a) attaches the owner-role `migrate-ddl` capability and (b) applies the
/// tenant-`sql` binding-split — a migration invocation gets a KNOWN-MINIMAL binding set
/// (kv/blob/logging/env + migrate-ddl), never the tenant `sql`/`orm`/messaging/admin/… grants, so a
/// function that disables RLS via owner-DDL has no tenant binding to then read cross-tenant through.
///
/// It is a SEPARATE context flag, not a [`FnTenant`] variant (Backend A2): the migration function's
/// tenant is irrelevant — all its DB work runs at owner altitude via `migrate-ddl`. It is
/// constructible ONLY on the `Project·Admin` migration orchestrator path ([`crate::migrate`]) — never
/// from a request/consumer/cron trigger — so owner-DDL is unreachable outside an owner-authenticated
/// migration run. Carries the owner-DDL seam the host runs each `migrate::exec` on.
#[cfg(feature = "handlers")]
pub(crate) struct MigrationContext {
    /// The orchestrator-owned owner-role DDL seam for this `(project, db)`. Read only on the
    /// `migrate` path (`crate::migrate`); in a `handlers`-without-`migrate` build the field is
    /// legitimately unread, so silence dead_code there rather than in the shipped all-features build.
    #[cfg_attr(not(feature = "migrate"), allow(dead_code))]
    pub ddl: std::sync::Arc<dyn boatramp_core::sql::MigrateDdl>,
}

/// The authority the engine sees for an invoked function. `wasi:http` needs a
/// scheme + authority; the public control-plane path is the host's concern, so
/// every function is invoked at `http://function.invoke/`.
#[cfg(feature = "handlers")]
const INVOKE_AUTHORITY: &str = "function.invoke";

/// Attempts a durable (async) invocation gets before it is dead-lettered
/// (left terminal-`failed` in its keyspace for inspection).
#[cfg(feature = "handlers")]
const MAX_INVOKE_ATTEMPTS: u32 = 5;

/// Grace added to the async ceiling when stamping a claimed invocation's lease.
/// The lease elapses only after the whole ceiling *plus* this margin, so it can
/// never expire under a legitimately long run — only after a real crash — while
/// keeping the crash-recovery window bounded (ceiling + margin).
#[cfg(feature = "handlers")]
const LEASE_MARGIN_SECS: u64 = 60;

/// Max request body buffered when **enqueuing** an async invocation. The sync
/// path streams into the guest and never buffers; async must persist the body,
/// so it is bounded here (mirrors the engine's default body cap).
#[cfg(feature = "handlers")]
const MAX_ASYNC_BODY_BYTES: usize = 16 * 1024 * 1024;

/// TTL for a durable signed-context envelope (R1). It must outlive a message's *automatic*
/// residency — publish, lease, up to `MAX_INVOKE_ATTEMPTS` redeliveries, and a backlog drain — but
/// no longer, because it also bounds how long a captured envelope can be replayed and how stale a
/// resolved tenant may be after off-boarding (a de-provisioned tenant's in-flight envelope stops
/// resolving at expiry). 48 hours comfortably covers automatic residency plus a multi-day backlog
/// while keeping that replay/staleness window tight (a deliberate ~15× cut from a naive 30-day
/// horizon). Past expiry the consumer resolves no own tenant and fails an "own" op closed; an
/// operator redrive after expiry likewise fails closed (never a cross-tenant widening).
#[cfg(feature = "handlers")]
const DURABLE_CONTEXT_TTL_SECS: u64 = 48 * 3600;

/// Mint a durable signed-context envelope (R1) from the producer's resolved **own-tenant**, so a
/// message it publishes carries that tenant across the durability boundary for a consumer that
/// declares `sources: [signed_context]`. The guest never names a tenant — the host stamps its
/// already-resolved principal. `None` (⇒ the message carries no context, and the consumer fails an
/// "own" op closed) when there is no fleet signer, no own-tenant fact, or a non-stampable value.
///
/// TRUST MODEL (same-project bus): the envelope binds the producer's **tenant**, not the topic or
/// the producing component. A project is one trust domain (its owner deploys all its components),
/// so on the shared `{project}/bus/` a consumer declaring `signed_context` acts as **whatever
/// tenant published the message it drains** — correct within a project, and cross-*project* is
/// structurally impossible (the bus keyspace is `{project}/bus/`, project names are `/`-free). A
/// consumer author therefore opts into "act as the producer's tenant"; a project that deploys
/// mutually-distrusting components onto one bus topic should not use `signed_context` there.
#[cfg(feature = "handlers")]
pub(super) async fn mint_producer_context(
    inner: &HandlerRuntimeInner,
    principal: &[boatramp_handlers::ScopeFact],
    kind: boatramp_core::tenancy::PrincipalKind,
) -> Option<String> {
    let signer = inner.session_signer.get()?;
    // PLAN-system-principal P3 — a SYSTEM producer (a `run_as: deployer` cron whose deployer was a
    // System·Admin, or an already-system invocation chain) seals a SYSTEM context: a positive signed
    // `br_scope_kind=system` marker, NO tenant. A consumer declaring `sources: [signed_context]` then
    // resolves the system class (base/`IS NULL`) instead of dead-lettering on a missing tenant —
    // exactly a production broken worker. The class rides the SIGNED marker, never a missing tenant.
    if kind.is_system() {
        return boatramp_core::cose::mint_system_context(
            None,
            DURABLE_CONTEXT_TTL_SECS,
            now_unix(),
            signer.as_ref(),
        )
        .await
        .ok();
    }
    let tenant = principal
        .iter()
        .find(|f| f.axis == boatramp_core::tenancy::ScopeAxis::Tenant)
        .and_then(|f| ctx_stamp(&f.value))?;
    boatramp_core::cose::mint_context(
        &tenant,
        // The producer-context stamp from a host-resolved principal carries no persona (there is no
        // presented bearer to source a role claim from); persona seals only on the `present-token`
        // path where an operator configured `token_persona_claim` (PLAN-async-persona).
        None,
        DURABLE_CONTEXT_TTL_SECS,
        now_unix(),
        signer.as_ref(),
    )
    .await
    .ok()
}

/// Render an own-tenant [`SqlValue`](boatramp_core::sql::SqlValue) to the string a durable context
/// envelope carries. A tenant id is always a scalar; only a scalar is stampable (the consumer
/// resolves it back as text). A non-scalar tenant value is not stamped ⇒ the async lane fails
/// closed rather than carrying an ambiguous key.
#[cfg(feature = "handlers")]
fn ctx_stamp(value: &boatramp_core::sql::SqlValue) -> Option<String> {
    use boatramp_core::sql::SqlValue;
    match value {
        SqlValue::Text(s) => Some(s.clone()),
        SqlValue::Integer(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The PLAIN resolved own-tenant value of a principal, as a string — the literal tenant segment an
/// app uses (NOT the COSE-signed durable envelope [`mint_producer_context`] mints). Used to fill the
/// `{tenant}` placeholder in a `messaging-stats` bus-topic template with the SAME tenant the SQL scope
/// injector resolved. `None` for an unscoped/anonymous invocation, a non-scalar tenant value, or an
/// EMPTY tenant value — a `{tenant}` template is then refused (the binding fails closed). The guest
/// never supplies it.
#[cfg(feature = "handlers")]
pub(super) fn resolved_tenant_string(principal: &[boatramp_handlers::ScopeFact]) -> Option<String> {
    principal
        .iter()
        .find(|f| f.axis == boatramp_core::tenancy::ScopeAxis::Tenant)
        .and_then(|f| ctx_stamp(&f.value))
        // Security LOW-1: an EMPTY tenant string is not a usable tenant — expanding a `{tenant}`
        // template with it yields an empty segment (e.g. `assets-`) that would collide across every
        // empty-tenant caller. Fail closed (None) so a `{tenant}` entry is refused, never collapsed.
        .filter(|s| !s.is_empty())
}

#[cfg(all(test, feature = "handlers"))]
mod resolved_tenant_axis_tests {
    use super::resolved_tenant_string;
    use boatramp_core::sql::SqlValue;
    use boatramp_core::tenancy::ScopeAxis;
    use boatramp_handlers::ScopeFact;

    /// The load-bearing cross-tenant invariant behind `tenant-secrets` (#493) + `messaging-stats`:
    /// the resolved tenant is the OWN `ScopeAxis::Tenant` fact ONLY. A capability/anonymous funnel
    /// resolves the peer on the `TargetTenant` axis, which MUST NOT become the resolved tenant — else
    /// a funnel could key another firm's sealed secret. This pins the axis split against a future
    /// refactor that unifies the axes (the Security review's regression-pin recommendation).
    #[test]
    fn resolved_tenant_is_own_axis_only_never_target_or_anon() {
        let own = [ScopeFact {
            axis: ScopeAxis::Tenant,
            value: SqlValue::Text("acme".into()),
        }];
        assert_eq!(resolved_tenant_string(&own), Some("acme".to_string()));

        let target = [ScopeFact {
            axis: ScopeAxis::TargetTenant,
            value: SqlValue::Text("victim".into()),
        }];
        assert_eq!(
            resolved_tenant_string(&target),
            None,
            "a TargetTenant fact must NOT resolve as the own tenant (cross-tenant funnel guard)"
        );

        assert_eq!(
            resolved_tenant_string(&[]),
            None,
            "anonymous/unscoped resolves to no tenant"
        );
    }

    /// Security LOW-1: an EMPTY own-tenant Text fact must resolve to `None`, never `Some("")` — else a
    /// `{tenant}` allowlist entry (`assets-{tenant}`) would expand to an empty segment (`assets-`) that
    /// collides across every empty-tenant caller. Fail closed instead.
    #[test]
    fn empty_own_tenant_resolves_to_none() {
        let empty = [ScopeFact {
            axis: ScopeAxis::Tenant,
            value: SqlValue::Text(String::new()),
        }];
        assert_eq!(
            resolved_tenant_string(&empty),
            None,
            "an empty tenant string must fail closed, not expand a {{tenant}} template to `assets-`"
        );
    }
}

/// The tenant claim a component's `token` source names (Gap 3) — the first `TenantSource::Token`
/// in a `Scoped` tenancy decision. `None` when the component declares no token source (so
/// `present-token` has nothing to verify against → deny-by-default).
#[cfg(feature = "handlers")]
pub(crate) fn token_source_claim(
    decision: Option<&boatramp_core::tenancy::Tenancy>,
) -> Option<String> {
    match decision {
        Some(boatramp_core::tenancy::Tenancy::Scoped { sources, .. }) => {
            sources.iter().find_map(|s| match s {
                boatramp_core::tenancy::TenantSource::Token { claim, .. } => Some(claim.clone()),
                _ => None,
            })
        }
        _ => None,
    }
}

/// The `extract`/`namespace` transform (if any) the component's first `token` source declares.
/// Threaded onto the async-lane producer stamp so a guest-presented token derives the **same**
/// tenant key the request path would (symmetry; the derived value is what seals, never the raw
/// claim — Security I5). Picks the SAME first `TenantSource::Token` as [`token_source_claim`].
#[cfg(feature = "handlers")]
pub(crate) fn token_source_transform(
    decision: Option<&boatramp_core::tenancy::Tenancy>,
) -> (Option<boatramp_core::tenancy::ClaimExtract>, Option<String>) {
    match decision {
        Some(boatramp_core::tenancy::Tenancy::Scoped { sources, .. }) => sources
            .iter()
            .find_map(|s| match s {
                boatramp_core::tenancy::TenantSource::Token {
                    extract, namespace, ..
                } => Some((extract.clone(), namespace.clone())),
                _ => None,
            })
            .unwrap_or((None, None)),
        _ => (None, None),
    }
}

/// The server's [`ProducerContextSource`](boatramp_handlers::ProducerContextSource) (Gap 3): the
/// verify-and-seal seam behind the guest `tenancy::present-token`. The guest presents a credential
/// it verified in-guest; the HOST re-verifies it against the component's operator-declared
/// `token_claims` (JWKS / issuer / audience / expiry) — never trusting the guest — extracts the
/// tenant claim (the `claim` named by the component's `token` source), and mints the SAME
/// host-sealed durable context [`mint_producer_context`] produces from a host-resolved principal. So
/// a guest can only cause a stamp for a tenant it holds a validly-signed token for from the
/// configured issuer; it can never NAME an arbitrary tenant.
#[cfg(feature = "handlers")]
pub(crate) struct ServerProducerContextSource {
    /// The JWKS/issuer/audience config verifying the presented credential (the component's own).
    pub(crate) token_cfg: boatramp_core::config::HandlerGraphqlTokenClaims,
    /// The claim carrying the tenant id (from the component's `TenantSource::Token { claim }`).
    pub(crate) claim: String,
    /// The `extract` transform (if any) from that `token` source — applied to the presented token's
    /// claim so the async lane derives the SAME key the request path does (symmetry).
    pub(crate) extract: Option<boatramp_core::tenancy::ClaimExtract>,
    /// The per-issuer `namespace` (if any) from that source (see [`ServerProducerContextSource::extract`]).
    pub(crate) namespace: Option<String>,
    /// The fleet signer that seals the durable context (the same key session cookies use).
    pub(crate) signer: Arc<dyn boatramp_core::cose::Signer>,
    /// Injectable source for the `token_cfg.jwks_env` host-env lookup (the runtime's). Production
    /// passes `inner.env_source_arc()` (⇒ the real process env); a test injects a `MapEnv`.
    pub(crate) env_source: Arc<dyn boatramp_core::env::EnvSource>,
    /// The presenting component's content hash — used ONLY for the observability signal at persona
    /// seal time (PLAN-async-persona UX C1: "sealed persona for component <hash>"). Never affects the
    /// seal itself.
    pub(crate) component_hash: String,
}

/// Extract a caller **persona/role** from an already-verified JWT claim set (PLAN-async-persona). The
/// value must be a SINGLE scalar: a JSON string, OR a one-element array whose sole element is a string
/// (some IdPs emit single-valued `roles` as a one-element array). A zero- or multi-element array is
/// treated as ABSENT (a persona is one role, matched exactly — `role` is one enum; a set
/// would be ambiguous and could widen). NOT `scalar_to_sql` (that returns `None` on an array, and we
/// must unwrap a one-element array; it also accepts non-strings we do not want for a role). `None` ⇒
/// no usable persona ⇒ the caller seals no persona (fail-closed).
#[cfg(all(feature = "handlers", feature = "oidc"))]
pub(crate) fn persona_from_claims(
    claims: &serde_json::Map<String, serde_json::Value>,
    claim_name: &str,
) -> Option<String> {
    match claims.get(claim_name)? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(items) => match items.as_slice() {
            // Exactly one element, and it is a string: the single scalar. Otherwise absent (a role is
            // one value — 0 or >1 is not a single scalar and must not be collapsed/widened).
            [serde_json::Value::String(s)] => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// The verified issuer of a presented bearer and whether its roles are unambiguous for `cfg`'s
/// verifier: [`IssuerTrustMode::Single`](boatramp_core::cose::IssuerTrustMode) under single-issuer
/// trust or when the issuer is the bound `persona_issuer`, else `Multi`. A token that omits `iss`
/// (the JWT verifier checks `iss` only when present) can only have been accepted by a single-issuer
/// verifier, so it is sealed as THAT configured issuer — a new seal is never issuer-less. `None` only
/// when neither the token nor a single-issuer config names one.
#[cfg(all(feature = "handlers", feature = "oidc"))]
pub(crate) fn sealed_issuer_for(
    cfg: &boatramp_core::config::HandlerGraphqlTokenClaims,
    claims: &serde_json::Map<String, serde_json::Value>,
) -> Option<boatramp_core::cose::SealedIssuer> {
    let iss = match claims.get("iss") {
        Some(v) => v.as_str().filter(|s| !s.is_empty())?,
        None => cfg.single_issuer().filter(|s| !s.is_empty())?,
    };
    let trust = if cfg.persona_issuer_permits(Some(iss)) {
        boatramp_core::cose::IssuerTrustMode::Single
    } else {
        boatramp_core::cose::IssuerTrustMode::Multi
    };
    Some(boatramp_core::cose::SealedIssuer {
        issuer: iss.to_string(),
        trust,
    })
}

/// Process-global "warn once" guard for the configured-but-absent persona-claim signal (UX C1): the
/// loud operator WARN fires once (so a misconfigured `token_persona_claim` is visible without flooding
/// the log on a hot async lane); every occurrence still emits a `debug` carrying the stable counter
/// name `persona_claim_configured_but_absent` so a metrics pipeline scraping the tracing target counts
/// them accurately.
#[cfg(all(feature = "handlers", feature = "oidc"))]
static PERSONA_ABSENT_WARNED: std::sync::Once = std::sync::Once::new();

#[cfg(feature = "handlers")]
#[async_trait::async_trait]
impl boatramp_handlers::ProducerContextSource for ServerProducerContextSource {
    async fn seal_presented(&self, token: &str) -> Result<String, String> {
        // Verification pulls the JWKS verifier (behind `oidc`). Without it the async-lane stamp
        // can't verify a presented token, so it fails closed (mirrors the request-path `token`
        // source), never trusting the guest.
        #[cfg(feature = "oidc")]
        {
            let claims = crate::graphql_data::token::verified_claims(
                &self.token_cfg,
                token,
                self.env_source.as_ref(),
            )
            .await
            .ok_or_else(|| "presented token did not verify".to_string())?;
            // Derive the tenant exactly as the request path does. With no transform declared this is
            // today's verbatim behavior; with one, the SAME key the sync edge would resolve is sealed
            // (never the raw claim), so a consumer declaring `signed_context` resolves the derived
            // key. Any deny fails closed — a guest can never cause an unscoped or wrong-key stamp.
            let tenant: String = if self.extract.is_none() && self.namespace.is_none() {
                let value = claims
                    .get(&self.claim)
                    .and_then(crate::tenant_resolve::scalar_to_sql)
                    .ok_or_else(|| {
                        format!("presented token carries no `{}` tenant claim", self.claim)
                    })?;
                ctx_stamp(&value).ok_or_else(|| "tenant claim is not a scalar".to_string())?
            } else {
                use boatramp_core::claim_extract::{DeriveOutcome, derive_tenant};
                let value = claims.get(&self.claim).ok_or_else(|| {
                    format!("presented token carries no `{}` tenant claim", self.claim)
                })?;
                match derive_tenant(self.extract.as_ref(), self.namespace.as_deref(), value) {
                    DeriveOutcome::Resolved(key) => key,
                    DeriveOutcome::ClaimNonString => {
                        return Err("tenant claim is present but not a string".to_string());
                    }
                    DeriveOutcome::NoMatch { .. } => {
                        return Err(
                            "tenant claim did not match the configured extraction".to_string()
                        );
                    }
                    DeriveOutcome::KeyRejected(reason) => {
                        return Err(format!("derived tenant key rejected: {reason}"));
                    }
                }
            };
            // Persona (PLAN-async-persona): when the operator configured a `token_persona_claim`,
            // extract that claim's SINGLE scalar from the ALREADY-VERIFIED claims — host-verified,
            // never guest-named. Configured-but-absent/unusable ⇒ seal NO persona (fail-closed) + a
            // once-WARN and a per-occurrence counter (UX C1); a `role(…)` field then refuses on the
            // async lane exactly as before this feature. Sealed ⇒ a debug/counter at seal time.
            // Issuer-bound personas: seal the bearer's verified `iss` and whether its roles are
            // unambiguous for THIS verifier (single-issuer trust, or the operator-bound
            // `persona_issuer`). Under multi-issuer trust any trusted issuer can mint the persona
            // claim, so a persona is sealed ONLY from the bound issuer; every other trusted issuer
            // still seals its tenant, with no persona.
            let issuer = sealed_issuer_for(&self.token_cfg, &claims);
            let persona_permitted = issuer.as_ref().map_or_else(
                || self.token_cfg.persona_issuer_permits(None),
                |i| i.trust == boatramp_core::cose::IssuerTrustMode::Single,
            );
            let persona = match self.token_cfg.token_persona_claim.as_deref() {
                Some(_) if !persona_permitted => {
                    tracing::debug!(
                        target: "boatramp::handler",
                        counter = "persona_issuer_not_bound",
                        "presented token's issuer is not the bound persona issuer; sealing no persona"
                    );
                    None
                }
                Some(persona_claim) => {
                    match persona_from_claims(&claims, persona_claim) {
                        Some(p) => {
                            // Positive seal-time signal (UX C1): a stable counter + the component's
                            // hash (never the persona VALUE — it is not PII but keep the log lean).
                            tracing::debug!(
                                target: "boatramp::handler",
                                counter = "persona_sealed",
                                component = %self.component_hash,
                                "sealed persona for component"
                            );
                            Some(p)
                        }
                        None => {
                            PERSONA_ABSENT_WARNED.call_once(|| {
                                tracing::warn!(
                                    persona_claim,
                                    "token_persona_claim is configured but the verified JWT carries \
                                     no usable single-scalar value for it; sealing no persona \
                                     (role(…) fails closed on the async lane). Further occurrences \
                                     are logged at debug."
                                );
                            });
                            tracing::debug!(
                                target: "boatramp::handler",
                                counter = "persona_claim_configured_but_absent",
                                persona_claim,
                                "persona claim configured but absent/unusable; sealing no persona"
                            );
                            None
                        }
                    }
                }
                None => None,
            };
            boatramp_core::cose::mint_context_from_issuer(
                &tenant,
                persona.as_deref(),
                issuer.as_ref(),
                DURABLE_CONTEXT_TTL_SECS,
                now_unix(),
                self.signer.as_ref(),
            )
            .await
            .map_err(|e| e.to_string())
        }
        #[cfg(not(feature = "oidc"))]
        {
            // Without `oidc` there is no JWKS verifier, so a presented token can't be verified —
            // fail closed. Reference the fields so a handlers-without-oidc build doesn't flag them
            // dead (they're only read on the `oidc` verify path above).
            let _ = (
                token,
                &self.token_cfg,
                &self.claim,
                &self.signer,
                &self.env_source,
                &self.component_hash,
            );
            Err("token verification is unavailable in this build (no `oidc`)".to_string())
        }
    }
}

/// Query of `POST /api/functions/:name/invoke`.
#[cfg(feature = "handlers")]
#[derive(serde::Deserialize)]
pub(super) struct InvokeQuery {
    /// Delivery mode: `sync` (default) or `async`.
    #[serde(default)]
    mode: Option<String>,
    /// Which version/alias to invoke (defaults to the active version).
    #[serde(default)]
    version: Option<String>,
}

/// A random 16-byte invocation id, hex, from the OS CSPRNG (the same source the
/// token layer draws its `cti` from). A CSPRNG failure implies a broken platform
/// and is logged; it is not expected on our targets.
#[cfg(feature = "handlers")]
pub(super) fn new_invocation_id() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_err() {
        tracing::error!("getrandom failed generating an invocation id");
    }
    hex::encode(bytes)
}

/// `POST /api/functions/:name/invoke` (FA-3) — invoke a function.
///
/// `?mode=sync` (default) runs inline and returns the function's response.
/// `?mode=async` durably enqueues the call and returns `202 Accepted` with an
/// invocation id to poll at `/invocations/:id`; a drain worker runs it (retried,
/// then dead-lettered). An `Idempotency-Key` header dedups: a repeat with the
/// same key replays the first call's outcome instead of running again.
/// `system·admin` (a finer per-function invoke right lands in FA-4).
#[cfg(feature = "handlers")]
pub(super) async fn invoke_function(
    State(deploy): State<DeployStore>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Path(name): Path<String>,
    axum::extract::Query(query): axum::extract::Query<InvokeQuery>,
    request: Request,
) -> Response {
    let Some(inner) = handlers.inner.as_ref() else {
        return handler_unavailable();
    };
    let function = match deploy.get_function(project.as_ref(), &name).await {
        Ok(Some(f)) => f,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, format!("no function {name:?}\n")).into_response();
        }
        Err(err) => return deploy_error_response(err),
    };
    let reference = query.version.as_deref().unwrap_or(&function.active);
    let Some(component) = function.resolve(reference).map(str::to_owned) else {
        return (
            StatusCode::NOT_FOUND,
            format!("no version {reference:?} in function {name:?}\n"),
        )
            .into_response();
    };
    let is_async = query.mode.as_deref() == Some("async");
    let idem_key = request
        .headers()
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    // Idempotency replay: a recorded key returns the first call's outcome (its
    // captured result, or `202` + id while the async call is still in flight).
    // Checked *before* the quota so a replay never spends the rate budget.
    if let Some(key) = &idem_key {
        match deploy.get_idempotency(project.as_ref(), &name, key).await {
            Ok(Some(id)) => {
                if let Ok(Some(inv)) = deploy.get_invocation(project.as_ref(), &name, &id).await {
                    return replay_invocation(&inv);
                }
            }
            Ok(None) => {}
            Err(err) => return deploy_error_response(err),
        }
    }

    // Rate-limit quota (FA-4), fail-closed → 429, charged once at entry for both
    // sync and async (a drain retry does not re-charge).
    if let Err(response) = admit_by_quota(inner, &deploy, project.as_ref(), &function).await {
        return response;
    }

    if is_async {
        enqueue_invocation(
            &deploy,
            project.as_ref(),
            &function,
            &component,
            request,
            idem_key,
        )
        .await
    } else {
        execute_sync(
            inner,
            &deploy,
            project.as_ref(),
            &function,
            &component,
            request,
            idem_key,
        )
        .await
    }
}

/// Run a function inline and return its response. With an idempotency key the
/// response is captured + persisted (as a `succeeded` [`Invocation`]) so a repeat
/// replays it; without one it streams straight back.
#[cfg(feature = "handlers")]
async fn execute_sync(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    component: &str,
    request: Request,
    idem_key: Option<String>,
) -> Response {
    let (response, duration_ms) = execute_function(
        inner,
        deploy,
        project,
        function,
        component,
        request,
        0,
        boatramp_handlers::Lane::Sync,
        // Top-level HTTP invoke (depth 0): trust the inbound request's verified bearer + routed
        // domain tag as the tenant source. Sibling invokes go through FunctionInvoker (inherited).
        FnTenant::Request,
    )
    .await;
    let Some(key) = idem_key else {
        // No capture on the plain streaming path: meter counts + duration + a
        // head-status success signal (byte totals are metered on the buffered
        // async / idempotent paths).
        let sample = boatramp_core::function::MeteringSample {
            success: response.status().as_u16() < 500,
            duration_ms,
            bytes_in: 0,
            bytes_out: 0,
        };
        record_metering(inner, deploy, project, &function.name, &sample).await;
        return response;
    };
    // Capture so the outcome can be replayed under the idempotency key.
    let (status, content_type, body) = capture_response(response).await;
    let sample = boatramp_core::function::MeteringSample {
        success: status.as_u16() < 500,
        duration_ms,
        bytes_in: 0,
        bytes_out: body.len() as u64,
    };
    record_metering(inner, deploy, project, &function.name, &sample).await;
    let now = now_unix();
    let id = new_invocation_id();
    let inv = boatramp_core::function::Invocation {
        id: id.clone(),
        function: function.name.clone(),
        version: component.to_string(),
        mode: boatramp_core::function::InvokeMode::Sync,
        status: boatramp_core::function::InvocationStatus::Succeeded,
        idempotency_key: Some(key.clone()),
        attempts: 1,
        lease_expires: None,
        request_b64: None,
        request_content_type: None,
        result: Some(boatramp_core::function::InvocationResult {
            status: status.as_u16(),
            content_type: content_type.clone(),
            body_b64: b64_encode(&body),
        }),
        created: now,
        updated: now,
    };
    if let Err(err) = deploy.put_invocation(project, &inv).await {
        return deploy_error_response(err);
    }
    if let Err(err) = deploy
        .put_idempotency(project, &function.name, &key, &id)
        .await
    {
        return deploy_error_response(err);
    }
    rebuild_response(status, content_type.as_deref(), body)
}

/// Durably enqueue an async invocation: buffer the request body, persist a
/// `queued` [`Invocation`], bind the idempotency key, and return `202` + id.
#[cfg(feature = "handlers")]
async fn enqueue_invocation(
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    component: &str,
    request: Request,
    idem_key: Option<String>,
) -> Response {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = match axum::body::to_bytes(request.into_body(), MAX_ASYNC_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "async invoke body exceeds the buffer cap\n",
            )
                .into_response();
        }
    };
    let now = now_unix();
    let id = new_invocation_id();
    let inv = boatramp_core::function::Invocation {
        id: id.clone(),
        function: function.name.clone(),
        version: component.to_string(),
        mode: boatramp_core::function::InvokeMode::Async,
        status: boatramp_core::function::InvocationStatus::Queued,
        idempotency_key: idem_key.clone(),
        attempts: 0,
        lease_expires: None,
        request_b64: (!body.is_empty()).then(|| b64_encode(&body)),
        request_content_type: content_type,
        result: None,
        created: now,
        updated: now,
    };
    if let Err(err) = deploy.put_invocation(project, &inv).await {
        return deploy_error_response(err);
    }
    if let Some(key) = &idem_key
        && let Err(err) = deploy
            .put_idempotency(project, &function.name, key, &id)
            .await
    {
        return deploy_error_response(err);
    }
    (StatusCode::ACCEPTED, Json(inv)).into_response()
}

/// `GET /api/functions/:name/invocations/:id` (FA-3) — poll a durable
/// invocation's status/result. `system·read`.
#[cfg(feature = "handlers")]
pub(super) async fn get_invocation_record(
    State(deploy): State<DeployStore>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Path((name, id)): Path<(String, String)>,
) -> Response {
    match deploy.get_invocation(project.as_ref(), &name, &id).await {
        Ok(Some(inv)) => Json(inv).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            format!("no invocation {id:?} for function {name:?}\n"),
        )
            .into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// Reconstruct a `Response` for an idempotency replay / async poll shortcut: a
/// completed invocation replays its captured result; one still in flight returns
/// `202` + the record.
#[cfg(feature = "handlers")]
fn replay_invocation(inv: &boatramp_core::function::Invocation) -> Response {
    match &inv.result {
        Some(result) => {
            let body = b64_decode(&result.body_b64);
            rebuild_response(
                StatusCode::from_u16(result.status).unwrap_or(StatusCode::OK),
                result.content_type.as_deref(),
                body,
            )
        }
        None => (StatusCode::ACCEPTED, Json(inv.clone())).into_response(),
    }
}

/// The core engine run: enforce the per-function concurrency quota, load the
/// component blob, build the function's bindings under its own `fn/<name>` scope,
/// and serve the request. Returns the response and its time-to-head in ms (for
/// metering). Errors map to the same statuses as a handler dispatch; a
/// `max_concurrent`-full function yields `503` (a retryable delivery failure for
/// the async drain).
#[cfg(feature = "handlers")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_function(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    component: &str,
    request: Request,
    depth: u32,
    // Which engine lane to run in: `Sync` for a connection-bearing invoke
    // (tight ceiling, shared pool), `Async` for the durable drain / workflow
    // step (large ceiling, isolated pool). See [`boatramp_handlers::Lane`].
    lane: boatramp_handlers::Lane,
    // How the in-site tenant is sourced for this invocation (Stage 0).
    tenant: FnTenant,
) -> (Response, u64) {
    // Concurrency quota (held through the head, mirroring the site permit).
    // Keyed by the **project-qualified** function identity so a same-named
    // function in another tenant can't starve this one's semaphore.
    let permit_key = project.qualified(&function.name);
    let _permit = match acquire_function_permit(inner, &permit_key, &function.config.quota) {
        Ok(permit) => permit,
        Err(()) => {
            return (
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "function concurrency limit reached\n",
                )
                    .into_response(),
                0,
            );
        }
    };
    // PERF (memory-instance observability, v0.14.0 warm-skip extended to the invoke/durable/cron/webhook
    // lanes): `serve_with_limits*` serve a WARM component from the engine's compiled `ProxyPre` cache
    // and never look at the bytes, so re-reading the component blob here — a full remote GET on an
    // S3/Tigris backend just to discard it — is pure per-invocation latency. Read it ONLY on a cold
    // miss; a warm component serves from memory. (All three serve lanes funnel through the same
    // request-lane cache `request_component_warm` peeks.)
    let wasm = if inner.engine.request_component_warm(component) {
        Vec::new()
    } else {
        match read_blob_fully(deploy, component).await {
            Ok(bytes) => bytes,
            Err(response) => return (response, 0),
        }
    };
    // Project-qualify the guest binding scope (BR-TEN-1): a same-named function
    // in two tenants must not share one kv/blob/messaging/logs namespace.
    // EVERY project qualifies (v0.31.0 Finding 8): `default` → `default/fn/<name>`,
    // disjoint from named projects.
    let fn_ident = format!("fn/{}", function.name);
    let scope = project.qualified(&fn_ident);
    // The SQL provider qualifies + validates `project` + `site` itself, so it
    // takes the *raw* `fn/<name>` identity (it composes the same `default →
    // fn/<name>`, `non-default → {project}/fn/<name>` the `scope` above carries)
    // — never the already-qualified `scope`, to avoid double-qualifying.
    // Stage 0 tenant source: a trusted HTTP request contributes its verified bearer + routed
    // domain tag; an in-project invoke carries the caller's resolved value; background has none.
    let (bearer, domain_context) = match tenant {
        FnTenant::Request => (
            request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| {
                    s.strip_prefix("Bearer ")
                        .or_else(|| s.strip_prefix("bearer "))
                })
                .map(str::to_string),
            request
                .extensions()
                .get::<crate::DomainContext>()
                .map(|c| c.0.clone()),
        ),
        _ => (None, None),
    };
    let bindings = match build_function_bindings(
        inner,
        project,
        &scope,
        &fn_ident,
        &function.config,
        depth,
        &tenant,
        bearer.as_deref(),
        domain_context.as_deref(),
        // Not a migration step — the normal (full, tenancy-resolved) binding path.
        None,
    )
    .await
    {
        Ok(bindings) => bindings,
        // A required managed database is still starting — gate with a retryable 503 + Retry-After
        // so a caller / migration probe waits, instead of running the function into a confusing
        // "not granted" (the managed-dependency readiness gate). Fail-closed.
        Err(super::handler_dispatch::BindingsError::NotReady {
            detail,
            retry_after_secs,
        }) => {
            tracing::info!(function = %function.name, %detail, "function not ready: managed database starting");
            return (sql_starting_response(retry_after_secs), 0);
        }
        // A refused secret ref (a host-env ref under the multi-tenant posture, or
        // an unsupported scheme) / a tenancy misconfiguration fails the invocation closed — the
        // function never runs with a leaked or missing value.
        Err(super::handler_dispatch::BindingsError::Refused(err)) => {
            tracing::warn!(function = %function.name, %err, "function bindings refused");
            return (handler_unavailable(), 0);
        }
    };
    let limits = function_limits(function.config.limits.as_ref());
    let request = prepare_invoke_request(&inner.engine, request);
    let start = std::time::Instant::now();
    // One `serve_lane` call on the chosen lane (Sync/Async for invokes; Streaming handled for
    // exhaustiveness) — it returns the per-serve `ServeTiming` for the cold/instantiate_ms signal.
    let timed = inner
        .engine
        .serve_lane(component, &wasm, request, bindings, limits, lane)
        .await;
    let elapsed = start.elapsed();
    // Timing is known only on a successful serve; a pre-serve error carries none.
    let (result, cold, instantiate_ms) = match timed {
        Ok((response, t)) => (Ok(response), Some(t.cold), Some(t.instantiate_us / 1_000)),
        Err(err) => (Err(err), None, None),
    };
    inner.metrics.observe(
        &function.name,
        metrics::Trigger::Invoke,
        "invoke",
        component,
        metrics::Outcome::from_result(&result),
        elapsed,
        cold,
        instantiate_ms,
    );
    let response = match result {
        Ok(response) => {
            let (parts, body) = response.into_parts();
            axum::http::Response::from_parts(parts, axum::body::Body::new(body))
        }
        Err(err) => {
            tracing::warn!(function = %function.name, %err, "function invocation failed");
            handler_error_response(&err)
        }
    };
    (response, elapsed.as_millis() as u64)
}

/// Invoke a function as a **migration step** (Security S1/S2, Backend A4). A dedicated path — not
/// [`execute_function`] — because the migration invocation has distinct, security-load-bearing
/// semantics that must not leak into the normal invoke path:
///
/// - **Quota-exempt (A4):** it acquires NO per-function concurrency permit, so an admin migration
///   never `503`s under serving load (a migration is a control-plane op, not request traffic).
/// - **Migration bindings (S1/S2):** it passes a [`MigrationContext`] to `build_function_bindings`,
///   which force the owner-role `migrate-ddl` grant + the tenant-`sql` binding-split.
/// - **No request tenant:** the tenant source is `Background` — the function does all DB work at
///   owner altitude via `migrate-ddl`, never a request-derived tenant binding.
/// - **Async lane:** a migration can run long (external-source sync, big DDL); it uses the isolated
///   async pool with the large ceiling, like the durable drain.
///
/// `component` is the orchestrator-pinned blob hash (Backend A3), so a replay runs identical bytes.
/// Returns the guest's `Response` (its status distinguishes success from an author-returned / trap
/// failure) plus the elapsed ms.
#[cfg(all(feature = "handlers", feature = "migrate"))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_migration_function(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    component: &str,
    request: Request,
    ddl: std::sync::Arc<dyn boatramp_core::sql::MigrateDdl>,
) -> (Response, u64) {
    let wasm = match read_blob_fully(deploy, component).await {
        Ok(bytes) => bytes,
        Err(response) => return (response, 0),
    };
    let fn_ident = format!("fn/{}", function.name);
    let scope = project.qualified(&fn_ident);
    let ctx = MigrationContext { ddl };
    let bindings = match build_function_bindings(
        inner,
        project,
        &scope,
        &fn_ident,
        &function.config,
        0,
        &FnTenant::Background,
        None,
        None,
        Some(&ctx),
    )
    .await
    {
        Ok(bindings) => bindings,
        Err(super::handler_dispatch::BindingsError::NotReady {
            detail,
            retry_after_secs,
        }) => {
            tracing::info!(function = %function.name, %detail, "migration function not ready: managed database starting");
            return (sql_starting_response(retry_after_secs), 0);
        }
        Err(super::handler_dispatch::BindingsError::Refused(err)) => {
            tracing::warn!(function = %function.name, %err, "migration function bindings refused");
            return (handler_unavailable(), 0);
        }
    };
    let limits = function_limits(function.config.limits.as_ref());
    let request = prepare_invoke_request(&inner.engine, request);
    let start = std::time::Instant::now();
    let result = inner
        .engine
        .serve_with_limits_async(component, &wasm, request, bindings, limits)
        .await;
    let elapsed = start.elapsed();
    inner.metrics.observe(
        &function.name,
        metrics::Trigger::Invoke,
        "migrate",
        component,
        metrics::Outcome::from_result(&result),
        elapsed,
        // Control-plane migration (cold acceptable); per-invocation instance timing not surfaced.
        None,
        None,
    );
    let response = match result {
        Ok(response) => {
            let (parts, body) = response.into_parts();
            axum::http::Response::from_parts(parts, axum::body::Body::new(body))
        }
        Err(err) => {
            tracing::warn!(function = %function.name, %err, "migration function invocation failed");
            handler_error_response(&err)
        }
    };
    (response, elapsed.as_millis() as u64)
}

/// The single security choke point for a STANDALONE function's `blob-upload` minting (S3 external
/// ingress): validate that its config-declared `blob_upload_site` belongs to its HOST-FORCED `project`.
/// A cluster-uniform probe of the project-keyed site pointer (`project/<proj>/site/<site>`) — a site
/// that exists only under a DIFFERENT project is a different key ⇒ `false`, so a function can never
/// mint for a site its project does not own. Absent site / KV error ⇒ `false` (fail-closed).
///
/// The `S3 INGRESS SCOPED+SIGV4 OK` gate drives this fn directly and mutation-verifies it: the
/// `skip_standalone_site_check()` seam neuters the project-validation (returns `true`), so the gate
/// asserts a cross-project site is refused clean and (mutated) would bind — proving the check is
/// load-bearing, not decorative. In every real build the seam is a constant `false` (it folds away).
#[cfg(feature = "blob-upload")]
pub(crate) async fn standalone_mint_site_ok(
    kv: &dyn boatramp_core::kv::KvStore,
    project: ProjectRef<'_>,
    site: &str,
) -> bool {
    if crate::s3_ingress::gate_mutation::skip_standalone_site_check() {
        return true; // MUTATION SEAM (gate only): skip the config-site → project validation.
    }
    boatramp_core::deploy::site_pointer_exists(kv, project, site)
        .await
        .unwrap_or(false)
}

/// The anti-hollow mutation seam for the `blob_site` scope gate (gate `blob_site_bare_scope`): under
/// the mutation the site-qualification is DROPPED, reproducing the fn-private/bare-scope bug so the
/// gate goes RED (the function then reads the WRONG `hblob/{site}/…` namespace instead of
/// `hblob/{project-qualified-site}/…`). Present ONLY under `cfg(test)`; a shipped build has no seam
/// and folds this to a constant `None`.
#[cfg(test)]
fn blob_site_mutation() -> Option<String> {
    std::env::var("BOATRAMP_BLOBSITE_MUTATION").ok()
}
#[cfg(not(test))]
fn blob_site_mutation() -> Option<String> {
    None
}

/// Resolve a standalone function's config-declared `blob_site` (#13) to the SITE blob scope
/// (`project.qualified(site)`), or `None` (fail-closed) when the function must NOT bind the site
/// blob: the named site does not exist in the (host-forced) `project`, or the site does not grant
/// `wasi:blobstore` in its `[handlers].allow_imports` — the same least-privilege consent a site's own
/// consumer passes, so a site must opt into exposing its blob to a function. Cluster-uniform: reads
/// only the project-scoped control-plane KV (like [`standalone_mint_site_ok`]), so every node agrees
/// and a fresh deploy/revoke is reflected immediately. The guest never names the site — it is
/// host-forced from the function's own config, and the project is the host-resolved invocation
/// project, so a `blob_site` can never cross a project boundary.
#[cfg(feature = "handlers")]
async fn blob_site_scope(
    inner: &HandlerRuntimeInner,
    project: ProjectRef<'_>,
    site: &str,
) -> Option<String> {
    let cfg = boatramp_core::deploy::load_site_config(inner.kv.as_ref(), project, site)
        .await
        .ok()
        .flatten()?;
    // The named site must enable handlers AND grant `wasi:blobstore` in its allow_imports ceiling —
    // else the function may not reach the site's blob (fail-closed, no binding).
    let grants_blob = cfg
        .handlers
        .as_ref()
        .is_some_and(|h| h.enabled && h.allow_imports.iter().any(|a| a == "wasi:blobstore"));
    if !grants_blob {
        return None;
    }
    if blob_site_mutation().as_deref() == Some("bare_scope") {
        // MUTATION SEAM (gate only): drop the project/site qualification → the fn reads the bare,
        // cross-project-colliding `hblob/{site}/…` namespace instead of `hblob/{project-qualified-
        // site}/…`. Folded away in every shipped build.
        return Some(site.to_string());
    }
    Some(project.qualified(site))
}

/// Build a top-level function's bindings. Unlike a site handler (whose grants are
/// the site allowlist ∩ its imports), a top-level function is admin-deployed, so
/// its declared `imports` **are** its grants — served under its own `fn/<name>`
/// scope so kv/blob/messaging/sql land in an isolated namespace.
#[cfg(feature = "handlers")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn build_function_bindings(
    inner: &HandlerRuntimeInner,
    project: ProjectRef<'_>,
    scope: &str,
    sql_site: &str,
    config: &boatramp_core::function::FunctionConfig,
    depth: u32,
    tenant: &FnTenant,
    bearer: Option<&str>,
    domain_context: Option<&str>,
    // SECURITY (S1/S2): `Some` iff this is a `Project·Admin` migration-step invocation. It forces a
    // KNOWN-MINIMAL binding set (kv/blob/logging/env + owner-role `migrate-ddl`) and DROPS the tenant
    // `sql`/`orm` + every other grant — see [`MigrationContext`]. Constructible only on the
    // orchestrator path, so a normal request can never reach this branch.
    migration: Option<&MigrationContext>,
) -> Result<boatramp_handlers::Bindings, super::handler_dispatch::BindingsError> {
    use super::handler_dispatch::BindingsError;
    let granted = |name: &str| config.imports.iter().any(|i| i == name);
    let mut bindings = boatramp_handlers::Bindings::new(scope);
    // The run capability is never carried on the function lane (a callee, a federated subgraph, a
    // data-connector call): a function that imports `run` gets a refused binding, so its first
    // `run.*` call logs WHY (`wrong_lane`) instead of an unexplained `access-denied`.
    #[cfg(feature = "run-streaming")]
    if granted("run") {
        bindings = bindings.with_run_binding(boatramp_handlers::RunBinding::refused(
            boatramp_handlers::RunDenyReason::WrongLane,
            boatramp_handlers::RunCallContext::new(project.as_str(), scope, "callee"),
        ));
    }

    // Migration-step early return (Security S1 binding-split): a migration invocation gets ONLY the
    // owner-role `migrate-ddl` capability plus the non-DB conveniences (kv/blob for staging an
    // external-source sync, logging, env). It is NOT given the tenant `sql`/`orm` binding — nor
    // messaging/email/admin/capability/invoke/graphql/session — so even if the function's owner-DDL
    // disables RLS on a table, it holds no tenant-scoped connection to read another tenant through.
    // `wasi:http` remains engine-level (for external-source sync). This explicit allowlist is the
    // auditable proof of S1 (gate MIGRATE-DDL RLS-INVARIANT OK).
    if let Some(_ctx) = migration {
        if granted("wasi:keyvalue") {
            bindings = bindings.with_keyvalue(scope, inner.kv.clone());
        }
        if granted("wasi:blobstore") {
            let max_blob = inner.max_blob_bytes.get().copied().unwrap_or(0);
            // EXEMPT (deliberate): a migration step is a `Project·Admin` control-plane invocation
            // (constructible ONLY on the orchestrator path — see `MigrationContext`), tenant-agnostic
            // by design (it holds NO tenant `sql`/`orm` binding), and uses blob only to STAGE an
            // external-source sync — not to serve an untrusted per-tenant guest request. It carries no
            // resolved own tenant to confine to, so it runs permissive (`tenant: None`, no allowlist,
            // not multi-tenant), consistent with its known-minimal-but-admin-trusted binding set.
            bindings = bindings.with_blobstore(
                scope,
                // Per-project blob backend (PLAN-per-project-blob-backend): the migration step stages
                // into ITS project's backend (host-resolved `project`, never guest input); an
                // unconfigured project resolves the global default (byte-identical).
                inner.blob_backends.backend(project),
                max_blob,
                None,
                Vec::new(),
                false,
                // Tenant-agnostic admin path — not an `on_unresolved: "pass"` bind.
                false,
            );
        }
        #[cfg(feature = "migrate")]
        {
            bindings = bindings.with_migrate(_ctx.ddl.clone());
        }
        inner.logs.configure(scope, None);
        bindings = bindings.with_logging(scope.to_string(), None, inner.logs.clone());
        let allow_env_secret_refs = inner.allow_env_secret_refs.get().copied().unwrap_or(false);
        let env = resolve_secret_env(
            scope,
            project,
            &config.env,
            &config.secrets,
            allow_env_secret_refs,
            inner.secret_store.get().map(std::convert::AsRef::as_ref),
            inner.env_source(),
        )
        .await?;
        return Ok(bindings.with_env(env));
    }

    if granted("wasi:keyvalue") {
        bindings = bindings.with_keyvalue(scope, inner.kv.clone());
    }
    // NOTE: `wasi:blobstore` is granted AFTER tenant resolution below (see `caller_tenant`), because
    // its host-side tenant confinement needs THIS invocation's resolved OWN tenant + the
    // multi-tenant fact to expand a `{tenant}` allowlist entry / apply the deny-default. It mirrors
    // where the `blob-upload` mint binding is built (also post-resolution).
    if let Some(provider) = &inner.sql {
        // A top-level function is admin-deployed, so its declared `imports` **are** its grants
        // (no site allowlist ceiling). The bare `sql` grants the default (`""`) database;
        // `sql:<name>` grants a named database — same least-privilege isolation as a site handler
        // (a normal `product` role vs a `privileged` role, each its own connection). A `sql:*` on
        // a function has no site universe to enumerate, so it grants no named database.
        //
        // `sql_site` is the *raw* `fn/<name>` identity; the provider qualifies it by `project`
        // internally (default → `fn/<name>`, else `{project}/fn/<name>` — matching `scope`) and
        // validates it segment-wise, so we pass the raw identity, never the project-qualified
        // `scope`.
        let mut names: Vec<&str> = Vec::new();
        if granted("sql") {
            names.push(""); // the default database
        }
        for imp in &config.imports {
            if let Some(name) = imp.strip_prefix("sql:")
                && !name.is_empty()
                && name != "*"
            {
                names.push(name);
            }
        }
        for name in names {
            // Same managed-dependency readiness handling as the site-handler path
            // (`build_bindings`): a MANAGED database still starting (`Unavailable`, after a short
            // readiness retry) gates the whole invocation with a retryable 503; any other error
            // (external/local DB down) is logged + skipped (per-DB resilience).
            match super::handler_dispatch::open_bindings_sql(
                provider.as_ref(),
                project.as_str(),
                sql_site,
                name,
                None,
            )
            .await
            {
                Ok(backend) => bindings = bindings.with_sql(name, backend),
                Err(err) if err.is_unavailable() => {
                    tracing::info!(
                        scope, database = name, %err,
                        "required managed database not ready — gating the function with a retryable 503"
                    );
                    return Err(BindingsError::NotReady {
                        detail: format!("database `{name}`: {err}"),
                        retry_after_secs: crate::admin_api::SQL_NOT_READY_RETRY_AFTER_SECS,
                    });
                }
                Err(err) => {
                    tracing::warn!(scope, database = name, %err, "opening function SQL database failed");
                }
            }
        }
    }
    // Stage 0: resolve the in-site tenant scope (applied to both sql + orm), by source: a trusted
    // HTTP request (bearer/domain), an inherited invoke-chain value, or none. An undeclared
    // sql/orm importer is refused under the strict posture (Dimension 0); an `all` grant is capped
    // to `own` unless the posture opens cross-tenant. The resolved value is also carried into the
    // `invoke` binding below so a sibling this function calls inherits the same tenant.
    let host_tenancy = {
        let imports_db = granted("sql") || config.imports.iter().any(|i| i.starts_with("sql:"));
        // Security HIGH-1: `wasi:blobstore` carries per-tenant blob assets, so it is a tenant-scoped
        // DATA capability exactly like sql/orm — a blob-only importer (no sql/orm) on a multi-tenant
        // posture must ALSO declare a tenancy decision (Dimension 0), else it would run permissive and
        // could open another tenant's container. Broaden the declaration-requirement flag accordingly.
        let imports_tenant_scoped_data = imports_db || granted("wasi:blobstore");
        // Gap 4a: per-project tenancy posture (operator override for this project, else node base).
        let project_knobs = inner.project_tenancy_knobs(project.as_str());
        let posture = crate::tenant_resolve::TenantPosture {
            require_declaration: project_knobs.require_tenancy_declaration,
            allow_cross_tenant: project_knobs.allow_cross_tenant_db,
        };
        // The fleet anchor that verifies a durable signed-context envelope (the session signer's
        // public half — the same key that mints/verifies session cookies). Bound outside the match
        // so it outlives the borrow in the `Durable` arm's inputs.
        let context_anchor = inner
            .session_signer
            .get()
            .map(|s| boatramp_core::cose::Signer::public_key(s.as_ref()));
        // Resolve the invocation's principal + whether it is a host-forced target (Gap 1). A forced
        // target is used verbatim (its schema is baked into `PerTableTarget` keys), bypassing the
        // config/posture resolution AND the `with_schema` below.
        let (resolved, is_forced_target) = match tenant {
            // The match borrows `tenant` (it's read earlier), so clone the forced binding out.
            FnTenant::ForcedTarget(host_tenancy) => (Some(host_tenancy.clone()), true),
            FnTenant::Request => (
                crate::tenant_resolve::resolve_host_tenancy(
                    config.tenancy.as_ref(),
                    imports_tenant_scoped_data,
                    posture,
                    crate::tenant_resolve::TenantSourceInputs {
                        bearer,
                        domain_context,
                        token_cfg: config.token_claims.as_ref(),
                        session_cookie: None,
                        session_anchor: None,
                        signed_context: None,
                        context_anchor: None,
                        env_source: Some(inner.env_source()),
                        // The `sealed-state` source is wired on the SITE-HANDLER serving path
                        // (`handler_dispatch::build_bindings`), the canonical home for a console's
                        // pre-auth `/sso/callback` route. A top-level function resolving sealed-state
                        // is a possible future extension (see PLAN-sealed-state-source); None here ⇒
                        // the source fails closed on the function lane.
                        sealed_state: None,
                        // The construens #2 `pre_auth_request` source is likewise a SITE-HANDLER
                        // serving-path capability (the pre-auth `/sso/start` route); None here ⇒ it
                        // fails closed on the function lane.
                        preauth: None,
                    },
                )
                .await
                .map_err(|e| BindingsError::Refused(e.to_string()))?,
                false,
            ),
            FnTenant::Inherited(value, _sealed, gateway_pass) => (
                // Gateway-level `on_unresolved: "pass"`: when the gateway caller was unresolved (empty
                // inherited facts) and opted into pass, confine this callee's OWN read to zero rows
                // instead of fail-closing. `resolve_inherited_tenancy` itself is untouched (session /
                // normal-invoke callers unaffected); `apply_gateway_pass` ORs the flag in on the
                // gateway edge only — inert once a principal resolves (read-axis-only); writes deny.
                apply_gateway_pass(
                    crate::tenant_resolve::resolve_inherited_tenancy(
                        config.tenancy.as_ref(),
                        imports_tenant_scoped_data,
                        posture,
                        value.clone(),
                    )
                    .map_err(|e| BindingsError::Refused(e.to_string()))?,
                    *gateway_pass,
                ),
                false,
            ),
            // The durable async lane: a `signed_context` source resolves the producer's stamped
            // tenant from the envelope carried on the drained message, verified against the fleet
            // anchor. No envelope / no anchor ⇒ no own tenant (fail closed).
            FnTenant::Durable(signed_context) => (
                crate::tenant_resolve::resolve_host_tenancy(
                    config.tenancy.as_ref(),
                    imports_tenant_scoped_data,
                    posture,
                    crate::tenant_resolve::TenantSourceInputs {
                        signed_context: signed_context.as_deref(),
                        context_anchor: context_anchor.as_ref(),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| BindingsError::Refused(e.to_string()))?,
                false,
            ),
            FnTenant::Background => (
                crate::tenant_resolve::resolve_host_tenancy(
                    config.tenancy.as_ref(),
                    imports_tenant_scoped_data,
                    posture,
                    crate::tenant_resolve::TenantSourceInputs::default(),
                )
                .await
                .map_err(|e| BindingsError::Refused(e.to_string()))?,
                false,
            ),
        };
        // Attach the project per-table tenancy schema (R2/D2) from the KV. Absent ⇒ Uniform;
        // present-but-unreadable ⇒ **fail closed** with a deny-all schema (never a silent downgrade
        // to Uniform). Applies on every trigger (request/inherited/background) so a frame- or
        // job-triggered query scopes each table on its own key identically to a request.
        let schema =
            match boatramp_core::deploy::load_project_tenancy(inner.kv.as_ref(), project).await {
                Ok(s) => s,
                Err(_) => Some(boatramp_core::tenancy::TenancySchema::deny_all()),
            };
        // A forced target binding already carries the schema (in its `PerTableTarget` keys) — never
        // re-attach it (`with_schema` would clobber the target keys with own `PerTable` keys).
        let resolved = if is_forced_target {
            resolved
        } else {
            resolved.map(|h| h.with_schema(schema.as_ref()))
        };
        bindings = bindings.with_tenancy(resolved.clone());
        resolved
    };
    // The resolved principal (axis-tagged fact set) to propagate down an in-project invoke chain
    // (host-carried, never guest-supplied). Empty when there's no in-site tenancy.
    let caller_tenant = host_tenancy
        .as_ref()
        .map(|h| h.facts().to_vec())
        .unwrap_or_default();
    // Symmetric to the external /graphql gateway: carry THIS function's `on_unresolved: "pass"` into
    // an in-process `graphql::run` fan-out, so an unresolved caller's subgraph own-read confines to
    // zero rows instead of fail-closing. Empty `caller_tenant` + this flag ⇒ zero-rows; inert once a
    // principal resolves; writes always deny.
    let caller_pass = host_tenancy
        .as_ref()
        .is_some_and(boatramp_handlers::HostTenancy::pass_unresolved);
    // The resolved principal's CLASS (PLAN-system-principal P3), so a SYSTEM invocation's `emit` seals
    // a system context (no tenant) rather than failing to stamp one. Default `Tenant` when there is no
    // resolved tenancy (an unscoped producer), unchanged.
    let caller_kind = host_tenancy
        .as_ref()
        .map(boatramp_handlers::HostTenancy::principal_kind)
        .unwrap_or_default();
    // `wasi:blobstore` (REORDERED to here, post tenant-resolution): the host-side tenant confinement
    // (`blobstore.rs::container_prefix`) needs THIS invocation's resolved OWN tenant to expand a
    // `{tenant}` allowlist entry, and the multi-tenant fact to apply the deny-default. `multi_tenant`
    // is derived from the SAME tenancy that scopes `sql`/`orm`: the function DECLARES a tenancy
    // (`config.tenancy`) OR a confining `HostTenancy` was resolved (`host_tenancy`, which also covers
    // a forced/inherited target invocation whose own tenant is `None`). The resolved own tenant is
    // `resolved_tenant_string(&caller_tenant)` (the OWN-`Tenant` axis only; `None` for a
    // target/anon/unscoped invocation ⇒ `{tenant}` entries fail closed).
    if granted("wasi:blobstore") {
        use boatramp_core::tenancy::Tenancy;
        // #13: a `blob_site` binds the blob scope to a NAMED site's shared container namespace
        // (`hblob/{project-qualified-site}/…`) instead of this function's private `fn/<name>` one —
        // the blob analog of binding a shared `sql` database by name. HOST-FORCED to this function's
        // project and site-CONSENTED (the named site must grant `wasi:blobstore` in its allow_imports);
        // fail-closed (no binding — NEVER a silent fn-private fallback) if the site is missing or does
        // not consent. Absent ⇒ the function's private `fn/<name>` scope (no regression). The
        // `blobstore_containers` allowlist + `{tenant}` confinement + object-key screening below all
        // still apply on top of whichever scope resolves, so a `blob_site` binding gets EXACTLY what a
        // same-site handler gets, never more.
        let blob_scope: Option<String> = match config.blob_site.as_deref() {
            None => Some(scope.to_string()),
            Some(site) => blob_site_scope(inner, project, site).await,
        };
        match blob_scope {
            // `blob_site` named but invalid (missing site / no `wasi:blobstore` consent) ⇒ fail closed:
            // attach NO binding (never a silent fn-private fallback that would serve the wrong
            // namespace). The guest's blob ops then get `access-denied`, surfacing the misconfig. The
            // rest of the grants (messaging/stats/secrets/…) continue unaffected.
            None => {
                tracing::warn!(
                    project = %project.as_str(),
                    scope,
                    blob_site = config.blob_site.as_deref().unwrap_or(""),
                    "function declares blob_site but it does not exist in the project or does not grant \
                     wasi:blobstore in its [handlers].allow_imports — refusing the blobstore binding \
                     (fail-closed; the guest's blob ops get access-denied, never the fn-private namespace)"
                );
            }
            Some(blob_scope) => {
                let max_blob = inner.max_blob_bytes.get().copied().unwrap_or(0);
                // Security MEDIUM-1: only a SCOPING tenancy (`Scoped`/`Target`) makes the function
                // multi-tenant. An explicit `Tenancy::Disabled` is deliberate single-tenant (Some but
                // not multi-tenant), so the deny-default must not fire for it. `host_tenancy.is_some()`
                // is already correct (Disabled resolves to `None`) and still covers a forced/inherited
                // target invocation.
                let multi_tenant = matches!(
                    config.tenancy,
                    Some(Tenancy::Scoped { .. } | Tenancy::Target { .. })
                ) || host_tenancy.is_some();
                // UX (C4): a multi-tenant function that grants `wasi:blobstore` without declaring an
                // allowlist will DENY every container op — surface it loudly at bind, naming the remedy.
                if multi_tenant && config.blobstore_containers.is_empty() {
                    tracing::warn!(
                        project = %project.as_str(),
                        scope,
                        "multi-tenant function grants wasi:blobstore but declares no blobstore_containers \
                         — every container op will be denied; add blobstore_containers: [\"assets-{{tenant}}\"]"
                    );
                }
                bindings = bindings.with_blobstore(
                    // The site scope for a declared `blob_site`, else this function's own `fn/<name>`.
                    &blob_scope,
                    // Per-project blob backend (PLAN-per-project-blob-backend): resolve for THIS
                    // invocation's HOST-resolved `project` (never guest input, invariant 1);
                    // unconfigured ⇒ global default. Key-prefix confinement still runs on top
                    // (invariant 2).
                    inner.blob_backends.backend(project),
                    max_blob,
                    resolved_tenant_string(&caller_tenant),
                    config.blobstore_containers.clone(),
                    multi_tenant,
                    // Honor `on_unresolved: "pass"` uniformly on the async/invoke lane too.
                    host_tenancy
                        .as_ref()
                        .is_some_and(boatramp_handlers::HostTenancy::pass_unresolved),
                );
            }
        }
    }
    // The host-verified sealed principal for THIS invocation (PLAN-async-persona): only on a lane that
    // carries a verified seal — the durable async lane (verify the envelope now), or an inherited
    // invoke/graphql sub-fetch (the caller already verified it upstream; carry it verbatim). On the
    // sync/request/background lane there is no seal ⇒ `None` ⇒ `sealed-principal()` returns `none`.
    // (The `handlers` feature always pulls `boatramp-handlers/messaging`, so `SealedPrincipal` is in
    // scope here unconditionally.)
    let sealed_principal: Option<boatramp_handlers::SealedPrincipal> = match tenant {
        FnTenant::Durable(signed_context) => {
            super::handler_dispatch::resolve_admitted_sealed_principal(
                inner,
                project,
                signed_context.as_deref(),
            )
            .await
        }
        FnTenant::Inherited(_, sealed, _) => sealed.clone(),
        _ => None,
    };
    if let Some(principal) = sealed_principal.clone() {
        bindings = bindings.with_sealed_principal(principal);
    }
    if granted("wasi:messaging")
        && let Some(messaging) = &inner.messaging
    {
        // Stamp the producer's own-tenant onto every message it publishes (R1, guest-blind), so
        // a consumer declaring `sources: [signed_context]` resolves it on the async lane. Fixed
        // here from this invocation's resolved principal; `None` for an unscoped producer.
        let signed_context = mint_producer_context(inner, &caller_tenant, caller_kind).await;
        // Private topics namespace under the function's own scope; `bus:<topic>`
        // publishes route to the shared, project-scoped bus.
        bindings = bindings.with_messaging(
            format!("{scope}/"),
            format!("{}/", project.qualified("bus")),
            messaging.clone(),
            signed_context,
        );
    }
    // The read-only `messaging-stats` capability: surface the already-computed per-topic bus gauges
    // to a granted function. Plain topics resolve under the function's own `scope` prefix; a
    // `bus:<template>` topic must be one of the function's declared `stats_topics`, and the host
    // substitutes THIS invocation's resolved tenant for the template's `{tenant}` placeholder — the
    // guest never names a tenant, so no cross-tenant oracle. Deny-by-default.
    if granted("messaging-stats")
        && let Some(messaging) = &inner.messaging
    {
        let resolved_tenant = resolved_tenant_string(&caller_tenant);
        bindings = bindings.with_messaging_stats(
            format!("{scope}/"),
            format!("{}/", project.qualified("bus")),
            messaging.clone(),
            config.stats_topics.clone(),
            resolved_tenant,
        );
    }
    // The per-tenant sealed-secret capability (task #493): read/write secrets sealed to THIS
    // invocation's resolved OWN-tenant. Two INDEPENDENT rights (`tenant-secrets:read` get/list,
    // `tenant-secrets:admin` set/delete), each separately declared; the binding carries both flags
    // for a per-call right re-check. The resolved tenant is `resolved_tenant_string` of the OWN-
    // `Tenant` fact — `None` ⇒ every call `no-resolved-tenant`. `tenant_secret_names` is the name
    // allowlist (empty ⇒ deny-all). Deny-by-default: no `[secrets]` envelope (no store) OR neither
    // right ⇒ no binding. The guest never names a tenant (the host injects the resolved one).
    if (granted("tenant-secrets:read") || granted("tenant-secrets:admin"))
        && let Some(store) = inner.tenant_secret_store.get()
    {
        let resolved_tenant = resolved_tenant_string(&caller_tenant);
        bindings = bindings.with_tenant_secrets(
            store.clone(),
            project.as_str(),
            resolved_tenant,
            config.tenant_secret_names.clone(),
            granted("tenant-secrets:read"),
            granted("tenant-secrets:admin"),
        );
    }
    // Guest blob-upload minting for a STANDALONE top-level function (`boatramp:handlers/blob-upload`,
    // S3 external ingress). A site handler mints for its own host-routed site (`build_bindings`); a
    // standalone function has no single resolved site, so it names one in its config
    // (`blob_upload_site`) — HOST-FORCED, never guest-supplied: the WIT surface still carries no
    // project/site parameter, and the guest can only name a container/key|prefix/perms/constraints/ttl.
    // The project is host-forced from the (host-routed) invocation `project`. Deny-by-default; the
    // binding is attached only when:
    //   - a `blob-upload:*` right is granted AND the mint config + a minter are wired (same as the
    //     site path), AND
    //   - `blob_upload_site` names a site that actually EXISTS in this function's project (the
    //     cluster-uniform `site_pointer_exists` KV probe). An unset or cross-/non-existent site ⇒ no
    //     binding, so every `mint` fails closed with `no-resolved-site`.
    // The credential then lands objects at `hblob/{project-qualified-site}/{container}/{key}` — the
    // same prefix the guest `compat::blob` read path serves — so nothing new is invented. The
    // `upload_containers` allowlist + TTL/max-bytes clamps + the write/multipart right split all apply
    // exactly as on the site path.
    #[cfg(feature = "blob-upload")]
    if (granted("blob-upload:write") || granted("blob-upload:multipart"))
        && let Some(cfg) = inner.blob_upload_config.get()
        && let Some(declared_site) = config.blob_upload_site.as_deref()
        // Validate the config-declared site belongs to the host-forced project (host-side, cluster-
        // uniform KV probe of the site pointer). Absent / cross-project / non-existent ⇒ fail closed
        // (no binding), so `mint` returns `no-resolved-site` — never a credential for a site the
        // guest's own project does not own. Single choke point `standalone_mint_site_ok` (below), which
        // the `S3 INGRESS SCOPED+SIGV4 OK` gate drives + mutation-verifies.
        && standalone_mint_site_ok(inner.kv.as_ref(), project, declared_site).await
        // Prefer a wired cloud minter (M4); else the local-face minter (needs the fleet signer). Both
        // are the SAME `BlobUploadMinter` seam — the binding still host-forces project+site + clamps.
        && let Some(minter) = inner
            .blob_upload_cloud_minter
            .get()
            .cloned()
            .or_else(|| {
                inner.session_signer.get().map(|signer| {
                    std::sync::Arc::new(crate::blob_upload_minter::ServerBlobUploadMinter {
                        signer: signer.clone(),
                        secret: cfg.secret.clone(),
                        config: cfg.face.clone(),
                        incarnations: Some(inner.kv.clone()),
                    })
                        as std::sync::Arc<dyn boatramp_handlers::BlobUploadMinter>
                })
            })
    {
        bindings = bindings.with_blob_upload(
            project.as_str(),
            // The site is HOST-FORCED from the function's own config (`blob_upload_site`), validated
            // above to exist in this project — never guest-supplied. A guest can only narrow within it.
            Some(declared_site.to_string()),
            // The resolved OWN tenant (host-resolved, never guest-supplied); `None` for an unscoped
            // invocation ⇒ a `{tenant}`-templated container fails closed `no-resolved-tenant`. Threaded
            // the SAME way as `messaging-stats`/`tenant-secrets` above.
            resolved_tenant_string(&caller_tenant),
            minter,
            cfg.max_ttl_secs,
            cfg.max_bytes_ceiling,
            config.upload_containers.clone(),
            granted("blob-upload:write"),
            granted("blob-upload:multipart"),
        );
    }
    // Gap 3: `tenancy::present-token` — an emitter that verified a tenant credential IN-GUEST hands
    // it to the host, which RE-verifies it against this function's declared `token_claims` + `token`
    // source and seals the tenant onto the producer-context cell (so a subsequent `emit::message`
    // stamps it). Deny-by-default: needs the `tenancy` import, a messaging cell to stamp, a declared
    // `token` source (for the claim name) + `token_claims` (the JWKS), and a fleet signer — absent
    // any, `present-token` is `access-denied` and nothing is stamped. The guest never names a tenant.
    if granted("tenancy")
        && let (Some(cell), Some(token_cfg), Some(signer), Some(claim)) = (
            bindings.producer_context_cell(),
            config.token_claims.clone(),
            inner.session_signer.get().cloned(),
            token_source_claim(config.tenancy.as_ref()),
        )
    {
        let (extract, namespace) = token_source_transform(config.tenancy.as_ref());
        bindings = bindings.with_present_token(
            Arc::new(ServerProducerContextSource {
                token_cfg,
                claim,
                extract,
                namespace,
                signer,
                env_source: inner.env_source_arc(),
                // The function's scope identifies the component for the persona seal-time signal.
                component_hash: scope.to_string(),
            }),
            cell,
        );
    }
    // Function-to-function invoke (FI): granted only when the function imports
    // `invoke`, names at least one allowed target, and the runtime has an invoker
    // (set at serve startup). `depth` is this function's position in the call
    // chain; the host caps the next hop.
    if granted("invoke")
        && !config.invoke_targets.is_empty()
        && let Some(invoker) = inner.invoker.get()
    {
        bindings = bindings.with_invoke(
            invoker.scoped_with_pass(
                project,
                caller_tenant.clone(),
                sealed_principal.clone(),
                caller_pass,
            ),
            config.invoke_targets.clone(),
            depth,
        );
    }
    // GraphQL supergraph capability: run an operation against the project's composed supergraph
    // in-process, at this function's call depth (so a subgraph function reached from a guest run
    // that itself runs an op counts against the shared cap).
    if granted("graphql")
        && let Some(runner) = inner.federation_runner.get()
    {
        // Propagate the caller's resolved principal AND host-verified sealed principal so a
        // `graphql::run` sub-fetch inherits the caller's tenancy + persona (symmetric to `with_invoke`
        // above) — the async lane's own-scoped supergraph writes + `role(…)` fields then resolve
        // instead of failing closed (PLAN-async-persona).
        bindings = bindings.with_graphql(
            runner.scoped_with_pass(
                project,
                caller_tenant.clone(),
                sealed_principal.clone(),
                caller_pass,
            ),
            depth,
        );
    }
    // Per-project SMTP email gateway: a function may submit a finished message to
    // one of the project's SMTP profiles. Granted when it imports `email` and the
    // runtime offers email — a spool + profile store are set, which the operator's
    // `allow_guest_email` posture gates at startup (spool unset ⇒ not granted ⇒
    // `access-denied`). The SMTP credentials are resolved host-side and never
    // exposed to the guest.
    #[cfg(feature = "email")]
    if granted("email")
        && let (Some(store), Some(spool)) =
            (inner.email_profile_store.get(), inner.email_spool.get())
    {
        match store.resolve_all(project).await {
            Ok(profiles) => {
                bindings = bindings.with_email(
                    project.as_str(),
                    std::sync::Arc::new(profiles),
                    spool.clone(),
                );
            }
            Err(err) => {
                tracing::warn!(scope, %err, "resolving email profiles failed; email not granted");
            }
        }
    }
    // Guest project self-config (`boatramp:handlers/admin`): grant the surfaces this function
    // imports AND the operator posture enables, project-scoped host-side. Deny-by-default — an
    // unenabled/ungranted surface is simply absent (its verbs return `access-denied`).
    #[cfg(feature = "admin")]
    if let (Some(controller), Some(enabled)) =
        (inner.admin_controller.get(), inner.admin_surfaces.get())
    {
        use boatramp_handlers::AdminSurface;
        let mut surfaces = std::collections::BTreeSet::new();
        for (imp, surface) in [
            ("admin:domains", AdminSurface::Domains),
            ("admin:email", AdminSurface::Email),
            ("admin:site", AdminSurface::Site),
            ("admin:secrets", AdminSurface::Secrets),
        ] {
            if enabled.contains(&surface) && granted(imp) {
                surfaces.insert(surface);
            }
        }
        if !surfaces.is_empty() {
            bindings = bindings.with_admin(controller.scoped(project), surfaces);
        }
    }
    inner.logs.configure(scope, None);
    // A function invocation (API or in-process subgraph fetch) does not thread a request id
    // through the invoke path yet; its logs are scope-tagged but not request-correlated.
    bindings = bindings.with_logging(scope.to_string(), None, inner.logs.clone());
    // Environment for the function: its static `env` strings, then its `secrets`
    // — each a *reference* to a secret value, resolved here at instantiation and
    // never stored in the manifest/config (same indirection as a site handler; a
    // resolved secret overrides a static `env` of the same name, a missing
    // referent is logged and skipped). Under the multi-tenant posture a bare /
    // `env:` ref into the operator's environment is refused (fail-closed).
    let allow_env_secret_refs = inner.allow_env_secret_refs.get().copied().unwrap_or(false);
    let env = resolve_secret_env(
        scope,
        project,
        &config.env,
        &config.secrets,
        allow_env_secret_refs,
        inner.secret_store.get().map(std::convert::AsRef::as_ref),
        inner.env_source(),
    )
    .await?;
    bindings = bindings.with_env(env);
    // Gated `wasi:sockets` outbound-TCP allowlist for a STANDALONE top-level function
    // (PLAN-handler-tcp-egress): attach the function's `egress_allowlist` ONLY when it is granted the
    // capability (declares the `wasi:sockets` import; validated at deploy). Deny-by-default preserved
    // — an ungranted or empty allowlist leaves the engine's socket host deny-all, and even a granted,
    // non-empty allowlist reaches nothing unless the node posture `allow_guest_tcp_egress` is on (the
    // engine's `tcp_connect_decision` enforces connect-only + allowlist + SSRF-floor identically to
    // the site-handler / consumer / session lane).
    if granted("wasi:sockets") && !config.egress_allowlist.is_empty() {
        bindings = bindings.with_egress_allowlist(config.egress_allowlist.clone());
    }
    // DYNAMIC egress host allowlist (BR-REQ-2): attach the function's `dynamic_egress_hosts` under the
    // SAME host-mediated `tcp-egress` grant (the `wasi:sockets` grant — "no new grant kind"). Deny-by-
    // default — ungranted or empty leaves the runtime-host path deny-all; even granted + non-empty
    // reaches nothing unless the node posture `allow_guest_dynamic_egress` is on (the engine enforces
    // it HTTPS-only + SSRF-floored + DNS-rebind-choked, identical to the site-handler lane).
    if granted("wasi:sockets") && !config.dynamic_egress_hosts.is_empty() {
        bindings = bindings.with_dynamic_egress_hosts(config.dynamic_egress_hosts.clone());
    }
    // Host-side DNS resolver (mailroom cap-req #20, the resolver half of the egress story): attach the
    // shared hickory resolver ONLY when the component is granted `dns-resolve`. Deny-by-default — the
    // binding is absent otherwise; and even when granted it reaches nothing unless the node posture
    // `allow_guest_tcp_egress` is on (the binding enforces the SAME posture as a `tcp-egress` dial) and
    // its `resolve-addr` results are SSRF-floored by the same `is_global_ip` predicate.
    #[cfg(feature = "tcp-egress")]
    if granted("dns-resolve") {
        bindings = bindings.with_dns_resolve(crate::dns_resolve::shared_resolver());
    }
    // Host-side DNS PUBLISH (write) capability (cap-req #24 WS3): attach the host-held writer ONLY when
    // this function is granted `dns-publish` AND the operator installed a provider source for this
    // `(project, site)`. Fail-closed at every layer — no grant / no source ⇒ no binding ⇒ the host
    // returns `access-denied`; and even attached, every call is gated by the posture
    // `allow_guest_dns_publish`, the function's `dns_publish_zones` allowlist (own name only), the
    // publish budget, and the central `validate_writable` guardrail. The credential is host-held.
    #[cfg(feature = "dns-publish")]
    {
        bindings = crate::dns_publish::maybe_attach(
            bindings,
            granted("dns-publish"),
            project.as_str(),
            sql_site,
            // THIS invocation's host-resolved OWN tenant (cap-req #31): the key for the runtime
            // per-tenant credential store (`None` ⇒ the runtime path is inert — fail-closed).
            resolved_tenant_string(&caller_tenant).as_deref(),
            &config.dns_publish_zones,
            // The function's runtime-registerable zone-root allowlist (cap-req #31): empty ⇒ deny-all.
            &config.dynamic_dns_zones,
            // The function's NS-target allowlist for a sub-zone NS delegation (MEDIUM-3): empty ⇒
            // deny-all under the `allowlist` NS posture.
            &config.dns_publish_ns_targets,
        );
    }
    Ok(bindings)
}

/// Per-invocation limits for a function: its own `limits` (memory/timeout/fuel),
/// left at the engine default where unset. The engine clamps to its ceiling. Also reused by the
/// session re-entry path ([`crate::session_serve`]), whose config carries the same `HandlerLimits`.
#[cfg(feature = "handlers")]
pub(super) fn function_limits(
    limits: Option<&boatramp_core::config::HandlerLimits>,
) -> boatramp_handlers::Limits {
    let mut l = boatramp_handlers::Limits::default();
    if let Some(hl) = limits {
        if let Some(mb) = hl.memory_mb {
            l.memory_bytes = (mb as usize).saturating_mul(1024 * 1024);
        }
        if let Some(ms) = hl.timeout_ms {
            l.timeout_ms = ms as u64;
        }
        if let Some(fuel) = hl.fuel {
            l.fuel = Some(fuel);
        }
    }
    l
}

/// Point a request at the synthetic invoke authority so `wasi:http` sees a
/// well-formed absolute URI (`http://function.invoke/`), preserving method +
/// headers + body. The public `/api/functions/<name>/invoke` path is dropped —
/// the function sees a clean request, not the control-plane envelope.
#[cfg(feature = "handlers")]
fn prepare_invoke_request(
    engine: &boatramp_handlers::HandlerEngine,
    mut request: Request,
) -> Request {
    // An internal function-to-function call has already built an absolute
    // `http://function.invoke/<path>` URI and wants its path preserved; only the
    // external control-plane path (a relative `/api/functions/.../invoke` URI)
    // is collapsed to the clean root the function sees.
    let already_internal = request
        .uri()
        .authority()
        .is_some_and(|a| a.host() == INVOKE_AUTHORITY);
    if !already_internal && let Ok(uri) = format!("http://{INVOKE_AUTHORITY}/").parse() {
        *request.uri_mut() = uri;
    }
    request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static(INVOKE_AUTHORITY));
    // The host is the SOLE writer of every host-authority header
    // ([`boatramp_handlers::host_headers::RESERVED`]: verified-claims, verified-issuer-trust,
    // stream-principal, trigger, egress-depth): a caller/guest-supplied value on an invoke request
    // must NEVER reach the function guest. The engine's guest-boundary `seal` is the authoritative
    // strip for every lane; stripping here too keeps host-side invoke logic from observing a forgery.
    // THE one way host code strips (`strip_inbound_reserved`): it first PINS the nonce-verified
    // self-egress depth, so a guest's loopback self-call to `/api/functions/<name>/invoke` keeps its
    // recursion depth. A value the HOST asserts (e.g. the stream authorizer's verified principal)
    // rides the typed `HostAssertions` request extension, which this leaves untouched.
    engine.strip_inbound_reserved(&mut request);
    request
}

/// The function-to-function invoke resolver (FI): backs the `invoke` capability
/// the engine grants a function. It holds the deploy store (to resolve + read the
/// target) and a `Weak` back to the handler runtime (to execute on the same
/// engine), so the engine can call *up* into the full invoke machinery — resolve
/// the target, admit it against its own quota, run it at the next call depth, and
/// meter it — exactly as the external `POST /invoke` path does.
#[cfg(feature = "handlers")]
pub(crate) struct FunctionInvoker {
    deploy: DeployStore,
    runtime: std::sync::Weak<HandlerRuntimeInner>,
    /// The tenant project the caller runs in. Function-to-function invoke is
    /// **in-project**: a target is resolved, admitted, and metered within this
    /// project, never across the tenant boundary. The startup template carries
    /// `default`; [`scoped`](Self::scoped) rebinds it per caller.
    project: String,
    /// The caller's host-resolved **principal** — the axis-tagged fact set (`PLAN-tenancy-principal`
    /// D1) — carried so an invoked sibling inherits the caller's tenant identity (and, later, its
    /// `Session`/`TargetTenant` facts with their axes intact) — host-propagated, never read from the
    /// guest's invoke request. Empty when the caller has no resolved tenancy (plain / anonymous).
    /// Set per binding by [`scoped`](Self::scoped).
    caller_tenant: Vec<boatramp_handlers::ScopeFact>,
    /// The caller's host-verified **sealed principal** (PLAN-async-persona), carried alongside
    /// `caller_tenant` so an invoked sibling / subgraph sub-fetch inherits the same `{tenant, persona}`
    /// the host verified from the `signed_context` seal — its `sealed-principal()` then returns the
    /// same value the caller sees. `None` when the caller carries no verified seal (the sync lane).
    /// Host-propagated, never from the guest's invoke request.
    sealed_principal: Option<boatramp_handlers::SealedPrincipal>,
    /// A gateway-level `on_unresolved: "pass"` carried from the /graphql caller (or an in-process
    /// `graphql::run` fan-out): when the caller is unresolved (`caller_tenant` empty) and opted into
    /// pass, an invoked subgraph's OWN read confines to zero rows instead of fail-closing. Read-axis-
    /// only and inert once a principal resolves; writes always deny. `false` on every non-gateway
    /// edge (set only by [`scoped_with_pass`](Self::scoped_with_pass)).
    caller_pass_unresolved: bool,
}

#[cfg(feature = "handlers")]
impl FunctionInvoker {
    /// The deploy store this invoker wraps — the per-runtime handle the `egress-register` capability's
    /// host writer uses to persist a workload's `handlers.egress_allow` overlay (#12 Surface 2). Lives
    /// on the invoker because it is the one runtime-scoped `DeployStore` set once at startup.
    #[cfg(feature = "handlers")]
    pub(crate) fn deploy_store(&self) -> &DeployStore {
        &self.deploy
    }

    pub(crate) fn new(deploy: DeployStore, runtime: std::sync::Weak<HandlerRuntimeInner>) -> Self {
        Self {
            deploy,
            runtime,
            project: ProjectRef::DEFAULT.as_str().to_string(),
            caller_tenant: Vec::new(),
            sealed_principal: None,
            caller_pass_unresolved: false,
        }
    }

    /// Derive a project-scoped invoker: the same store + runtime, but resolving the caller's
    /// siblings within `project`, carrying the caller's host-resolved `caller_tenant` so an invoked
    /// sibling inherits it (Stage 0), PLUS the caller's host-verified `sealed_principal` so an
    /// invoked sibling / subgraph sub-fetch inherits the same `{tenant, persona}` (PLAN-async-persona).
    /// Built per binding (a site handler or a top-level function) so the `invoke` capability never
    /// crosses tenants.
    ///
    /// Test-only convenience over [`scoped_with_pass`](Self::scoped_with_pass) with the gateway-pass
    /// flag off: every production caller now goes through `scoped_with_pass` or
    /// [`make_scoped`](Self::make_scoped) (explicit subgraph registration needs the concrete invoker
    /// for its host-asserted introspection), so `#[cfg(test)]` keeps it out of the production build.
    #[cfg(test)]
    pub(crate) fn scoped(
        &self,
        project: ProjectRef<'_>,
        caller_tenant: Vec<boatramp_handlers::ScopeFact>,
        sealed_principal: Option<boatramp_handlers::SealedPrincipal>,
    ) -> Arc<dyn boatramp_handlers::Invoker> {
        self.scoped_with_pass(project, caller_tenant, sealed_principal, false)
    }

    /// Like [`scoped`](Self::scoped) but also carries the caller's gateway-level
    /// `on_unresolved: "pass"` flag — used ONLY by the /graphql gateway edges and the in-process
    /// `graphql::run` fan-out, so a subgraph's own read confines to zero rows (not fail-close) when
    /// the gateway caller is unresolved. Every other caller uses `scoped` (flag `false`), unchanged.
    pub(crate) fn scoped_with_pass(
        &self,
        project: ProjectRef<'_>,
        caller_tenant: Vec<boatramp_handlers::ScopeFact>,
        sealed_principal: Option<boatramp_handlers::SealedPrincipal>,
        caller_pass_unresolved: bool,
    ) -> Arc<dyn boatramp_handlers::Invoker> {
        Arc::new(self.make_scoped(
            project,
            caller_tenant,
            sealed_principal,
            caller_pass_unresolved,
        ))
    }

    /// The concrete scoped [`FunctionInvoker`] behind [`scoped_with_pass`] — factored out so a test
    /// can drive the SAME construction (and the [`FnTenant`] it later builds) rather than a copy.
    pub(crate) fn make_scoped(
        &self,
        project: ProjectRef<'_>,
        caller_tenant: Vec<boatramp_handlers::ScopeFact>,
        sealed_principal: Option<boatramp_handlers::SealedPrincipal>,
        caller_pass_unresolved: bool,
    ) -> Self {
        Self {
            deploy: self.deploy.clone(),
            runtime: self.runtime.clone(),
            project: project.as_str().to_string(),
            caller_tenant,
            sealed_principal,
            caller_pass_unresolved,
        }
    }

    /// The [`FnTenant::Inherited`] this invoker carries down an in-project invoke — the SINGLE
    /// construction `invoke`/`invoke_streaming` use (and the gateway-pass gate asserts), so the
    /// `caller_pass_unresolved` plumbing is observed in production form, never mirrored.
    fn inherited_fn_tenant(&self) -> FnTenant {
        FnTenant::Inherited(
            self.caller_tenant.clone(),
            self.sealed_principal.clone(),
            self.caller_pass_unresolved,
        )
    }
}

/// Apply a gateway-level `on_unresolved: "pass"` to a resolved inherited tenancy: when
/// `gateway_pass`, OR `pass_unresolved` in (so an UNRESOLVED callee's OWN read confines to zero
/// rows instead of fail-closing); a no-op otherwise. The SINGLE production site for the gateway-pass
/// arm, so a test drives this rather than a copy. Read-axis-only + inert once a principal resolves
/// (enforced by the tenancy confiner); never widens, writes always deny.
#[cfg(feature = "handlers")]
fn apply_gateway_pass(
    resolved: Option<boatramp_handlers::HostTenancy>,
    gateway_pass: bool,
) -> Option<boatramp_handlers::HostTenancy> {
    resolved.map(|h| {
        if gateway_pass {
            h.with_unresolved_pass(true)
        } else {
            h
        }
    })
}

#[cfg(feature = "handlers")]
impl FunctionInvoker {
    /// [`Invoker::invoke`](boatramp_handlers::Invoker::invoke) plus HOST-asserted header values
    /// (`assertions`) delivered over the trusted channel: they are attached to the callee request as
    /// a typed [`HostAssertions`](boatramp_handlers::host_headers::HostAssertions) extension (never a
    /// raw header a guest/client could also write), and the engine's guest-boundary `seal`
    /// materialises them AFTER stripping any forged copy. The guest-reachable trait `invoke` is this
    /// with NO assertions, so a guest-originated invoke can never assert anything. Used by the
    /// guest-mediated stream authorizer lane to hand the authorizer its verified principal.
    pub(crate) async fn invoke_asserted(
        &self,
        target: &str,
        request: boatramp_handlers::InvokeRequest,
        depth: u32,
        assertions: boatramp_handlers::host_headers::HostAssertions,
    ) -> Result<boatramp_handlers::InvokeResponse, boatramp_handlers::InvokeError> {
        use boatramp_handlers::InvokeError;
        let Some(inner) = self.runtime.upgrade() else {
            return Err(InvokeError::Failed(
                "handler runtime is shutting down".into(),
            ));
        };
        // In-project invoke: resolve, admit, and meter the callee within the
        // caller's own tenant project (never `default`, never a sibling tenant).
        let project = ProjectRef::new(&self.project);
        // Resolve the target by name to its active version's component.
        let function = match self.deploy.get_function(project, target).await {
            Ok(Some(f)) => f,
            Ok(None) => return Err(InvokeError::NotFound),
            Err(err) => return Err(InvokeError::Failed(err.to_string())),
        };
        let Some(component) = function.resolve(&function.active).map(str::to_owned) else {
            return Err(InvokeError::NotFound);
        };
        let bytes_in = request.body.len() as u64;
        let mut axum_request = match build_internal_request(request) {
            Ok(req) => req,
            Err(err) => return Err(InvokeError::Failed(err)),
        };
        if !assertions.is_empty() {
            assertions.attach_to(&mut axum_request);
        }
        // Rate-limit the callee against its own quota, as an external call would.
        // A rejection is the callee's response (429), surfaced to the caller.
        if let Err(response) = admit_by_quota(&inner, &self.deploy, project, &function).await {
            return Ok(buffer_invoke_response(response).await);
        }
        let (response, duration_ms) = execute_function(
            &inner,
            &self.deploy,
            project,
            &function,
            &component,
            axum_request,
            depth,
            boatramp_handlers::Lane::Sync,
            // In-project invoke: the sibling inherits the caller's host-resolved tenant AND the
            // caller's host-verified sealed principal (never the guest's invoke request), applying its
            // own declared grant. Carrying the sealed principal is what lets a subgraph sub-fetch a
            // consumer's `graphql::run` triggers see the same `{tenant, persona}` (PLAN-async-persona).
            self.inherited_fn_tenant(),
        )
        .await;
        let invoke_response = buffer_invoke_response(response).await;
        let sample = boatramp_core::function::MeteringSample {
            success: invoke_response.status < 500,
            duration_ms,
            bytes_in,
            bytes_out: invoke_response.body.len() as u64,
        };
        record_metering(&inner, &self.deploy, project, &function.name, &sample).await;
        Ok(invoke_response)
    }
}

#[cfg(feature = "handlers")]
#[async_trait::async_trait]
impl boatramp_handlers::Invoker for FunctionInvoker {
    async fn invoke(
        &self,
        target: &str,
        request: boatramp_handlers::InvokeRequest,
        depth: u32,
    ) -> Result<boatramp_handlers::InvokeResponse, boatramp_handlers::InvokeError> {
        // A guest-reachable invoke asserts NOTHING (any reserved header it sent is dropped by
        // `build_internal_request` and the engine's `seal`).
        self.invoke_asserted(
            target,
            request,
            depth,
            boatramp_handlers::host_headers::HostAssertions::new(),
        )
        .await
    }

    async fn invoke_target(
        &self,
        target: &str,
        request: boatramp_handlers::InvokeRequest,
        depth: u32,
        tenancy: boatramp_handlers::HostTenancy,
    ) -> Result<boatramp_handlers::InvokeResponse, boatramp_handlers::InvokeError> {
        use boatramp_handlers::InvokeError;
        let Some(inner) = self.runtime.upgrade() else {
            return Err(InvokeError::Failed(
                "handler runtime is shutting down".into(),
            ));
        };
        // A target fetch is served in the SAME project as the caller (the gateway resolved `B`'s
        // public-subset confinement for a field of THIS project's supergraph); the callee is a
        // subgraph FUNCTION of this project.
        let project = ProjectRef::new(&self.project);
        let function = match self.deploy.get_function(project, target).await {
            Ok(Some(f)) => f,
            Ok(None) => return Err(InvokeError::NotFound),
            Err(err) => return Err(InvokeError::Failed(err.to_string())),
        };
        let Some(component) = function.resolve(&function.active).map(str::to_owned) else {
            return Err(InvokeError::NotFound);
        };
        let bytes_in = request.body.len() as u64;
        let axum_request = match build_internal_request(request) {
            Ok(req) => req,
            Err(err) => return Err(InvokeError::Failed(err)),
        };
        if let Err(response) = admit_by_quota(&inner, &self.deploy, project, &function).await {
            return Ok(buffer_invoke_response(response).await);
        }
        let (response, duration_ms) = execute_function(
            &inner,
            &self.deploy,
            project,
            &function,
            &component,
            axum_request,
            depth,
            boatramp_handlers::Lane::Sync,
            // The subgraph runs under the host-FORCED target confinement (its own declared tenancy
            // is bypassed — the composed SDL field's target class is the authority). `B` + the
            // public-subset confinement were host-resolved at the gateway (never guest input).
            FnTenant::ForcedTarget(tenancy),
        )
        .await;
        let invoke_response = buffer_invoke_response(response).await;
        let sample = boatramp_core::function::MeteringSample {
            success: invoke_response.status < 500,
            duration_ms,
            bytes_in,
            bytes_out: invoke_response.body.len() as u64,
        };
        record_metering(&inner, &self.deploy, project, &function.name, &sample).await;
        Ok(invoke_response)
    }

    async fn invoke_streaming(
        &self,
        target: &str,
        request: boatramp_handlers::InvokeRequest,
        depth: u32,
    ) -> Result<boatramp_handlers::InvokeStreamResponse, boatramp_handlers::InvokeError> {
        use boatramp_handlers::InvokeError;
        let Some(inner) = self.runtime.upgrade() else {
            return Err(InvokeError::Failed(
                "handler runtime is shutting down".into(),
            ));
        };
        let project = ProjectRef::new(&self.project);
        let function = match self.deploy.get_function(project, target).await {
            Ok(Some(f)) => f,
            Ok(None) => return Err(InvokeError::NotFound),
            Err(err) => return Err(InvokeError::Failed(err.to_string())),
        };
        let Some(component) = function.resolve(&function.active).map(str::to_owned) else {
            return Err(InvokeError::NotFound);
        };
        let bytes_in = request.body.len() as u64;
        let axum_request = match build_internal_request(request) {
            Ok(req) => req,
            Err(err) => return Err(InvokeError::Failed(err)),
        };
        // A quota rejection is the callee's (429) response, streamed like any other.
        if let Err(response) = admit_by_quota(&inner, &self.deploy, project, &function).await {
            return Ok(stream_invoke_response(response));
        }
        let (response, duration_ms) = execute_function(
            &inner,
            &self.deploy,
            project,
            &function,
            &component,
            axum_request,
            depth,
            boatramp_handlers::Lane::Sync,
            // The sibling inherits the caller's principal AND its host-verified sealed principal.
            self.inherited_fn_tenant(),
        )
        .await;
        let stream_response = stream_invoke_response(response);
        // Streamed responses are metered at hand-off: `bytes_out` is taken from a
        // declared `Content-Length` when present (the common case), else 0 — the body is
        // not buffered to count it. `success`/`duration`/`bytes_in` are exact.
        let bytes_out = stream_response
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let sample = boatramp_core::function::MeteringSample {
            success: stream_response.status < 500,
            duration_ms,
            bytes_in,
            bytes_out,
        };
        record_metering(&inner, &self.deploy, project, &function.name, &sample).await;
        Ok(stream_response)
    }
}

/// Turn an internal [`InvokeRequest`](boatramp_handlers::InvokeRequest) into the
/// HTTP request the callee runs against, at `http://function.invoke/<path>` so
/// [`prepare_invoke_request`] preserves the guest-chosen path. `Err` carries a
/// human reason for a malformed method/header.
#[cfg(feature = "handlers")]
fn build_internal_request(request: boatramp_handlers::InvokeRequest) -> Result<Request, String> {
    let path = if request.path.starts_with('/') {
        request.path.clone()
    } else {
        format!("/{}", request.path)
    };
    // Canonical-path guard (the internal-invoke twin of the handler-route guard in
    // `serve_pipeline`): this is the one funnel for a guest's `invoke` AND the stream lane's guest
    // authorizer (which forwards the CLIENT's raw request path). A callee that re-parses its URL
    // (a JavaScript component's WHATWG `URL`) would collapse `..` / `%2e%2e` / `\` and could route
    // differently than the path that was authorized — so such a path never reaches a callee.
    let path_only = path.split(['?', '#']).next().unwrap_or("/");
    if !boatramp_core::route::handler_path_is_canonical(path_only) {
        return Err(format!(
            "non-canonical invoke path {path_only:?} (dot segments or backslashes) is refused"
        ));
    }
    let mut builder = axum::http::Request::builder()
        .method(request.method.as_str())
        .uri(format!("http://{INVOKE_AUTHORITY}{path}"));
    for (name, value) in &request.headers {
        // The host is set by `prepare_invoke_request`; a guest-supplied one is
        // dropped so it can't spoof the authority. Every host-authority header (verified-claims,
        // verified-issuer-trust, stream-principal, trigger, egress-depth) is the host's to set,
        // never the guest's — drop any guest-supplied one so it can't spoof an
        // identity/provenance (defense-in-depth with the engine's guest-boundary `seal`; the
        // sole-writer invariant). A host-asserted value travels
        // as a typed `HostAssertions` extension instead (see [`FunctionInvoker::invoke_asserted`]).
        if name.eq_ignore_ascii_case("host") || boatramp_handlers::host_headers::is_reserved(name) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_slice());
    }
    builder
        .body(axum::body::Body::from(request.body))
        .map_err(|err| err.to_string())
}

/// Buffer a [`Response`] into an [`InvokeResponse`](boatramp_handlers::InvokeResponse):
/// status + all headers + body. A body over the internal cap (or a stream error)
/// yields an empty body but keeps the status/headers, so the caller still sees
/// the outcome.
#[cfg(feature = "handlers")]
async fn buffer_invoke_response(response: Response) -> boatramp_handlers::InvokeResponse {
    let status = response.status().as_u16();
    let headers: Vec<(String, Vec<u8>)> = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
        .collect();
    let body = axum::body::to_bytes(response.into_body(), MAX_ASYNC_BODY_BYTES)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();
    boatramp_handlers::InvokeResponse {
        status,
        headers,
        body,
    }
}

/// Why introspecting a function subgraph's SDL failed.
#[cfg(feature = "handlers")]
#[derive(Debug)]
pub(super) enum SubgraphSdlError {
    /// The handler runtime has no wasm engine, so the component cannot be run to introspect it.
    Unavailable,
    /// The component could not be run (trap, timeout, overload) or produced no usable response.
    InvokeFailed(String),
    /// The component ran but did not answer `{ _service { sdl } }` — it is not a federation
    /// subgraph.
    NotASubgraph,
}

/// The `x-boatramp-trigger` value the host asserts on its own `{ _service { sdl } }` fetch (the SDK
/// subgraph serves `_service` to exactly this host-delivered request under `require_caller` /
/// `Query` rules). Mirrored by `HOST_INTROSPECTION_TRIGGER` in both handler SDKs.
#[cfg(feature = "handlers")]
pub(crate) const SUBGRAPH_INTROSPECTION_TRIGGER: &str = "subgraph-introspection";

/// The host assertions every host-initiated `{ _service { sdl } }` fetch carries — deploy-time
/// auto-registration ([`introspect_service_sdl`]) and explicit `graphql subgraph function`
/// registration alike: the [`SUBGRAPH_INTROSPECTION_TRIGGER`] provenance marker, and nothing else
/// (no caller identity).
#[cfg(feature = "handlers")]
pub(crate) fn subgraph_introspection_assertions() -> boatramp_handlers::host_headers::HostAssertions
{
    boatramp_handlers::host_headers::HostAssertions::new().with(
        boatramp_handlers::host_headers::HostHeader::Trigger,
        axum::http::HeaderValue::from_static(SUBGRAPH_INTROSPECTION_TRIGGER),
    )
}

/// Run `{ _service { sdl } }` against a **specific component blob** (by hash) and return its
/// federation SDL. Unlike the [`Invoker`] path — which resolves the function's *active* version
/// — this targets an arbitrary component, so a **pending** (about-to-be-activated) subgraph
/// version can be composed-checked *before* its activation flips. Anonymous (a schema read needs
/// no caller identity) but host-marked ([`SUBGRAPH_INTROSPECTION_TRIGGER`]), with a timeout so a
/// hung guest can't wedge the deploy.
#[cfg(feature = "handlers")]
pub(super) async fn introspect_service_sdl(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    component: &str,
) -> Result<String, SubgraphSdlError> {
    let body = serde_json::json!({ "query": "{ _service { sdl } }" })
        .to_string()
        .into_bytes();
    let invoke = boatramp_handlers::InvokeRequest {
        method: "POST".to_string(),
        path: "/".to_string(),
        headers: vec![("content-type".to_string(), b"application/json".to_vec())],
        body,
    };
    let mut request = build_internal_request(invoke).map_err(SubgraphSdlError::InvokeFailed)?;
    // The HOST's provenance marker over the trusted `HostAssertions` channel (never a raw header —
    // the guest-boundary seal strips a client/guest-forged `x-boatramp-trigger` on every lane): the
    // SDK subgraph lets exactly this request read `_service` under `require_caller` / `Query`
    // rules, so a guarded subgraph still auto-registers.
    subgraph_introspection_assertions().attach_to(&mut request);
    // Bug #499: warm the compile cache OFF the async worker before serving. The subgraph SDL
    // introspection runs on the deploy request's critical path. Left to `execute_function` →
    // `serve_lane` → `proxy_pre`, the several-hundred-ms Cranelift compile runs INLINE on the
    // tokio worker; on a single-worker machine (fly.io shared-cpu-1x) that starves the executor,
    // so the next control-plane request (e.g. `/healthz`) can't be polled and crosses fly's ~10s
    // edge timeout → 502. `precompile_gated` runs the compile via `block_in_place` (off the async
    // worker, behind the compile-concurrency gate), so the subsequent `serve_with_limits` hits the
    // cache (keyed by the component hash — the same `hash` the serve path reads) and never compiles
    // inline. A best-effort warm: a compile error here is surfaced by the serve below (which then
    // fails the same way), never swallowed. A concurrent double-compile of the same hash is
    // harmless — the cache insert is idempotent. NOT wrapped in an outer `block_in_place`
    // (`precompile_gated` already does its own), so there is no nested `block_in_place`.
    if let Ok(wasm) = super::handler_dispatch::read_blob_bytes(deploy, component).await
        && let Err(err) = inner.engine.precompile_gated(component, &wasm).await
    {
        // Don't fail the introspection here — let the serve path report the compile error
        // with its full context. This warm is purely to move the compile off the worker.
        tracing::debug!(component, %err, "subgraph introspection precompile warm failed; serve will report");
    }
    let run = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        execute_function(
            inner,
            deploy,
            project,
            function,
            component,
            request,
            0,
            boatramp_handlers::Lane::Sync,
            // Host-initiated subgraph SDL fetch — no tenant source (introspection).
            FnTenant::Background,
        ),
    )
    .await;
    let (response, _ms) = match run {
        Ok(pair) => pair,
        Err(_elapsed) => {
            return Err(SubgraphSdlError::InvokeFailed(
                "timed out answering `_service { sdl }`".to_string(),
            ));
        }
    };
    let buffered = buffer_invoke_response(response).await;
    if buffered.status >= 500 {
        return Err(SubgraphSdlError::InvokeFailed(format!(
            "status {}",
            buffered.status
        )));
    }
    let parsed: serde_json::Value =
        serde_json::from_slice(&buffered.body).unwrap_or(serde_json::Value::Null);
    match parsed
        .pointer("/data/_service/sdl")
        .and_then(|v| v.as_str())
    {
        Some(sdl) if !sdl.trim().is_empty() => Ok(sdl.to_string()),
        _ => Err(SubgraphSdlError::NotASubgraph),
    }
}

/// Adapt a [`Response`] into a streaming [`InvokeStreamResponse`](boatramp_handlers::InvokeStreamResponse):
/// status + headers eagerly, the body as a chunk stream the caller pulls on demand
/// (never buffered whole in host memory). A body-stream error surfaces as a chunk error.
#[cfg(feature = "handlers")]
fn stream_invoke_response(response: Response) -> boatramp_handlers::InvokeStreamResponse {
    use futures::StreamExt as _;
    let status = response.status().as_u16();
    let headers: Vec<(String, Vec<u8>)> = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
        .collect();
    let body = response
        .into_body()
        .into_data_stream()
        .map(|chunk| chunk.map_err(|e| e.to_string()))
        .boxed();
    boatramp_handlers::InvokeStreamResponse {
        status,
        headers,
        body,
    }
}

/// Buffer a response into `(status, content-type, body)` — for idempotency
/// capture and async result persistence.
#[cfg(feature = "handlers")]
pub(super) async fn capture_response(response: Response) -> (StatusCode, Option<String>, Vec<u8>) {
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();
    (status, content_type, body)
}

/// Rebuild a `Response` from captured parts.
#[cfg(feature = "handlers")]
fn rebuild_response(status: StatusCode, content_type: Option<&str>, body: Vec<u8>) -> Response {
    let mut builder = axum::http::Response::builder().status(status);
    if let Some(ct) = content_type
        && let Ok(value) = HeaderValue::from_str(ct)
    {
        builder = builder.header(header::CONTENT_TYPE, value);
    }
    builder
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| handler_unavailable())
}

/// Standard base64 of bytes (invocation records are plain JSON).
#[cfg(feature = "handlers")]
pub(super) fn b64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Decode standard base64 back to bytes (empty on malformed input — a persisted
/// record we wrote is always valid).
#[cfg(feature = "handlers")]
pub(super) fn b64_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .unwrap_or_default()
}

/// Drain a function's queued async invocations: claim each within the async
/// lane's budget and run it **off the tick**, so a long background job never
/// stalls crons, other drains, or workflow progress. A crash mid-run leaves a
/// `Running` record whose **lease** eventually elapses; a later drain (this node
/// after restart, or a new leader) reclaims it. A failed run is retried until
/// [`MAX_INVOKE_ATTEMPTS`], then dead-lettered (left `failed` for inspection).
#[cfg(feature = "handlers")]
pub(super) async fn drain_function_invocations(
    inner: &Arc<HandlerRuntimeInner>,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    // Whether this drain is the unsharded safety-net backstop (B10) rather than the sharded/owner
    // fast path. When a claim wins on the safety net, bump the `safetynet_only_drains` observability
    // counter (B14) — a rising count flags a shard/ownership gap that the backstop is covering.
    is_safety_net: bool,
) {
    use boatramp_core::function::InvocationStatus;
    // Normally read only the pending markers (O(pending)); on the slow cadence, the full scan of
    // every record, which also restores any missing marker (records from an older version, or a
    // crash between a write and its marker).
    let full = full_scan_due(inner, &inner.invocation_full_scans, project, &function.name);
    let listed = if full {
        let listed = deploy
            .reconcile_pending_invocations(project, &function.name)
            .await;
        if listed.is_ok() {
            record_full_scan(&inner.invocation_full_scans, project, &function.name);
        }
        listed
    } else {
        deploy
            .list_pending_invocations(project, &function.name)
            .await
    };
    let queued = match listed {
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(function = %function.name, %err, "listing invocations failed");
            return;
        }
    };
    let now = now_unix();
    for inv in queued {
        // Claimable = freshly queued, or a `Running` whose lease has elapsed (the
        // node holding it died mid-run — reclaim it, counting the attempt).
        let claimable = match inv.status {
            InvocationStatus::Queued => true,
            InvocationStatus::Running => inv.lease_expires.is_none_or(|exp| exp <= now),
            InvocationStatus::Succeeded | InvocationStatus::Failed => false,
        };
        if !claimable {
            continue;
        }
        // Bound fan-out to the async lane's capacity by holding an owned permit
        // for the whole run. When the gate is full, leave the rest queued for a
        // later tick — no unbounded spawn, and backpressure never burns an attempt.
        let Ok(permit) = inner.async_drain_gate.clone().try_acquire_owned() else {
            break;
        };
        // Claim: pin `Running` + a lease sized to the async ceiling, count the attempt, and persist
        // — but via a **compare-and-set** on the exact record we observed (B10), NOT a blind write.
        // Sharding removed the leader-gate that made a plain read-then-write safe: in a membership
        // transition the old and new owner may briefly both drain this function (the double-owner
        // window), so the Queued→Running (or expired-lease reclaim) transition MUST succeed for at
        // most ONE node. The CAS admits exactly one: a racing node observed the SAME record, computes
        // its own claim, and its CAS fails because our swap already changed the bytes — it re-scans
        // instead of double-executing (Invariant 1). Counting the attempt *before* running means a
        // run that crashes the node still advances toward the dead-letter cap (a poison job can't
        // loop forever). The lease is the cluster-wide hold: a crashed owner's expired `Running` is
        // reclaimable by any node via this same CAS (Invariant 2, lease-expiry reclaim).
        let observed = inv.clone();
        let mut claimed = inv;
        claimed.status = InvocationStatus::Running;
        claimed.attempts = claimed.attempts.saturating_add(1);
        claimed.lease_expires = Some(now.saturating_add(lease_ttl_secs(inner)));
        claimed.updated = now;
        match deploy.claim_invocation(project, &observed, &claimed).await {
            Ok(true) => {
                // Won the claim — run it. If the safety-net (not the owner's fast path) won it, this
                // was a shard/ownership gap the backstop covered (B14): meter it for the operator.
                if is_safety_net {
                    inner
                        .safetynet_only_drains
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            Ok(false) => {
                // Lost the race (another node claimed it first) or the record moved on since the
                // scan — skip it, don't double-execute. Redundant scans (the unsharded safety-net)
                // are idempotent precisely because of this CAS.
                drop(permit);
                continue;
            }
            Err(err) => {
                tracing::warn!(function = %function.name, %err, "claiming invocation failed");
                drop(permit);
                continue;
            }
        }
        let inner = inner.clone();
        let deploy = deploy.clone();
        let project = project.as_str().to_string();
        let function = function.clone();
        tokio::spawn(async move {
            let _permit = permit; // released when the run settles
            run_claimed_invocation(
                &inner,
                &deploy,
                ProjectRef::new(&project),
                &function,
                claimed,
            )
            .await;
        });
    }
}

/// Per-node clocks of the last FULL scan, keyed `{project}/{name}`, one map per kind (a function
/// and a workflow may share a name).
pub(crate) type FullScanClock =
    std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>;

/// Whether `name`'s full scan is due on `clock`: never done (successfully) on this node, or longer
/// ago than the maintenance scan interval.
#[cfg(feature = "handlers")]
pub(crate) fn full_scan_due(
    inner: &HandlerRuntimeInner,
    clock: &FullScanClock,
    project: ProjectRef<'_>,
    name: &str,
) -> bool {
    let interval = inner.orphan_maintenance_interval();
    clock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&format!("{project}/{name}"))
        .is_none_or(|at| at.elapsed() >= interval)
}

/// Record a completed full scan of `name` on `clock`.
#[cfg(feature = "handlers")]
pub(crate) fn record_full_scan(clock: &FullScanClock, project: ProjectRef<'_>, name: &str) {
    clock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(format!("{project}/{name}"), std::time::Instant::now());
}

/// The lease TTL (seconds) stamped on a claimed invocation: the async ceiling
/// (the longest a run can take) plus a margin, so the lease only elapses after a
/// genuine crash, never under a legitimately long-running job.
#[cfg(feature = "handlers")]
fn lease_ttl_secs(inner: &HandlerRuntimeInner) -> u64 {
    inner
        .engine
        .async_timeout_ms()
        .div_ceil(1000)
        .saturating_add(LEASE_MARGIN_SECS)
}

/// Run an already-**claimed** (`Running`) invocation against its pinned version
/// and persist the settled outcome — terminal (`succeeded`/`failed`) or requeued
/// for retry. The claim (status / attempt / lease) was written by the drain;
/// this clears the lease once the invocation settles.
#[cfg(feature = "handlers")]
async fn run_claimed_invocation(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    mut inv: boatramp_core::function::Invocation,
) {
    use boatramp_core::function::InvocationStatus;
    // Snapshot the exact claimed record (what the drain CAS-wrote and what is stored right now). We
    // settle via a CAS on these bytes (B10): if a peer reclaimed an elapsed lease while this run was
    // in flight, the store no longer holds `claimed`, the settle CAS fails, and we drop our stale
    // outcome instead of clobbering the live successor into a second execution.
    let claimed = inv.clone();
    // The version was pinned at enqueue; a later deploy can't silently change it.
    let Some(component) = function.resolve(&inv.version).map(str::to_owned) else {
        // The pinned version is gone (rolled off / pruned) — unrunnable, so fail.
        inv.status = InvocationStatus::Failed;
        inv.lease_expires = None;
        inv.updated = now_unix();
        let _ = deploy.settle_invocation(project, &claimed, &inv).await;
        return;
    };
    let bytes_in = inv
        .request_b64
        .as_deref()
        .map(|b| b64_decode(b).len() as u64)
        .unwrap_or(0);
    let request = build_stored_request(&inv);
    // The durable drain runs in the async lane: no client is connected, so it
    // gets the larger async ceiling on the isolated async pool.
    let (response, duration_ms) = execute_function(
        inner,
        deploy,
        project,
        function,
        &component,
        request,
        0,
        boatramp_handlers::Lane::Async,
        // Durable drain (stored-request replay): no live request; the original tenant isn't
        // persisted, so an `own` op fails closed (safe).
        FnTenant::Background,
    )
    .await;
    let (status, content_type, body) = capture_response(response).await;
    // A function that returns a 5xx from the engine wrapper (timeout/trap/etc.)
    // is a delivery failure worth retrying; any response the guest itself
    // produced (including its own 4xx/5xx) is a successful delivery.
    let delivered = status != StatusCode::INTERNAL_SERVER_ERROR
        && status != StatusCode::GATEWAY_TIMEOUT
        && status != StatusCode::SERVICE_UNAVAILABLE;
    if delivered {
        inv.status = InvocationStatus::Succeeded;
        inv.result = Some(boatramp_core::function::InvocationResult {
            status: status.as_u16(),
            content_type,
            body_b64: b64_encode(&body),
        });
    } else if inv.attempts >= MAX_INVOKE_ATTEMPTS {
        inv.status = InvocationStatus::Failed;
    } else {
        inv.status = InvocationStatus::Queued;
    }
    // The lease only guards an in-flight `Running` claim; drop it now the
    // invocation has settled (terminal or requeued for a later tick).
    inv.lease_expires = None;
    inv.updated = now_unix();
    // Settle via CAS on the claimed bytes: if a peer reclaimed our elapsed lease mid-run, this fails
    // and we drop the stale outcome rather than clobbering the successor (B10 MEDIUM-1).
    match deploy.settle_invocation(project, &claimed, &inv).await {
        Ok(true) => {} // our settle won — fall through to metering
        Ok(false) => {
            // A peer reclaimed our elapsed lease mid-run; drop the stale outcome (it settled the
            // successor's run, not ours) — never meter or clobber.
            tracing::warn!(
                function = %function.name,
                id = %inv.id,
                "settle skipped: a peer reclaimed this invocation's lease mid-run (stale outcome dropped)"
            );
            return;
        }
        Err(err) => {
            tracing::warn!(function = %function.name, id = %inv.id, %err, "settling invocation failed");
            return;
        }
    }
    // Meter a settled attempt (a requeue-for-retry is not yet a completed
    // invocation, so only the terminal transition is metered).
    if matches!(
        inv.status,
        InvocationStatus::Succeeded | InvocationStatus::Failed
    ) {
        let sample = boatramp_core::function::MeteringSample {
            success: matches!(inv.status, InvocationStatus::Succeeded),
            duration_ms,
            bytes_in,
            bytes_out: body.len() as u64,
        };
        record_metering(inner, deploy, project, &function.name, &sample).await;
    }
}

/// Rebuild the engine request for a stored async invocation from its buffered
/// body + content type (method is always `POST` for an enqueued call).
#[cfg(feature = "handlers")]
fn build_stored_request(inv: &boatramp_core::function::Invocation) -> Request {
    let body = inv
        .request_b64
        .as_deref()
        .map(b64_decode)
        .unwrap_or_default();
    let mut builder = axum::http::Request::builder()
        .method(axum::http::Method::POST)
        .uri(format!("http://{INVOKE_AUTHORITY}/"))
        .header(header::HOST, INVOKE_AUTHORITY);
    if let Some(ct) = &inv.request_content_type
        && let Ok(value) = HeaderValue::from_str(ct)
    {
        builder = builder.header(header::CONTENT_TYPE, value);
    }
    let mut request = builder
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| Request::new(axum::body::Body::empty()));
    if let Some(trigger) = stored_invocation_trigger(inv) {
        assert_trigger(&mut request, trigger);
    }
    request
}

// ---- function metering + quotas (FA-4) ---------------------------------------

/// The per-function lock serializing its metering + rate-limit read-modify-write,
/// created on first use so concurrent invocations of one function can't lose an
/// update (the KV is get/put, not atomic-increment). `name` is the
/// **project-qualified** function identity (the callers pass
/// `project.qualified(&function.name)`), so a same-named function in two tenants
/// gets two independent locks.
#[cfg(feature = "handlers")]
fn function_meter_lock(inner: &HandlerRuntimeInner, name: &str) -> Arc<tokio::sync::Mutex<()>> {
    inner
        .function_meter_locks
        .lock()
        .unwrap()
        .entry(name.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Acquire a permit from the function's concurrency semaphore (created on first
/// use) when it sets a `max_concurrent` quota; `Ok(None)` if uncapped, `Err(())`
/// when at the limit (the caller turns that into a `503`). `name` is the
/// **project-qualified** function identity (`project.qualified(&function.name)`),
/// so a same-named function in another tenant can't starve this one's budget.
#[cfg(feature = "handlers")]
fn acquire_function_permit(
    inner: &HandlerRuntimeInner,
    name: &str,
    quota: &boatramp_core::function::FunctionQuota,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, ()> {
    let Some(max) = quota.max_concurrent else {
        return Ok(None);
    };
    let semaphore = {
        let mut map = inner.function_semaphores.lock().unwrap();
        map.entry(name.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(max as usize)))
            .clone()
    };
    semaphore.try_acquire_owned().map(Some).map_err(|_| ())
}

/// Charge one invocation against the function's rate-limit quota (fixed window).
/// `Ok(())` admits; `Err(429)` means the window is full (fail-closed). A function
/// with no `max_invocations` cap always admits without touching the store.
#[cfg(feature = "handlers")]
async fn admit_by_quota(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
) -> Result<(), Response> {
    let quota = &function.config.quota;
    if quota.max_invocations.is_none() {
        return Ok(());
    }
    // Serialize on the **project-qualified** function identity so a same-named
    // function in another tenant can't share (and contend on) this lock. The
    // metering *store* keys are already project-scoped; this only fixes the
    // in-memory lock key.
    let lock = function_meter_lock(inner, &project.qualified(&function.name));
    let _guard = lock.lock().await;
    let now = now_unix();
    let mut metering = match deploy.get_metering(project, &function.name).await {
        Ok(Some(m)) => m,
        Ok(None) => boatramp_core::function::Metering::new(&function.name),
        Err(err) => return Err(deploy_error_response(err)),
    };
    if !metering.admit(quota, now) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "function invocation quota exceeded\n",
        )
            .into_response());
    }
    if let Err(err) = deploy.put_metering(project, &metering).await {
        return Err(deploy_error_response(err));
    }
    Ok(())
}

/// Fold one invocation's measured cost into the function's usage aggregate
/// (best-effort: a metering write failure is logged, never surfaced to the
/// caller). Serialized per function so concurrent updates don't race.
#[cfg(feature = "handlers")]
async fn record_metering(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &str,
    sample: &boatramp_core::function::MeteringSample,
) {
    // Project-qualified lock key (see `admit_by_quota`) — the metering store
    // itself is already project-scoped, this just isolates the in-memory lock.
    let lock = function_meter_lock(inner, &project.qualified(function));
    let _guard = lock.lock().await;
    let now = now_unix();
    let mut metering = match deploy.get_metering(project, function).await {
        Ok(Some(m)) => m,
        Ok(None) => boatramp_core::function::Metering::new(function),
        Err(err) => {
            tracing::warn!(function, %err, "reading metering failed");
            return;
        }
    };
    metering.record(sample, now);
    if let Err(err) = deploy.put_metering(project, &metering).await {
        tracing::warn!(function, %err, "writing metering failed");
    }
}

/// `GET /api/functions/:name/usage` (FA-4) — the function's usage aggregate.
/// `system·read`.
#[cfg(feature = "handlers")]
pub(super) async fn get_function_usage(
    State(deploy): State<DeployStore>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Path(name): Path<String>,
) -> Response {
    match deploy.get_metering(project.as_ref(), &name).await {
        Ok(Some(m)) => Json(m).into_response(),
        // No invocations yet ⇒ a zeroed aggregate, so the CLI always has a shape.
        Ok(None) => Json(boatramp_core::function::Metering::new(name)).into_response(),
        Err(err) => deploy_error_response(err),
    }
}

// ---- function triggers: scheduled + event sources ----------------------------

/// Register (create or replace) a stored trigger on a function — the ONE registration path for
/// an operator's `PUT /api/functions/:name/triggers/:id` and a deploy's declared triggers. A
/// `blob` trigger is refused (fail closed, never a silent no-op) on a backend that cannot watch,
/// and provisions its cloud notification pipeline first where the backend needs one. `Err` is the
/// status + message to return.
#[cfg(feature = "handlers")]
pub(super) async fn register_trigger(
    inner: Option<&HandlerRuntimeInner>,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    name: &str,
    trigger: &boatramp_core::function::FunctionTrigger,
) -> Result<(), (StatusCode, String)> {
    // Fail closed: a blob-change trigger is only meaningful on a backend that can
    // natively watch — refuse (never silently no-op) so the semantics stay uniform.
    if let boatramp_core::function::TriggerKind::Blob { prefix } = &trigger.kind {
        let Some(inner) = inner else {
            return Err((
                StatusCode::BAD_REQUEST,
                "this storage backend does not support blob-change triggers\n".to_string(),
            ));
        };
        // Check the PROJECT's backend (PLAN-per-project-blob-backend) — a blob trigger is registered
        // against the backend the function's blobs actually live on (host-resolved project, never guest
        // input); an unconfigured project resolves the global default (byte-identical). A per-project S3
        // backend with no native watch (no provisioned pipeline) correctly fails this gate.
        if !inner.blob_backends.backend(project).supports_watch() {
            return Err((
                StatusCode::BAD_REQUEST,
                "this storage backend does not support blob-change triggers\n".to_string(),
            ));
        }
        // On a cloud object store a native pipeline (S3→SQS, …) must be
        // provisioned per the operator tier before the watch can fire. A
        // self-watching backend (fs) has no provider and needs nothing.
        //
        // PLAN-per-project-blob-backend LIMITATION: this watch PROVIDER is the GLOBAL one
        // (`built_blobs.watch_provider`); per-project backends have no own provider in this cut. So a
        // per-project S3 bucket's `blob` trigger is NOT provisioned here — the `supports_watch()` gate
        // above fail-closes it with a clear 400 (a per-project self-watching `fs` backend still works).
        // A per-project cloud trigger provider is a follow-up.
        if let Some(provider) = inner.watch_provider.get() {
            let storage_prefix = blob_storage_prefix(project, name, prefix);
            let tier = inner.provision_tier.get().copied().unwrap_or_default();
            match boatramp_core::blob_provision::ensure_watch(
                provider.as_ref(),
                tier,
                name,
                &storage_prefix,
                deploy,
                now_unix(),
            )
            .await
            {
                Ok(boatramp_core::blob_provision::ProvisionOutcome::Ready) => {}
                // Dry-run: print the exact pipeline to apply; don't activate.
                Ok(boatramp_core::blob_provision::ProvisionOutcome::Recipe(recipe)) => {
                    return Err((StatusCode::BAD_REQUEST, format!("{recipe}\n")));
                }
                // Fail-closed refuse (no creds / nothing configured).
                Ok(boatramp_core::blob_provision::ProvisionOutcome::Refused(msg)) => {
                    return Err((StatusCode::BAD_REQUEST, format!("{msg}\n")));
                }
                Err(err) => {
                    return Err((StatusCode::BAD_GATEWAY, format!("{err}\n")));
                }
            }
        }
    }
    deploy
        .put_trigger(project, name, trigger)
        .await
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, format!("{err}\n")))
}

/// Why [`unregister_trigger`] failed: the store, or retracting a blob trigger's provisioned cloud
/// pipeline (the trigger record is KEPT then, so the removal can be retried — never a pipeline
/// orphaned without the record that owns it).
#[cfg(feature = "handlers")]
#[derive(Debug)]
pub(super) enum UnregisterError {
    Store(boatramp_core::DeployError),
    Retract(String),
}

#[cfg(feature = "handlers")]
impl std::fmt::Display for UnregisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(err) => write!(f, "{err}"),
            Self::Retract(err) => write!(f, "retracting the blob notification pipeline: {err}"),
        }
    }
}

#[cfg(feature = "handlers")]
impl UnregisterError {
    /// The HTTP response for an operator call.
    pub(super) fn into_response(self) -> Response {
        match self {
            Self::Store(err) => deploy_error_response(err),
            Self::Retract(_) => (
                StatusCode::BAD_GATEWAY,
                format!("{self}; nothing removed, retry\n"),
            )
                .into_response(),
        }
    }
}

/// Unregister a stored trigger — the ONE removal path (operator `DELETE`, a deploy dropping a
/// declared trigger, a function removal): a `Blob` trigger first **retracts** the cloud
/// notification pipeline provisioned for it, then the record goes. Fail closed: when the retract
/// (or reading what to retract) fails, the record is KEPT and the error returned, so no pipeline is
/// ever leaked without its owning record. Idempotent.
#[cfg(feature = "handlers")]
pub(super) async fn unregister_trigger(
    inner: Option<&HandlerRuntimeInner>,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    name: &str,
    id: &str,
) -> Result<bool, UnregisterError> {
    let trigger = deploy
        .get_trigger(project, name, id)
        .await
        .map_err(UnregisterError::Store)?;
    if let (Some(inner), Some(trigger)) = (inner, trigger)
        && let (boatramp_core::function::TriggerKind::Blob { prefix }, Some(provider)) =
            (&trigger.kind, inner.watch_provider.get())
    {
        let storage_prefix = blob_storage_prefix(project, name, prefix);
        let record = deploy
            .get_managed_notification(project, name, &storage_prefix)
            .await
            .map_err(UnregisterError::Store)?;
        if let Some(record) = record {
            boatramp_core::blob_provision::retract_watch(provider.as_ref(), &record, deploy)
                .await
                .map_err(|err| UnregisterError::Retract(err.to_string()))?;
        }
    }
    deploy
        .delete_trigger(project, name, id)
        .await
        .map_err(UnregisterError::Store)
}

/// `PUT /api/functions/:name/triggers/:id` — add/replace a stored trigger on a
/// function (the body is a [`TriggerKind`], e.g. `{"type":"cron","schedule":…}`).
/// The scheduler dispatches `cron` (→ a scheduled async invocation) and `queue`
/// (→ claim + invoke) triggers. `system·admin`. The `decl-` id prefix is reserved for the
/// triggers a deploy registers from the component's declarations.
#[cfg(feature = "handlers")]
pub(super) async fn put_trigger_handler(
    State(deploy): State<DeployStore>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Path((name, id)): Path<(String, String)>,
    Json(kind): Json<boatramp_core::function::TriggerKind>,
) -> Response {
    if id.starts_with(boatramp_core::declared_trigger::DECLARED_ID_PREFIX) {
        return (
            StatusCode::BAD_REQUEST,
            format!(
                "trigger ids starting with {:?} are managed by deploys (the component's declared \
                 triggers)\n",
                boatramp_core::declared_trigger::DECLARED_ID_PREFIX
            ),
        )
            .into_response();
    }
    match deploy.get_function(project.as_ref(), &name).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (StatusCode::NOT_FOUND, format!("no function {name:?}\n")).into_response();
        }
        Err(err) => return deploy_error_response(err),
    }
    let trigger = boatramp_core::function::FunctionTrigger {
        id: id.clone(),
        kind,
        last_fired_minute: None,
    };
    match register_trigger(
        handlers.inner.as_deref(),
        &deploy,
        project.as_ref(),
        &name,
        &trigger,
    )
    .await
    {
        Ok(()) => Json(trigger).into_response(),
        Err((status, msg)) => (status, msg).into_response(),
    }
}

/// `GET /api/functions/:name/triggers` — list a function's stored triggers.
/// `system·read`.
#[cfg(feature = "handlers")]
pub(super) async fn list_triggers_handler(
    State(deploy): State<DeployStore>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Path(name): Path<String>,
) -> Response {
    match deploy.list_triggers(project.as_ref(), &name).await {
        Ok(mut list) => {
            list.sort_by(|a, b| a.id.cmp(&b.id));
            Json(list).into_response()
        }
        Err(err) => deploy_error_response(err),
    }
}

/// `DELETE /api/functions/:name/triggers/:id` — remove a stored trigger.
/// `system·admin`. Idempotent. Removing a `Blob` trigger also **retracts** any
/// cloud notification pipeline provisioned for it (so no leaked queues), mirroring
/// auto-DNS retraction. A deploy-managed (`decl-`) trigger is removed by deploying a version
/// that no longer declares it, not here.
#[cfg(feature = "handlers")]
pub(super) async fn delete_trigger_handler(
    State(deploy): State<DeployStore>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Path((name, id)): Path<(String, String)>,
) -> Response {
    if id.starts_with(boatramp_core::declared_trigger::DECLARED_ID_PREFIX) {
        return (
            StatusCode::BAD_REQUEST,
            "a deploy-managed trigger is removed by deploying a version that no longer declares it\n",
        )
            .into_response();
    }
    match unregister_trigger(
        handlers.inner.as_deref(),
        &deploy,
        project.as_ref(),
        &name,
        &id,
    )
    .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => err.into_response(),
    }
}

/// The full storage key prefix a function's `Blob { prefix }` trigger watches:
/// the function's **project-qualified** blobstore namespace
/// (`hblob/{qualified(project, fn/<name>)}/` — `hblob/default/fn/<name>/` for the
/// `default` project (v0.31.0 Finding 8), `hblob/{project}/fn/<name>/` otherwise, matching the
/// function's blob binding) joined with the trigger-relative prefix. The
/// provisioner (bucket-notification filter), the notification ledger, and the
/// `spawn_blob_watcher` consumer all key off this, so they must agree.
#[cfg(feature = "handlers")]
pub(super) fn blob_storage_prefix(
    project: ProjectRef<'_>,
    function: &str,
    trigger_prefix: &str,
) -> String {
    format!(
        "hblob/{}/{trigger_prefix}",
        project.qualified(&format!("fn/{function}"))
    )
}

/// Dispatch a function's stored triggers on a scheduler tick: fire due **cron**
/// triggers (enqueue a durable async invocation, minute-deduped) and drain
/// **queue** triggers (claim a batch + invoke per message). Route/webhook/invoke
/// triggers are request-driven and not dispatched here.
#[cfg(feature = "handlers")]
pub(super) async fn dispatch_function_triggers(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    now: &CronNow,
) {
    use boatramp_core::function::TriggerKind;
    let triggers = match deploy.list_triggers(project, &function.name).await {
        Ok(t) => t,
        Err(err) => {
            tracing::warn!(function = %function.name, %err, "listing triggers failed");
            return;
        }
    };
    for trigger in triggers {
        match &trigger.kind {
            TriggerKind::Cron { schedule, .. } => {
                let Ok(parsed) = boatramp_core::cron::CronSchedule::parse(schedule) else {
                    continue;
                };
                if !parsed.fires_at(now.minute, now.hour, now.dom, now.month, now.dow) {
                    continue;
                }
                if trigger.last_fired_minute == Some(now.minute_stamp) {
                    continue; // already fired this minute
                }
                enqueue_scheduled_invocation(deploy, project, function, now.minute_stamp).await;
                // Stamp the fire with a compare-and-swap on the stored record: if the trigger was
                // unregistered (a deploy dropped it, `function rm`) while this fired, the stale
                // write-back must not resurrect it.
                if let Err(err) = deploy
                    .stamp_trigger_fire(project, &function.name, &trigger, now.minute_stamp)
                    .await
                {
                    tracing::warn!(function = %function.name, id = %trigger.id, %err, "stamping a cron fire failed");
                }
            }
            TriggerKind::Queue {
                topic,
                group,
                start,
            } => {
                dispatch_function_queue(inner, deploy, project, function, topic, group, *start)
                    .await;
            }
            // Route / Invoke / Webhook are request-driven; Blob / Stream are not
            // dispatched from the scheduler in this pass.
            _ => {}
        }
    }
}

/// The **deterministic** id for a scheduled (function-cron) fire: a SHA-256 over `(project, function,
/// version, minute_stamp)`, so two owners firing the same cron in the same minute (the double-owner
/// window) collapse to one invocation record (B10 Invariant 5).
#[cfg(feature = "handlers")]
fn scheduled_invocation_id(
    project: &str,
    function: &str,
    version: &str,
    minute_stamp: i64,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for field in [project, function, version] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update(minute_stamp.to_le_bytes());
    format!("cron-{}", hex::encode(hasher.finalize()))
}

/// Enqueue a durable async invocation of a function's active version with no body
/// — the scheduled (cron) fire. The existing invoke drain runs it.
///
/// The id is **deterministic** per `(project, function, version, minute_stamp)` (B10 Invariant 5): a
/// function cron fires owner-only, but in the double-owner window of a membership transition the old
/// and new owner could both fire it in the same minute — a deterministic id means both enqueue the
/// IDENTICAL record key, so the second write overwrites an identical `Queued` record instead of
/// creating a duplicate. One logical scheduled invocation per minute, cluster-wide.
#[cfg(feature = "handlers")]
pub(super) async fn enqueue_scheduled_invocation(
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    minute_stamp: i64,
) {
    let now = now_unix();
    let id = scheduled_invocation_id(
        project.as_str(),
        &function.name,
        &function.active,
        minute_stamp,
    );
    let inv = boatramp_core::function::Invocation {
        id,
        function: function.name.clone(),
        version: function.active.clone(),
        mode: boatramp_core::function::InvokeMode::Async,
        status: boatramp_core::function::InvocationStatus::Queued,
        idempotency_key: None,
        attempts: 0,
        lease_expires: None,
        request_b64: None,
        request_content_type: None,
        result: None,
        created: now,
        updated: now,
    };
    // Create-if-absent (B10): the minute-stamped id means one record per minute; a second fire in the
    // same minute (the double-owner window) is a no-op and can never resurrect a claimed/settled
    // record back to `Queued`. The next minute is a fresh id. (Replaces a blind `put_invocation` that
    // reset an in-flight record to `Queued`, re-arming a second execution.)
    if let Err(err) = deploy.enqueue_invocation_if_absent(project, &inv).await {
        tracing::warn!(function = %function.name, %err, "enqueuing scheduled invocation failed");
    }
}

/// Claim a batch from a function's queue-trigger topic and invoke the function per
/// message (ack on a delivered response, nack — for redelivery / eventual
/// dead-letter — otherwise). The topic is namespaced under the function's own
/// `fn/<name>/` scope, so it is a per-function work queue (fan-out to many
/// functions is future work).
#[cfg(feature = "handlers")]
async fn dispatch_function_queue(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    topic: &str,
    group: &str,
    start: boatramp_core::messaging::StartPosition,
) {
    let Some(messaging) = inner.messaging.clone() else {
        return;
    };
    // A `bus:<topic>` trigger drains the shared project bus (so a worker consumes
    // events a *different* component published); a plain topic drains the
    // function's own queue. Project-qualifying keeps a same-named function's
    // private queue distinct across tenants (matches the function's messaging
    // binding namespace); `default` → bare `fn/<name>/<topic>` (back-compat).
    let namespaced = match topic.strip_prefix(boatramp_handlers::BUS_TOPIC_SELECTOR) {
        Some(bus_topic) => format!("{}/{bus_topic}", project.qualified("bus")),
        None => project.qualified(&format!("fn/{}/{topic}", function.name)),
    };
    // An empty `group` is the default work-queue (`claim_grouped` delegates to
    // `claim`); a non-empty group is a durable fan-out subscriber with its own
    // cursor, so several functions can each consume every event on one bus topic.
    let batch = match messaging
        .claim_grouped(
            &namespaced,
            group,
            start,
            CONSUMER_LEASE,
            CONSUMER_BATCH,
            CONSUMER_MAX_ATTEMPTS,
        )
        .await
    {
        Ok(batch) => batch,
        Err(err) => {
            tracing::warn!(function = %function.name, topic, %err, "claiming queue messages failed");
            return;
        }
    };
    if batch.is_empty() {
        return;
    }
    let Some(component) = function.resolve(&function.active).map(str::to_owned) else {
        return;
    };
    for msg in batch {
        let bytes_in = msg.payload.len() as u64;
        let request = build_webhook_request(None, msg.payload.clone(), "queue");
        // Queue-drained messages are durable background work → async lane. The producer's own-tenant
        // rides on the message as a host-minted signed-context envelope (R1); the consumer resolves
        // it iff it declares `sources: [signed_context]`, else an "own" op fails closed.
        let (response, duration_ms) = execute_function(
            inner,
            deploy,
            project,
            function,
            &component,
            request,
            0,
            boatramp_handlers::Lane::Async,
            FnTenant::Durable(msg.signed_context.clone()),
        )
        .await;
        let (status, _content_type, body) = capture_response(response).await;
        let delivered = status != StatusCode::INTERNAL_SERVER_ERROR
            && status != StatusCode::GATEWAY_TIMEOUT
            && status != StatusCode::SERVICE_UNAVAILABLE;
        let sample = boatramp_core::function::MeteringSample {
            success: delivered,
            duration_ms,
            bytes_in,
            bytes_out: body.len() as u64,
        };
        record_metering(inner, deploy, project, &function.name, &sample).await;
        if delivered {
            let _ = messaging.ack(&msg).await;
        } else {
            // Record a host-classified failure reason (P1/SEC6: never guest body bytes) so it
            // survives into the dead-letter for `dlq ls/show` + `--match`. ONLY on the final attempt
            // (the one whose failure dead-letters the message on the next claim): last_error means
            // "why it dead-lettered", not a transient retry that may yet succeed — and this keeps the
            // hot redelivery path a single write (nack), not two.
            if msg.attempts >= CONSUMER_MAX_ATTEMPTS {
                let reason = match status {
                    StatusCode::GATEWAY_TIMEOUT => "timeout",
                    StatusCode::SERVICE_UNAVAILABLE => "unavailable",
                    _ => "error",
                };
                let _ = messaging.set_last_error(&msg, reason).await;
            }
            let _ = messaging.nack(&msg).await;
        }
    }
}

// ---- signed webhook ingress (FA-5) -------------------------------------------

/// `POST /_webhooks/:name` — signed inbound-webhook ingress. **Public** but
/// signature-gated: the request signature is verified over the raw body (or, with the opt-in
/// replay protection, over `"<timestamp>.<body>"` with the timestamp inside the tolerance window),
/// constant-time, **before** anything runs (the SSRF/abuse guard). The webhook's `secret_env` is a
/// secret REFERENCE: `boatramp:NAME` (the project's sealed store) or a host env var (bare /
/// `env:VAR`), the latter honoured only when the posture allows host-env refs
/// (`allow_env_secret_refs`; refused under multi-tenant — the operator's environment is not the
/// tenant's). On a valid signature: if the webhook declares a `publish` topic, the body is dropped
/// onto the project bus and `202` returned (the fabric ingress — no component runs); otherwise the
/// function is invoked (sync, active version) and its response returned. An oversize body is `413`;
/// EVERY other refusal — a missing / invalid signature, a stale timestamp, AND an unset, refused or
/// unreadable secret — is the SAME `401`, so the response is no oracle over the secret's existence.
#[cfg(feature = "handlers")]
pub(super) async fn webhook_ingress(
    State(deploy): State<DeployStore>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    let Some(inner) = handlers.inner.as_ref() else {
        return handler_unavailable();
    };
    let function = match deploy.get_function(project.as_ref(), &name).await {
        Ok(Some(f)) => f,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, format!("no function {name:?}\n")).into_response();
        }
        Err(err) => return deploy_error_response(err),
    };
    let Some(webhook) = function.config.webhook.clone() else {
        return (
            StatusCode::NOT_FOUND,
            format!("function {name:?} has no webhook\n"),
        )
            .into_response();
    };
    // The verifying secret is a *reference*, never stored plaintext. Resolved under the SAME
    // posture gate as every other tenant-authored secret ref; an unresolvable one answers exactly
    // like a bad signature (the reason is logged, never returned).
    let unauthorized = || (StatusCode::UNAUTHORIZED, "invalid webhook signature\n").into_response();
    let secret = match resolve_webhook_secret(inner, project.as_ref(), &webhook.secret_env).await {
        Ok(secret) => secret,
        Err(why) => {
            tracing::warn!(function = %name, "webhook secret unavailable ({why}); refusing");
            return unauthorized();
        }
    };
    // Capture the signature, timestamp + content type *before* consuming the body.
    let provided = request
        .headers()
        .get(webhook.header())
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let timestamp = request
        .headers()
        .get(webhook.timestamp_header())
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = match axum::body::to_bytes(request.into_body(), webhook.body_cap() as usize).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "webhook body exceeds the cap\n",
            )
                .into_response();
        }
    };
    let Some(provided) = provided else {
        return unauthorized();
    };
    // Opt-in replay protection: the signature covers `"<timestamp>.<body>"` and the timestamp must
    // be within the tolerance of this node's clock.
    let signed: std::borrow::Cow<'_, [u8]> = match webhook.timestamp_tolerance_secs {
        None => std::borrow::Cow::Borrowed(&body[..]),
        Some(tolerance) => {
            let Some(ts) = timestamp
                .as_deref()
                .and_then(|t| t.trim().parse::<u64>().ok())
            else {
                return unauthorized();
            };
            if boatramp_core::time::now_unix().abs_diff(ts) > tolerance {
                return unauthorized();
            }
            let mut msg = format!("{ts}.").into_bytes();
            msg.extend_from_slice(&body);
            std::borrow::Cow::Owned(msg)
        }
    };
    if !verify_webhook_signature(webhook.algorithm, secret.as_bytes(), &signed, &provided) {
        return unauthorized();
    }
    // Rate-limit quota (fail-closed) applies to a verified webhook like any invoke.
    if let Err(response) = admit_by_quota(inner, &deploy, project.as_ref(), &function).await {
        return response;
    }
    // Ingress mode: a verified webhook with a `publish` topic drops the raw body
    // onto the **project bus** (a consumer subscribes with `bus:<topic>`) and
    // returns 202 — external input into the fabric with no component to run. The
    // whole path stayed default-deny (secret required, signature verified, body
    // capped, quota-admitted) before we got here; a spoofed post never reaches it.
    if let Some(topic) = &webhook.publish {
        let Some(messaging) = inner.messaging.as_ref() else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "messaging backend not configured\n",
            )
                .into_response();
        };
        let bus_topic = format!("{}/{topic}", project.as_ref().qualified("bus"));
        if let Err(err) = messaging.publish(&bus_topic, &body).await {
            tracing::warn!(function = %name, topic, %err, "webhook ingress publish failed");
            return (StatusCode::BAD_GATEWAY, "webhook publish failed\n").into_response();
        }
        return (StatusCode::ACCEPTED, "published\n").into_response();
    }
    let Some(component) = function.resolve(&function.active).map(str::to_owned) else {
        return handler_unavailable();
    };
    let bytes_in = body.len() as u64;
    let request = build_webhook_request(content_type, body.to_vec(), "webhook");
    // An inbound webhook is connection-bearing (the sender awaits the response)
    // → sync lane.
    let (response, duration_ms) = execute_function(
        inner,
        &deploy,
        project.as_ref(),
        &function,
        &component,
        request,
        0,
        boatramp_handlers::Lane::Sync,
        // Inbound webhook: the signed-context tenant source is reserved (unwired), so no source
        // yet — an `own` op fails closed.
        FnTenant::Background,
    )
    .await;
    let sample = boatramp_core::function::MeteringSample {
        success: response.status().as_u16() < 500,
        duration_ms,
        bytes_in,
        bytes_out: 0,
    };
    record_metering(inner, &deploy, project.as_ref(), &function.name, &sample).await;
    response
}

/// Resolve a webhook's secret reference (`secret_env`) for `project`: `boatramp:NAME` from the
/// project's sealed secret store; a host env var (bare / `env:VAR`) only when the posture allows
/// host-env refs. `Err` names why it is unavailable (for the log only). An EMPTY value is
/// unavailable too: as the HMAC key it would let anyone compute a valid signature, so it gets the
/// same uniform `401` as an unset secret.
#[cfg(feature = "handlers")]
pub(super) async fn resolve_webhook_secret(
    inner: &HandlerRuntimeInner,
    project: boatramp_core::project::ProjectRef<'_>,
    secret_ref: &str,
) -> Result<String, WebhookSecretUnavailable> {
    let allow_env = inner.allow_env_secret_refs.get().copied().unwrap_or(false);
    let store = inner.secret_store.get().map(std::convert::AsRef::as_ref);
    let secret = crate::handler_dispatch::resolve_one_secret_ref(
        project,
        secret_ref,
        allow_env,
        store,
        inner.env_source(),
    )
    .await
    .map_err(WebhookSecretUnavailable::Refused)?
    .ok_or_else(|| WebhookSecretUnavailable::Unset(format!("{secret_ref:?} is not set")))?;
    if secret.is_empty() {
        return Err(WebhookSecretUnavailable::Empty);
    }
    Ok(secret)
}

/// Why a webhook's secret is unavailable — for the log and the deploy-time check only; delivery
/// answers every case with the same `401`.
#[cfg(feature = "handlers")]
#[derive(Debug)]
pub(super) enum WebhookSecretUnavailable {
    /// Not permitted / unsupported (the posture or the scheme).
    Refused(String),
    /// Not set (yet).
    Unset(String),
    /// Set, but empty: an empty HMAC key would make every delivery forgeable.
    Empty,
}

#[cfg(feature = "handlers")]
impl std::fmt::Display for WebhookSecretUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(m) | Self::Unset(m) => f.write_str(m),
            Self::Empty => f.write_str("the secret is empty"),
        }
    }
}

/// Verify a webhook signature over `body`, constant-time. HMAC-SHA256 accepts the
/// raw hex or a `sha256=`-prefixed hex (GitHub style).
#[cfg(feature = "handlers")]
fn verify_webhook_signature(
    algorithm: boatramp_core::function::WebhookAlgorithm,
    secret: &[u8],
    body: &[u8],
    provided: &str,
) -> bool {
    use boatramp_core::function::WebhookAlgorithm;
    use hmac::{Hmac, Mac};
    use subtle::ConstantTimeEq;
    match algorithm {
        WebhookAlgorithm::HmacSha256 => {
            let provided = provided.strip_prefix("sha256=").unwrap_or(provided);
            let Ok(provided_bytes) = hex::decode(provided) else {
                return false;
            };
            // HMAC accepts a key of any length, so this construction never fails.
            let Ok(mut mac) = <Hmac<sha2::Sha256> as Mac>::new_from_slice(secret) else {
                return false;
            };
            mac.update(body);
            let expected = mac.finalize().into_bytes();
            provided_bytes.ct_eq(&expected).into()
        }
    }
}

/// Build the engine request for a verified webhook: a `POST` carrying the raw body
/// (+ content type). `execute_function` rewrites the URI to the invoke authority.
#[cfg(feature = "handlers")]
fn build_webhook_request(
    content_type: Option<String>,
    body: Vec<u8>,
    trigger: &'static str,
) -> Request {
    let mut builder = axum::http::Request::builder()
        .method(axum::http::Method::POST)
        .uri("/");
    if let Some(ct) = &content_type
        && let Ok(value) = HeaderValue::from_str(ct)
    {
        builder = builder.header(header::CONTENT_TYPE, value);
    }
    let mut request = builder
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| Request::new(axum::body::Body::empty()));
    assert_trigger(&mut request, trigger);
    request
}

/// Assert the host provenance `x-boatramp-trigger: <kind>` on a trigger-delivered request, over
/// the trusted `HostAssertions` channel (never a raw header: the guest-boundary seal strips a
/// client/guest-forged copy on every lane). An SDK route declaring `authorize = "trigger"` /
/// `"trigger(<kind>)"` admits exactly these host-fired requests — never an `invoke` call.
fn assert_trigger<B>(request: &mut axum::http::Request<B>, trigger: &'static str) {
    boatramp_handlers::host_headers::HostAssertions::new()
        .with(
            boatramp_handlers::host_headers::HostHeader::Trigger,
            HeaderValue::from_static(trigger),
        )
        .attach_to(request);
}

/// The host-fired trigger kind of a stored (durable) invocation, from its HOST-minted id: a
/// scheduled cron fire is `cron-<sha256>`, a blob change `blob-<sha256>` (an API invocation's id
/// is random hex, never prefixed — clients cannot choose ids).
fn stored_invocation_trigger(inv: &boatramp_core::function::Invocation) -> Option<&'static str> {
    if inv.id.starts_with("cron-") {
        Some("cron")
    } else if inv.id.starts_with("blob-") {
        Some("blob")
    } else {
        None
    }
}

/// Gap 3 live gate (v0.4.7): the host-verified guest-presented producer stamp, end to end. Proves
/// [`ServerProducerContextSource`] RE-verifies a guest-presented token against the component's
/// declared `token_claims`, extracts the tenant, and host-seals a durable context that resolves
/// (via [`verify_context`](boatramp_core::cose::verify_context)) back to that tenant — and that a
/// forged / wrong-issuer token seals NOTHING (fail-closed). Also asserts the per-message batch
/// isolation of the shared producer-context cell (the Finding-1 fix). Needs `oidc` (the JWKS
/// verifier); runs in-process (no compiled guest, no libsql).
#[cfg(all(test, feature = "handlers", feature = "oidc"))]
mod gap3_tests {
    use super::*;
    use boatramp_core::cose::{LocalSigner, Signer, verify_context, verify_context_full};
    use boatramp_handlers::ProducerContextSource as _;
    use ed25519_dalek::{Signer as _, SigningKey};

    const ISS: &str = "https://idp.example";

    fn b64url(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Sign an Ed25519 JWT by hand (the host verifies it via the JWKS in `jwks_env`).
    fn ed25519_token(key: &SigningKey, kid: &str, claims: serde_json::Value) -> String {
        let header = b64url(
            serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid })
                .to_string()
                .as_bytes(),
        );
        let payload = b64url(claims.to_string().as_bytes());
        let signing_input = format!("{header}.{payload}");
        let sig = key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64url(&sig.to_bytes()))
    }

    #[tokio::test]
    async fn present_token_verify_seal_resolve_chain_and_fail_closed() {
        // The app's Ed25519 signing key + its JWKS (public half), published to a host env var the
        // component's `token_claims` names — the SAME verifier path a request-lane `token` source uses.
        let app_key = SigningKey::from_bytes(&[7u8; 32]);
        let jwks = serde_json::json!({ "keys": [ {
            "kty": "OKP", "crv": "Ed25519", "kid": "app-1",
            "x": b64url(app_key.verifying_key().as_bytes()),
        } ] })
        .to_string();
        let env_name = format!("BR_TEST_GAP3_JWKS_{}", std::process::id());
        // The JWKS is injected via a MapEnv rather than the process environment.
        let env_source: Arc<dyn boatramp_core::env::EnvSource> =
            Arc::new(boatramp_core::env::MapEnv::new().with(env_name.clone(), jwks.clone()));
        let token_cfg = boatramp_core::config::HandlerGraphqlTokenClaims {
            issuer: ISS.to_string(),
            jwks_env: Some(env_name.clone()),
            jwks_url: None,
            audience: None,
            token_persona_claim: None,
            persona_issuer: None,
            issuer_trust: None,
            jwks: None,
            system_when: None,
        };

        // The fleet signer that seals + verifies the durable context (deterministic test key).
        let fleet: Arc<dyn Signer> = Arc::new(
            LocalSigner::from_private_hex(&format!("ed25519:{}", hex::encode([9u8; 32]))).unwrap(),
        );
        let source = ServerProducerContextSource {
            token_cfg: token_cfg.clone(),
            claim: "tid".to_string(),
            extract: None,
            namespace: None,
            signer: fleet.clone(),
            env_source: env_source.clone(),
            component_hash: "test-component".to_string(),
        };

        let exp = boatramp_core::time::now_unix() + 3600;

        // (1) A valid token → the host seals a context that resolves back to the token's tenant.
        let good = ed25519_token(
            &app_key,
            "app-1",
            serde_json::json!({ "iss": ISS, "exp": exp, "tid": "tenant_B" }),
        );
        let sealed = source
            .seal_presented(&good)
            .await
            .expect("a valid presented token seals a producer context");
        let resolved = verify_context(
            &sealed,
            &fleet.public_key(),
            boatramp_core::time::now_unix(),
        )
        .expect("the sealed context verifies against the fleet anchor");
        assert_eq!(
            resolved, "tenant_B",
            "the host-sealed context resolves back to the tenant the presented token carried"
        );
        // No `token_persona_claim` configured ⇒ NO persona sealed (unchanged for every producer).
        assert_eq!(
            verify_context_full(
                &sealed,
                &fleet.public_key(),
                boatramp_core::time::now_unix()
            )
            .unwrap()
            .persona,
            None,
            "no persona is sealed when token_persona_claim is unconfigured"
        );

        // (1b) PERSONA (PLAN-async-persona): with `token_persona_claim` configured, a bearer carrying
        // that claim seals the host-verified persona alongside the tenant, bound to the SAME envelope.
        let mut persona_cfg = token_cfg.clone();
        persona_cfg.token_persona_claim = Some("role".to_string());
        let persona_source = ServerProducerContextSource {
            token_cfg: persona_cfg,
            claim: "tid".to_string(),
            extract: None,
            namespace: None,
            signer: fleet.clone(),
            env_source: env_source.clone(),
            component_hash: "test-component".to_string(),
        };
        // A string role → sealed verbatim as the single scalar.
        let with_role = ed25519_token(
            &app_key,
            "app-1",
            serde_json::json!({ "iss": ISS, "exp": exp, "tid": "tenant_B", "role": "Integration" }),
        );
        let sealed = persona_source.seal_presented(&with_role).await.unwrap();
        let v = verify_context_full(
            &sealed,
            &fleet.public_key(),
            boatramp_core::time::now_unix(),
        )
        .unwrap();
        assert_eq!(v.tenant.as_deref(), Some("tenant_B"));
        assert_eq!(
            v.persona.as_deref(),
            Some("Integration"),
            "the host-verified persona is sealed alongside the tenant"
        );
        // A one-element array role → the single element (some IdPs emit single roles as an array).
        let arr_role = ed25519_token(
            &app_key,
            "app-1",
            serde_json::json!({ "iss": ISS, "exp": exp, "tid": "tenant_B", "role": ["Staff"] }),
        );
        let sealed = persona_source.seal_presented(&arr_role).await.unwrap();
        assert_eq!(
            verify_context_full(
                &sealed,
                &fleet.public_key(),
                boatramp_core::time::now_unix()
            )
            .unwrap()
            .persona
            .as_deref(),
            Some("Staff")
        );
        // Configured-but-absent (no `role` claim) ⇒ seal NO persona (fail-closed), still seals tenant.
        let no_role = ed25519_token(
            &app_key,
            "app-1",
            serde_json::json!({ "iss": ISS, "exp": exp, "tid": "tenant_B" }),
        );
        let sealed = persona_source.seal_presented(&no_role).await.unwrap();
        let v = verify_context_full(
            &sealed,
            &fleet.public_key(),
            boatramp_core::time::now_unix(),
        )
        .unwrap();
        assert_eq!(v.tenant.as_deref(), Some("tenant_B"));
        assert_eq!(
            v.persona, None,
            "a configured-but-absent persona claim seals NO persona (fail-closed)"
        );
        // A MULTI-element array is NOT a single scalar ⇒ absent (no widening to a set).
        let multi_role = ed25519_token(
            &app_key,
            "app-1",
            serde_json::json!({ "iss": ISS, "exp": exp, "tid": "tenant_B",
                                "role": ["Integration", "Staff"] }),
        );
        let sealed = persona_source.seal_presented(&multi_role).await.unwrap();
        assert_eq!(
            verify_context_full(
                &sealed,
                &fleet.public_key(),
                boatramp_core::time::now_unix()
            )
            .unwrap()
            .persona,
            None,
            "a multi-valued role claim is not a single scalar and seals no persona"
        );
        // (1c) ISSUER-BOUND PERSONA: the seal names the verified issuer, `single` for this
        // one-issuer verifier ...
        let v = verify_context_full(
            &persona_source.seal_presented(&with_role).await.unwrap(),
            &fleet.public_key(),
            boatramp_core::time::now_unix(),
        )
        .unwrap();
        assert_eq!(
            v.issuer,
            Some(boatramp_core::cose::SealedIssuer {
                issuer: ISS.to_string(),
                trust: boatramp_core::cose::IssuerTrustMode::Single,
            })
        );
        // An IdP token that omits `iss` (accepted: the verifier checks `iss` only when present) seals
        // the configured single issuer — never an issuer-less persona — so the async reader (SDK or
        // `current-principal-issuer()`) sees `single`.
        let no_iss = ed25519_token(
            &app_key,
            "app-1",
            serde_json::json!({ "exp": exp, "tid": "tenant_B", "role": "Integration" }),
        );
        let sealed = persona_source.seal_presented(&no_iss).await.unwrap();
        let v = verify_context_full(
            &sealed,
            &fleet.public_key(),
            boatramp_core::time::now_unix(),
        )
        .unwrap();
        assert_eq!(v.persona.as_deref(), Some("Integration"));
        assert_eq!(
            v.issuer,
            Some(boatramp_core::cose::SealedIssuer {
                issuer: ISS.to_string(),
                trust: boatramp_core::cose::IssuerTrustMode::Single,
            }),
            "an iss-less token seals the configured single issuer"
        );
        let resolved = crate::handler_dispatch::resolve_sealed_principal(
            Some(&sealed),
            Some(&fleet.public_key()),
        )
        .unwrap();
        assert_eq!(
            resolved.issuer().map(|i| i.trust),
            Some(boatramp_handlers::PrincipalIssuerTrust::Single)
        );
        // ... and when the persona is bound to ANOTHER issuer (a config that bypassed apply), the
        // runtime backstop seals the tenant with NO persona and `multi` trust.
        let mut unbound_cfg = token_cfg.clone();
        unbound_cfg.token_persona_claim = Some("role".to_string());
        unbound_cfg.persona_issuer = Some("https://other.example".to_string());
        let unbound = ServerProducerContextSource {
            token_cfg: unbound_cfg,
            claim: "tid".to_string(),
            extract: None,
            namespace: None,
            signer: fleet.clone(),
            env_source: env_source.clone(),
            component_hash: "test-component".to_string(),
        };
        let v = verify_context_full(
            &unbound.seal_presented(&with_role).await.unwrap(),
            &fleet.public_key(),
            boatramp_core::time::now_unix(),
        )
        .unwrap();
        assert_eq!(v.tenant.as_deref(), Some("tenant_B"));
        assert_eq!(v.persona, None, "an unbound issuer seals no persona");
        assert_eq!(
            v.issuer.map(|i| i.trust),
            Some(boatramp_core::cose::IssuerTrustMode::Multi)
        );

        // (2) A token forged with a DIFFERENT key (same kid) → the host does not verify it → seals
        // nothing (the guest cannot name a tenant it holds no valid token for).
        let forged = ed25519_token(
            &SigningKey::from_bytes(&[42u8; 32]),
            "app-1",
            serde_json::json!({ "iss": ISS, "exp": exp, "tid": "tenant_B" }),
        );
        assert!(
            source.seal_presented(&forged).await.is_err(),
            "a forged token must not seal a producer context (fail-closed)"
        );

        // (3) A validly-signed token whose issuer is wrong → rejected.
        let wrong_iss = ed25519_token(
            &app_key,
            "app-1",
            serde_json::json!({ "iss": "https://evil.example", "exp": exp, "tid": "tenant_B" }),
        );
        assert!(
            source.seal_presented(&wrong_iss).await.is_err(),
            "a wrong-issuer token must not seal (fail-closed)"
        );

        println!(
            "PRESENT-TOKEN CHAIN OK: a guest-presented app JWT was host-verified against the \
             component's token_claims, its tenant extracted + host-sealed, and the sealed durable \
             context resolved back to tenant_B via the fleet anchor; a forged and a wrong-issuer \
             token both sealed nothing (fail-closed)"
        );
    }

    #[test]
    fn producer_context_cell_is_reset_per_message_in_a_batch() {
        // The Finding-1 fix: a consumer batch reuses one shared cell. Snapshot the bind-time value,
        // then before each message restore it — so a `present-token` on message 1 cannot leak onto
        // message 2's publishes. This mirrors the reset loop in `dispatch_consumer_batch`.
        let cell: boatramp_handlers::ProducerContext =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        let bind_time = cell.lock().unwrap().clone(); // None (a consumer resolves no own tenant)

        // Message 1 presents tenant A (host-seals it into the shared cell) and would publish under A.
        *cell.lock().unwrap() = Some("sealed:tenant_A".to_string());
        assert_eq!(
            cell.lock().unwrap().clone(),
            Some("sealed:tenant_A".to_string())
        );

        // Before message 2 the batch loop restores the bind-time value.
        *cell.lock().unwrap() = bind_time.clone();
        // Message 2 does NOT present → the cell is back to bind-time (None), NOT tenant A.
        assert_eq!(
            cell.lock().unwrap().clone(),
            None,
            "message 2 must not inherit message 1's presented tenant (no cross-message leak)"
        );
    }

    /// Issuer-bound personas: with two trusted issuers and the persona bound to A, only A is
    /// `single`; B can never seal a persona.
    #[test]
    fn sealed_issuer_is_single_only_for_the_bound_persona_issuer() {
        use boatramp_core::config::{HandlerGraphqlTokenClaims, IssuerTrust};
        use boatramp_core::cose::IssuerTrustMode::{Multi, Single};
        let claims = |iss: &str| match serde_json::json!({ "iss": iss, "role": "admin" }) {
            serde_json::Value::Object(m) => m,
            _ => unreachable!(),
        };
        let two = |persona_issuer: Option<&str>| HandlerGraphqlTokenClaims {
            issuer_trust: Some(IssuerTrust {
                allow: vec!["https://a.example".into(), "https://b.example".into()],
                suffix: None,
            }),
            token_persona_claim: Some("role".into()),
            persona_issuer: persona_issuer.map(Into::into),
            ..Default::default()
        };
        let trust = |cfg: &HandlerGraphqlTokenClaims, iss: &str| {
            sealed_issuer_for(cfg, &claims(iss)).map(|i| (i.issuer, i.trust))
        };
        // Bound to A: A's roles are unambiguous; B (equally trusted) can never yield a persona.
        let bound = two(Some("https://a.example"));
        assert_eq!(
            trust(&bound, "https://a.example"),
            Some(("https://a.example".into(), Single))
        );
        assert_eq!(
            trust(&bound, "https://b.example"),
            Some(("https://b.example".into(), Multi))
        );
        // Unbound multi-issuer trust (refused at apply; the runtime backstop): every issuer is multi.
        assert_eq!(trust(&two(None), "https://a.example").unwrap().1, Multi);
        // Single-issuer trust: single.
        let single = HandlerGraphqlTokenClaims {
            issuer: "https://a.example".into(),
            ..Default::default()
        };
        assert_eq!(trust(&single, "https://a.example").unwrap().1, Single);
        // A token with no `iss` under single-issuer trust is sealed as THE configured issuer.
        assert_eq!(
            sealed_issuer_for(&single, &serde_json::Map::new()).map(|i| (i.issuer, i.trust)),
            Some(("https://a.example".to_string(), Single))
        );
        // … never under multi-issuer trust, and a present-but-unusable `iss` is never replaced.
        assert!(sealed_issuer_for(&two(None), &serde_json::Map::new()).is_none());
        let empty_iss = match serde_json::json!({ "iss": "" }) {
            serde_json::Value::Object(m) => m,
            _ => unreachable!(),
        };
        assert!(sealed_issuer_for(&single, &empty_iss).is_none());
    }

    /// The persona extractor (PLAN-async-persona / Backend C3): a SINGLE scalar only — a string, or a
    /// one-element array of one string. Everything else (absent / empty array / multi-element array /
    /// non-string / object / number) is ABSENT (no widening, no ambiguous multi-role). This is
    /// distinct from `scalar_to_sql`, which returns `None` on any array and accepts non-strings.
    #[test]
    fn persona_from_claims_takes_only_a_single_scalar_role() {
        let claims = |v: serde_json::Value| -> serde_json::Map<String, serde_json::Value> {
            match v {
                serde_json::Value::Object(m) => m,
                _ => unreachable!(),
            }
        };
        // A JSON string ⇒ that string.
        assert_eq!(
            persona_from_claims(
                &claims(serde_json::json!({ "role": "Integration" })),
                "role"
            ),
            Some("Integration".to_string())
        );
        // A one-element string array ⇒ the sole element.
        assert_eq!(
            persona_from_claims(&claims(serde_json::json!({ "role": ["Staff"] })), "role"),
            Some("Staff".to_string())
        );
        // Absent claim ⇒ None.
        assert_eq!(
            persona_from_claims(&claims(serde_json::json!({ "other": "x" })), "role"),
            None
        );
        // Empty array ⇒ None (not a single scalar).
        assert_eq!(
            persona_from_claims(&claims(serde_json::json!({ "role": [] })), "role"),
            None
        );
        // Multi-element array ⇒ None (a role is one value; no widening to a set).
        assert_eq!(
            persona_from_claims(
                &claims(serde_json::json!({ "role": ["Integration", "Staff"] })),
                "role"
            ),
            None
        );
        // A one-element NON-string array ⇒ None (a role is a string).
        assert_eq!(
            persona_from_claims(&claims(serde_json::json!({ "role": [42] })), "role"),
            None
        );
        // A number / object / bool ⇒ None (not a string scalar).
        assert_eq!(
            persona_from_claims(&claims(serde_json::json!({ "role": 7 })), "role"),
            None
        );
        assert_eq!(
            persona_from_claims(&claims(serde_json::json!({ "role": { "n": "x" } })), "role"),
            None
        );
    }
}

/// Standalone-function blob-upload minting (S3 external ingress): a top-level function has no single
/// host-routed site, so it names one in its config (`blob_upload_site`). These tests drive the REAL
/// [`build_function_bindings`] path — the same one a guest sees — and assert:
///   - a valid `blob_upload_site` that EXISTS in the function's host-forced project ⇒ the `blob-upload`
///     binding is attached with the project + site HOST-FORCED (a mint's session token carries them,
///     the WIT surface has no project/site parameter);
///   - `blob_upload_site` unset ⇒ NO binding (fail-closed `no-resolved-site`);
///   - `blob_upload_site` naming a site that does NOT exist in the project ⇒ NO binding (the
///     cross-/non-existent-site case, fail-closed);
///   - the project is host-forced from the invocation, never the config-declared site's home — a
///     function in project `shop` mints only under `hblob/shop/…`.
#[cfg(all(test, feature = "handlers", feature = "blob-upload"))]
mod blob_upload_function_tests {
    use super::*;
    use crate::tests::MemStorage;
    use boatramp_core::cose::{LocalSigner, Signer, TokenAlg, verify_s3_session};
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::function::FunctionConfig;
    use boatramp_core::kv::{KvStore, MemoryKv};
    use boatramp_handlers::{HandlerEngine, Limits, UploadConstraints, UploadPerm, UploadTarget};

    /// A fixed 32-byte ingress root so the minter + a verify share the same derived-secret material.
    const ROOT: [u8; 32] = [0x3c; 32];

    /// Wire a runtime with the blob-upload mint config + a fleet signer, and deploy the given
    /// `(project, site)` pairs so their site pointers exist (what `site_pointer_exists` probes).
    /// Returns the runtime, deploy store, and the signer (for verifying a minted token).
    async fn runtime_with_sites(
        sites: &[(&str, &str)],
    ) -> (HandlerRuntime, DeployStore, Arc<dyn Signer>) {
        use boatramp_core::config::{HandlersSiteConfig, SiteConfig};

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        // A deployed site = a written site-config pointer (`project/<proj>/site/<site>`), in a
        // created project.
        for (project, _) in sites {
            crate::tests::create_projects(&kv, &[project]).await;
        }
        for (project, site) in sites {
            deploy
                .set_site_config(
                    ProjectRef::new(project),
                    site,
                    &SiteConfig {
                        handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        rt.set_session_signer(signer.clone());
        rt.set_blob_upload_minting(crate::blob_upload_minter::mint_config(
            crate::s3_ingress::credential::S3IngressSecret::from_bytes(&ROOT).unwrap(),
            "http://127.0.0.1:9000".into(),
            600,             // TTL ceiling
            Some(1_000_000), // max-bytes ceiling
        ));
        (rt, deploy, signer)
    }

    /// A standalone function config that imports `blob-upload:write`, allows the `photos` container,
    /// and names `blob_upload_site` (or `None`).
    fn fn_config(blob_upload_site: Option<&str>) -> FunctionConfig {
        FunctionConfig {
            imports: vec!["blob-upload:write".into()],
            upload_containers: vec!["photos".into()],
            blob_upload_site: blob_upload_site.map(str::to_owned),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_declared_site_that_exists_in_the_project_mints_with_project_and_site_host_forced() {
        // The function runs in project `shop` and declares `blob_upload_site = "blog"`, which is a
        // deployed site in `shop`. The binding is attached; a mint's session token carries the
        // host-forced (shop, blog) — the guest named neither.
        let (rt, _deploy, signer) = runtime_with_sites(&[("shop", "blog")]).await;
        let inner = rt.inner.as_ref().unwrap();
        let config = fn_config(Some("blog"));

        let bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/uploader",
            "fn/uploader",
            &config,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("bindings build");

        let binding = bindings
            .blob_upload()
            .expect("a valid, existing declared site attaches the blob-upload binding");
        let creds = binding
            .mint(
                "photos",
                UploadTarget::Key("avatars/u.jpg".into()),
                vec![UploadPerm::Put],
                UploadConstraints::default(),
                300,
            )
            .await
            .expect("an in-allowlist put mint succeeds");
        // A single-key/put mint returns a presigned PUT whose URL targets the container/key path-style.
        let url = match &creds {
            boatramp_handlers::MintedCredentials::PresignedPut(p) => p.url.clone(),
            other => panic!("expected a presigned-put for a single-key/put mint, got {other:?}"),
        };
        assert!(
            url.contains("/photos/avatars/u.jpg"),
            "the presigned URL targets the container/key path-style: {url}"
        );

        // A prefix/multipart mint returns temp-credentials with a session token; assert the
        // host-forced scope directly on that shape (a fresh multipart-capable binding).
        let multipart_config = FunctionConfig {
            imports: vec!["blob-upload:multipart".into()],
            upload_containers: vec!["photos".into()],
            blob_upload_site: Some("blog".into()),
            ..Default::default()
        };
        let mp_bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/uploader",
            "fn/uploader",
            &multipart_config,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("bindings build");
        let mp = mp_bindings
            .blob_upload()
            .expect("multipart binding attached");
        let mp_creds = mp
            .mint(
                "photos",
                UploadTarget::Prefix("ingest".into()),
                vec![UploadPerm::Multipart],
                UploadConstraints {
                    require_sha256: true,
                    ..Default::default()
                },
                300,
            )
            .await
            .expect("a prefix/multipart mint succeeds");
        let token = match &mp_creds {
            boatramp_handlers::MintedCredentials::TempCredentials(t) => t.session_token.clone(),
            other => panic!("expected temp-credentials for a prefix/multipart mint, got {other:?}"),
        };
        let session = verify_s3_session(&token, &signer.public_key(), 0).expect("token verifies");
        assert_eq!(
            session.scope.project, "shop",
            "project host-forced from the invocation (the guest never named it)"
        );
        assert_eq!(
            session.scope.site, "blog",
            "site host-forced from the function's config-declared, project-validated blob_upload_site"
        );
        assert_eq!(session.scope.container, "photos");
    }

    #[tokio::test]
    async fn an_unset_blob_upload_site_attaches_no_binding() {
        // No `blob_upload_site` ⇒ a standalone function has no single resolved site ⇒ fail-closed: no
        // binding is attached, so every `mint` is `no-resolved-site` / `access-denied`.
        let (rt, _deploy, _signer) = runtime_with_sites(&[("shop", "blog")]).await;
        let inner = rt.inner.as_ref().unwrap();
        let config = fn_config(None);

        let bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/uploader",
            "fn/uploader",
            &config,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("bindings build");
        assert!(
            bindings.blob_upload().is_none(),
            "an unset blob_upload_site must not attach the mint binding (fail-closed)"
        );
    }

    #[tokio::test]
    async fn a_declared_site_absent_from_the_project_attaches_no_binding() {
        // `blob_upload_site = "blog"` but `blog` exists only in a DIFFERENT project (`other`), not in
        // this function's host-forced project (`shop`). The `site_pointer_exists(shop, blog)` probe
        // fails ⇒ no binding. A function can never mint for a site outside its own project.
        let (rt, _deploy, _signer) = runtime_with_sites(&[("other", "blog")]).await;
        let inner = rt.inner.as_ref().unwrap();
        let config = fn_config(Some("blog"));

        let bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/uploader",
            "fn/uploader",
            &config,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("bindings build");
        assert!(
            bindings.blob_upload().is_none(),
            "a site that does not exist in the function's own project must not attach the binding \
             (cross-/non-existent-site fail-closed)"
        );

        // And a site that exists in NEITHER project is likewise refused.
        let ghost = fn_config(Some("ghost-site"));
        let ghost_bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/uploader",
            "fn/uploader",
            &ghost,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("bindings build");
        assert!(
            ghost_bindings.blob_upload().is_none(),
            "a non-existent site must not attach the binding (fail-closed)"
        );
    }
}

/// Security HIGH-1 / MEDIUM-1: the plain `wasi:blobstore` capability carries per-tenant blob assets,
/// so it is a **Dimension-0 tenant-scoped data capability** exactly like sql/orm. These drive the REAL
/// [`build_function_bindings`] path (the same one a guest sees) and assert:
///   - HIGH-1: a blob-only importer (no sql/orm) with NO tenancy on a strict multi-tenant posture is
///     REFUSED — closing the hole where a blob-only GC sweep slipped through as permissive and could
///     `open("assets-<other-tid>")`;
///   - HIGH-1 positive: a `Scoped` declaration + a `{tenant}` allowlist binds successfully;
///   - MEDIUM-1: an explicit `Tenancy::Disabled` is a legal single-tenant declaration — attached (not
///     refused) and permissive (not denied).
///
/// The confinement behavior itself (own `assets-<tid>` opens, `assets-<other>` refused) is unit-tested
/// in `boatramp-handlers::bindings::blobstore` — `BlobBinding`'s fields are crate-private there, so the
/// dispatch-level tests assert the Dimension-0 gate + binding attachment, not the prefix decision.
#[cfg(all(test, feature = "handlers"))]
mod blobstore_dimension0_tests {
    use super::*;
    use crate::tests::MemStorage;
    use boatramp_core::config::{HandlersSiteConfig, SiteConfig};
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::function::FunctionConfig;
    use boatramp_core::kv::{KvStore, MemoryKv};
    use boatramp_core::sql::SqlValue;
    use boatramp_core::tenancy::{AccessMode, ScopeAxis, Tenancy, TenantSource};
    use boatramp_handlers::{HandlerEngine, Limits, ScopeFact};

    /// A runtime with one deployed site under the STRICT multi-tenant posture (the default).
    async fn runtime_with_site(project: &str, site: &str) -> HandlerRuntime {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        deploy
            .set_site_config(
                ProjectRef::new(project),
                site,
                &SiteConfig {
                    handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        rt.set_tenancy_posture(true, false); // require_declaration = true (strict)
        rt
    }

    /// A function that imports ONLY the plain `wasi:blobstore` (no sql/orm), with the given tenancy +
    /// `blobstore_containers` allowlist.
    fn blob_config(tenancy: Option<Tenancy>, allowlist: &[&str]) -> FunctionConfig {
        FunctionConfig {
            imports: vec!["wasi:blobstore".into()],
            tenancy,
            blobstore_containers: allowlist.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        }
    }

    fn scoped() -> Tenancy {
        Tenancy::Scoped {
            column: "tenant_id".into(),
            sources: vec![TenantSource::Domain],
            read: AccessMode::Own,
            write: AccessMode::Own,
            exceed_site_ceiling: false,
            unscoped_writes: Vec::new(),
            on_unresolved: boatramp_core::tenancy::OnUnresolved::Deny,
        }
    }

    /// A standalone top-level function that imports ONLY the gated `wasi:sockets` capability, with the
    /// given outbound-TCP `egress_allowlist`.
    fn sockets_config(imports: &[&str], allowlist: &[&str]) -> FunctionConfig {
        FunctionConfig {
            imports: imports.iter().map(|s| (*s).to_string()).collect(),
            egress_allowlist: allowlist.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        }
    }

    /// PLAN-handler-tcp-egress — the STANDALONE top-level function lane. `build_function_bindings`
    /// attaches the function's `egress_allowlist` to the bindings ONLY when it is granted
    /// `wasi:sockets` (declares the import) — the deny-by-default wiring for the lane `function_runtime`
    /// serves. The engine's connect-only + allowlist + SSRF-floor + posture checks then apply
    /// unchanged (proven lane-agnostically by the handlers-crate `TCP-EGRESS ALLOWLIST OK` gate); this
    /// asserts the SERVER-side wiring that feeds them.
    #[tokio::test]
    async fn standalone_function_sockets_grant_attaches_the_egress_allowlist() {
        let rt = runtime_with_site("shop", "blog").await;
        let inner = rt.inner.as_ref().unwrap();

        // Granted (imports `wasi:sockets`) + non-empty allowlist ⇒ attached verbatim.
        let granted = sockets_config(
            &["wasi:sockets"],
            &["imap.example.com:993", "10.0.0.5:5432"],
        );
        let bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/mail",
            "fn/mail",
            &granted,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("a sockets-only function builds");
        assert_eq!(
            &*bindings.egress_allowlist(),
            &[
                "imap.example.com:993".to_string(),
                "10.0.0.5:5432".to_string()
            ],
            "a wasi:sockets-granted standalone function must carry its egress_allowlist"
        );

        // NOT granted (no `wasi:sockets` import) ⇒ deny-all: the allowlist is NOT attached even though
        // it is present in config. The engine then keeps the socket host deny-all default.
        let ungranted = sockets_config(&[], &["imap.example.com:993"]);
        let bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/x",
            "fn/x",
            &ungranted,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("an import-less function builds");
        assert!(
            bindings.egress_allowlist().is_empty(),
            "an ungranted standalone function must carry NO socket allowlist (deny-all)"
        );
    }

    /// BR-REQ-2 SESSION egress PARITY gate (marker `SESSION EGRESS PARITY OK`). A session component
    /// now gets the SAME gated egress a handler does: its synthesized `FunctionConfig` carries BOTH the
    /// static `egress_allowlist` and the runtime-host `dynamic_egress_hosts` through the REAL
    /// `session_serve::session_egress_fields` synthesis + the REAL `build_function_bindings`, so the
    /// engine's `TcpEgressHost` runs the IDENTICAL `resolve_and_gate_tcp_egress` gate (static IP path +
    /// `is_global_ip` SSRF floor + the `allow_guest_tcp_egress`/`allow_guest_dynamic_egress` postures +
    /// the `dynamic_egress_hosts` runtime-host validation) a handler's dial gets — the dial-DECISION is
    /// proven lane-agnostically by the handlers-crate `TCP-EGRESS ALLOWLIST OK` / `DYNAMIC EGRESS GATE OK`
    /// gates (the session feeds the same Bindings into the same host); THIS proves the SERVER-side
    /// threading that feeds them. MUTATION-VERIFIED: re-run under `BOATRAMP_TCPEGRESS_MUTATION=
    /// drop_session_egress`, which reverts `session_egress_fields` to the old `..Default::default()`
    /// deny-all, and the granted assertions below go RED — proving the session's allowlist is
    /// load-bearing, not a silent no-op.
    #[cfg(feature = "session")]
    #[tokio::test]
    async fn session_egress_parity_gate() {
        let rt = runtime_with_site("shop", "blog").await;
        let inner = rt.inner.as_ref().unwrap();

        // Synthesize the session's FunctionConfig egress fields EXACTLY as `dispatch_session` does.
        let (egress, dynamic) = crate::session_serve::session_egress_fields(
            &[
                "imap.example.com:993".to_string(),
                "10.0.0.5:5432".to_string(),
            ],
            &["*.okta.com:443".to_string()],
        );
        let granted = FunctionConfig {
            imports: vec!["wasi:sockets".into()],
            egress_allowlist: egress,
            dynamic_egress_hosts: dynamic,
            ..Default::default()
        };
        let bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/session/ws",
            "session/ws",
            &granted,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("a wasi:sockets-granted session builds its bindings");

        // PARITY: the session's static + dynamic allowlists thread verbatim into the Bindings the
        // `TcpEgressHost` consumes. Under `drop_session_egress` these are empty → these go RED.
        assert_eq!(
            &*bindings.egress_allowlist(),
            &[
                "imap.example.com:993".to_string(),
                "10.0.0.5:5432".to_string()
            ],
            "a session must carry its static egress_allowlist (handler parity)"
        );
        assert_eq!(
            &*bindings.dynamic_egress_hosts(),
            &["*.okta.com:443".to_string()],
            "a session must carry its dynamic_egress_hosts (handler parity)"
        );

        // Deny-by-default: a session WITHOUT the `wasi:sockets` grant carries NO allowlist — the engine
        // keeps the socket host deny-all, exactly like an ungranted handler/function.
        let (e2, d2) = crate::session_serve::session_egress_fields(
            &["imap.example.com:993".to_string()],
            &["*.okta.com:443".to_string()],
        );
        let ungranted = FunctionConfig {
            imports: vec![],
            egress_allowlist: e2,
            dynamic_egress_hosts: d2,
            ..Default::default()
        };
        let b2 = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/session/x",
            "session/x",
            &ungranted,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("an import-less session builds");
        assert!(
            b2.egress_allowlist().is_empty() && b2.dynamic_egress_hosts().is_empty(),
            "an ungranted session must carry NO egress allowlist (deny-all)"
        );

        println!("SESSION EGRESS PARITY OK");
    }

    /// Item 1 — EDGE plumbing. Drives the REAL `make_scoped` (behind `scoped`/`scoped_with_pass`) →
    /// `inherited_fn_tenant` — the SAME construction `invoke`/`invoke_streaming` use to build the
    /// `FnTenant::Inherited` carried down a /graphql gateway (or in-process fan-out) edge. NOT a
    /// re-implementation: severing `scoped_with_pass`'s flag, `make_scoped`, or `inherited_fn_tenant`
    /// (dropping `caller_pass_unresolved`) turns this RED. A gateway edge carries pass; `scoped`
    /// (every non-gateway caller) does not.
    #[test]
    fn gateway_pass_carries_through_the_invoker_into_the_invoke_fn_tenant() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let base = FunctionInvoker::new(DeployStore::new(storage, kv), std::sync::Weak::new());

        let pass = base.make_scoped(ProjectRef::new("shop"), Vec::new(), None, true);
        assert!(
            matches!(pass.inherited_fn_tenant(), FnTenant::Inherited(_, _, true)),
            "a gateway edge (scoped_with_pass …, true) must carry pass into the FnTenant invoke builds"
        );
        let plain = base.make_scoped(ProjectRef::new("shop"), Vec::new(), None, false);
        assert!(
            matches!(
                plain.inherited_fn_tenant(),
                FnTenant::Inherited(_, _, false)
            ),
            "a non-gateway edge (scoped) must NOT carry pass"
        );
        println!("GATEWAY PASS OK (edge)");
    }

    /// Item 1 — CONSUME arm. Drives the REAL `resolve_inherited_tenancy` + `apply_gateway_pass` (the
    /// production arm in `build_function_bindings`), NOT a mirror. For an UNRESOLVED caller (empty
    /// inherited facts) against a subgraph route declaring `on_unresolved: Deny`: `gateway_pass=true`
    /// sets `pass_unresolved` (→ its OWN read confines to zero rows via the leaf confiner, which the
    /// boatramp-handlers `on_unresolved_pass_confinement_gate_*` prove RED under
    /// `BOATRAMP_PASS_MUTATION=deny_pass`); `gateway_pass=false` leaves it fail-closed. Severing
    /// `apply_gateway_pass` turns the `true` case RED. Never widens (read-axis-only, inert once a
    /// principal resolves; writes always deny).
    #[test]
    fn gateway_pass_confines_an_unresolved_deny_subgraph_instead_of_refusing() {
        let tenancy = scoped(); // on_unresolved: Deny
        let resolve = |gateway_pass: bool| {
            let posture = crate::tenant_resolve::TenantPosture {
                require_declaration: false,
                allow_cross_tenant: false,
            };
            let resolved = crate::tenant_resolve::resolve_inherited_tenancy(
                Some(&tenancy),
                true,
                posture,
                Vec::new(), // unresolved caller: empty inherited facts
            )
            .expect("inherited tenancy resolves for a declared scoped route");
            apply_gateway_pass(resolved, gateway_pass)
        };
        assert!(
            resolve(true).is_some_and(|h| h.pass_unresolved()),
            "gateway pass must confine an unresolved Deny subgraph to zero rows, not refuse"
        );
        assert!(
            resolve(false).is_some_and(|h| !h.pass_unresolved()),
            "no gateway pass → the subgraph stays fail-closed"
        );
        println!("GATEWAY PASS OK (consume)");
    }

    #[tokio::test]
    async fn blob_only_undeclared_tenancy_is_refused_under_strict_posture() {
        let rt = runtime_with_site("shop", "blog").await;
        let inner = rt.inner.as_ref().unwrap();
        let config = blob_config(None, &[]);
        // `Bindings` is not `Debug`, so match rather than `expect_err`.
        let msg = match build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/gc",
            "fn/gc",
            &config,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        {
            Ok(_) => panic!(
                "a blob-only importer with no tenancy must be refused under the strict posture"
            ),
            Err(e) => e.to_string(),
        };
        assert!(
            msg.contains("wasi:blobstore") && msg.contains("no tenancy"),
            "the refusal must name blobstore + the missing tenancy decision: {msg}"
        );
    }

    #[tokio::test]
    async fn blob_scoped_with_allowlist_attaches_the_binding() {
        let rt = runtime_with_site("shop", "blog").await;
        let inner = rt.inner.as_ref().unwrap();
        let config = blob_config(Some(scoped()), &["assets-{tenant}"]);
        let own = vec![ScopeFact {
            axis: ScopeAxis::Tenant,
            value: SqlValue::Text("firm-a".into()),
        }];
        let bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/api",
            "fn/api",
            &config,
            0,
            &FnTenant::Inherited(own, None, false),
            None,
            None,
            None,
        )
        .await
        .expect("a scoped blob importer with an allowlist binds");
        assert!(
            bindings.blobstore().is_some(),
            "the blobstore binding must be attached for a declared, scoped importer"
        );
    }

    #[tokio::test]
    async fn blob_disabled_tenancy_binds_permissive_not_denied() {
        let rt = runtime_with_site("shop", "blog").await;
        let inner = rt.inner.as_ref().unwrap();
        let config = blob_config(Some(Tenancy::Disabled), &[]);
        let bindings = build_function_bindings(
            inner,
            ProjectRef::new("shop"),
            "shop/fn/tool",
            "fn/tool",
            &config,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("an explicitly-Disabled blob importer is declared, so it must not be refused");
        assert!(
            bindings.blobstore().is_some(),
            "a Disabled (single-tenant) blob importer keeps its binding (permissive), not denied"
        );
    }

    /// #13 END-TO-END (marker `CONSUMER SITE BLOB OK`) — a `routing.consumers` bus consumer, built
    /// via the REAL scheduler consumer-binding path ([`crate::handler_dispatch::ConsumerRebuild`],
    /// the exact call `scheduler::tick` makes), binds its plain `wasi:blobstore` at the SITE dispatch
    /// scope (`project.qualified(site)`), so it reads/writes the EXACT site container
    /// `hblob/{project-qualified-site}/{container}/` that a same-site HTTP handler (JMAP/IMAP) and a
    /// `compute bind-blob --site` producer use — the blob analog of `--bind sql`. The edge writes the
    /// message body to that container; this proves the consumer resolves the SAME key and reads the
    /// SAME bytes back (NOT a function-private `fn/<name>` namespace). Imports only `wasi:blobstore`
    /// + `blobstore_containers: ["mail"]` + `tenancy: disabled` — exactly mailroom's `consumer-delivery`
    /// shape, so adding those three to its config lets it drop the inline `raw_b64` body-on-the-wire.
    #[tokio::test]
    async fn consumer_reads_the_site_blob_container_end_to_end() {
        use crate::handler_dispatch::ConsumerRebuild;
        use futures::StreamExt;

        let project = ProjectRef::new("mailroom-prod");
        let site = "mailroom";
        let rt = runtime_with_site("mailroom-prod", site).await;
        let inner = rt.inner.as_ref().unwrap();

        // The consumer's blob scope IS the site dispatch scope — `project.qualified(site)`, proven
        // equal to `scheduler::consumer_dispatch_scope(project, site)` by the scheduler scope gate,
        // and byte-identical to both the HTTP-handler blob scope and the `compute bind-blob --site`
        // producer prefix.
        let scope = project.qualified(site);
        // The site grants `wasi:blobstore` in its `[handlers].allow_imports` ceiling — build_bindings
        // grants a capability only when BOTH the component imports it AND the site allows it (the same
        // least-privilege ceiling that gates `sql`/`wasi:messaging`). This is the one config addition
        // a site needs so its consumer may bind the shared blob container.
        let site_cfg = HandlersSiteConfig::builder()
            .enabled(true)
            .allow_imports(vec!["wasi:blobstore".to_string()])
            .build();

        // The edge / `compute bind-blob --site mailroom --container mail` producer wrote the body
        // here — the exact key a JMAP/IMAP handler reads it back from.
        let storage = inner.blob_backends.backend(project);
        let body_key = format!("hblob/{scope}/mail/body.eml");
        let body = b"Subject: hello\r\n\r\nthe body the consumer must classify".to_vec();
        {
            let seed = body.clone();
            let stream: boatramp_core::ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(seed)) }).boxed();
            storage
                .put(&body_key, stream, boatramp_core::PutMeta::default())
                .await
                .expect("seed the site `mail` container (producer/edge write)");
        }

        // Build the consumer's bindings via the REAL scheduler consumer path.
        let imports = vec!["wasi:blobstore".to_string()];
        let containers = vec!["mail".to_string()];
        let tenancy = Tenancy::Disabled;
        let rebuild = ConsumerRebuild {
            inner,
            project,
            site,
            scope: &scope,
            imports: &imports,
            site_handlers: &site_cfg,
            tenancy: Some(&tenancy),
            token_claims: None,
            stats_topics: &[],
            tenant_secret_names: &[],
            upload_containers: &[],
            blobstore_containers: &containers,
            egress_allowlist: &[],
            dns_publish_zones: &[],
            dynamic_dns_zones: &[],
            dns_publish_ns_targets: &[],
            secret_allowlist: &[],
        };
        let bindings = rebuild
            .bindings_for(None)
            .await
            .expect("a consumer importing wasi:blobstore + blobstore_containers builds");
        let blob = bindings
            .blobstore()
            .expect("the consumer's wasi:blobstore is bound at the site scope");

        // The consumer resolves the SAME site-container key the producer wrote (NOT `fn/<name>`).
        let (resolved_storage, key) = blob
            .resolve_blob_ref("mail", "body.eml")
            .expect("the site `mail` container is permitted for the consumer");
        assert_eq!(
            key, body_key,
            "the consumer must resolve the site container key \
             `hblob/{{project-qualified-site}}/mail/body.eml`, not a function-private `fn/<name>` one"
        );

        // …and reads back the SAME bytes the edge wrote — the capability #13 asks for, already present.
        let got = resolved_storage
            .get(&key)
            .await
            .expect("read the body back through the consumer's bound blobstore");
        let mut buf = Vec::new();
        let mut stream = got.body;
        while let Some(chunk) = stream.next().await {
            buf.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            buf, body,
            "the consumer read the exact body the edge wrote to the site `mail` container"
        );
        println!("CONSUMER SITE BLOB OK");
    }

    /// #13 FUNCTION-PATH symmetry (marker `FUNCTION BLOB SITE OK`) — a STANDALONE bus-triggered
    /// function (the `build_function_bindings` / `FnTenant::Durable` path, the one genuinely
    /// fn-private) with `blob_site` set binds its `wasi:blobstore` at the NAMED site's shared scope
    /// (`hblob/{project-qualified-site}/{container}/`) and reads back the EXACT bytes a site handler /
    /// `compute bind-blob --site` producer wrote — the blob analog of binding a shared `sql` database
    /// by name. Gated like the consumer path: the function imports `wasi:blobstore` AND the named site
    /// grants it in `[handlers].allow_imports`; the `blobstore_containers` allowlist + `validate_object_key`
    /// screening still apply. Absent `blob_site` ⇒ the fn-private scope (no regression). Mutation-
    /// verified: `BOATRAMP_BLOBSITE_MUTATION=bare_scope` drops the site-qualification → the resolved key
    /// diverges from the producer key → RED.
    #[tokio::test]
    async fn standalone_function_blob_site_reads_the_site_blob_container_end_to_end() {
        use boatramp_core::function::FunctionConfig;
        use futures::StreamExt;

        let project = ProjectRef::new("mailroom-prod");
        let site = "mailroom";

        // A runtime whose `mailroom` site GRANTS wasi:blobstore in its allow_imports ceiling (the
        // consent a `blob_site` function needs) — mirrors `runtime_with_site` with the ceiling set.
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        deploy
            .set_site_config(
                project,
                site,
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .allow_imports(vec!["wasi:blobstore".to_string()])
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        rt.set_tenancy_posture(true, false);
        let inner = rt.inner.as_ref().unwrap();

        // The edge / `compute bind-blob --site mailroom --container mail` producer wrote the body here.
        let backend = inner.blob_backends.backend(project);
        let body_key = format!("hblob/{}/mail/body.eml", project.qualified(site));
        let body = b"Subject: hi\r\n\r\ndelivery body for the worker".to_vec();
        {
            let seed = body.clone();
            let stream: boatramp_core::ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(seed)) }).boxed();
            backend
                .put(&body_key, stream, boatramp_core::PutMeta::default())
                .await
                .expect("seed the site `mail` container (producer/edge write)");
        }

        // A STANDALONE bus-triggered function binding the mailroom site's `mail` container.
        let config = FunctionConfig {
            imports: vec!["wasi:blobstore".to_string()],
            blob_site: Some(site.to_string()),
            blobstore_containers: vec!["mail".to_string()],
            tenancy: Some(Tenancy::Disabled),
            ..Default::default()
        };
        let bindings = build_function_bindings(
            inner,
            project,
            "mailroom-prod/fn/delivery",
            "fn/delivery",
            &config,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("a standalone function with blob_site builds");
        let blob = bindings
            .blobstore()
            .expect("blob_site attaches the blobstore binding at the site scope");
        let (resolved, key) = blob
            .resolve_blob_ref("mail", "body.eml")
            .expect("the site `mail` container resolves for the blob_site function");
        assert_eq!(
            key, body_key,
            "blob_site binds the SITE container key (hblob/{{project-qualified-site}}/mail/…), not the \
             function-private fn/<name> namespace"
        );
        let got = resolved
            .get(&key)
            .await
            .expect("read the body back through the blob_site binding");
        let mut buf = Vec::new();
        let mut stream = got.body;
        while let Some(chunk) = stream.next().await {
            buf.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            buf, body,
            "the blob_site function read the exact bytes the producer wrote to the site container"
        );

        // WITHOUT blob_site the SAME function binds its PRIVATE fn scope — proving blob_site is what
        // moves the scope (and that the default is unchanged, no regression).
        let private = FunctionConfig {
            blob_site: None,
            ..config.clone()
        };
        let pb = build_function_bindings(
            inner,
            project,
            "mailroom-prod/fn/delivery",
            "fn/delivery",
            &private,
            0,
            &FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .expect("the same function without blob_site builds");
        let (_s, pkey) = pb
            .blobstore()
            .expect("fn-private blobstore still binds")
            .resolve_blob_ref("mail", "body.eml")
            .expect("the fn-private `mail` container resolves");
        assert_eq!(
            pkey, "hblob/mailroom-prod/fn/delivery/mail/body.eml",
            "absent blob_site ⇒ the function-private fn/<name> blob scope (no regression)"
        );
        assert_ne!(
            pkey, body_key,
            "the fn-private namespace must NOT collide with the site container"
        );
        println!("FUNCTION BLOB SITE OK");
    }

    /// **v0.8.0 mutation-verified blob Dimension-0 gate** (marker `BLOB DIMENSION-0 GATE OK`). Drives
    /// the REAL [`build_function_bindings`] path and asserts the HIGH-1/MEDIUM-1 bind-time invariants:
    /// `wasi:blobstore` is a tenant-scoped data capability, so under the strict multi-tenant posture an
    /// UNDECLARED blob-only importer is refused (HIGH-1, the release-blocker), a declared `Scoped`
    /// importer with an allowlist binds, and an explicit `Disabled` importer binds permissive
    /// (MEDIUM-1). Anti-hollow (the #503 convention): a clean run passes + prints the marker; the CI
    /// job re-runs under each `BOATRAMP_BLOBDIM0_MUTATION`, which FLIPS one expectation to the insecure
    /// outcome so the real code makes the gate FAIL. No production mutation seam.
    /// - `undeclared_binds` — expect a blob-only undeclared importer under the strict posture to BIND
    ///   → the real Dimension-0 refusal fails it (proves HIGH-1 is closed).
    /// - `disabled_refused` — expect an explicit `Disabled` importer to be REFUSED → the real code
    ///   binds it → fails it (proves `Disabled` is a legal single-tenant declaration, MEDIUM-1).
    /// - `scoped_refused` — expect a declared `Scoped`+allowlist importer to be REFUSED → the real
    ///   code binds it → fails it (proves the positive path is real, not vacuous).
    #[tokio::test]
    async fn blob_dimension0_gate() {
        let mutation = std::env::var("BOATRAMP_BLOBDIM0_MUTATION").unwrap_or_default();
        let m = |name: &str| mutation == name;
        let rt = runtime_with_site("shop", "blog").await;
        let inner = rt.inner.as_ref().unwrap();

        // HIGH-1: a blob-only importer with NO tenancy under the strict posture ⇒ refused.
        {
            let config = blob_config(None, &[]);
            let res = build_function_bindings(
                inner,
                ProjectRef::new("shop"),
                "shop/fn/gc",
                "fn/gc",
                &config,
                0,
                &FnTenant::Background,
                None,
                None,
                None,
            )
            .await;
            if m("undeclared_binds") {
                assert!(
                    res.is_ok(),
                    "MUTATION undeclared_binds: a blob-only undeclared importer was expected to bind, \
                     but the real Dimension-0 gate refused it (HIGH-1 closed)"
                );
            } else {
                assert!(
                    res.is_err(),
                    "a blob-only importer with no tenancy MUST be refused under the strict posture"
                );
            }
        }

        // MEDIUM-1: an explicit `Disabled` importer binds permissive (not refused).
        {
            let config = blob_config(Some(Tenancy::Disabled), &[]);
            let res = build_function_bindings(
                inner,
                ProjectRef::new("shop"),
                "shop/fn/tool",
                "fn/tool",
                &config,
                0,
                &FnTenant::Background,
                None,
                None,
                None,
            )
            .await;
            if m("disabled_refused") {
                assert!(
                    res.is_err(),
                    "MUTATION disabled_refused: a Disabled importer was expected to be refused, but \
                     the real code (correctly) binds it permissive"
                );
            } else {
                let b = res.expect("an explicit Disabled blob importer must bind (single-tenant)");
                assert!(
                    b.blobstore().is_some(),
                    "a Disabled blob importer keeps its binding (permissive), not denied"
                );
            }
        }

        // Positive path: a declared `Scoped` importer with a `{tenant}` allowlist binds.
        {
            let config = blob_config(Some(scoped()), &["assets-{tenant}"]);
            let own = vec![ScopeFact {
                axis: ScopeAxis::Tenant,
                value: SqlValue::Text("firm-a".into()),
            }];
            let res = build_function_bindings(
                inner,
                ProjectRef::new("shop"),
                "shop/fn/api",
                "fn/api",
                &config,
                0,
                &FnTenant::Inherited(own, None, false),
                None,
                None,
                None,
            )
            .await;
            if m("scoped_refused") {
                assert!(
                    res.is_err(),
                    "MUTATION scoped_refused: a declared scoped+allowlist importer was expected to be \
                     refused, but the real code binds it"
                );
            } else {
                let b = res.expect("a declared scoped blob importer with an allowlist must bind");
                assert!(
                    b.blobstore().is_some(),
                    "the blobstore binding must be attached for a declared, scoped importer"
                );
            }
        }

        println!(
            "BLOB DIMENSION-0 GATE OK: wasi:blobstore is a Dimension-0 tenant-scoped capability \
             (undeclared refused under strict posture; Disabled binds permissive; scoped+allowlist \
             binds)"
        );
    }
}

/// F2 gate: the host is the SOLE writer of `x-boatramp-verified-claims` platform-wide — the
/// invoke-request builders must STRIP any caller/guest-supplied value so it can never reach a
/// function guest (external `/api/functions/<name>/invoke` via [`prepare_invoke_request`], and every
/// internal / federation / graphql::run invoke via [`build_internal_request`]). Deleting either
/// strip turns this RED. Marker `VERIFY-CALLER INVOKE-STRIP OK`.
#[cfg(all(test, feature = "handlers"))]
mod verify_caller_invoke_strip_tests {
    use super::*;

    fn test_engine() -> boatramp_handlers::HandlerEngine {
        boatramp_handlers::HandlerEngine::new(boatramp_handlers::Limits::default(), 4).unwrap()
    }

    const VC: &str = boatramp_handlers::host_headers::VERIFIED_CLAIMS;

    /// Every host-authority header (not just verified-claims) is stripped on BOTH invoke builders,
    /// in any case — a forged `x-boatramp-stream-principal` / `-trigger` / `-egress-depth` included.
    #[tokio::test]
    async fn invoke_builders_strip_every_reserved_host_header() {
        // Hard-coded (NOT the implementation's `RESERVED`): shrinking the reserved set must go RED.
        for name in [
            "x-boatramp-verified-claims",
            "x-boatramp-verified-issuer-trust",
            "x-boatramp-stream-principal",
            "x-boatramp-trigger",
            "x-boatramp-egress-depth",
        ] {
            for spelled in [name.to_string(), name.to_ascii_uppercase()] {
                let request = axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/functions/f/invoke")
                    .header(spelled.as_str(), "forged")
                    .body(axum::body::Body::empty())
                    .unwrap();
                assert!(
                    prepare_invoke_request(&test_engine(), request)
                        .headers()
                        .get(name)
                        .is_none(),
                    "external invoke: a client-supplied {spelled} must be stripped"
                );
                let invoke = boatramp_handlers::InvokeRequest {
                    method: "GET".to_string(),
                    path: "/x".to_string(),
                    headers: vec![(spelled.clone(), b"forged".to_vec())],
                    body: Vec::new(),
                };
                assert!(
                    build_internal_request(invoke)
                        .expect("builds")
                        .headers()
                        .get(name)
                        .is_none(),
                    "internal invoke: a guest-supplied {spelled} must be dropped"
                );
            }
        }
        println!("HOST-HEADER INVOKE-STRIP OK");
    }

    #[tokio::test]
    async fn prepare_invoke_request_strips_a_client_supplied_verified_claims_header() {
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/functions/f/invoke")
            .header(VC, r#"{"sub":"attacker"}"#)
            .header(header::AUTHORIZATION, "Bearer app-token")
            .body(axum::body::Body::empty())
            .unwrap();
        let prepared = prepare_invoke_request(&test_engine(), request);
        assert!(
            prepared.headers().get(VC).is_none(),
            "a client-supplied verified-claims header must be stripped on the invoke path"
        );
        // The raw bearer is untouched (the function still verifies it itself if it wants to).
        assert!(prepared.headers().get(header::AUTHORIZATION).is_some());
    }

    #[test]
    fn build_internal_request_drops_a_guest_supplied_verified_claims_header() {
        let invoke = boatramp_handlers::InvokeRequest {
            method: "GET".to_string(),
            path: "/x".to_string(),
            headers: vec![
                (VC.to_string(), br#"{"sub":"attacker"}"#.to_vec()),
                ("authorization".to_string(), b"Bearer app-token".to_vec()),
            ],
            body: Vec::new(),
        };
        let request = build_internal_request(invoke).expect("builds");
        assert!(
            request.headers().get(VC).is_none(),
            "a guest-supplied verified-claims header must be dropped building the internal request"
        );
        assert!(
            request.headers().get(header::AUTHORIZATION).is_some(),
            "the forwarded bearer is preserved"
        );
        println!("VERIFY-CALLER INVOKE-STRIP OK");
    }

    /// The internal-invoke funnel (guest `invoke` + the stream authorizer) refuses a non-canonical
    /// path before any callee runs; a canonical one (query and all) builds unchanged.
    #[test]
    fn internal_invoke_refuses_non_canonical_paths() {
        let req = |path: &str| boatramp_handlers::InvokeRequest {
            method: "GET".to_string(),
            path: path.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        for bad in [
            "/partner/../admin",
            "/partner/%2e%2e/admin",
            "partner/.%2E/admin",
            "/partner/./x",
            "/partner\\admin",
            "/partner/..?x=1",
        ] {
            assert!(build_internal_request(req(bad)).is_err(), "{bad}");
        }
        let ok = build_internal_request(req("/partner/a.b/...?next=/../x")).unwrap();
        assert_eq!(ok.uri().path(), "/partner/a.b/...");
        assert_eq!(ok.uri().query(), Some("next=/../x"));
    }
}
