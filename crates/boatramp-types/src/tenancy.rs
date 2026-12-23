//! In-site tenancy configuration — the declared side of the tenant-isolation model.
//!
//! An app **opts into** in-site sub-tenancy per function/site by declaring a [`Tenancy::Scoped`]
//! block: a tenant column + a host-verified [`TenantSource`] + per-axis [`AccessMode`] grants.
//! A config with **no** [`Tenancy`] block means *undeclared*; [`Tenancy::Disabled`] means
//! *deliberately no in-site tenancy* — plain queries, where the project=database boundary is the
//! entire isolation. The distinction matters only under the `multi-tenant` operator posture,
//! which **requires** an explicit decision (`disabled` or `scoped`) so running plain is a
//! reviewed choice, never an accidental omission; `single-tenant`/`dev` treat *undeclared* as
//! `disabled` silently.
//!
//! This module carries only the wasm-clean *declaration*. Resolving the tenant **value** from the
//! source and building the injected row scope happens above (host-side), where `SqlValue` lives.

use std::collections::{BTreeMap, BTreeSet};

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

/// A self-describing buffer of one value that REFUSES a duplicate key in any map at any depth.
/// Buffering through `serde_value::Value` / `ron::Value` keeps the last of two equal keys silently
/// (`{"namespace": "a", "namespace": "b"}` → `b`), so both tenancy buffers use these instead.
struct NoDupValue(serde_value::Value);

impl<'de> Deserialize<'de> for NoDupValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = NoDupValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("any value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::I64(v)))
            }
            fn visit_u64<E>(self, v: u64) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::U64(v)))
            }
            fn visit_f64<E>(self, v: f64) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::F64(v)))
            }
            fn visit_char<E>(self, v: char) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::Char(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::String(v.to_string())))
            }
            fn visit_string<E>(self, v: String) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::String(v)))
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::Bytes(v.to_vec())))
            }
            fn visit_none<E>(self) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::Option(None)))
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<NoDupValue, D::Error> {
                let inner = NoDupValue::deserialize(d)?;
                Ok(NoDupValue(serde_value::Value::Option(Some(Box::new(
                    inner.0,
                )))))
            }
            fn visit_unit<E>(self) -> Result<NoDupValue, E> {
                Ok(NoDupValue(serde_value::Value::Unit))
            }
            fn visit_newtype_struct<D: Deserializer<'de>>(
                self,
                d: D,
            ) -> Result<NoDupValue, D::Error> {
                let inner = NoDupValue::deserialize(d)?;
                Ok(NoDupValue(serde_value::Value::Newtype(Box::new(inner.0))))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NoDupValue, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element::<NoDupValue>()? {
                    out.push(v.0);
                }
                Ok(NoDupValue(serde_value::Value::Seq(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NoDupValue, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<NoDupValue, NoDupValue>()? {
                    if let Some(old) = out.insert(k.0, v.0) {
                        let _ = old;
                        return Err(de::Error::custom("duplicate key in a tenancy value"));
                    }
                }
                Ok(NoDupValue(serde_value::Value::Map(out)))
            }
        }
        d.deserialize_any(V)
    }
}

/// The `ron::Value` twin of [`NoDupValue`], for the [`de_opt_tenancy`] bridge.
struct NoDupRon(ron::Value);

impl<'de> Deserialize<'de> for NoDupRon {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = NoDupRon;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("any value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::Number(ron::value::Number::from(v))))
            }
            fn visit_u64<E>(self, v: u64) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::Number(ron::value::Number::from(v))))
            }
            fn visit_f64<E>(self, v: f64) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::Number(ron::value::Number::from(v))))
            }
            fn visit_char<E>(self, v: char) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::Char(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::String(v.to_string())))
            }
            fn visit_string<E>(self, v: String) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::String(v)))
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::Bytes(v.to_vec())))
            }
            fn visit_none<E>(self) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::Option(None)))
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<NoDupRon, D::Error> {
                let inner = NoDupRon::deserialize(d)?;
                Ok(NoDupRon(ron::Value::Option(Some(Box::new(inner.0)))))
            }
            fn visit_unit<E>(self) -> Result<NoDupRon, E> {
                Ok(NoDupRon(ron::Value::Unit))
            }
            fn visit_newtype_struct<D: Deserializer<'de>>(
                self,
                d: D,
            ) -> Result<NoDupRon, D::Error> {
                NoDupRon::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NoDupRon, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element::<NoDupRon>()? {
                    out.push(v.0);
                }
                Ok(NoDupRon(ron::Value::Seq(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NoDupRon, A::Error> {
                let mut out = ron::Map::new();
                while let Some((k, v)) = map.next_entry::<NoDupRon, NoDupRon>()? {
                    let key_text = match &k.0 {
                        ron::Value::String(s) => format!("{s:?}"),
                        other => format!("{other:?}"),
                    };
                    if out.insert(k.0, v.0).is_some() {
                        return Err(de::Error::custom(format_args!(
                            "duplicate key {key_text} in a tenancy value"
                        )));
                    }
                }
                Ok(NoDupRon(ron::Value::Map(out)))
            }
        }
        d.deserialize_any(V)
    }
}

/// The buffered form of an internally tagged map: the value to hand the derived decode, plus every
/// key other than the tag (so the caller can refuse them beside a unit variant).
struct Tagged {
    value: serde_value::Value,
    others: Vec<String>,
    tag: &'static str,
}

impl Tagged {
    /// The decoded variant is a UNIT variant: refuse any key beside its tag. serde's derive
    /// silently ignores such keys even under `deny_unknown_fields`; this is called from an
    /// EXHAUSTIVE `match` on the decoded value (no `_` arm), so a new variant cannot compile
    /// without deciding whether it is a unit variant.
    fn unit<E: de::Error>(&self, variant: &str) -> Result<(), E> {
        match self.others.first() {
            None => Ok(()),
            Some(extra) => Err(E::custom(format_args!(
                "unknown field {extra:?}: `{}: {variant}` takes no other fields",
                self.tag
            ))),
        }
    }
}

/// Strict decode for an internally tagged enum (`tag = "<tag>"`), shared by the tenancy enums.
///
/// Reads the map the way serde's internally tagged decode does (the tag through
/// `deserialize_identifier`, so a bare RON identifier like `kind: tenant` still works; every other
/// field buffered as a self-describing value), refusing a DUPLICATE key at this level (a buffer
/// would otherwise keep the last one silently). The caller decodes the buffer with the derived
/// (`deny_unknown_fields`) impl, then refuses extra keys beside a unit variant via
/// [`Tagged::unit`].
fn strict_tagged<'de, D: Deserializer<'de>>(
    deserializer: D,
    tag: &'static str,
) -> Result<Tagged, D::Error> {
    /// The tag's variant name, read as an identifier (bare RON ident or string).
    struct TagName(String);
    impl<'de> Deserialize<'de> for TagName {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl Visitor<'_> for V {
                type Value = TagName;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("a variant name")
                }
                fn visit_str<E: de::Error>(self, v: &str) -> Result<TagName, E> {
                    Ok(TagName(v.to_string()))
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<TagName, E> {
                    std::str::from_utf8(v)
                        .map(|s| TagName(s.to_string()))
                        .map_err(|_| E::invalid_value(de::Unexpected::Bytes(v), &self))
                }
            }
            d.deserialize_identifier(V)
        }
    }

    struct StrictTagged {
        tag: &'static str,
    }
    impl<'de> Visitor<'de> for StrictTagged {
        type Value = Tagged;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "a map with a `{}` field", self.tag)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            let mut others: Vec<String> = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                let k = serde_value::Value::String(key.clone());
                if out.contains_key(&k) {
                    return Err(de::Error::custom(format_args!("duplicate field {key:?}")));
                }
                if key == self.tag {
                    let name = map.next_value::<TagName>()?.0;
                    out.insert(k, serde_value::Value::String(name));
                } else {
                    // Nested values are buffered duplicate-checked at every depth.
                    let value = map.next_value::<NoDupValue>()?.0;
                    others.push(key);
                    out.insert(k, value);
                }
            }
            Ok(Tagged {
                value: serde_value::Value::Map(out),
                others,
                tag: self.tag,
            })
        }
    }
    deserializer.deserialize_any(StrictTagged { tag })
}

/// How the host resolves an app's in-site "own" tenant for a request. Every source is
/// **host-verified** and bound once per invocation; a guest never supplies the tenant value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    tag = "kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[derive(Default)]
pub enum TenantSource {
    /// The verified JWT claim named `claim` (default `tid`), via the same JWKS/issuer machinery
    /// the GraphQL data connector uses. Authenticated console/portal paths.
    ///
    /// By default the claim's value is injected **verbatim** as the tenant key. An optional,
    /// bounded, declarative transform (v0.12.x) can instead *derive* the key from the verified
    /// claim — a single-segment [`extract`](Self::Token::extract) (a `{tenant}` path template, or a
    /// single-named-capture regex escape hatch) plus an optional per-issuer
    /// [`namespace`](Self::Token::namespace). The transform runs **only** on the already-verified
    /// claim (post-JWKS/`iss`/`exp`), is **deny-by-default** (a missing/non-string claim, a
    /// non-matching or empty extraction, or a derived key that fails the key-safety screen resolves
    /// **no** tenant — the scoped op fails closed, exactly like an unresolved token today), and is
    /// **byte-identically back-compatible** (no `extract`/`namespace` ⇒ today's verbatim behavior).
    /// It is **not** a scripting engine: the extraction is a bounded pattern evaluated host-side
    /// (see `boatramp_core::claim_extract`), validated at apply, never request-controlled.
    Token {
        #[serde(default = "default_tid_claim")]
        claim: String,
        /// Optional bounded extraction of the tenant key segment from the (string-valued) claim —
        /// a `{tenant}` path template or a single-named-capture regex. Absent ⇒ the whole claim
        /// value is the segment (verbatim, or namespaced if [`namespace`](Self::Token::namespace) is
        /// set). The extracted segment must match the ASCII key-safe alphabet **excluding** the
        /// reserved namespace delimiter (`:`); an empty or non-matching extraction denies. Elided
        /// when unset (byte-identical pre-v0.12.x round-trip).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extract: Option<ClaimExtract>,
        /// Optional **per-issuer namespace** tag. When set, the derived key is
        /// `namespace` + the host-owned reserved delimiter (`:`) + the extracted segment (e.g.
        /// `sfdc:00D…`), so keys from different IdPs can never collide **by construction**: the
        /// delimiter is reserved (the operator never writes it) and, proven at apply, it cannot
        /// appear in the extracted segment, so the (namespace, segment) split is unique. Absent ⇒
        /// no prefix (the segment is the key). Validated at apply (non-empty, key-safe, must not
        /// itself contain the delimiter). Elided when unset (byte-identical pre-v0.12.x round-trip).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
    },
    /// Derived from the already-verified request domain via its per-domain context tag
    /// ([`crate::project::DomainOwner`]'s context). Storefront / public-render paths — no
    /// app-side `Host`→slug lookup.
    Domain,
    /// A host-verifiable signed-context envelope carried on a job/message — the **async-lane "own"**
    /// (message consumers, cron, webhooks, workflow steps, fan-out workers), the async analog of
    /// `Token`. The producer's verified own-tenant is host-stamped onto the outgoing
    /// message/invoke at publish (guest-blind, [`boatramp_core::cose::mint_context`]); a consumer
    /// declaring this source resolves that tenant by verifying the envelope against the fleet anchor.
    /// A forged/expired/absent envelope resolves no value ⇒ an "own" op fails closed (never
    /// unscoped). The guest never names a tenant. Wired since v0.4.3 (producer-stamp at publish +
    /// consumer resolution in `tenant_resolve.rs`).
    SignedContext,
    /// Resolve the request tenant by UNSEALING an opaque request parameter — an AEAD-sealed **state
    /// token** (the archetype: the OIDC `state` on a PRE-AUTH SSO callback). A host op mints the
    /// token at login-start, binding the guest's OWN host-resolved tenant (the guest never names it);
    /// at the pre-auth callback — which carries no bearer, no routed-tenant domain, so no other
    /// source can resolve — this source verifies+decrypts the named `param` with the node's
    /// `[secrets]` key envelope and extracts the host-bound tenant. The tenant comes from the crypto
    /// seal, NEVER parsed from request text; a tampered / forged / expired / wrong-(project,site) /
    /// missing token resolves **no** value (fail-closed, exactly like an unresolved token). See
    /// [`boatramp_core::sealed_state`] and `PLAN-sealed-state-source`.
    SealedState {
        /// Where the sealed token rides on the request (the OIDC `state` is a `query` param on the
        /// callback; `header` is available for non-redirect flows).
        param: StateParam,
    },
    /// **Pre-auth request firm selection** (construens #2 — the controlled exception to the
    /// never-take-the-tenant-from-request-text rule). The archetype: an UNSCOPED SSO login-start
    /// (`/sso/start?tenant=ten_X`) where the staff member holds no token yet, so the firm (tenant)
    /// can only ride in the request. This source resolves that firm **host-side** from a configured
    /// extraction [`location`](PreAuthSelector::location) so the existing `sealed-state` MINT can
    /// seal it into the OIDC login `state` (which the pre-auth `/sso/callback` later unseals via
    /// [`SealedState`](Self::SealedState)).
    ///
    /// **Seal/scope-ONLY — NEVER a data tenant.** Unlike every other source, a `PreAuthRequest`
    /// resolution does **not** become a [`ScopeAxis::Tenant`] data fact: it is carried as a
    /// *seal-only* subject that reaches ONLY the `sealed-state:mint` binding. There is therefore no
    /// RLS/ORM row access and no `tenant-secrets` read at `/start` — those stay fail-closed until the
    /// callback unseals the firm (and the external IdP / firm-credentials auth has actually run). The
    /// request-carried firm is safe BECAUSE the auth is the real gate; this source only selects
    /// *which* configured firm to seal.
    ///
    /// **CLAIMED, not authenticated.** The firm this source resolves is a pre-auth *selection*, not an
    /// authentication: an UNAUTHENTICATED caller can drive `/sso/start` and obtain a sealed `state`
    /// for ANY configured firm (that is the whole point — the staff member holds no token yet). The
    /// sealed firm is therefore a **claimed** tenant, NOT a proven one. Every
    /// [`SealedState`](Self::SealedState) consumer MUST treat the recovered firm as claimed-only until
    /// the IdP authorization-code exchange and the PKCE / nonce validation complete at the callback —
    /// only then is the firm an authenticated identity. This is intrinsic to pre-auth SSO (the firm
    /// *must* ride in the request before any token exists); it is a documented contract, not a defect,
    /// and the seal-only confinement above keeps a merely-claimed firm from touching any data before
    /// the callback proves it.
    ///
    /// **Configured-firm, fail-closed.** The extracted selector resolves ONLY to a firm that is a
    /// provisioned/configured tenant in the project (the host checks a registry — the same
    /// provisioning signal the `sealed-state` source's defense-in-depth check uses). Unknown /
    /// missing / malformed / wildcard ⇒ **no** value (fail closed, exactly like an unresolved token):
    /// the mint then returns `no-resolved-tenant`. The guest-facing outcome is **uniform** across
    /// every failure (no existence oracle — "unknown firm" and "known firm, other failure" are
    /// indistinguishable); the host logs the precise reason. **Enumeration-oracle mitigation:** key
    /// by an OPAQUE per-firm identifier (e.g. `ten_8f3a…`) rather than a guessable slug, so the
    /// selector space is unguessable — the recommended, documented operator choice.
    ///
    /// **Opt-in, sole-source.** A route that declares `PreAuthRequest` must declare it as the ONLY
    /// source (like `system_when`): a seal-only pre-auth firm must never co-resolve with a real data
    /// tenant on the same route (which would blur "is this a data invocation or a login-start?").
    /// Enforced at apply ([`crate::claim_extract::validate_sources`] — actually in `boatramp-core`)
    /// AND as a runtime backstop in `resolve_from_sources` (fail closed). Off by default: a route
    /// that does not declare it sees no behavior change.
    PreAuthRequest {
        /// Where the firm selector is extracted from, and (for `body`) how the body is parsed.
        selector: PreAuthSelector,
    },
    /// Truly anonymous / non-token auth (funnel reads, HMAC webhooks): there is no "own" tenant,
    /// so only the `null`/`all` access modes are meaningful (an "own" mode fails closed).
    #[default]
    None,
}

// Strict decode (v0.78.0): the derive (`remote = "Self"`, so it is an inherent fn) refuses an unknown
// key in a struct variant; serde cannot refuse one beside a UNIT variant's tag, so that is checked
// here first.
impl Serialize for TenantSource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for TenantSource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let tagged = strict_tagged(deserializer, "kind")?;
        let decoded = Self::deserialize(tagged.value.clone()).map_err(de::Error::custom)?;
        // Exhaustive (no `_` arm): every unit variant refuses a key beside its tag.
        match &decoded {
            Self::Domain => tagged.unit("domain")?,
            Self::SignedContext => tagged.unit("signed_context")?,
            Self::None => tagged.unit("none")?,
            Self::Token { .. } | Self::SealedState { .. } | Self::PreAuthRequest { .. } => {}
        }
        Ok(decoded)
    }
}

/// Where a [`TenantSource::SealedState`] token rides on the request. A **plain struct** (not an
/// internally-tagged enum) carrying a fieldless [`ParamKind`] + a `name`, so it round-trips cleanly
/// through the RON↔JSON `ron::Value` bridge ([`de_opt_tenancy`]) — mirroring [`ClaimExtract`]'s
/// `syntax`(fieldless)+`pattern` shape, which the bridge is known to handle. Config spelling:
/// `param: (kind: "query", name: "state")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateParam {
    /// Whether the token is a query parameter or a request header.
    pub kind: ParamKind,
    /// The parameter / header name the token is read from (e.g. `state`).
    pub name: String,
}

/// Which surface a [`StateParam`] names — a **fieldless** enum (like [`ExtractSyntax`]) so
/// [`StateParam`] stays a flat, bridge-safe struct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamKind {
    /// A URL query-string parameter (`?state=…`) — the standard OIDC callback carrier.
    Query,
    /// A request header.
    Header,
}

/// The default body-size cap (bytes) a [`PreAuthSelector`] with `location: body` will buffer + parse.
/// A login-start POST body (form fields or a small JSON object) is a few hundred bytes; 64 KiB is a
/// generous ceiling that still bounds the pre-auth work an unauthenticated caller can force. A body
/// over the configured (or this default) cap fails closed BEFORE parsing. Enforced at the serving
/// buffer AND re-checked at parse.
pub const DEFAULT_PREAUTH_BODY_MAX_BYTES: usize = 64 * 1024;

/// A hard ceiling on the configurable [`PreAuthSelector::max_body_bytes`] — a config asking for more
/// is refused at apply, so a misconfigured cap can never let an unauthenticated POST force unbounded
/// pre-auth buffering.
pub const PREAUTH_BODY_MAX_BYTES_CEILING: usize = 1024 * 1024;

/// Where a [`TenantSource::PreAuthRequest`] extracts the firm selector — a **fieldless** enum (like
/// [`ParamKind`]/[`ExtractSyntax`]) so [`PreAuthSelector`] stays a flat, RON↔JSON-bridge-safe struct.
/// Config spelling: `(location: "query", name: "tenant")`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreAuthLocation {
    /// The already-verified request **host** (its per-domain context tag) — the STRONGEST signal
    /// (host-stamped at routing, never a client header). Reuses the [`Domain`](TenantSource::Domain)
    /// source's resolved context; `name` is ignored.
    Host,
    /// A URL **query** parameter (`?<name>=<firm>`) — the construens `/sso/start?tenant=ten_X` case.
    /// Extracted from the already-parsed request query string.
    Query,
    /// A URL **path** segment named `name` — extracted from the already-parsed request path. A
    /// `name` matching a `{name}`-style route variable, else the first path segment equal to `name`'s
    /// position is not inferred: the extractor treats `name` as a literal segment *label* preceding
    /// the firm segment (see the resolver), keeping it unambiguous.
    Path,
    /// A request **body** field `name` (the AWS-IAM-style credentials-against-the-firm POST). Parsed
    /// host-side at the tenancy stage with content-type dispatch (`x-www-form-urlencoded` + JSON), a
    /// body-size cap, and malformed ⇒ fail-closed. Confined to this opt-in pre-auth route — it never
    /// touches the per-tenant serving hot path.
    Body,
}

/// How a [`TenantSource::PreAuthRequest`] source extracts its firm selector. A **flat struct** (a
/// fieldless [`PreAuthLocation`] + a `name` + optional body knobs) so it round-trips cleanly through
/// the RON↔JSON `ron::Value` bridge ([`de_opt_tenancy`]), mirroring [`StateParam`]/[`ClaimExtract`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreAuthSelector {
    /// Where the selector is read from.
    pub location: PreAuthLocation,
    /// The query param / path-segment label / body field name the firm selector is read from (e.g.
    /// `tenant`). Ignored for [`PreAuthLocation::Host`] (the whole host context is the selector).
    pub name: String,
    /// For [`PreAuthLocation::Body`]: the accepted request content-types (substring-matched against
    /// the `Content-Type` header), each dispatching a parser — `application/x-www-form-urlencoded`
    /// and `application/json` are understood. Empty ⇒ the two understood defaults. A content-type
    /// that matches none understood ⇒ fail closed. Elided when empty (byte-identical round-trip).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_types: Vec<String>,
    /// For [`PreAuthLocation::Body`]: the body-size cap (bytes). Absent ⇒
    /// [`DEFAULT_PREAUTH_BODY_MAX_BYTES`]; a value over [`PREAUTH_BODY_MAX_BYTES_CEILING`] is refused
    /// at apply. A body over the effective cap fails closed before parsing. Elided when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<usize>,
}

impl PreAuthSelector {
    /// The effective body-size cap: the configured [`max_body_bytes`](Self::max_body_bytes), else
    /// [`DEFAULT_PREAUTH_BODY_MAX_BYTES`], clamped to [`PREAUTH_BODY_MAX_BYTES_CEILING`] (defense in
    /// depth — a config that bypassed apply-time validation still cannot force unbounded buffering).
    #[must_use]
    pub fn effective_body_cap(&self) -> usize {
        self.max_body_bytes
            .unwrap_or(DEFAULT_PREAUTH_BODY_MAX_BYTES)
            .min(PREAUTH_BODY_MAX_BYTES_CEILING)
    }
}

fn default_tid_claim() -> String {
    "tid".to_string()
}

/// Which surface a [`ClaimExtract::pattern`] is written in. A **fieldless** enum (like
/// [`AccessMode`]/[`TargetSource`]) so [`ClaimExtract`] stays a flat struct that round-trips
/// cleanly through the RON↔JSON `ron::Value` bridge ([`de_opt_tenancy`]) — a struct-*variant*
/// enum nested inside [`TenantSource::Token`] would be deeper nesting than the bridge exercises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractSyntax {
    /// A path-style template: `{tenant}` captures exactly one delimiter-bounded segment, `{_}`
    /// (or `{}`) matches-and-ignores one segment, everything else is literal. Lowered host-side to
    /// an anchored, ASCII, single-named-capture regex. The **recommended** surface — the greedy /
    /// unanchored / multi-group regex footguns are structurally unwritable in it.
    Template,
    /// The escape hatch: a regex carrying **exactly one** named capture `(?<tenant>…)` (no numeric
    /// group), for a tenant embedded in a non-path-delimited string. Validated at apply (compiles,
    /// one always-participating non-nullable named capture); the captured segment is screened
    /// against the ASCII key-safe alphabet at resolution (a Unicode homoglyph in a capture denies,
    /// never keys a tenant).
    Regex,
}

/// A bounded, declarative extraction of the tenant key segment from a **verified** string claim
/// (the `extract` on a [`TenantSource::Token`]). NOT a scripting engine: one pattern, one capture,
/// evaluated host-side by [`crate::claim_extract`], compiled-once/cached, deny-by-default. The
/// `syntax` chooses the surface; `pattern` is that surface's string. See [`ExtractSyntax`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimExtract {
    /// Which surface [`pattern`](Self::pattern) is written in.
    pub syntax: ExtractSyntax,
    /// The template (`{tenant}`/`{_}` + literals) or the regex (one `(?<tenant>…)`), per `syntax`.
    pub pattern: String,
}

/// The default source list when a `Scoped` block omits it: truly anonymous (`[None]`) — an "own"
/// grant then fails closed until a source is declared.
fn default_sources() -> Vec<TenantSource> {
    vec![TenantSource::None]
}

/// Deserialize the [`Tenancy::Scoped`] `sources` list, accepting BOTH the Stage-2 list form
/// (`sources: [ (kind: token), (kind: domain) ]` — priority-ordered per-trigger sources) AND — for
/// backward compatibility with the pre-Stage-2 singular `source:` field (v0.4.0) — a single source
/// written as one map (`source: (kind: token)`), which becomes a one-element list. Uses
/// `deserialize_any` (the wire format is self-describing) so a seq → many and a map → the singleton,
/// **without** an `untagged` enum (which RON — the manifest format — handles poorly). A pre-Stage-2
/// config therefore keeps resolving exactly as before.
fn de_sources<'de, D>(deserializer: D) -> Result<Vec<TenantSource>, D::Error>
where
    D: Deserializer<'de>,
{
    struct SourcesVisitor;
    impl<'de> Visitor<'de> for SourcesVisitor {
        type Value = Vec<TenantSource>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a TenantSource map or a list of TenantSource maps")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(s) = seq.next_element::<TenantSource>()? {
                out.push(s);
            }
            Ok(out)
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            // A single source written as a struct-map (the legacy `source:` singular).
            let s = TenantSource::deserialize(de::value::MapAccessDeserializer::new(map))?;
            Ok(vec![s])
        }
    }
    deserializer.deserialize_any(SourcesVisitor)
}

/// A **closed** set of the host-verified/host-resolved sources for the *target* axis (R4/D8) — a
/// SECOND tenant `B` (≠ the caller's own tenant `A`), used only to read `B`'s deliberately-published
/// PUBLIC subset. Deliberately **distinct** from [`TenantSource`] so `Handle` (a public slug) is
/// *unrepresentable* on the own/session/private axes at the type level — a guest can never name its
/// OWN tenant, only a public target, and only within the guardrails (G1–G6). `via` is a
/// priority-ordered list of these, homogeneous in tier by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TargetSource {
    /// The terminating request domain, host-verified (same-origin, write-capable) — a world-public
    /// funnel served on the tenant's own host. Tier-2 (published storefront/directory).
    Domain,
    /// A public **slug/handle** passed from a third-party origin (embed / aggregator / preview):
    /// **READ-ONLY (G1)** and admissible **only** on a `world_public` subset (G2). It names public
    /// data, so it grants nothing an anonymous GET of that data wouldn't. Never on a write field.
    Handle,
    /// A host-verified **capability token** carrying the target facts (`tid`, `sub`): the token is
    /// the *authorization* (tier-3 embed/handoff, NOT world-public), so it is never mixed with
    /// `Handle` and can back a target write.
    Capability,
}

/// The tenancy **class** a root Query/Mutation field (or a plain-wasm route) runs under (R4/D8),
/// composed from the trusted SDL `@tenant` directive at publish and gated by the operator's
/// [`TenancySchema::target_eligible_fields`]. Looked up by the host planner and bound **before the
/// guest runs** — there is no request-time parameter expressing own-vs-target, so a guest can never
/// select or detect which scope it got (picking the wrong scope is *unrepresentable*). Absent ⇒
/// `Own` (byte-identical to pre-Stage-5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(
    remote = "Self",
    tag = "scope",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[non_exhaustive]
pub enum TenancyClass {
    /// The caller's OWN resolved tenant/session (today's behavior).
    #[default]
    Own,
    /// A SECOND tenant `B`'s PUBLIC subset. `via` is the prioritized target-source list
    /// (first-resolves-wins); `public` NAMES the host-held public subset to confine to; `write` is
    /// the (deny-by-default, empty ⇒ read-only) SET-allowlist of columns a target write may set.
    Target {
        via: Vec<TargetSource>,
        public: String,
        #[serde(default)]
        write: Vec<String>,
        /// **`target_or_null`** (the target-axis analog of [`AccessMode::OwnOrNull`]): when `true`, a
        /// target READ confines to `(<tenant col> = B OR <tenant col> IS NULL) AND <public subset>` —
        /// `B`'s public rows PLUS the shared `NULL`-tenant **base/reference** rows (the inheritance
        /// floor a public funnel needs) — instead of `tenant = B` alone. Read-only: a target WRITE
        /// still stamps `B` (never the base). The `NULL` disjunct is added ONLY on plain tenant
        /// (`Column`) tables, never a `TenantOrSession` table (its `NULL` partition is session rows,
        /// not shared base) nor an `Unscoped` global. Surfaced in the SDL as `scope: target_or_null`.
        #[serde(default)]
        null_base: bool,
    },
}

// Strict decode (v0.78.0): the derive (`remote = "Self"`, so it is an inherent fn) refuses an unknown
// key in a struct variant; serde cannot refuse one beside a UNIT variant's tag, so that is checked
// here first.
impl Serialize for TenancyClass {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for TenancyClass {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let tagged = strict_tagged(deserializer, "scope")?;
        let decoded = Self::deserialize(tagged.value.clone()).map_err(de::Error::custom)?;
        // Exhaustive (no `_` arm): every unit variant refuses a key beside its tag.
        match &decoded {
            Self::Own => tagged.unit("own")?,
            Self::Target { .. } => {}
        }
        Ok(decoded)
    }
}

impl TenancyClass {
    /// Whether this class reads/writes another tenant (target axis) vs. the caller's own.
    pub fn is_target(&self) -> bool {
        matches!(self, Self::Target { .. })
    }
}

/// One host-held visibility term of a [`PublicPredicate`] — `column <op> literal` or a null test.
/// Never a DSL, never guest-authored or claim-bound: a fixed shape over a literal only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PublicTerm {
    /// `column <op> <value>` (e.g. `published = true`).
    Cmp {
        column: String,
        op: PublicCmp,
        value: PublicLiteral,
    },
    /// `column IS [NOT] NULL` (e.g. `deleted_at IS NULL`).
    Null { column: String, negated: bool },
}

/// The comparison operators a [`PublicTerm`] may use (a closed set — visibility predicates only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicCmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// A literal a [`PublicTerm`] compares against. Types-local (this crate is `SqlValue`-free —
/// boatramp-core lowers it to a bound `SqlValue` at injection, so the literal is always a parameter,
/// never interpolated text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicLiteral {
    Bool(bool),
    Int(i64),
    Text(String),
}

/// A host-held definition of a table's PUBLIC rows (R4/D8): a **closed conjunction** of visibility
/// terms (`published = true AND deleted_at IS NULL`). A target READ conjoins it (never sees a
/// non-public row of `B`); a target WRITE filters on it (a non-public row is a fail-closed no-op).
/// Host-held per table — never a guest-authored DSL — so a guest can never widen its own visibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PublicPredicate {
    /// The conjoined terms (AND). Empty is legal but meaningless (matches every row) — the schema
    /// loader should reject an empty public predicate on a `world_public` subset.
    pub terms: Vec<PublicTerm>,
}

/// A named PUBLIC subset (R4/D8): a table's [`PublicPredicate`] plus the two **separate**,
/// deny-by-default, operator-held flags that gate the least-trusted target sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PublicSubset {
    /// The visibility predicate confining a target read/write to public rows.
    pub predicate: PublicPredicate,
    /// **G2** — is this subset readable by an anonymous `Handle` (public slug) at all? A SEPARATE,
    /// explicit flag, NOT "has a public subset" (every target field has one, incl. tier-3 capability
    /// data). `false` (default) ⇒ `handle` is refused on this subset at composition, regardless of a
    /// field's declared `via` list — so a tier-2 handle can never reach tier-3 data.
    pub world_public: bool,
    /// Whether this table's tenants are discoverable by a `handle` lookup (`SELECT tenant WHERE slug
    /// = ? AND listable = true`). Directory-scraping of listable tenants is confidentiality-neutral
    /// (that is what listable means) but rate-limited (G5). `false` (default) ⇒ no handle resolves.
    pub listable: bool,
}

/// Which **axis** a resolved tenant fact belongs to (`PLAN-tenancy-principal` D1). The host-resolved
/// principal is a small *set* of facts, each tagged with its axis, so an inherited/carried principal
/// preserves which axis a value belongs to (e.g. an inherited `TargetTenant` fact keeps its
/// public-subset confinement, never collapsing into an `own` `Tenant` fact).
///
/// **CLOSED enum — the line.** Only these three axes exist, ever: `Tenant` (the caller's own tenant,
/// Stage 2), `Session` (an anonymous-identity disjunct, Stage 3), `TargetTenant` (one *other*
/// tenant's public subset, Stage 5). A fourth axis is a design smell — extend a table's scope class
/// or a fact's lifetime instead. `#[non_exhaustive]` only so the later stages can land their variants
/// without a breaking change for downstream crates; it is not an invitation to add a fourth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScopeAxis {
    /// The caller's own tenant — resolved per trigger from a [`TenantSource`] (Stage 2).
    Tenant,
    /// An anonymous returning-visitor identity, a disjunct of `Tenant` (Stage 3).
    Session,
    /// One *other* tenant, read-only, confined to a host-declared public subset (Stage 5).
    TargetTenant,
}

/// Which tenant-set one axis (read or write) of a function may reach. **Default-deny** on
/// cross-tenant: only [`AccessMode::All`] crosses tenants, and it needs the operator posture
/// ceiling to permit it. Distinguishes every case: own, own+null, null-only, all, and no access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// No access at all on this axis (deny).
    None,
    /// The shared baseline only (`<column> IS NULL`).
    Null,
    /// The resolved tenant only.
    Own,
    /// The resolved tenant plus the shared baseline.
    OwnOrNull,
    /// Cross-tenant — all rows. Gated by the operator posture ceiling.
    All,
}

impl AccessMode {
    /// Whether this mode crosses tenants (so it needs the operator ceiling to be permitted).
    pub fn is_cross_tenant(self) -> bool {
        matches!(self, Self::All)
    }
    /// Whether this mode needs a resolved "own" tenant value (so an unresolvable source ⇒ deny).
    pub fn needs_own_value(self) -> bool {
        matches!(self, Self::Own | Self::OwnOrNull)
    }
    /// Whether the row-set this mode reaches is a **subset** of `ceiling`'s row-set — i.e. this
    /// mode is a narrowing (or equal), never a widening. Used to enforce that a per-component
    /// access grant stays within its site ceiling. The modes form a subset lattice, not a total
    /// order: `Own` and `Null` are disjoint (neither contains the other), so this is a real
    /// containment test, not a rank comparison.
    pub fn within(self, ceiling: Self) -> bool {
        use AccessMode::*;
        match self {
            None => true, // {} ⊆ anything
            Null => matches!(ceiling, Null | OwnOrNull | All),
            Own => matches!(ceiling, Own | OwnOrNull | All),
            OwnOrNull => matches!(ceiling, OwnOrNull | All),
            All => matches!(ceiling, All),
        }
    }
}

/// The **class** of a resolved principal (a `cron-system-principal` request). An identity is either a
/// **tenant** (the ordinary case — a tenant id scopes its rows) or a **system** principal (a
/// platform/super-admin identity that has **no tenant at all**; "tenant" is out of context for it).
///
/// A `System` principal is **provenance-bound**: it may be produced ONLY from a *verified* system
/// source — a fleet-signed context seal carrying a positive `br_scope_kind=system` claim, an
/// operator-declared node-config cron, a deploy captured as holding the exact global `System·Admin`
/// right, or a `token` source whose operator-declared `system_when` matched against an *exactly-named,
/// administratively-controlled* issuer. It is **never** inferred from the mere ABSENCE of a tenant: an
/// anonymous/null principal (no facts) and a system principal are byte-identical in their SQL row
/// effect (base/`IS NULL` only), so the class is the ONLY thing that distinguishes "the platform
/// super-admin" from "nobody" — carried as a typed marker, never as a tenant string or an `SqlValue`.
///
/// The class is a pure IDENTITY signal: it drives the `app.principal_kind` RLS session GUC (so an
/// app's row-level policy can grant the shared/base write to the system principal) and the guest
/// `current-principal` shape. boatramp NEVER branches its OWN injected tenant predicate on this — the
/// row-set is always `AccessMode`-driven (a `System` principal coerces to `Null`/base-only), keeping a
/// single source of truth for the scope decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// An ordinary tenant identity (a tenant id scopes its rows). The default.
    #[default]
    Tenant,
    /// A platform/super-admin identity with NO tenant — produced only from a verified system source.
    System,
}

impl PrincipalKind {
    /// Whether this is the system (no-tenant) class.
    pub fn is_system(self) -> bool {
        matches!(self, Self::System)
    }
}

fn default_own() -> AccessMode {
    AccessMode::Own
}

/// What a [`Tenancy::Scoped`] route does when it resolves **no** principal (no own-tenant value and
/// no session fact) from any of its [`sources`](Tenancy::Scoped) — the deny-vs-pass choice for an
/// unresolved request (the archetype: a `domain`-source storefront served on a wildcard host where
/// the request host matches **no** per-host context). It governs ONLY the pre-handler fate of a
/// principal-less scoped op; it NEVER relaxes row scoping.
///
/// - [`Deny`](Self::Deny) (the default — **today's behavior**): a scoped read/write with no resolved
///   principal is refused fail-closed (the ORM/raw-SQL confiner's no-principal refusal), so the
///   handler's first scoped op errors. A route that omits `on_unresolved` is byte-identical to a
///   pre-v0.12.x config.
/// - [`Pass`](Self::Pass): the pre-handler deny is relaxed into a **null-principal handler
///   invocation** — the handler runs with NO resolved tenant (null `app.tenant_id`; NOT `all`, NOT a
///   fallback/base tenant). The row-level guarantee is **unchanged and absolute**: under a null
///   principal every scoped READ fails-closed to **ZERO ROWS** (the confiner injects an unsatisfiable
///   tenant predicate — `1 = 0` — on every table reference, and the Postgres RLS session GUC is left
///   unset so RLS fail-closes identically), and every scoped WRITE stays **denied** (deny-by-default
///   for writes is never relaxed by this flag). So `Pass` relaxes ONLY the deny into an empty-scoped
///   handler invocation: the sole useful thing the handler can then do is a tenant-agnostic response
///   (a redirect / 404 / neutral landing). A **resolved** host is entirely unaffected either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnUnresolved {
    /// Refuse a principal-less scoped op fail-closed (today's behavior). The default.
    #[default]
    Deny,
    /// Invoke the handler with a null principal; scoped reads fail-closed to zero rows, scoped writes
    /// stay denied. An opt-in relaxation of the pre-handler deny ONLY.
    Pass,
}

impl OnUnresolved {
    /// Whether this is the default [`Deny`](Self::Deny) — the `skip_serializing_if` predicate that
    /// keeps a route which does not opt in serializing byte-identically to a pre-v0.12.x config.
    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny)
    }
    /// Whether this route opts into the null-principal pass-through on an unresolved request.
    pub fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// Deserialize an `Option<Tenancy>` config field from **either RON or JSON**, via a `ron::Value`
/// bridge.
///
/// `Tenancy` is an internally-tagged enum (`tag = "mode"`) whose variants carry **enum-valued
/// fields** (`read`/`write` = [`AccessMode`], `sources` = [`TenantSource`], `via` =
/// [`TargetSource`]). serde's internally-tagged deserialization buffers the content through
/// `deserialize_any`, and RON's `deserialize_any` collapses a bare/nested enum value to a *unit*
/// — so a direct `Tenancy::deserialize` from RON fails (`expected variant identifier, found a unit
/// value`) in every spelling. serde_json has no such issue.
///
/// Routing through [`ron::Value`] — a faithful intermediate that both the RON and the serde_json
/// deserializers populate correctly — and reconstructing with [`ron::Value::into_rust`] parses one
/// canonical spelling everywhere:
/// `(mode: "scoped", column: "tenant_id", sources: [(kind: "token", claim: "tid")], read: "own",
/// write: "own")` in `project.cfg`/`apply.cfg`, and the byte-identical `{"mode":"scoped",…}` the
/// control plane stores. (Serialization is unaffected — the derived `Serialize` still emits the
/// internally-tagged form.)
pub fn de_opt_tenancy<'de, D>(deserializer: D) -> Result<Option<Tenancy>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    // Which format the value comes from. serde gives a visitor no way to tell a RON bare
    // identifier (`namespace: idpa`) from a JSON `null`: both arrive as `visit_unit`. So the
    // FORMAT is decided by the call site: every RON decode of a tenancy-bearing document runs
    // inside [`decoding_ron`] (use [`ron_from_str`]); anything else is JSON.
    let from_ron = RON_SOURCE.with(std::cell::Cell::get);
    // Buffered duplicate-checked at every depth (a `ron::Value` keeps the last of two equal keys).
    match Option::<NoDupRon>::deserialize(deserializer)?.map(|v| v.0) {
        Some(value) => {
            // From RON the bridge is LOSSY for a bare identifier: `ron::Value` records
            // `namespace: idpa` as `Unit`, which `into_rust` then turns into `None` for an
            // `Option<String>` — silently dropping the namespace (tenants from different IdPs would
            // share keys). No tenancy field takes a unit value, so a RON `Unit` is refused. From
            // JSON the same `Unit` is a `null`, which an API client legitimately sends for an
            // absent optional field: it decodes as `None` (a `null` in a required field still
            // fails to decode).
            if from_ron && let Some(path) = find_unit(&value, &mut Vec::new()) {
                return Err(serde::de::Error::custom(format_args!(
                    "tenancy: {path:?} is a bare identifier or `()`; quote string values \
                     (e.g. \"value\")"
                )));
            }
            value
                .into_rust::<Tenancy>()
                .map(Some)
                .map_err(serde::de::Error::custom)
        }
        None => Ok(None),
    }
}

thread_local! {
    /// Whether the document being decoded on this thread is RON (see [`decoding_ron`]).
    static RON_SOURCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `decode` as a RON decode: a tenancy field met inside it applies the RON rules (a bare
/// identifier or `()` is refused instead of read as an absent value — see [`de_opt_tenancy`]).
/// serde decoding is synchronous, so a thread-local scoped to the call is exact; it is restored
/// on return or unwind. Every RON entry point of a document that can carry a tenancy decodes
/// through this (or [`ron_from_str`]).
pub fn decoding_ron<R>(decode: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            RON_SOURCE.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(RON_SOURCE.with(|c| c.replace(true)));
    decode()
}

/// `options.from_str(text)` as a RON decode ([`decoding_ron`]) — the RON entry point for any
/// document that can carry a tenancy.
pub fn ron_from_str<T: serde::de::DeserializeOwned>(
    options: &ron::Options,
    text: &str,
) -> Result<T, ron::error::SpannedError> {
    // RON-ENTRY: the scoped entry point itself.
    decoding_ron(|| options.from_str(text))
}

/// The path of the first `Unit` in a `ron::Value` tree (see [`de_opt_tenancy`]).
fn find_unit(value: &ron::Value, path: &mut Vec<String>) -> Option<String> {
    match value {
        ron::Value::Unit => Some(if path.is_empty() {
            "(root)".to_string()
        } else {
            path.join(".")
        }),
        ron::Value::Option(Some(inner)) => find_unit(inner, path),
        ron::Value::Seq(items) => items.iter().enumerate().find_map(|(i, v)| {
            path.push(i.to_string());
            let hit = find_unit(v, path);
            path.pop();
            hit
        }),
        ron::Value::Map(map) => map.iter().find_map(|(k, v)| {
            path.push(match k {
                ron::Value::String(s) => s.clone(),
                other => format!("{other:?}"),
            });
            let hit = find_unit(v, path);
            path.pop();
            hit
        }),
        _ => None,
    }
}

/// A function/site's in-site tenancy decision. Its **presence** (`Some`) is the explicit
/// "I decided about tenancy" signal the `multi-tenant` posture requires; absence (`None`) means
/// *undeclared*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    tag = "mode",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Tenancy {
    /// Deliberately no in-site tenancy — plain queries (the project=database boundary is the whole
    /// isolation). The explicit "single-tenant / no tenancy" declaration.
    Disabled,
    /// In-site sub-tenancy on `column`, resolving "own" from the first applicable `sources` entry,
    /// at the per-axis grants.
    Scoped {
        /// The tenant column the host scopes on (e.g. `tenant_id`). Validated as a SQL identifier
        /// when the scope is applied.
        column: String,
        /// The host-verified sources the "own" tenant may resolve from, in **priority order** — the
        /// host picks the first whose current-trigger input is present (a `token` on an authenticated
        /// HTTP request, the routed `domain` on a storefront, a `signed_context` on an async job), so
        /// one component can serve multiple trigger kinds (`PLAN-tenancy-principal` R1). Accepts the
        /// pre-Stage-2 singular `source:` map too (back-compat, [`de_sources`]). Default `[None]`
        /// (anonymous — an "own" grant fails closed).
        #[serde(
            default = "default_sources",
            alias = "source",
            deserialize_with = "de_sources"
        )]
        sources: Vec<TenantSource>,
        /// Which tenant-set reads may reach (default [`AccessMode::Own`]).
        #[serde(default = "default_own")]
        read: AccessMode,
        /// Which tenant-set writes may reach (default [`AccessMode::Own`]).
        #[serde(default = "default_own")]
        write: AccessMode,
        /// **Authorized site-ceiling exception** (task #470, the three-key model). When `true`, this
        /// route's `read`/`write` may EXCEED (widen beyond) the site's [`tenancy`
        /// ceiling](crate::config::HandlersSiteConfig::tenancy) — but the exception takes effect ONLY
        /// when the site has ALSO set
        /// [`allow_ceiling_exceptions`](crate::config::HandlersSiteConfig::allow_ceiling_exceptions)
        /// (key 1, the baseline-definer's affirmative permission) AND the operator posture permits
        /// `all` (key 3, [`allow_cross_tenant_db`], enforced at runtime by `cap()`). It is a SEPARATE
        /// sub-field from `read`/`write` on purpose: a bare `read: all` WITHOUT this token still fails
        /// closed, so a config mistake never widens — the widen must be typed deliberately. Being a
        /// `Scoped`-variant sub-field, it can ONLY ever authorize a `Scoped`→`Scoped` read/write
        /// widening (same tenant column, up to `all`); it structurally cannot authorize a switch to
        /// [`Disabled`](Self::Disabled) or an own↔target axis change — those escape the posture
        /// backstop and stay refused. Elided when `false`, so a pre-#470 config serializes
        /// byte-identically. Enforced at bind via [`narrows_within_authorized`](Self::narrows_within_authorized).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        exceed_site_ceiling: bool,
        /// **Per-route write-global allowlist** (#503, the *strict*/least-privilege half of the
        /// two-opt-in model). The set of plain-[`Unscoped`](TableScope::Unscoped) table names this
        /// route may WRITE unstamped, even though the table is NOT declared
        /// [`writable`](TableScope::Unscoped). A write of table `T` is admitted by this list **iff**
        /// `T` resolves to [`ResolvedScope::Unscoped`] (a plain, read-only-reference global) **and**
        /// `T ∈ unscoped_writes` — evaluated FRESH per write in
        /// [`Scope::write_target`](crate::orm::Scope) (the G1 drift guard): if `T` is later
        /// re-declared a tenant kind, the entry is inert and the normal tenant stamp applies, so a
        /// listed-but-now-tenant table can NEVER be written unstamped. Reads are unaffected. Like
        /// [`exceed_site_ceiling`](Self::Scoped::exceed_site_ceiling) it is a `Scoped`-variant
        /// sub-field, so it is structurally unrepresentable on [`Disabled`](Self::Disabled) /
        /// [`Target`](Self::Target) — a target route (which is [`Tenancy::Target`]) can never carry
        /// it, making the target-write refusal (the HIGH condition) automatic on this path. The
        /// developer's default recommendation for a sensitive/few-writer table: keep it plain
        /// `unscoped` and list it here (least-privilege) rather than declaring it project-wide
        /// `writable: true`. Elides when empty, so a pre-#503 config serializes byte-identically.
        /// Validated at apply against the stored project schema (each entry must exist and resolve
        /// to plain `Unscoped`) — a defense-in-depth 422, NOT a replacement for the runtime gate.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unscoped_writes: Vec<String>,
        /// **Unresolved-request policy** (v0.12.x — the opt-in soft/graceful `domain` source). What
        /// this route does when it resolves **no** principal (no own-tenant value, no session fact)
        /// from any of its [`sources`](Self::Scoped) — the deny-vs-pass choice for an unknown/
        /// unprovisioned request (the archetype: a wildcard-host storefront hitting an unprovisioned
        /// subdomain, whose `domain` source matches no per-host context). [`Deny`](OnUnresolved::Deny)
        /// (the default) refuses the principal-less scoped op fail-closed — **today's behavior**;
        /// [`Pass`](OnUnresolved::Pass) invokes the handler with a NULL principal, where every scoped
        /// READ fails-closed to ZERO ROWS and every scoped WRITE stays denied (the relaxation is of the
        /// pre-handler *deny* ONLY — never of row scoping). A SECURITY-relevant sub-field, so it is a
        /// deliberate, deny-by-default opt-in: a config that omits it is byte-identical to a pre-v0.12.x
        /// config (the field elides on serialize when [`Deny`](OnUnresolved::Deny)). Being a
        /// `Scoped`-variant sub-field it is structurally unrepresentable on [`Disabled`](Self::Disabled)
        /// / [`Target`](Self::Target); a resolved request is entirely unaffected by it.
        #[serde(default, skip_serializing_if = "OnUnresolved::is_deny")]
        on_unresolved: OnUnresolved,
    },
    /// **Target** (R4/D8): this route/handler reads (and, with a `write` grant, writes) a SECOND
    /// tenant `B`'s PUBLIC subset (never the caller's own). The non-federated (plain-wasm) analog of
    /// a GraphQL `@tenant(scope: target)` field: the host resolves `B` from the first applicable
    /// [`via`](Self::Target::via) source (5a: the routed domain) and binds a target scope BEFORE the
    /// guest runs — confining every `orm` access to `tenant = B AND <public subset>` (deny-by-default
    /// on an undeclared subset), and AST-rewriting every raw-`sql` READ the same way. A distinct
    /// variant from [`Scoped`](Self::Scoped) so a route can't be both own and target (a misdeclaration
    /// is unrepresentable). Gated by the operator's [`TenancySchema::target_eligible_fields`].
    Target {
        /// The prioritized target-source list (first-resolves-wins). 5a resolves only `domain`.
        via: Vec<TargetSource>,
        /// Names the host-held public subset (a table in [`TenancySchema::public_subsets`]) this
        /// route's raw-`sql`/`orm` accesses confine to; the `orm` path confines every accessed table
        /// on its own declared subset.
        public: String,
        /// **Target WRITE grant (5b), deny-by-default.** The SET-allowlist of columns a target write
        /// (INSERT / UPDATE, via the typed `orm` only) may set. **Empty ⇒ read-only** (today's
        /// behavior). Non-empty ⇒ the guest may INSERT/UPDATE rows in `B`'s public subset, setting
        /// ONLY these columns — the host force-stamps `tenant = B` and the public-visibility columns,
        /// confines an UPDATE's `WHERE` to `tenant = B AND <public>`, and refuses a DELETE, a raw-SQL
        /// write, or any attempt to set the tenant/visibility columns (so a target write can never
        /// change ownership or flip a row's visibility). The tenant/public columns MUST NOT appear in
        /// this list.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        write: Vec<String>,
        /// **`target_or_null`** (the target-axis analog of [`AccessMode::OwnOrNull`]): when `true`, a
        /// target READ confines to `(<tenant col> = B OR <tenant col> IS NULL) AND <public subset>` —
        /// `B`'s public rows PLUS the shared `NULL`-tenant **base/reference** rows (a public funnel's
        /// inheritance floor) — instead of `tenant = B` alone. Read-only: a target WRITE still stamps
        /// `B`. The `NULL` disjunct is added ONLY on plain tenant (`Column`) tables, never a
        /// `TenantOrSession` (its `NULL` partition is session rows) nor an `Unscoped` global.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        null_base: bool,
    },
}

// Strict decode (v0.78.0): the derive (`remote = "Self"`, so it is an inherent fn) refuses an unknown
// key in a struct variant; serde cannot refuse one beside a UNIT variant's tag, so that is checked
// here first.
impl Serialize for Tenancy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for Tenancy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let tagged = strict_tagged(deserializer, "mode")?;
        let decoded = Self::deserialize(tagged.value.clone()).map_err(de::Error::custom)?;
        // Exhaustive (no `_` arm): every unit variant refuses a key beside its tag.
        match &decoded {
            Self::Disabled => tagged.unit("disabled")?,
            Self::Scoped { .. } | Self::Target { .. } => {}
        }
        Ok(decoded)
    }
}

impl Tenancy {
    /// Whether this decision enables in-site row scoping (own [`Scoped`](Self::Scoped) or
    /// [`Target`](Self::Target)), vs. plain queries ([`Disabled`](Self::Disabled)).
    pub fn is_scoped(&self) -> bool {
        matches!(self, Self::Scoped { .. } | Self::Target { .. })
    }

    /// Whether this decision reads/writes a SECOND tenant (the target axis) rather than the caller's
    /// own — the plain-wasm analog of a `@tenant(scope: target)` field.
    pub fn is_target(&self) -> bool {
        matches!(self, Self::Target { .. })
    }

    /// This route's per-route write-global allowlist (#503) — the plain-`Unscoped` table names the
    /// route may write unstamped (see [`Scoped::unscoped_writes`](Self::Scoped)). Empty for a
    /// [`Disabled`](Self::Disabled) / [`Target`](Self::Target) decision (structurally unrepresentable
    /// there) or a `Scoped` route that lists none. The host threads this onto the per-invocation
    /// [`Scope`](crate::orm::Scope) so [`Scope::write_target`](crate::orm::Scope) can consult it.
    pub fn unscoped_writes(&self) -> &[String] {
        match self {
            Self::Scoped {
                unscoped_writes, ..
            } => unscoped_writes,
            Self::Disabled | Self::Target { .. } => &[],
        }
    }

    /// This route's **unresolved-request policy** (v0.12.x — the opt-in soft `domain` source): whether
    /// a principal-less scoped op [`Deny`](OnUnresolved::Deny)s (today's behavior) or
    /// [`Pass`](OnUnresolved::Pass)es to a null-principal handler invocation (reads → zero rows, writes
    /// → denied). [`Deny`](OnUnresolved::Deny) for a [`Disabled`](Self::Disabled) /
    /// [`Target`](Self::Target) decision (the policy is structurally unrepresentable there, and those
    /// axes have no own-principal deny for it to relax). The host threads this onto the per-invocation
    /// host tenancy so the confiner knows whether a missing principal yields the empty set or a refusal.
    pub fn on_unresolved(&self) -> OnUnresolved {
        match self {
            Self::Scoped { on_unresolved, .. } => *on_unresolved,
            Self::Disabled | Self::Target { .. } => OnUnresolved::Deny,
        }
    }

    /// Whether this (own) decision names the R1 async-lane [`SignedContext`](TenantSource::SignedContext)
    /// source — i.e. a **consumer** that resolves the originator's sealed tenant from a drained
    /// message's `signed_context`. A consumer that declares it must have its bindings rebuilt PER
    /// MESSAGE with that message's envelope (the site-`consumers` dispatch); a decision that does not
    /// declare it resolves identically whether or not an envelope is present, so it uses the efficient
    /// built-once binding. `false` for `Target`/`Disabled`.
    pub fn declares_signed_context(&self) -> bool {
        matches!(self, Self::Scoped { sources, .. } if sources.contains(&TenantSource::SignedContext))
    }

    /// The [`TenantSource::PreAuthRequest`] selector this (own) decision declares, if any (construens
    /// #2). `PreAuthRequest` is a **sole source** (enforced at apply + a runtime backstop), so this
    /// returns the selector of the single declared `PreAuthRequest`, or `None` for every other route.
    /// Used by the serving path to decide whether a pre-auth firm extraction is wired for this route
    /// (and, for `location: body`, whether to conditionally buffer the request body).
    pub fn preauth_request_source(&self) -> Option<&PreAuthSelector> {
        match self {
            Self::Scoped { sources, .. } => sources.iter().find_map(|s| match s {
                TenantSource::PreAuthRequest { selector } => Some(selector),
                _ => None,
            }),
            Self::Disabled | Self::Target { .. } => None,
        }
    }

    /// Whether this (own) decision declares a [`TenantSource::PreAuthRequest`] with
    /// [`PreAuthLocation::Body`] — the single signal the serving path uses to decide whether to
    /// conditionally buffer + parse the request body at the tenancy stage (so the body parse NEVER
    /// touches a route that did not opt into it).
    pub fn declares_preauth_body(&self) -> bool {
        self.preauth_request_source()
            .is_some_and(|s| matches!(s.location, PreAuthLocation::Body))
    }

    /// Whether `self` (a **per-component** decision, e.g. a per-handler tenancy) stays **within**
    /// `ceiling` (the **site-level** decision) — never widening the reachable tenant-set. Enforced
    /// fail-closed at bind so a per-handler value can narrow within its site ceiling but not widen
    /// it (`HandlersSiteConfig::tenancy`). Both are deploy-author config; this guards against an
    /// accidental widening, and it is the sole security-relevant relationship because the operator
    /// posture separately caps [`AccessMode::All`].
    ///
    /// Subset semantics (not a rank): `Disabled` is the **broadest** in-site policy (plain queries,
    /// no tenant filter → reaches every row in the project db), so removing scoping under a scoped
    /// ceiling is a widening. The `Target` axis is governed by the operator's separate
    /// `target_eligible_fields` allowlist, so a target-vs-own axis mismatch across the ceiling is
    /// refused (fail-closed) rather than silently reinterpreted.
    pub fn narrows_within(&self, ceiling: &Self) -> bool {
        use Tenancy::*;
        match (self, ceiling) {
            // A site doing no in-site scoping already reaches every row, so any per-handler
            // decision is a narrowing-or-equal.
            (_, Disabled) => true,
            // Removing scoping under a scoped/target ceiling is a WIDENING — refuse.
            (Disabled, _) => false,
            // Same-axis in-site scoping: same tenant column, and each grant is a subset.
            (
                Scoped {
                    column: c,
                    read: r,
                    write: w,
                    ..
                },
                Scoped {
                    column: cc,
                    read: rc,
                    write: wc,
                    ..
                },
            ) => c == cc && r.within(*rc) && w.within(*wc),
            // The target axis is operator-gated (`target_eligible_fields`); a target handler under a
            // target ceiling is within.
            (Target { .. }, Target { .. }) => true,
            // Any own-vs-target axis mismatch across the ceiling is a misdeclaration — refuse.
            _ => false,
        }
    }

    /// The **authorized-exception** form of [`narrows_within`](Self::narrows_within) (task #470,
    /// three-key model): honors a per-route ceiling exception. A widening that [`narrows_within`]
    /// would refuse is permitted here ONLY when the ROUTE (`self`) is
    /// [`Scoped`](Self::Scoped)`{ exceed_site_ceiling: true }` (key 2, the deployer's opt-in) AND the
    /// SITE has enabled exceptions (`site_allows_exceptions`, key 1) — and even then only a
    /// `Scoped`→`Scoped` read/write widening on the SAME tenant column. It can never authorize a
    /// `Scoped`→[`Disabled`](Self::Disabled) widening, an own↔target axis switch, or a tenant-column
    /// change — those stay refused, so the operator posture (key 3, `cap()`) remains the SOLE
    /// authority over whether an `all` grant actually crosses tenants at runtime. The tokens relax
    /// only THIS shape check; they never thread into `cap()`.
    ///
    /// With either key absent this is byte-identical to [`narrows_within`](Self::narrows_within) —
    /// a bare widening still fails closed, a route token under a non-permitting site is inert, and a
    /// permitting site with no tokened route changes nothing.
    pub fn narrows_within_authorized(&self, ceiling: &Self, site_allows_exceptions: bool) -> bool {
        use Tenancy::*;
        // A genuine narrowing (or equal) needs no exception — always allowed.
        if self.narrows_within(ceiling) {
            return true;
        }
        // The ONLY widening the exception authorizes: a tokened Scoped route under a Scoped ceiling on
        // the SAME column, when the site permits exceptions. `read`/`write` may then widen up to `all`
        // (still posture-gated at runtime). Anything else stayed `false` above.
        matches!(
            (self, ceiling),
            (
                Scoped { exceed_site_ceiling: true, column: c, .. },
                Scoped { column: cc, .. },
            ) if site_allows_exceptions && c == cc
        )
    }
}

/// How the host scopes one table under a project's [`TenancySchema`] (`PLAN-tenancy-principal`,
/// Decision A / D2 / D3). A table's scope is a fact of the **data model**, declared per project (the
/// guiding principle — the app configures its own concepts — not baked into a component). New
/// variants (the R3 session disjunct, the R4 target public-subset) land in later stages; the enum is
/// `#[non_exhaustive]` so adding them is not a breaking change for downstream crates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    tag = "kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[non_exhaustive]
pub enum TableScope {
    /// Scope on the schema's [`default_tenant_key`](TenancySchema::default_tenant_key) = the resolved
    /// tenant (the common case).
    Tenant,
    /// The IDENTITY table (`tenant`/`org`/`account`), keyed by its own PK: scope on `key` = the
    /// resolved tenant instead of the default column (R2). `key` is the caller's contract to be
    /// **unique** — one row per owner — because a confine to `key = <own>` on a non-unique column
    /// would return another owner's rows too; the host does NOT introspect or validate uniqueness, so
    /// declaring `TenantKeyed` on a non-unique column is an operator error. For the legitimate
    /// MANY-rows-per-owner (collection) case use [`TableScope::Owned`], which is uniqueness-free.
    TenantKeyed { key: String },
    /// Scope a table by a non-unique OWNERSHIP column equal to the resolved own value — the per-row
    /// analog of [`TableScope::Tenant`] on an operator-named column instead of `default_tenant_key`.
    /// For MANY-rows-per-owner collections (a designer's portfolio, chats): `column` is NON-UNIQUE by
    /// design and no uniqueness is asserted or required. Non-uniqueness is safe here because the column
    /// IS the owner — confining to `column = <own>` returns exactly the caller's own rows, never
    /// another owner's. Read (own) → `column = <own>` (fail-closed `1 = 0` when the own value is
    /// unresolved); write (own) host-stamps `column = <own>` and overwrites any forged value. Stays on
    /// [`ScopeAxis::Tenant`] (the own axis — no new axis). Contrast [`TableScope::TenantKeyed`], the
    /// identity (one-row-per-owner) variant.
    ///
    /// The route's own-axis source MUST resolve to the OWNER identity (e.g. the token `sub`), not a
    /// tenant id — `column` is confined/stamped to that resolved value. A wrong resolution fails CLOSED
    /// (`column = <wrong value>` matches no rows), never open.
    Owned { column: String },
    /// Global reference/enum data (`countries`): reads are unscoped (reachable even by a
    /// principal-less request — fail-closed is per table-scope, not per invocation); writes are
    /// deny-by-default (a shared-data write is a cross-tenant blast). Host-declared, never
    /// guest-inferred (a guest can't mark a sensitive table global).
    ///
    /// `writable` (#503) is the **write-global** opt-in: `false` (the default) is the classic
    /// read-only-reference contract above — a scoped guest WRITE is refused
    /// ([`ResolvedScope::Unscoped`]). `true` declares a *genuinely tenant-less* shared table
    /// (an OAuth CSRF-`state` table, a cross-tenant counter): any **non-target** scoped route
    /// may then INSERT/UPDATE it with **no** tenant stamp ([`ResolvedScope::SharedWritable`]),
    /// while READS stay globally-unscoped exactly as before (`writable` changes nothing about
    /// reads — it is a writes-only flag). This is the *project-wide* half of the two-opt-in model
    /// (the *per-route* half is [`Tenancy::Scoped::unscoped_writes`]); a target write is refused
    /// on either path. A pre-#503 `{"kind":"unscoped"}` deserializes byte-identically to
    /// `writable: false`, and `writable: false` elides on serialize, so an unset flag round-trips.
    /// Host-declared (an operator asserts the table is truly tenant-less — the host cannot verify
    /// it), never guest-inferred.
    Unscoped {
        /// Write-global opt-in (#503): `true` ⇒ a non-target scoped route may write this table
        /// unstamped; `false` (default) ⇒ the classic read-only-reference contract (writes
        /// refused). Reads are unaffected either way. Elides when `false` for byte-identical
        /// pre-#503 round-trips.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        writable: bool,
    },
    /// An **anonymous-first** table (R3): rows are owned EITHER by a resolved tenant
    /// (`default_tenant_key = <Tenant fact>`) OR by an anonymous session
    /// ([`session_key`](TenancySchema::session_key)` = <Session fact>`, on `default_tenant_key IS
    /// NULL` rows). A read lowers to the disjunction `Or([tenant_key = T, session_key = S])` over
    /// whichever axis facts the request carries; the disjoint columns confine a cheap anon session
    /// to `tenant IS NULL` rows structurally (never tenant-owned rows). Requires the schema to set
    /// `session_key`; a `TenantOrSession` table with no `session_key` is refused (deny-by-default).
    ///
    /// The confinement rests on the invariant **a session-owned row has `default_tenant_key IS
    /// NULL`** — the host write path enforces it (an anon write stamps only `session_key`, leaving
    /// the tenant key NULL; `promote` is the sole cross-partition move, guarded by `tenant_key IS
    /// NULL`). An app should add a DB `CHECK (<tenant_key> IS NULL OR <session_key> IS NULL)` as
    /// belt-and-suspenders: a raw-SQL migration or an `all`-grant write that set BOTH columns on one
    /// row would let a session reader match a row a tenant also owns.
    TenantOrSession,
    /// A **base-inclusive** table: rows with `default_tenant_key IS NULL` are **shared base** data
    /// (global reference rows — e.g. base EP-vocabulary packs), readable by every tenant, while
    /// non-NULL rows are the usual per-tenant rows. A READ confines to
    /// `(default_tenant_key = <resolved own/target> OR default_tenant_key IS NULL)` (AND the public
    /// subset on the target axis) on BOTH the own and target axes — the shared base is folded in
    /// regardless of the *field's* scope, so a mixed-table field can fold the base into only the
    /// tables that declare it (unlike the field-level `own_or_null`/`target_or_null`, which widen
    /// every table the field reads). A WRITE stamps the resolved tenant exactly like [`Tenant`] — a
    /// guest can never create or update a `NULL`-tenant base row (base rows are operator-seeded via a
    /// privileged path). This is the per-**table** analog of the field-level NULL-base modes, and the
    /// base-partition sibling of [`TenantOrSession`] (whose NULL partition is anonymous-session rows
    /// instead of shared base). Unlike [`Unscoped`], the per-tenant (non-NULL) rows keep the
    /// `tenant = <resolved>` boundary — only the NULL rows are shared — so a tenant can never read
    /// another tenant's owned rows.
    TenantOrBase,
}

// Strict decode (v0.78.0): the derive (`remote = "Self"`, so it is an inherent fn) refuses an unknown
// key in a struct variant; serde cannot refuse one beside a UNIT variant's tag, so that is checked
// here first.
impl Serialize for TableScope {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for TableScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let tagged = strict_tagged(deserializer, "kind")?;
        let decoded = Self::deserialize(tagged.value.clone()).map_err(de::Error::custom)?;
        // Exhaustive (no `_` arm): every unit variant refuses a key beside its tag.
        match &decoded {
            Self::Tenant => tagged.unit("tenant")?,
            Self::TenantOrSession => tagged.unit("tenant_or_session")?,
            Self::TenantOrBase => tagged.unit("tenant_or_base")?,
            Self::TenantKeyed { .. } | Self::Owned { .. } | Self::Unscoped { .. } => {}
        }
        Ok(decoded)
    }
}

// Defense-in-depth: the `owned`-scope anti-hollow seam is for `cargo test` only. Fail the build loudly
// if the gate feature is ever enabled in a non-test RELEASE profile (scoped to THIS seam).
#[cfg(all(feature = "owned-gate-mutation", not(test), not(debug_assertions)))]
compile_error!(
    "owned-gate-mutation is a test-only anti-hollow seam and must never be compiled into a release \
     build — remove it from the feature set"
);

/// The active [`TableScope::Owned`] lowering mutation (anti-hollow gate), or `None`. Present ONLY under
/// `cfg(test)` or the `owned-gate-mutation` feature; a shipped build has neither, so [`owned_scope`]
/// lowers unconditionally to its operator column and this is a dead `None`. Not a backdoor — it only
/// exposes a test env var.
#[cfg(any(test, feature = "owned-gate-mutation"))]
fn owned_mutation() -> Option<String> {
    std::env::var("BOATRAMP_OWNED_MUTATION").ok()
}
#[cfg(not(any(test, feature = "owned-gate-mutation")))]
#[inline]
fn owned_mutation() -> Option<String> {
    None
}

/// Lower a [`TableScope::Owned`] column to its [`ResolvedScope::Column`]. A shipped build always returns
/// `Column(column)` — confine/stamp on the operator-named owner column. The anti-hollow seam
/// ([`owned_mutation`]) can corrupt this in a TEST build so the isolation gate goes RED.
fn owned_scope(default_tenant_key: &str, column: &str) -> ResolvedScope {
    match owned_mutation().as_deref() {
        // MUTATION (gate `wrong_column`): confine on the SHARED tenant column instead of the owner
        // column → two owners under one tenant leak into each other, turning the gate RED.
        Some("wrong_column") => ResolvedScope::Column(default_tenant_key.to_string()),
        // MUTATION (gate `unscoped`): drop confinement entirely → total cross-owner leak, gate RED.
        Some("unscoped") => ResolvedScope::Unscoped,
        _ => ResolvedScope::Column(column.to_string()),
    }
}

/// The effective, host-resolved scope for one table (from [`TenancySchema::resolve`]) — the input
/// the ORM scope-injector needs per table reference. `None` from `resolve` means **refused**
/// (undeclared — deny-by-default); this enum is only the *declared* outcomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedScope {
    /// Scope this table on `column` = the resolved tenant (the injector picks the mode/value).
    Column(String),
    /// No tenant predicate — a globally-readable `Unscoped` table. Reads are global; a scoped
    /// guest **write** is refused ([`OrmError::UnscopedWrite`](crate::orm::OrmError::UnscopedWrite))
    /// unless the route lists the table in
    /// [`Tenancy::Scoped::unscoped_writes`](crate::tenancy::Tenancy) (the per-route opt-in).
    Unscoped,
    /// A **write-global** table (#503): [`TableScope::Unscoped`]` { writable: true }`. Reads are
    /// **read-identical to [`Unscoped`](ResolvedScope::Unscoped)** (no tenant predicate — a
    /// writes-only flag, never a read widening — this is the G2 security property), but a
    /// **non-target** scoped write is ALLOWED with **no** tenant stamp (the genuinely-tenant-less
    /// shared-data write, e.g. an OAuth CSRF-`state` row). A **target** write to it is still
    /// refused (the write-global arm is `!is_target()`-gated — the HIGH condition). A DISTINCT
    /// variant from [`Unscoped`](ResolvedScope::Unscoped) on purpose: the compiler forces every
    /// `ResolvedScope` match arm to be revisited, so the write-allow can never leak into a read
    /// site by a silent fall-through (Security's exhaustiveness requirement).
    SharedWritable,
    /// The R3 anonymous-first disjunction: a read is `Or([tenant = <Tenant fact>, session =
    /// <Session fact>])` over whichever axis facts are present; a write stamps the actor's own axis
    /// (`tenant` if authenticated, else `session`, with the other column left `NULL`).
    TenantOrSession {
        /// The tenant column (`default_tenant_key`).
        tenant: String,
        /// The anonymous-session column (`session_key`).
        session: String,
    },
    /// A base-inclusive table ([`TableScope::TenantOrBase`]): a READ confines to
    /// `(tenant = <resolved> OR tenant IS NULL)` (the NULL rows are shared base, folded in on both
    /// the own and target axes regardless of the field mode). A WRITE follows the write-axis mode,
    /// exactly like [`Column`](ResolvedScope::Column): `own`/`own_or_null` stamp `tenant = <resolved>`
    /// (the caller's own partition — the common case), while the explicit, deny-by-default
    /// `write: "null"` grant (`NullOnly`) stamps `tenant = NULL` to write the shared baseline
    /// (structurally confined to `tenant_id IS NULL`, so it can touch no tenant's own row). A TARGET
    /// scope is refused the base-write branch (it would stamp the shared baseline under the target
    /// tenant `B`).
    TenantOrBase {
        /// The tenant column (`default_tenant_key`); its `NULL` rows are the shared base.
        tenant: String,
    },
}

/// A project's tenant-isolation **schema map** — the host-held facts the scope-injector keys off
/// (`PLAN-tenancy-principal`, D2). Per-project, not per-component: a table's tenant key is a fact of
/// the data model. **Absent** (no project schema at all) ⇒ the legacy behavior (every table scopes
/// on the component's `Tenancy::Scoped.column`, byte-identical to pre-schema). **Present** ⇒ the
/// `tables` map is authoritative and **exhaustive**: a scoped component touching a table with no
/// entry is *refused* (deny-by-default, D3 — "no key" and "forgot the key" are indistinguishable, so
/// the safe collapse is deny; `Unscoped` is the explicit, reviewed "this table is global").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TenancySchema {
    /// The tenant column for a [`TableScope::Tenant`] table (e.g. `tenant_id`).
    pub default_tenant_key: String,
    /// The anonymous-session column for [`TableScope::TenantOrSession`] tables (e.g. `session_id`),
    /// present iff the project uses the R3 session axis. A `TenantOrSession` table with no
    /// `session_key` is refused (the disjunct is unrepresentable — deny-by-default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key: Option<String>,
    /// Per-table scope facts. Authoritative + exhaustive when a schema is present (an absent table
    /// is refused, not defaulted — see the type doc).
    pub tables: BTreeMap<String, TableScope>,
    /// **R4 target axis — the operator's host-held allowlist ceiling.** The set of root
    /// Query/Mutation field names (and plain-wasm route ids) that may carry `@tenant(scope: target)`
    /// at all. Composition **refuses** a `target` field absent from this set — the app declares
    /// intent in its SDL, but the operator gates which fields may cross to another tenant. Empty ⇒
    /// no field may be target (deny-by-default).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub target_eligible_fields: BTreeSet<String>,
    /// **R4 target axis — per-table PUBLIC subset definitions.** Keyed by table name: the host-held
    /// visibility predicate + the deny-by-default `world_public`/`listable` flags a target read/write
    /// confines to. A `target` field over a table with **no** entry here is refused at composition
    /// (mandatory — deny-by-default); the ORM join composition refuses a joined table with no entry
    /// under a target read (the strict analog of the missing-tenant-column fail-close).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub public_subsets: BTreeMap<String, PublicSubset>,
    /// **R4 target axis — the operator-curated `handle` registry (5c).** Maps a PUBLIC handle/slug →
    /// the target tenant's context tag `B` (the same opaque value a routed domain resolves to). A
    /// [`TargetSource::Handle`] resolves `B` ONLY for a slug listed here (deny-by-default: an unlisted
    /// slug is indistinguishable from an absent one — no existence oracle, G4), and ONLY when the
    /// route's `public` subset is [`world_public`](PublicSubset::world_public) (G2/G3). The handle
    /// source is always READ-ONLY (G1). Empty ⇒ no slug is handle-addressable. This is the opt-in
    /// allowlist that keeps handle addressing from reaching an arbitrary tenant — only tenants the
    /// operator deliberately publishes a handle for are reachable.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub handles: BTreeMap<String, String>,
}

impl Default for TenancySchema {
    fn default() -> Self {
        Self {
            default_tenant_key: "tenant_id".to_string(),
            session_key: None,
            tables: BTreeMap::new(),
            target_eligible_fields: BTreeSet::new(),
            public_subsets: BTreeMap::new(),
            handles: BTreeMap::new(),
        }
    }
}

impl TenancySchema {
    /// A **deny-all** schema: present (so it is authoritative, not legacy `Uniform`) with **no**
    /// declared tables, so every table is undeclared and every guest ORM query is refused
    /// deny-by-default. The host binds this as the fail-closed posture when a project's stored
    /// schema is present but cannot be read/parsed — never a silent downgrade to `Uniform`.
    pub fn deny_all() -> Self {
        Self {
            default_tenant_key: "tenant_id".to_string(),
            session_key: None,
            tables: BTreeMap::new(),
            // A deny-all posture must also refuse every target field + declare no public subset, so
            // the target axis fails closed exactly like the own axis when a schema can't be read.
            target_eligible_fields: BTreeSet::new(),
            public_subsets: BTreeMap::new(),
            // No handle resolves under deny-all (an unreadable schema exposes no public handle).
            handles: BTreeMap::new(),
        }
    }

    /// Whether a root field / route `field` is operator-permitted to carry `@tenant(scope: target)`
    /// (the host-held allowlist ceiling). Composition refuses a `target` field for which this is
    /// `false`, so the app's SDL intent can never exceed the operator's grant.
    pub fn target_field_eligible(&self, field: &str) -> bool {
        self.target_eligible_fields.contains(field)
    }

    /// Whether the named public `subset` is flagged [`world_public`](PublicSubset::world_public) —
    /// the deny-by-default host flag that admits the anonymous `handle` source (G2/G3). A subset that
    /// declares a public predicate but is NOT `world_public` is target-readable via
    /// domain/capability, but NEVER via a handle.
    pub fn subset_is_world_public(&self, subset: &str) -> bool {
        self.public_subsets
            .get(subset)
            .is_some_and(|s| s.world_public)
    }

    /// Resolve a PUBLIC `handle`/slug to its target tenant's context tag `B` (5c), or `None` for an
    /// unlisted slug (deny-by-default — an unlisted slug is indistinguishable from an absent one, G4).
    /// Only slugs the operator deliberately published in [`handles`](Self::handles) resolve.
    pub fn resolve_handle(&self, slug: &str) -> Option<&str> {
        self.handles.get(slug).map(String::as_str)
    }

    /// The host-held PUBLIC subset for `table` (its visibility predicate + `world_public`/`listable`
    /// flags), or `None` when the table declares none — a target read/write over which is refused
    /// (deny-by-default), including a joined ref with no declared subset.
    pub fn public_subset(&self, table: &str) -> Option<&PublicSubset> {
        self.public_subsets.get(table)
    }

    /// Validate the schema before it is stored — the safety checks the target-read confinement
    /// assumes. Returns a human-readable reason on the first violation.
    ///
    /// **An empty public predicate is refused (R4/D8).** A [`PublicSubset`] with no terms would
    /// match **every** row (`tenant = B` with no visibility restriction), silently defeating the
    /// target-read confinement and exposing a tenant's PRIVATE rows — so a subset that declares a
    /// public surface must actually restrict it. Callers reject a schema that fails this rather than
    /// store a match-all subset (the write path is the single choke point where this can be caught).
    pub fn validate(&self) -> Result<(), String> {
        for (table, subset) in &self.public_subsets {
            if subset.predicate.terms.is_empty() {
                return Err(format!(
                    "public subset for table `{table}` has an empty predicate (would match every \
                     row, defeating the target-read confinement) — declare at least one visibility \
                     term (e.g. `published = true`)"
                ));
            }
        }
        Ok(())
    }

    /// Resolve how to scope `table`. `None` ⇒ **refused** (undeclared under a present schema —
    /// deny-by-default; the injector fails the query closed; ALSO returned for a `TenantOrSession`
    /// table when the schema declares no `session_key`, so the unrepresentable disjunct fails
    /// closed). `Some(Column)` ⇒ scope on that column; `Some(Unscoped)` ⇒ global read; `Some(
    /// TenantOrSession)` ⇒ the R3 disjunction.
    pub fn resolve(&self, table: &str) -> Option<ResolvedScope> {
        match self.tables.get(table)? {
            TableScope::Tenant => Some(ResolvedScope::Column(self.default_tenant_key.clone())),
            TableScope::TenantKeyed { key } => Some(ResolvedScope::Column(key.clone())),
            // The non-unique owner-column collection scope — lowers to the SAME `Column(column)`
            // machinery as `TenantKeyed`, just without the uniqueness contract (see `owned_scope`).
            TableScope::Owned { column } => Some(owned_scope(&self.default_tenant_key, column)),
            // #503: a write-global `unscoped { writable: true }` resolves to the DISTINCT
            // `SharedWritable` (read-identical to `Unscoped`, but a non-target write is allowed
            // unstamped); a plain `unscoped` stays read-only-reference (`Unscoped`).
            TableScope::Unscoped { writable: true } => Some(ResolvedScope::SharedWritable),
            TableScope::Unscoped { writable: false } => Some(ResolvedScope::Unscoped),
            TableScope::TenantOrSession => Some(ResolvedScope::TenantOrSession {
                tenant: self.default_tenant_key.clone(),
                session: self.session_key.clone()?,
            }),
            TableScope::TenantOrBase => Some(ResolvedScope::TenantOrBase {
                tenant: self.default_tenant_key.clone(),
            }),
        }
    }

    /// The `table → `[`ResolvedScope`] map the host threads into the ORM scope injector (wrapped as
    /// `boatramp_core::orm::TableKeys::PerTable` one layer up — that type lives in the crate that owns
    /// the injector, which depends on this one). The [`TableScope`] match is exhaustive **here**, in
    /// its defining crate, so adding a variant is a compile error to classify rather than a silent
    /// miss. A `TenantOrSession` table with no `session_key` is **omitted** — an absent entry is
    /// refused (deny-by-default), never a silent single-axis scope. An empty schema yields an empty
    /// map.
    pub fn table_key_map(&self) -> BTreeMap<String, ResolvedScope> {
        self.tables
            .iter()
            .filter_map(|(table, scope)| {
                let resolved = match scope {
                    TableScope::Tenant => ResolvedScope::Column(self.default_tenant_key.clone()),
                    TableScope::TenantKeyed { key } => ResolvedScope::Column(key.clone()),
                    // The load-bearing arm for the `owned` gate: the confiner reads THIS map.
                    TableScope::Owned { column } => owned_scope(&self.default_tenant_key, column),
                    // #503: mirror `resolve` — write-global ⇒ `SharedWritable`, plain ⇒ `Unscoped`.
                    TableScope::Unscoped { writable: true } => ResolvedScope::SharedWritable,
                    TableScope::Unscoped { writable: false } => ResolvedScope::Unscoped,
                    TableScope::TenantOrSession => ResolvedScope::TenantOrSession {
                        tenant: self.default_tenant_key.clone(),
                        session: self.session_key.clone()?, // no session_key ⇒ omit ⇒ deny
                    },
                    TableScope::TenantOrBase => ResolvedScope::TenantOrBase {
                        tenant: self.default_tenant_key.clone(),
                    },
                };
                Some((table.clone(), resolved))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v0.78.0: every tenancy shape refuses an unknown key (an older host must refuse, never drop,
    /// a field it does not know — e.g. a dropped `TenantSource::Token.namespace` would merge tenants
    /// across identity providers). Every variant with ALL of its real fields still round-trips, and
    /// the internal tag (`mode` / `kind` / `scope`) is never reported as unknown.
    #[test]
    fn tenancy_shapes_refuse_unknown_keys_and_keep_every_real_field() {
        use serde_json::{Value, json};
        let scoped = json!({
            "mode": "scoped", "column": "tenant_id",
            "sources": [
                {"kind": "token", "claim": "tid",
                 "extract": {"syntax": "regex", "pattern": "^(?P<t>.+)$"}, "namespace": "idp-a"},
                {"kind": "domain"},
                {"kind": "signed_context"},
                {"kind": "sealed_state", "param": {"kind": "query", "name": "state"}},
                {"kind": "pre_auth_request", "selector": {"location": "body", "name": "tenant",
                    "content_types": ["application/json"], "max_body_bytes": 4096}},
                {"kind": "none"}
            ],
            "read": "all", "write": "own_or_null",
            "exceed_site_ceiling": true, "unscoped_writes": ["audit"], "on_unresolved": "pass"
        });
        let target = json!({
            "mode": "target", "via": ["domain", "handle", "capability"],
            "public": "public_rows", "write": ["notes"], "null_base": true
        });
        let disabled = json!({"mode": "disabled"});
        for doc in [&scoped, &target, &disabled] {
            let t: Tenancy = serde_json::from_value(doc.clone())
                .unwrap_or_else(|e| panic!("every real field accepted: {e}\n{doc}"));
            let back = serde_json::to_value(&t).unwrap();
            assert_eq!(&back, doc, "round-trips with every field");
        }
        // Each unknown key, at each level, is refused (and named).
        let mut cases: Vec<(Value, &str)> = Vec::new();
        let mut v = scoped.clone();
        v["exceed_site_ceilng"] = json!(true);
        cases.push((v, "exceed_site_ceilng"));
        let mut v = scoped.clone();
        v["sources"][0]["namespacex"] = json!("idp-b");
        cases.push((v, "namespacex"));
        let mut v = scoped.clone();
        v["sources"][1]["zzz"] = json!(1);
        cases.push((v, "zzz"));
        let mut v = target.clone();
        v["publik"] = json!("x");
        cases.push((v, "publik"));
        cases.push((json!({"mode": "disabled", "column": "tenant_id"}), "column"));
        for (doc, key) in &cases {
            let err = serde_json::from_value::<Tenancy>(doc.clone())
                .expect_err("an unknown tenancy key is refused");
            assert!(err.to_string().contains(key), "{key}: {err}");
        }
        // Through the RON/JSON bridge `de_opt_tenancy` (how a HandlerConfig / site config reads it).
        #[derive(Debug, serde::Deserialize)]
        struct W {
            #[serde(default, deserialize_with = "de_opt_tenancy")]
            #[allow(dead_code)]
            tenancy: Option<Tenancy>,
        }
        let ron_opts = ron::Options::default()
            .with_default_extension(ron::extensions::Extensions::IMPLICIT_SOME);
        ron_opts
            .from_str::<W>(r#"(tenancy: (mode: "scoped", column: "t", sources: [(kind: "token", claim: "tid", namespace: "a")], read: "own", write: "own"))"#)
            .expect("known keys via RON");
        let err = ron_opts
            .from_str::<W>(r#"(tenancy: (mode: "scoped", column: "t", sources: [(kind: "token", claim: "tid", namespacex: "a")], read: "own", write: "own"))"#)
            .expect_err("unknown Token key via RON");
        assert!(err.to_string().contains("namespacex"), "{err}");
        let err = serde_json::from_value::<W>(
            json!({"tenancy": {"mode": "scoped", "column": "t", "sourcesx": []}}),
        )
        .expect_err("unknown Scoped key via the JSON bridge");
        assert!(err.to_string().contains("sourcesx"), "{err}");

        // The schema shapes (`PUT /api/tenancy`).
        let schema = json!({
            "default_tenant_key": "tenant_id",
            "tables": {
                "a": {"kind": "tenant"}, "b": {"kind": "tenant_keyed", "key": "org_id"},
                "c": {"kind": "owned", "column": "owner"}, "d": {"kind": "unscoped", "writable": true},
                "e": {"kind": "tenant_or_session"}
            },
            "public_subsets": {"b": {"predicate": {"terms": [
                {"kind": "cmp", "column": "visibility", "op": "eq", "value": {"text": "public"}},
                {"kind": "null", "column": "deleted_at", "negated": false}
            ]}, "world_public": true, "listable": true}}
        });
        let parsed: TenancySchema = serde_json::from_value(schema.clone()).expect("schema");
        let reparsed: TenancySchema =
            serde_json::from_value(serde_json::to_value(&parsed).unwrap()).unwrap();
        assert_eq!(parsed, reparsed);
        for (path, key) in [
            (&["tables", "b"][..], "keyy"),
            (&["public_subsets", "b", "predicate"][..], "termz"),
        ] {
            let mut v = schema.clone();
            let mut cur = &mut v;
            for seg in path {
                cur = &mut cur[*seg];
            }
            cur[key] = json!(1);
            let err = serde_json::from_value::<TenancySchema>(v).expect_err("refused");
            assert!(err.to_string().contains(key), "{key}: {err}");
        }
        let mut v = schema.clone();
        v["public_subsets"]["b"]["predicate"]["terms"][0]["columnx"] = json!("x");
        let err = serde_json::from_value::<TenancySchema>(v).expect_err("unknown PublicTerm key");
        assert!(err.to_string().contains("columnx"), "{err}");
        // TenancyClass (`@tenant` on a federated fetch).
        let class = json!({"scope": "target", "via": ["domain"], "public": "p", "write": [], "null_base": false});
        let c: TenancyClass = serde_json::from_value(class.clone()).expect("class");
        assert!(c.is_target());
        let mut v = class;
        v["publik"] = json!("p");
        assert!(serde_json::from_value::<TenancyClass>(v).is_err());

        // A UNIT variant (serde's derive would silently ignore an extra key beside its tag).
        for (doc, key) in [
            (json!({"kind": "none", "zz": 1}), "zz"),
            (
                json!({"kind": "signed_context", "namespace": "x"}),
                "namespace",
            ),
        ] {
            let err =
                serde_json::from_value::<TenantSource>(doc).expect_err("unit source extra key");
            assert!(err.to_string().contains(key), "{err}");
        }
        for doc in [
            // `tenant_or_base` was missing from the first hand-maintained unit list: an extra
            // `key` decoded Ok and silently scoped on the DEFAULT key.
            json!({"kind": "tenant_or_base", "key": "org_id"}),
            json!({"kind": "tenant", "key": "k"}),
            json!({"kind": "tenant_or_session", "zz": 1}),
        ] {
            assert!(serde_json::from_value::<TableScope>(doc).is_err());
        }
        assert!(
            serde_json::from_value::<TenancyClass>(json!({"scope": "own", "via": []})).is_err()
        );
        // …while the bare unit forms still decode.
        serde_json::from_value::<TenantSource>(json!({"kind": "none"})).unwrap();
        serde_json::from_value::<TableScope>(json!({"kind": "tenant"})).unwrap();
        serde_json::from_value::<TenancyClass>(json!({"scope": "own"})).unwrap();
        serde_json::from_value::<Tenancy>(json!({"mode": "disabled"})).unwrap();
        // Straight from RON (an `apply` manifest's schema): a bare-identifier tag still decodes, and
        // an extra key beside a unit variant is refused there too.
        let ron_opts = ron::Options::default()
            .with_default_extension(ron::extensions::Extensions::IMPLICIT_SOME);
        assert_eq!(
            ron_opts.from_str::<TableScope>("(kind: tenant)").unwrap(),
            TableScope::Tenant
        );
        assert_eq!(
            ron_opts
                .from_str::<TableScope>(r#"(kind: tenant_keyed, key: "id")"#)
                .unwrap(),
            TableScope::TenantKeyed { key: "id".into() }
        );
        let err = ron_opts
            .from_str::<TableScope>(r#"(kind: tenant, key: "id")"#)
            .expect_err("extra key beside a unit variant, from RON");
        assert!(err.to_string().contains("key"), "{err}");
        assert!(
            ron_opts
                .from_str::<TableScope>(r#"(kind: tenant_keyed, key: "id", kee: 1)"#)
                .is_err()
        );
    }

    #[test]
    fn schema_resolves_per_table_key_and_denies_undeclared() {
        // A present schema is authoritative + exhaustive: Tenant → default key, TenantKeyed → its
        // own key (R2 identity table), Unscoped → global, and an ABSENT table is refused (D3).
        let schema: TenancySchema = serde_json::from_str(
            r#"{"default_tenant_key":"tenant_id","tables":{
                 "orders":{"kind":"tenant"},
                 "tenant":{"kind":"tenant_keyed","key":"id"},
                 "countries":{"kind":"unscoped"}}}"#,
        )
        .unwrap();
        assert_eq!(
            schema.resolve("orders"),
            Some(ResolvedScope::Column("tenant_id".into()))
        );
        assert_eq!(
            schema.resolve("tenant"),
            Some(ResolvedScope::Column("id".into())) // scoped on its PK, not tenant_id
        );
        assert_eq!(schema.resolve("countries"), Some(ResolvedScope::Unscoped));
        assert_eq!(schema.resolve("secrets_table"), None); // undeclared → deny-by-default
    }

    #[test]
    fn unscoped_writable_flag_round_trips_and_resolves_distinctly() {
        // #503 back-compat: a pre-#503 `{"kind":"unscoped"}` MUST deserialize byte-identically to
        // `writable: false` and re-serialize WITHOUT the flag (byte-identical round-trip), while a
        // `writable: true` resolves to the DISTINCT `SharedWritable` (not `Unscoped`).
        let legacy: TableScope = serde_json::from_str(r#"{"kind":"unscoped"}"#).unwrap();
        assert_eq!(legacy, TableScope::Unscoped { writable: false });
        // Byte-identical: the elided flag means the re-serialized form is exactly `{"kind":"unscoped"}`.
        assert_eq!(
            serde_json::to_string(&legacy).unwrap(),
            r#"{"kind":"unscoped"}"#
        );

        let explicit_false: TableScope =
            serde_json::from_str(r#"{"kind":"unscoped","writable":false}"#).unwrap();
        assert_eq!(explicit_false, TableScope::Unscoped { writable: false });

        let writable: TableScope =
            serde_json::from_str(r#"{"kind":"unscoped","writable":true}"#).unwrap();
        assert_eq!(writable, TableScope::Unscoped { writable: true });
        // A write-global table serializes with the flag present (non-default).
        assert_eq!(
            serde_json::to_string(&writable).unwrap(),
            r#"{"kind":"unscoped","writable":true}"#
        );

        // The two conversions agree and are DISTINCT: plain → `Unscoped`, writable → `SharedWritable`.
        let schema: TenancySchema = serde_json::from_str(
            r#"{"default_tenant_key":"tenant_id","tables":{
                 "countries":{"kind":"unscoped"},
                 "oauth_state":{"kind":"unscoped","writable":true}}}"#,
        )
        .unwrap();
        assert_eq!(schema.resolve("countries"), Some(ResolvedScope::Unscoped));
        assert_eq!(
            schema.resolve("oauth_state"),
            Some(ResolvedScope::SharedWritable)
        );
        assert_eq!(
            schema.table_key_map().get("countries"),
            Some(&ResolvedScope::Unscoped)
        );
        assert_eq!(
            schema.table_key_map().get("oauth_state"),
            Some(&ResolvedScope::SharedWritable)
        );
    }

    /// A bare RON identifier in a string field (`namespace: idpa`) used to decode through the
    /// `ron::Value` bridge as `Unit` → `None`, silently dropping the namespace. It is refused.
    #[test]
    fn a_bare_identifier_in_a_tenancy_string_field_is_refused() {
        #[derive(Debug, serde::Deserialize)]
        struct W {
            #[serde(default, deserialize_with = "de_opt_tenancy")]
            tenancy: Option<Tenancy>,
        }
        let ron_opts = ron::Options::default()
            .with_default_extension(ron::extensions::Extensions::IMPLICIT_SOME);
        let bare = r#"(tenancy: (mode: "scoped", column: "t", sources: [(kind: "token", claim: "tid", namespace: idpa)], read: "own", write: "own"))"#;
        let err = ron_from_str::<W>(&ron_opts, bare)
            .expect_err("a bare identifier is refused, not read as None");
        assert!(err.to_string().contains("namespace"), "{err}");
        // The FORMAT is the call site's decision (LOW-1): the same text decoded outside a RON
        // entry point is JSON-ruled — which is why every RON entry point uses `ron_from_str`.
        assert!(ron_opts.from_str::<W>(bare).is_ok());
        // The scope ends with the call (and on unwind): a later decode on this thread is JSON.
        let _ = std::panic::catch_unwind(|| decoding_ron(|| panic!("unwind")));
        assert!(
            !RON_SOURCE.with(std::cell::Cell::get),
            "restored after an unwind"
        );
        let ok = ron_from_str::<W>(
            &ron_opts,
            r#"(tenancy: (mode: "scoped", column: "t", sources: [(kind: "token", claim: "tid", namespace: "idpa")], read: "own", write: "own"))"#,
        )
        .expect("quoted");
        match ok.tenancy {
            Some(Tenancy::Scoped { sources, .. }) => assert!(matches!(
                &sources[0],
                TenantSource::Token { namespace: Some(n), .. } if n == "idpa"
            )),
            other => panic!("{other:?}"),
        }
    }

    /// Duplicate keys are refused at every depth on both buffered paths (the tagged-map buffer's
    /// nested values, and the `de_opt_tenancy` bridge a site / handler / function config decodes
    /// through) — they used to be last-wins. A JSON `null` in an optional field is absent (an API
    /// client sends it), while a bare RON identifier is still refused.
    #[test]
    fn nested_duplicates_are_refused_and_json_null_is_absent() {
        #[derive(Debug, serde::Deserialize)]
        struct W {
            #[serde(default, deserialize_with = "de_opt_tenancy")]
            tenancy: Option<Tenancy>,
        }
        for text in [
            r#"{"tenancy": {"mode": "scoped", "column": "a", "column": "b"}}"#,
            r#"{"tenancy": {"mode": "scoped", "column": "a", "sources": [{"kind": "token", "namespace": "a", "namespace": "b"}]}}"#,
            r#"{"tenancy": {"mode": "scoped", "column": "a", "sources": [{"kind": "token", "extract": {"syntax": "regex", "pattern": "x", "pattern": "y"}}]}}"#,
        ] {
            let err = serde_json::from_str::<W>(text).expect_err(text);
            assert!(err.to_string().contains("duplicate"), "{text}: {err}");
        }
        // Direct (not via the bridge): the tagged buffer's nested values.
        let err = serde_json::from_str::<TenantSource>(
            r#"{"kind": "token", "extract": {"syntax": "regex", "pattern": "x", "pattern": "y"}}"#,
        )
        .expect_err("nested duplicate");
        assert!(err.to_string().contains("duplicate"), "{err}");
        let err = serde_json::from_str::<Tenancy>(
            r#"{"mode": "scoped", "column": "a", "sources": [{"kind": "token", "namespace": "a", "namespace": "b"}]}"#,
        )
        .expect_err("nested duplicate in a source");
        assert!(err.to_string().contains("duplicate"), "{err}");
        let ron_opts = ron::Options::default()
            .with_default_extension(ron::extensions::Extensions::IMPLICIT_SOME);
        let err = ron_opts
            .from_str::<W>(r#"(tenancy: (mode: "scoped", column: "a", column: "b"))"#)
            .expect_err("RON duplicate");
        assert!(err.to_string().contains("duplicate"), "{err}");

        // JSON null = absent; a bare RON identifier is still refused.
        let ok: W = serde_json::from_str(
            r#"{"tenancy": {"mode": "scoped", "column": "a", "sources": [{"kind": "token", "claim": "tid", "namespace": null}], "read": "own", "write": "own"}}"#,
        )
        .expect("JSON null is absent");
        match ok.tenancy {
            Some(Tenancy::Scoped { sources, .. }) => assert!(matches!(
                &sources[0],
                TenantSource::Token {
                    namespace: None,
                    ..
                }
            )),
            other => panic!("{other:?}"),
        }
        assert!(
            ron_from_str::<W>(&ron_opts, r#"(tenancy: (mode: "scoped", column: "a", sources: [(kind: "token", namespace: idpa)], read: "own", write: "own"))"#)
                .is_err()
        );
    }

    /// Every UNIT variant of every strict tenancy enum refuses a key beside its tag (the check is
    /// an exhaustive `match`, so this table must list each unit variant), and a duplicate key at
    /// the tagged level is refused rather than last-wins.
    #[test]
    fn every_unit_variant_refuses_extra_keys_and_duplicates_are_refused() {
        use serde_json::json;
        for (doc, ty) in [
            (json!({"kind": "domain", "x": 1}), "src"),
            (json!({"kind": "signed_context", "x": 1}), "src"),
            (json!({"kind": "none", "x": 1}), "src"),
            (json!({"scope": "own", "x": 1}), "class"),
            (json!({"mode": "disabled", "x": 1}), "tenancy"),
            (json!({"kind": "tenant", "x": 1}), "table"),
            (json!({"kind": "tenant_or_session", "x": 1}), "table"),
            (json!({"kind": "tenant_or_base", "x": 1}), "table"),
        ] {
            let err = match ty {
                "src" => serde_json::from_value::<TenantSource>(doc.clone()).err(),
                "class" => serde_json::from_value::<TenancyClass>(doc.clone()).err(),
                "tenancy" => serde_json::from_value::<Tenancy>(doc.clone()).err(),
                _ => serde_json::from_value::<TableScope>(doc.clone()).err(),
            };
            let err = err.unwrap_or_else(|| panic!("{doc} must be refused"));
            assert!(err.to_string().contains("\"x\""), "{doc}: {err}");
        }
        // Duplicate keys (serde_json::Value would collapse them, so parse the text).
        for text in [
            r#"{"kind": "tenant_keyed", "key": "a", "key": "b"}"#,
            r#"{"kind": "tenant", "kind": "unscoped"}"#,
        ] {
            let err = serde_json::from_str::<TableScope>(text).expect_err(text);
            assert!(err.to_string().contains("duplicate"), "{text}: {err}");
        }
        let err = serde_json::from_str::<TenantSource>(
            r#"{"kind": "token", "namespace": "a", "namespace": "b"}"#,
        )
        .expect_err("duplicate namespace");
        assert!(err.to_string().contains("duplicate"), "{err}");
        // An attacker-chosen key is escaped in the message (no raw newline / quote injection).
        let err = serde_json::from_value::<Tenancy>(json!({"mode": "disabled", "a\nb\"c": 1}))
            .expect_err("refused");
        assert!(!err.to_string().contains('\n'), "{err}");
    }

    #[test]
    fn tenant_or_base_resolves_to_the_default_tenant_key_and_round_trips_json() {
        // `{"kind":"tenant_or_base"}` → a base-inclusive table keyed on the default tenant column.
        let schema: TenancySchema = serde_json::from_str(
            r#"{"default_tenant_key":"tenant_id","tables":{"pack":{"kind":"tenant_or_base"}}}"#,
        )
        .unwrap();
        assert_eq!(schema.tables.get("pack"), Some(&TableScope::TenantOrBase));
        assert_eq!(
            schema.resolve("pack"),
            Some(ResolvedScope::TenantOrBase {
                tenant: "tenant_id".into()
            })
        );
        assert_eq!(
            schema.table_key_map().get("pack"),
            Some(&ResolvedScope::TenantOrBase {
                tenant: "tenant_id".into()
            })
        );
        // Serializes back with the snake_case tag.
        assert!(
            serde_json::to_string(&TableScope::TenantOrBase)
                .unwrap()
                .contains("tenant_or_base")
        );
    }

    #[test]
    fn schema_default_is_tenant_id_no_tables() {
        let s = TenancySchema::default();
        assert_eq!(s.default_tenant_key, "tenant_id");
        assert!(s.tables.is_empty());
        // With no declared tables, even the default column resolves nothing (present-but-empty
        // schema refuses everything — a project adopting a schema declares its tables exhaustively).
        assert_eq!(s.resolve("orders"), None);
    }

    #[test]
    fn table_scope_roundtrips_through_json() {
        for ts in [
            TableScope::Tenant,
            TableScope::TenantKeyed { key: "id".into() },
            TableScope::Owned {
                column: "owner_user_id".into(),
            },
            TableScope::Unscoped { writable: false },
            TableScope::Unscoped { writable: true },
            TableScope::TenantOrSession,
            TableScope::TenantOrBase,
        ] {
            let j = serde_json::to_string(&ts).unwrap();
            assert_eq!(ts, serde_json::from_str::<TableScope>(&j).unwrap());
        }
    }

    #[test]
    fn owned_scope_lowers_to_its_column_not_the_default_tenant_key() {
        // `Owned` lowers to the OPERATOR column (like `TenantKeyed`), never `default_tenant_key` — a
        // collection table scoped by a non-unique owner column. No uniqueness is asserted anywhere.
        let s = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: BTreeMap::from([(
                "docs".into(),
                TableScope::Owned {
                    column: "owner_user_id".into(),
                },
            )]),
            ..Default::default()
        };
        let col = ResolvedScope::Column("owner_user_id".into());
        assert_eq!(s.resolve("docs"), Some(col.clone()));
        assert_eq!(s.table_key_map().get("docs"), Some(&col));
        // `{"kind":"owned","column":"..."}` is the on-the-wire form (zero extra serde attributes).
        assert_eq!(
            serde_json::to_string(&TableScope::Owned {
                column: "owner_user_id".into()
            })
            .unwrap(),
            r#"{"kind":"owned","column":"owner_user_id"}"#
        );
    }

    #[test]
    fn tenant_or_session_needs_a_session_key_else_denies() {
        // With a session_key, a TenantOrSession table resolves to the R3 disjunct on both columns.
        let s = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            session_key: Some("session_id".into()),
            tables: BTreeMap::from([("carts".into(), TableScope::TenantOrSession)]),
            ..Default::default()
        };
        assert_eq!(
            s.resolve("carts"),
            Some(ResolvedScope::TenantOrSession {
                tenant: "tenant_id".into(),
                session: "session_id".into(),
            })
        );

        // WITHOUT a session_key the disjunct is unrepresentable ⇒ fail closed: `resolve` refuses,
        // and `table_key_map` OMITS it (an absent entry is deny-by-default at the injector), never a
        // silent single-axis scope.
        let s = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            session_key: None,
            tables: BTreeMap::from([("carts".into(), TableScope::TenantOrSession)]),
            ..Default::default()
        };
        assert_eq!(s.resolve("carts"), None);
        assert!(
            !s.table_key_map().contains_key("carts"),
            "a TenantOrSession table without a session_key must be omitted (denied), not scoped"
        );
    }

    #[test]
    fn scoped_defaults_are_own_own_none_source() {
        // Only `column` is required; sources default to [None], both axes to Own.
        let t: Tenancy = serde_json::from_str(r#"{"mode":"scoped","column":"tenant_id"}"#).unwrap();
        assert_eq!(
            t,
            Tenancy::Scoped {
                column: "tenant_id".into(),
                sources: vec![TenantSource::None],
                read: AccessMode::Own,
                write: AccessMode::Own,
                exceed_site_ceiling: false,
                // #503: absent ⇒ empty allowlist (byte-identical to a pre-#503 config).
                unscoped_writes: Vec::new(),
                on_unresolved: OnUnresolved::Deny,
            }
        );
        // #503 back-compat: an empty `unscoped_writes` ELIDES on serialize, so a pre-#503 scoped
        // config round-trips byte-for-byte (no new key appears).
        let out = serde_json::to_string(&t).unwrap();
        assert!(
            !out.contains("unscoped_writes"),
            "empty unscoped_writes must elide (got {out})"
        );
        // A populated allowlist DOES serialize (and round-trips).
        let listed: Tenancy = serde_json::from_str(
            r#"{"mode":"scoped","column":"tenant_id","unscoped_writes":["oauth_state"]}"#,
        )
        .unwrap();
        assert_eq!(listed.unscoped_writes(), &["oauth_state".to_string()]);
        assert_eq!(
            listed,
            serde_json::from_str::<Tenancy>(&serde_json::to_string(&listed).unwrap()).unwrap()
        );
        // The accessor is empty for the non-Scoped decisions (structurally unrepresentable there).
        assert!(Tenancy::Disabled.unscoped_writes().is_empty());
        assert!(t.is_scoped());
    }

    #[test]
    fn sources_accept_both_the_legacy_singular_and_the_stage2_list() {
        // Back-compat: the pre-Stage-2 singular `source:` map still parses (→ a one-element list),
        // so a v0.4.0 tenancy config resolves exactly as before.
        let legacy: Tenancy = serde_json::from_str(
            r#"{"mode":"scoped","column":"tenant_id","source":{"kind":"domain"}}"#,
        )
        .unwrap();
        let Tenancy::Scoped { sources, .. } = &legacy else {
            panic!("scoped")
        };
        assert_eq!(sources, &vec![TenantSource::Domain]);

        // Stage 2: a priority-ordered list of per-trigger sources.
        let listed: Tenancy = serde_json::from_str(
            r#"{"mode":"scoped","column":"tenant_id","sources":[{"kind":"token"},{"kind":"domain"}]}"#,
        )
        .unwrap();
        let Tenancy::Scoped { sources, .. } = &listed else {
            panic!("scoped")
        };
        assert_eq!(
            sources,
            &vec![
                TenantSource::Token {
                    claim: "tid".into(),
                    extract: None,
                    namespace: None,
                },
                TenantSource::Domain
            ]
        );
    }

    #[test]
    fn on_unresolved_defaults_to_deny_elides_and_round_trips_pass() {
        // v0.12.x back-compat: a scoped config with NO `on_unresolved` defaults to `Deny` (today's
        // behavior) and the field ELIDES on serialize, so a pre-v0.12.x config round-trips byte-for-byte.
        let default: Tenancy = serde_json::from_str(
            r#"{"mode":"scoped","column":"tenant_id","sources":[{"kind":"domain"}]}"#,
        )
        .unwrap();
        assert_eq!(default.on_unresolved(), OnUnresolved::Deny);
        let out = serde_json::to_string(&default).unwrap();
        assert!(
            !out.contains("on_unresolved"),
            "a Deny (default) on_unresolved must elide on serialize (got {out})"
        );

        // An explicit `on_unresolved: "pass"` parses (JSON) and round-trips (the field is present only
        // when non-default).
        let pass: Tenancy = serde_json::from_str(
            r#"{"mode":"scoped","column":"tenant_id","sources":[{"kind":"domain"}],"read":"own","write":"none","on_unresolved":"pass"}"#,
        )
        .unwrap();
        assert_eq!(pass.on_unresolved(), OnUnresolved::Pass);
        let out = serde_json::to_string(&pass).unwrap();
        assert!(
            out.contains(r#""on_unresolved":"pass""#),
            "pass must serialize (got {out})"
        );
        assert_eq!(
            pass,
            serde_json::from_str::<Tenancy>(&serde_json::to_string(&pass).unwrap()).unwrap(),
            "on_unresolved: pass must round-trip through JSON"
        );

        // An explicit `"deny"` parses and is equal to the default (and still elides on re-serialize).
        let explicit_deny: Tenancy = serde_json::from_str(
            r#"{"mode":"scoped","column":"tenant_id","sources":[{"kind":"domain"}],"on_unresolved":"deny"}"#,
        )
        .unwrap();
        assert_eq!(explicit_deny.on_unresolved(), OnUnresolved::Deny);
        assert_eq!(explicit_deny, default);

        // The RON spelling the manifest uses (via the `de_opt_tenancy` bridge) parses identically —
        // mirrors `de_opt_tenancy_bridges_ron_and_json` below.
        use serde::Deserialize;
        #[derive(Debug, Deserialize)]
        struct W {
            #[serde(default, deserialize_with = "de_opt_tenancy")]
            tenancy: Option<Tenancy>,
        }
        let ron_opts = ron::Options::default()
            .with_default_extension(ron::extensions::Extensions::IMPLICIT_SOME);
        let ron_pass: W = ron_opts
            .from_str(
                r#"(tenancy: (mode: "scoped", column: "tenant_id", sources: [(kind: "domain")],
                    read: "own", write: "none", on_unresolved: "pass"))"#,
            )
            .expect("on_unresolved: pass parses from RON via the bridge");
        assert_eq!(
            ron_pass.tenancy.unwrap().on_unresolved(),
            OnUnresolved::Pass
        );
        let ron_default: W = ron_opts
            .from_str(
                r#"(tenancy: (mode: "scoped", column: "tenant_id", sources: [(kind: "domain")]))"#,
            )
            .expect("a RON config with no on_unresolved parses (defaults to Deny)");
        assert_eq!(
            ron_default.tenancy.unwrap().on_unresolved(),
            OnUnresolved::Deny
        );

        // The policy is `Deny` (structurally unrepresentable → the safe default) for the non-Scoped
        // decisions.
        assert_eq!(Tenancy::Disabled.on_unresolved(), OnUnresolved::Deny);
    }

    #[test]
    fn disabled_is_an_explicit_decision() {
        let t: Tenancy = serde_json::from_str(r#"{"mode":"disabled"}"#).unwrap();
        assert_eq!(t, Tenancy::Disabled);
        assert!(!t.is_scoped());
    }

    #[test]
    fn token_source_defaults_the_claim_to_tid() {
        let t: Tenancy = serde_json::from_str(
            r#"{"mode":"scoped","column":"tenant_id","source":{"kind":"token"},"read":"own_or_null","write":"own"}"#,
        )
        .unwrap();
        let Tenancy::Scoped { sources, read, .. } = t else {
            panic!("scoped")
        };
        assert_eq!(
            sources,
            vec![TenantSource::Token {
                claim: "tid".into(),
                extract: None,
                namespace: None,
            }]
        );
        assert_eq!(read, AccessMode::OwnOrNull);
    }

    #[test]
    fn access_mode_cross_tenant_and_own_value_flags() {
        assert!(AccessMode::All.is_cross_tenant());
        assert!(!AccessMode::Own.is_cross_tenant());
        assert!(AccessMode::Own.needs_own_value());
        assert!(AccessMode::OwnOrNull.needs_own_value());
        assert!(!AccessMode::Null.needs_own_value());
        assert!(!AccessMode::All.needs_own_value());
        assert!(!AccessMode::None.needs_own_value());
    }

    #[test]
    fn roundtrips_through_json() {
        let t = Tenancy::Scoped {
            column: "org_id".into(),
            sources: vec![TenantSource::Domain],
            read: AccessMode::OwnOrNull,
            write: AccessMode::Own,
            exceed_site_ceiling: false,
            unscoped_writes: Vec::new(),
            on_unresolved: OnUnresolved::Deny,
        };
        let s = serde_json::to_string(&t).unwrap();
        assert_eq!(t, serde_json::from_str::<Tenancy>(&s).unwrap());
    }

    #[test]
    fn tenancy_class_default_is_own_and_target_flag() {
        assert_eq!(TenancyClass::default(), TenancyClass::Own);
        assert!(!TenancyClass::Own.is_target());
        let tgt = TenancyClass::Target {
            via: vec![TargetSource::Domain, TargetSource::Handle],
            public: "storefront".into(),
            write: vec![],
            null_base: false,
        };
        assert!(tgt.is_target());
        // Round-trips (the class rides on the composed supergraph).
        assert_eq!(
            tgt,
            serde_json::from_str(&serde_json::to_string(&tgt).unwrap()).unwrap()
        );
    }

    #[test]
    fn target_schema_facts_roundtrip_and_gate_deny_by_default() {
        let mut schema = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: BTreeMap::from([("products".into(), TableScope::Tenant)]),
            ..Default::default()
        };
        schema
            .target_eligible_fields
            .insert("publicProducts".into());
        schema.public_subsets.insert(
            "products".into(),
            PublicSubset {
                predicate: PublicPredicate {
                    terms: vec![
                        PublicTerm::Cmp {
                            column: "published".into(),
                            op: PublicCmp::Eq,
                            value: PublicLiteral::Bool(true),
                        },
                        PublicTerm::Null {
                            column: "deleted_at".into(),
                            negated: false,
                        },
                    ],
                },
                world_public: true,
                listable: true,
            },
        );

        // The operator allowlist gates which fields may be target (deny-by-default).
        assert!(schema.target_field_eligible("publicProducts"));
        assert!(!schema.target_field_eligible("secretOrders"));
        // A declared public subset resolves; an undeclared table is None (⇒ refused downstream).
        assert!(schema.public_subset("products").unwrap().world_public);
        assert!(schema.public_subset("orders").is_none());

        // The whole schema round-trips (it is stored/loaded as the project config).
        let s = serde_json::to_string(&schema).unwrap();
        assert_eq!(schema, serde_json::from_str::<TenancySchema>(&s).unwrap());
    }

    #[test]
    fn validate_rejects_an_empty_public_predicate() {
        let mut schema = TenancySchema::default();
        // A public subset with at least one visibility term is valid.
        schema.public_subsets.insert(
            "products".into(),
            PublicSubset {
                predicate: PublicPredicate {
                    terms: vec![PublicTerm::Cmp {
                        column: "published".into(),
                        op: PublicCmp::Eq,
                        value: PublicLiteral::Bool(true),
                    }],
                },
                world_public: true,
                listable: true,
            },
        );
        assert!(schema.validate().is_ok());
        // An EMPTY predicate would match every row (`tenant = B` with no visibility restriction),
        // defeating the target-read confinement — refused at the write path.
        schema.public_subsets.insert(
            "orders".into(),
            PublicSubset {
                predicate: PublicPredicate { terms: vec![] },
                world_public: true,
                listable: false,
            },
        );
        let err = schema.validate().unwrap_err();
        assert!(
            err.contains("orders") && err.contains("empty predicate"),
            "got: {err}"
        );
    }

    #[test]
    fn a_pre_stage5_schema_deserializes_with_empty_target_facts() {
        // A schema stored by a pre-Stage-5 binary has no target fields; `#[serde(default)]` must
        // fill them empty (no target eligibility, no public subsets) — a clean fail-closed default,
        // never a parse error under `deny_unknown_fields`.
        let legacy = r#"{"default_tenant_key":"tenant_id","tables":{"notes":{"kind":"tenant"}}}"#;
        let schema: TenancySchema = serde_json::from_str(legacy).unwrap();
        assert!(schema.target_eligible_fields.is_empty());
        assert!(schema.public_subsets.is_empty());
        assert!(!schema.target_field_eligible("anything"));
    }

    #[test]
    fn access_mode_subset_lattice() {
        use AccessMode::*;
        // {} ⊆ anything.
        for c in [None, Null, Own, OwnOrNull, All] {
            assert!(None.within(c));
        }
        // Own and Null are disjoint — neither is within the other.
        assert!(!Own.within(Null));
        assert!(!Null.within(Own));
        // Own ⊆ {Own, OwnOrNull, All}; Null ⊆ {Null, OwnOrNull, All}.
        assert!(Own.within(Own) && Own.within(OwnOrNull) && Own.within(All));
        assert!(Null.within(Null) && Null.within(OwnOrNull) && Null.within(All));
        // OwnOrNull ⊆ {OwnOrNull, All} only; not within Own or Null.
        assert!(OwnOrNull.within(OwnOrNull) && OwnOrNull.within(All));
        assert!(!OwnOrNull.within(Own) && !OwnOrNull.within(Null));
        // All ⊆ All only.
        assert!(All.within(All));
        assert!(!All.within(OwnOrNull) && !All.within(Own));
    }

    fn scoped(read: AccessMode, write: AccessMode) -> Tenancy {
        Tenancy::Scoped {
            column: "tenant_id".into(),
            sources: vec![TenantSource::Token {
                claim: "tid".into(),
                extract: None,
                namespace: None,
            }],
            read,
            write,
            exceed_site_ceiling: false,
            unscoped_writes: Vec::new(),
            on_unresolved: OnUnresolved::Deny,
        }
    }

    /// A `Scoped` route that carries the #470 ceiling-exception token (key 2).
    fn scoped_exceeding(read: AccessMode, write: AccessMode) -> Tenancy {
        match scoped(read, write) {
            Tenancy::Scoped {
                column,
                sources,
                read,
                write,
                ..
            } => Tenancy::Scoped {
                column,
                sources,
                read,
                write,
                exceed_site_ceiling: true,
                unscoped_writes: Vec::new(),
                on_unresolved: OnUnresolved::Deny,
            },
            _ => unreachable!(),
        }
    }

    #[test]
    fn tenancy_narrows_within_ceiling() {
        use AccessMode::*;
        // Scoped narrows a Scoped ceiling: same column, read/write are subsets.
        assert!(scoped(Own, Own).narrows_within(&scoped(All, All)));
        assert!(scoped(All, Own).narrows_within(&scoped(All, All)));
        assert!(scoped(All, All).narrows_within(&scoped(All, All)));
        // A broader read/write than the ceiling is a widening — refused.
        assert!(!scoped(All, Own).narrows_within(&scoped(Own, Own)));
        assert!(!scoped(Own, All).narrows_within(&scoped(Own, Own)));
        // A different tenant column is not a narrowing (fail-closed).
        assert!(
            !Tenancy::Scoped {
                column: "org_id".into(),
                sources: vec![TenantSource::None],
                read: Own,
                write: Own,
                exceed_site_ceiling: false,
                unscoped_writes: Vec::new(),
                on_unresolved: OnUnresolved::Deny,
            }
            .narrows_within(&scoped(All, All))
        );
    }

    #[test]
    fn tenancy_authorized_ceiling_exception() {
        use AccessMode::*;
        let ceiling = scoped(Own, Own); // an `own` site ceiling.

        // Key model — a widening (`own` → `all` read/write) needs BOTH deployer keys:
        // (a) bare widening, no token: refused whether or not the site permits exceptions.
        assert!(!scoped(All, All).narrows_within_authorized(&ceiling, true));
        assert!(!scoped(All, All).narrows_within_authorized(&ceiling, false));
        // (b) tokened route but site does NOT permit exceptions (key 1 absent): inert → refused.
        assert!(!scoped_exceeding(All, All).narrows_within_authorized(&ceiling, false));
        // (c) BOTH keys present: the Scoped→Scoped read/write widening is authorized.
        assert!(scoped_exceeding(All, All).narrows_within_authorized(&ceiling, true));
        assert!(scoped_exceeding(All, Own).narrows_within_authorized(&ceiling, true));

        // A genuine narrowing never needs the token, and the token is harmless when unused.
        assert!(scoped(Own, Own).narrows_within_authorized(&ceiling, true));
        assert!(scoped_exceeding(Own, Own).narrows_within_authorized(&ceiling, true));

        // The exception is confined to the Scoped→Scoped axis on the SAME column:
        // - a different tenant column stays refused even with both keys.
        let other_col = match scoped_exceeding(All, All) {
            Tenancy::Scoped {
                sources,
                read,
                write,
                exceed_site_ceiling,
                ..
            } => Tenancy::Scoped {
                column: "org_id".into(),
                sources,
                read,
                write,
                exceed_site_ceiling,
                unscoped_writes: Vec::new(),
                on_unresolved: OnUnresolved::Deny,
            },
            _ => unreachable!(),
        };
        assert!(!other_col.narrows_within_authorized(&ceiling, true));
        // - it cannot authorize removing scoping (Scoped→... via Disabled): a Disabled route carries
        //   no token at all, and a Disabled ceiling makes everything within regardless.
        assert!(!Tenancy::Disabled.narrows_within_authorized(&ceiling, true));
        // - it cannot bridge an own↔target axis mismatch even with the site permitting exceptions.
        let target = Tenancy::Target {
            via: vec![TargetSource::Domain],
            public: "storefront".into(),
            write: vec![],
            null_base: false,
        };
        assert!(!target.narrows_within_authorized(&ceiling, true));
        assert!(!scoped_exceeding(All, All).narrows_within_authorized(&target, true));

        // With both keys absent, it is byte-identical to `narrows_within` (a bare widening fails
        // closed), so the default posture is unchanged.
        assert_eq!(
            scoped(All, All).narrows_within_authorized(&ceiling, false),
            scoped(All, All).narrows_within(&ceiling),
        );
    }

    #[test]
    fn tenancy_disabled_widening_is_refused() {
        use AccessMode::*;
        // A `Disabled` site (plain queries, no scoping) is the broadest — anything is within it.
        assert!(scoped(Own, Own).narrows_within(&Tenancy::Disabled));
        assert!(Tenancy::Disabled.narrows_within(&Tenancy::Disabled));
        // But `Disabled` under a scoped ceiling REMOVES scoping = widening = refused.
        assert!(!Tenancy::Disabled.narrows_within(&scoped(Own, Own)));
        // Own axis vs target axis across the ceiling is a misdeclaration — refused both ways.
        let target = Tenancy::Target {
            via: vec![TargetSource::Domain],
            public: "storefront".into(),
            write: vec![],
            null_base: false,
        };
        assert!(!target.narrows_within(&scoped(All, All)));
        assert!(!scoped(Own, Own).narrows_within(&target));
        // A target handler under a target ceiling is within (operator-gated separately).
        assert!(target.narrows_within(&target));
    }

    #[test]
    fn declares_signed_context_detects_the_async_lane_source() {
        // A consumer declaring `signed_context` (alone or alongside another source) → true, so its
        // bindings are rebuilt per drained message; anything else → false (built-once path).
        let ctx = Tenancy::Scoped {
            column: "tenant_id".into(),
            sources: vec![TenantSource::SignedContext],
            read: AccessMode::Own,
            write: AccessMode::Own,
            exceed_site_ceiling: false,
            unscoped_writes: Vec::new(),
            on_unresolved: OnUnresolved::Deny,
        };
        assert!(ctx.declares_signed_context());
        let mixed = Tenancy::Scoped {
            column: "tenant_id".into(),
            sources: vec![
                TenantSource::Token {
                    claim: "tid".into(),
                    extract: None,
                    namespace: None,
                },
                TenantSource::SignedContext,
            ],
            read: AccessMode::Own,
            write: AccessMode::Own,
            exceed_site_ceiling: false,
            unscoped_writes: Vec::new(),
            on_unresolved: OnUnresolved::Deny,
        };
        assert!(mixed.declares_signed_context());
        let no_ctx = Tenancy::Scoped {
            column: "tenant_id".into(),
            sources: vec![TenantSource::None],
            read: AccessMode::Null,
            write: AccessMode::Null,
            exceed_site_ceiling: false,
            unscoped_writes: Vec::new(),
            on_unresolved: OnUnresolved::Deny,
        };
        assert!(!no_ctx.declares_signed_context());
        assert!(!Tenancy::Disabled.declares_signed_context());
    }

    #[test]
    fn de_opt_tenancy_bridges_ron_and_json() {
        use serde::Deserialize;
        #[derive(Debug, Deserialize)]
        struct W {
            #[serde(default, deserialize_with = "de_opt_tenancy")]
            tenancy: Option<Tenancy>,
        }
        let ron_opts = ron::Options::default()
            .with_default_extension(ron::extensions::Extensions::IMPLICIT_SOME);

        // Scoped, fully-quoted internally-tagged spelling — the canonical apply.cfg/project.cfg form.
        let scoped_ron: W = ron_opts
            .from_str(
                r#"(tenancy: (mode: "scoped", column: "tenant_id",
                    sources: [(kind: "token", claim: "tid"), (kind: "signed_context")],
                    read: "all", write: "own"))"#,
            )
            .expect("scoped RON parses via the bridge");
        // Byte-identical JSON the control plane stores, through the SAME bridge.
        let scoped_json: W = serde_json::from_str(
            r#"{"tenancy":{"mode":"scoped","column":"tenant_id",
                "sources":[{"kind":"token","claim":"tid"},{"kind":"signed_context"}],
                "read":"all","write":"own"}}"#,
        )
        .expect("scoped JSON parses via the bridge");
        assert_eq!(scoped_ron.tenancy, scoped_json.tenancy);
        match scoped_ron.tenancy.unwrap() {
            Tenancy::Scoped {
                column,
                sources,
                read,
                write,
                ..
            } => {
                assert_eq!(column, "tenant_id");
                assert_eq!(
                    sources,
                    vec![
                        TenantSource::Token {
                            claim: "tid".into(),
                            extract: None,
                            namespace: None,
                        },
                        TenantSource::SignedContext
                    ]
                );
                assert_eq!(read, AccessMode::All);
                assert_eq!(write, AccessMode::Own);
            }
            other => panic!("expected scoped, got {other:?}"),
        }

        // Target variant (nested TargetSource enum + write allowlist) also bridges.
        let target_ron: W = ron_opts
            .from_str(
                r#"(tenancy: (mode: "target", via: ["domain"], public: "storefront",
                    write: ["status"]))"#,
            )
            .expect("target RON parses");
        match target_ron.tenancy.unwrap() {
            Tenancy::Target {
                via,
                public,
                write,
                null_base,
            } => {
                assert_eq!(via, vec![TargetSource::Domain]);
                assert_eq!(public, "storefront");
                assert_eq!(write, vec!["status".to_string()]);
                assert!(
                    !null_base,
                    "absent null_base defaults to false (plain target)"
                );
            }
            other => panic!("expected target, got {other:?}"),
        }
        // `target_or_null` (null_base: true) round-trips through the bridge from RON and JSON.
        let ton_ron: W = ron_opts
            .from_str(
                r#"(tenancy: (mode: "target", via: ["domain"], public: "vocab", null_base: true))"#,
            )
            .expect("target_or_null RON parses");
        let ton_json: W = serde_json::from_str(
            r#"{"tenancy":{"mode":"target","via":["domain"],"public":"vocab","null_base":true}}"#,
        )
        .expect("target_or_null JSON parses");
        assert_eq!(ton_ron.tenancy, ton_json.tenancy);
        assert!(
            matches!(
                ton_ron.tenancy,
                Some(Tenancy::Target {
                    null_base: true,
                    ..
                })
            ),
            "null_base survives the bridge"
        );

        // #470: a route's `exceed_site_ceiling: true` round-trips through the bridge from RON and
        // JSON (the canonical config surface a deployer writes for an authorized ceiling exception),
        // and an absent flag defaults to false (byte-identical to a pre-#470 config).
        let exc_ron: W = ron_opts
            .from_str(
                r#"(tenancy: (mode: "scoped", column: "tenant_id",
                    sources: [(kind: "token", claim: "tid")],
                    read: "all", write: "all", exceed_site_ceiling: true))"#,
            )
            .expect("exceed_site_ceiling RON parses via the bridge");
        let exc_json: W = serde_json::from_str(
            r#"{"tenancy":{"mode":"scoped","column":"tenant_id",
                "sources":[{"kind":"token","claim":"tid"}],
                "read":"all","write":"all","exceed_site_ceiling":true}}"#,
        )
        .expect("exceed_site_ceiling JSON parses via the bridge");
        assert_eq!(exc_ron.tenancy, exc_json.tenancy);
        assert!(
            matches!(
                exc_ron.tenancy,
                Some(Tenancy::Scoped {
                    exceed_site_ceiling: true,
                    ..
                })
            ),
            "exceed_site_ceiling survives the bridge"
        );
        assert!(
            matches!(
                scoped_json.tenancy,
                Some(Tenancy::Scoped {
                    exceed_site_ceiling: false,
                    ..
                })
            ),
            "an omitted exceed_site_ceiling defaults to false"
        );

        // Disabled + absent.
        let disabled: W = ron_opts
            .from_str(r#"(tenancy: (mode: "disabled"))"#)
            .expect("disabled RON parses");
        assert_eq!(disabled.tenancy, Some(Tenancy::Disabled));
        let absent: W = ron_opts.from_str(r#"()"#).expect("absent parses");
        assert_eq!(absent.tenancy, None);
    }

    /// construens #2: the `pre_auth_request` source (its nested `selector` struct — a fieldless
    /// location + name + optional body knobs) round-trips through the RON↔JSON bridge from BOTH the
    /// RON apply.cfg spelling and the byte-identical control-plane JSON — the construens `/sso/start`
    /// `query` case and the AWS-IAM-style `body` case.
    #[test]
    fn de_opt_tenancy_bridges_pre_auth_request() {
        use serde::Deserialize;
        #[derive(Debug, Deserialize)]
        struct W {
            #[serde(default, deserialize_with = "de_opt_tenancy")]
            tenancy: Option<Tenancy>,
        }
        let ron_opts = ron::Options::default()
            .with_default_extension(ron::extensions::Extensions::IMPLICIT_SOME);

        // construens `/sso/start?tenant=ten_X` — the `query` location.
        let q_ron: W = ron_opts
            .from_str(
                r#"(tenancy: (mode: "scoped", column: "tenant_id",
                    sources: [(kind: "pre_auth_request",
                        selector: (location: "query", name: "tenant"))],
                    read: "none", write: "none"))"#,
            )
            .expect("pre_auth_request query RON parses via the bridge");
        let q_json: W = serde_json::from_str(
            r#"{"tenancy":{"mode":"scoped","column":"tenant_id",
                "sources":[{"kind":"pre_auth_request",
                    "selector":{"location":"query","name":"tenant"}}],
                "read":"none","write":"none"}}"#,
        )
        .expect("pre_auth_request query JSON parses via the bridge");
        assert_eq!(q_ron.tenancy, q_json.tenancy);
        match q_ron.tenancy.unwrap() {
            Tenancy::Scoped { sources, .. } => assert_eq!(
                sources,
                vec![TenantSource::PreAuthRequest {
                    selector: PreAuthSelector {
                        location: PreAuthLocation::Query,
                        name: "tenant".into(),
                        content_types: Vec::new(),
                        max_body_bytes: None,
                    }
                }]
            ),
            other => panic!("expected scoped, got {other:?}"),
        }

        // The AWS-IAM-style `body` location with content-types + a size cap.
        let b_ron: W = ron_opts
            .from_str(
                r#"(tenancy: (mode: "scoped", column: "tenant_id",
                    sources: [(kind: "pre_auth_request",
                        selector: (location: "body", name: "account",
                            content_types: ["application/json"], max_body_bytes: 8192))],
                    read: "none", write: "none"))"#,
            )
            .expect("pre_auth_request body RON parses via the bridge");
        match b_ron.tenancy.unwrap() {
            Tenancy::Scoped { sources, .. } => assert_eq!(
                sources,
                vec![TenantSource::PreAuthRequest {
                    selector: PreAuthSelector {
                        location: PreAuthLocation::Body,
                        name: "account".into(),
                        content_types: vec!["application/json".into()],
                        max_body_bytes: Some(8192),
                    }
                }]
            ),
            other => panic!("expected scoped, got {other:?}"),
        }
    }
}
