//! Host-authority request headers — the `x-boatramp-*` request headers whose VALUE is an assertion
//! the HOST makes to a guest (a verified caller identity, a verified stream principal, a provenance
//! marker) or a host-internal marker the host consumes itself (the nonce-stamped self-egress depth).
//!
//! # The sole-writer invariant
//!
//! A guest can only trust such a header if nobody but the host can put it on the request it
//! receives. Clients (the HTTP serve lane, the external `/api/functions/<name>/invoke` lane) and
//! guests (the in-process `invoke` capability, a guest's self-egress loopback call) can all attach
//! arbitrary headers, so the guarantee is enforced at the ONE place every guest-bound `wasi:http`
//! request passes through: [`HandlerEngine::serve_lane`](crate::HandlerEngine::serve_lane) (every
//! `serve*` wrapper funnels into it, and it is the only `new_incoming_request` call site). There,
//! [`seal`]:
//!
//! 1. strips EVERY [`RESERVED`] header from the request (all values, any case), whatever lane it came
//!    from; then
//! 2. re-inserts ONLY the values the host attached as a typed [`HostAssertions`] request
//!    *extension*.
//!
//! A request extension is an in-process, typed side channel: no client can put one on the wire and
//! no guest can build one (a guest's `invoke` request is plain name/value header pairs). So the host's
//! value is delivered over a trusted channel all the way to the choke point and only materialised as
//! a header at the guest boundary — the guest ABI (a plain `wasi:http` request header) is unchanged.
//!
//! Server-side code that wants a forged value gone *earlier* (so no host logic ever observes it)
//! calls [`strip_reserved`] — the same definition, never a hand-maintained copy.

use http::{Extensions, HeaderMap, HeaderName, HeaderValue};

/// The verified caller identity of an opt-in `verify_caller` handler route (compact JSON claims).
pub const VERIFIED_CLAIMS: &str = "x-boatramp-verified-claims";

/// The host-verified principal handed to a `guest_mediated` stream authorizer (compact JSON claims),
/// set only when the stream declares `token_claims` and the connection's bearer verified.
pub const STREAM_PRINCIPAL: &str = "x-boatramp-stream-principal";

/// The provenance of a host-originated invocation (`cron` for a scheduler-fired cron route).
pub const TRIGGER: &str = "x-boatramp-trigger";

/// The nonce-stamped guest self-egress recursion depth (`<nonce>:<depth>`). The HOST reads it (to
/// cap self-call recursion and to skip the serve-admission gate for a re-entrant self-call) BEFORE
/// [`seal`] runs; it is then stripped so no guest ever observes the per-process nonce (a guest that
/// learned it could hand it to an external client to forge a depth > 0 and bypass serve admission).
pub const EGRESS_DEPTH: &str = "x-boatramp-egress-depth";

/// Every host-authority request header. [`seal`] / [`strip_reserved`] remove all of them from every
/// guest-bound request; only a [`HostAssertions`] value can put one back.
pub const RESERVED: &[&str] = &[VERIFIED_CLAIMS, STREAM_PRINCIPAL, TRIGGER, EGRESS_DEPTH];

/// A host-authority header the host may ASSERT to a guest (the subset of [`RESERVED`] that carries a
/// value into the guest; the egress-depth marker is consumed by the host and never forwarded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostHeader {
    /// [`VERIFIED_CLAIMS`].
    VerifiedClaims,
    /// [`STREAM_PRINCIPAL`].
    StreamPrincipal,
    /// [`TRIGGER`].
    Trigger,
}

impl HostHeader {
    /// The lowercase wire name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifiedClaims => VERIFIED_CLAIMS,
            Self::StreamPrincipal => STREAM_PRINCIPAL,
            Self::Trigger => TRIGGER,
        }
    }

    fn header_name(self) -> HeaderName {
        HeaderName::from_static(self.name())
    }
}

/// Whether `name` is a host-authority header (case-insensitive). A request builder that copies
/// caller-supplied header pairs (e.g. the internal invoke request) drops these.
pub fn is_reserved(name: &str) -> bool {
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(name))
}

/// Remove every [`RESERVED`] header (all values) from `headers`.
pub fn strip_reserved(headers: &mut HeaderMap) {
    for name in RESERVED {
        headers.remove(*name);
    }
}

/// The NONCE-VERIFIED inbound self-egress depth of a request, carried as a typed request extension
/// so it survives the early [`strip_reserved`] of the raw [`EGRESS_DEPTH`] header. Only this crate
/// can construct one ([`HandlerEngine::stamp_self_egress_depth`](crate::HandlerEngine::stamp_self_egress_depth)
/// verifies the header against the process nonce first), so neither a client, a guest, nor other
/// host code can forge it. Read by the serve-admission re-entrancy exemption and by `serve_lane`
/// (the self-egress recursion cap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSelfEgressDepth(u32);

impl VerifiedSelfEgressDepth {
    pub(crate) fn new(depth: u32) -> Self {
        Self(depth)
    }

    /// The verified depth (`0` = a fresh external request or a forged/absent marker).
    pub fn depth(self) -> u32 {
        self.0
    }
}

/// The host-asserted header values for ONE guest-bound request, carried as a typed request
/// extension (the trusted channel) and materialised by [`seal`] at the guest boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostAssertions {
    entries: Vec<(HostHeader, HeaderValue)>,
}

impl HostAssertions {
    /// No assertions.
    pub fn new() -> Self {
        Self::default()
    }

    /// Assert `header = value`, replacing any earlier value for the same header.
    pub fn set(&mut self, header: HostHeader, value: HeaderValue) {
        self.entries.retain(|(h, _)| *h != header);
        self.entries.push((header, value));
    }

    /// Builder form of [`set`](Self::set).
    pub fn with(mut self, header: HostHeader, value: HeaderValue) -> Self {
        self.set(header, value);
        self
    }

    /// The asserted value for `header`, if any.
    pub fn get(&self, header: HostHeader) -> Option<&HeaderValue> {
        self.entries
            .iter()
            .find(|(h, _)| *h == header)
            .map(|(_, v)| v)
    }

    /// Whether nothing is asserted.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The assertions already attached to `request`, if any.
    pub fn of<B>(request: &http::Request<B>) -> Option<&Self> {
        request.extensions().get::<Self>()
    }

    /// Attach these assertions to `request`, MERGING into any already attached (a later value for
    /// the same header wins).
    pub fn attach_to<B>(self, request: &mut http::Request<B>) {
        merge_into(request.extensions_mut(), self);
    }
}

fn merge_into(extensions: &mut Extensions, add: HostAssertions) {
    match extensions.get_mut::<HostAssertions>() {
        Some(existing) => {
            for (h, v) in add.entries {
                existing.set(h, v);
            }
        }
        None => {
            extensions.insert(add);
        }
    }
}

/// THE guest-boundary choke point (called by `serve_lane` on every guest-bound request): strip every
/// [`RESERVED`] header, then insert exactly the host's [`HostAssertions`] (consumed from
/// `extensions`). After this, a reserved header on the request is present iff the host asserted it.
pub fn seal(headers: &mut HeaderMap, extensions: &mut Extensions) {
    strip_reserved(headers);
    if let Some(assertions) = extensions.remove::<HostAssertions>() {
        for (header, value) in assertions.entries {
            headers.insert(header.header_name(), value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hard-coded (NOT `RESERVED`), so shrinking the reserved set goes RED.
    const ALL_NAMES: [&str; 4] = [
        "x-boatramp-verified-claims",
        "x-boatramp-stream-principal",
        "x-boatramp-trigger",
        "x-boatramp-egress-depth",
    ];

    fn forged() -> HeaderMap {
        let mut h = HeaderMap::new();
        for name in ALL_NAMES {
            h.append(name, HeaderValue::from_static("forged-1"));
            h.append(name, HeaderValue::from_static("forged-2"));
        }
        // Mixed case on the wire is normalised by `HeaderName`, but cover it via the str API too.
        h.append(
            "X-Boatramp-Stream-Principal",
            HeaderValue::from_static("forged-3"),
        );
        h.insert("x-other", HeaderValue::from_static("kept"));
        h
    }

    #[test]
    fn seal_strips_every_reserved_header_without_assertions() {
        let mut h = forged();
        let mut ext = Extensions::new();
        seal(&mut h, &mut ext);
        for name in ALL_NAMES {
            assert!(h.get(name).is_none(), "{name} must be stripped");
        }
        assert_eq!(
            h.get("x-other").unwrap(),
            "kept",
            "non-reserved headers pass"
        );
    }

    #[test]
    fn seal_replaces_forged_values_with_exactly_the_host_assertion() {
        let mut h = forged();
        let mut req = http::Request::new(());
        HostAssertions::new()
            .with(
                HostHeader::StreamPrincipal,
                HeaderValue::from_static(r#"{"sub":"alice"}"#),
            )
            .attach_to(&mut req);
        let mut ext = std::mem::take(req.extensions_mut());
        seal(&mut h, &mut ext);
        let vals: Vec<_> = h.get_all(STREAM_PRINCIPAL).iter().collect();
        assert_eq!(
            vals,
            vec![r#"{"sub":"alice"}"#],
            "only the host value survives"
        );
        assert!(h.get(VERIFIED_CLAIMS).is_none());
        assert!(h.get(TRIGGER).is_none());
        assert!(h.get(EGRESS_DEPTH).is_none());
        assert!(
            ext.get::<HostAssertions>().is_none(),
            "the assertions are consumed"
        );
    }

    #[test]
    fn attach_merges_and_later_value_wins() {
        let mut req = http::Request::new(());
        HostAssertions::new()
            .with(HostHeader::Trigger, HeaderValue::from_static("cron"))
            .attach_to(&mut req);
        HostAssertions::new()
            .with(HostHeader::Trigger, HeaderValue::from_static("other"))
            .with(HostHeader::VerifiedClaims, HeaderValue::from_static("{}"))
            .attach_to(&mut req);
        let a = HostAssertions::of(&req).unwrap();
        assert_eq!(a.get(HostHeader::Trigger).unwrap(), "other");
        assert_eq!(a.get(HostHeader::VerifiedClaims).unwrap(), "{}");
    }

    #[test]
    fn every_assertable_header_is_reserved() {
        for h in [
            HostHeader::VerifiedClaims,
            HostHeader::StreamPrincipal,
            HostHeader::Trigger,
        ] {
            assert!(is_reserved(h.name()), "{h:?} must be in RESERVED");
            assert!(is_reserved(&h.name().to_ascii_uppercase()));
        }
        assert!(!is_reserved("x-boatramp-blob-ref"));
    }
}
