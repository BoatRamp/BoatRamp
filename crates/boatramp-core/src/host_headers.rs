//! The reserved **host-authority** request header names — the `x-boatramp-*` headers whose value is
//! an assertion only the HOST may make (a verified caller identity, a verified stream principal, a
//! provenance marker, the nonce-stamped self-egress depth). Defined here (always compiled, no engine
//! dependency) so EVERY egress path can strip a client-forged copy: the wasm engine's guest-boundary
//! seal (`boatramp_handlers::host_headers`) AND the reverse-proxy / gateway / splice upstream legs (an
//! operator upstream must never see a client-forged `x-boatramp-*` authority header either).

/// The verified caller identity of an opt-in `verify_caller` handler route (compact JSON claims).
pub const VERIFIED_CLAIMS: &str = "x-boatramp-verified-claims";
/// Reserved, STRIP-ONLY in this release: the companion of [`VERIFIED_CLAIMS`] naming how many
/// issuers the route's verifier trusts (`single` | `multi`). Nothing here emits it yet, but a guest
/// built against a later handler SDK reads it on the HTTP lane and honours a bare `role(x)` only under
/// `single` — so a client- or guest-forged copy must never reach a guest or an upstream (an issuer-B
/// token plus a forged `single` would be a role escalation). Stripped like every reserved header;
/// there is deliberately no `HostHeader` variant for it until the host asserts it.
pub const VERIFIED_ISSUER_TRUST: &str = "x-boatramp-verified-issuer-trust";
/// The host-verified principal handed to a `guest_mediated` stream authorizer (compact JSON claims).
pub const STREAM_PRINCIPAL: &str = "x-boatramp-stream-principal";
/// The provenance of a host-originated invocation (`cron` for a scheduler-fired cron route).
pub const TRIGGER: &str = "x-boatramp-trigger";
/// The nonce-stamped guest self-egress recursion depth (`<nonce>:<depth>`), consumed by the host.
pub const EGRESS_DEPTH: &str = "x-boatramp-egress-depth";

/// Every host-authority request header name (lowercase).
pub const RESERVED: &[&str] = &[
    VERIFIED_CLAIMS,
    VERIFIED_ISSUER_TRUST,
    STREAM_PRINCIPAL,
    TRIGGER,
    EGRESS_DEPTH,
];

/// Whether `name` is a reserved host-authority header (ASCII case-insensitive).
pub fn is_reserved(name: &str) -> bool {
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    #[test]
    fn reserved_is_case_insensitive_and_exact() {
        for n in [
            "x-boatramp-verified-claims",
            "X-Boatramp-Verified-Issuer-Trust",
            "X-Boatramp-Stream-Principal",
            "x-boatramp-trigger",
            "X-BOATRAMP-EGRESS-DEPTH",
        ] {
            assert!(super::is_reserved(n), "{n}");
        }
        assert!(!super::is_reserved("x-boatramp-blob-ref"));
        assert!(!super::is_reserved("x-boatramp-trigger-x"));
    }
}
