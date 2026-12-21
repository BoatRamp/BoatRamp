//! `dns` — resolve names through the host ([`resolve_mx`], [`resolve_addr`], [`resolve_txt`],
//! `boatramp:handlers/dns-resolve`) and write records through a host-held provider credential
//! ([`publish`], `boatramp:handlers/dns-publish`).
//!
//! Both are gated host-side and fail closed. Resolving is egress-class (node posture
//! `allow_guest_tcp_egress`), and [`resolve_addr`] drops every non-globally-routable address. A
//! write is checked against the component's writable-zone allowlist, the central record guardrail
//! (no apex `NS`; types the provider supports; well-formed data), and a per-invocation budget — the
//! guest never holds a zone-write token. The provider-managed types (SOA, the apex NS set, DNSSEC)
//! have no [`Rdata`] case at all.
//!
//! ```ignore
//! use boatramp_sdk::dns::{self, publish::{self, Record}};
//!
//! let mx = dns::resolve_mx("example.com")?;
//! publish::upsert(&Record::a("www.app.example.com", "203.0.113.7").ttl(300))?;
//! ```

use crate::error::Error;
use crate::secret::SecretString;

/// Why a resolve failed (the host's `dns-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolveError {
    /// Not granted, or the egress posture is off.
    AccessDenied,
    /// The name is not a valid DNS name.
    InvalidName(String),
    /// The name has no such records.
    NotFound,
    /// The lookup failed (client-safe reason).
    Failed(String),
    /// The per-invocation lookup budget is exhausted.
    RateLimited,
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "dns-resolve not granted or egress posture off"),
            Self::InvalidName(m) => write!(f, "invalid name: {m}"),
            Self::NotFound => write!(f, "no such records"),
            Self::Failed(m) => write!(f, "lookup failed: {m}"),
            Self::RateLimited => write!(f, "lookup budget exhausted"),
        }
    }
}

impl std::error::Error for ResolveError {}

impl From<ResolveError> for Error {
    fn from(e: ResolveError) -> Self {
        Self::Resolve(e)
    }
}

/// One MX record: lower `preference` is tried first.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mx {
    /// The delivery preference.
    pub preference: u16,
    /// The mail host.
    pub exchange: String,
}

/// The MX records of `domain`, most preferred first.
pub fn resolve_mx(domain: &str) -> Result<Vec<Mx>, ResolveError> {
    let mut v = host::resolve_mx(domain)?;
    v.sort_by_key(|m| m.preference);
    Ok(v)
}

/// The globally-routable addresses of `host` (private / loopback / link-local ones are dropped by
/// the host unless the operator allows private egress).
pub fn resolve_addr(host_name: &str) -> Result<Vec<std::net::IpAddr>, ResolveError> {
    Ok(host::resolve_addr(host_name)?
        .iter()
        .filter_map(|a| a.parse().ok())
        .collect())
}

/// The TXT strings of `name` (each record's character-strings joined).
pub fn resolve_txt(name: &str) -> Result<Vec<String>, ResolveError> {
    host::resolve_txt(name)
}

/// Writing records (`boatramp:handlers/dns-publish`).
pub mod publish {
    use super::SecretString;
    use crate::error::Error;

    /// Why a write was refused (the host's `publish-error`, every case kept).
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum PublishError {
        /// Not granted, or the posture is off.
        AccessDenied,
        /// The record's own name is outside the writable-zone allowlist.
        NotAuthorized(String),
        /// The zone's provider does not support this record type.
        Unsupported(String),
        /// An apex `NS` write (provider-managed) was refused.
        ApexRefused(String),
        /// The record data is malformed.
        InvalidRecord(String),
        /// The per-invocation write budget is exhausted.
        RateLimited,
        /// The provider failed (client-safe reason).
        Backend(String),
    }

    impl PublishError {
        /// The stable kebab-case name of the case (`access-denied`, `not-authorized`, …).
        #[must_use]
        pub fn kind(&self) -> &'static str {
            match self {
                Self::AccessDenied => "access-denied",
                Self::NotAuthorized(_) => "not-authorized",
                Self::Unsupported(_) => "unsupported",
                Self::ApexRefused(_) => "apex-refused",
                Self::InvalidRecord(_) => "invalid-record",
                Self::RateLimited => "rate-limited",
                Self::Backend(_) => "backend",
            }
        }
    }

    impl std::fmt::Display for PublishError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::NotAuthorized(m)
                | Self::Unsupported(m)
                | Self::ApexRefused(m)
                | Self::InvalidRecord(m)
                | Self::Backend(m) => write!(f, "{}: {m}", self.kind()),
                _ => write!(f, "{}", self.kind()),
            }
        }
    }

    impl std::error::Error for PublishError {}

    impl From<PublishError> for Error {
        fn from(e: PublishError) -> Self {
            Self::Publish(e)
        }
    }

    /// A CAA property tag.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum CaaTag {
        /// `issue`.
        Issue,
        /// `issuewild`.
        IssueWild,
        /// `iodef`.
        Iodef,
    }

    /// A record's data. Provider-managed types (SOA, the apex NS set, DNSSEC) are deliberately not
    /// representable.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Rdata {
        /// An IPv4 address.
        A(String),
        /// An IPv6 address.
        Aaaa(String),
        /// A canonical name.
        Cname(String),
        /// TXT character-strings.
        Txt(Vec<String>),
        /// A mail exchange.
        Mx {
            /// Lower is preferred.
            preference: u16,
            /// The mail host.
            exchange: String,
        },
        /// A service locator.
        Srv {
            /// Lower is preferred.
            priority: u16,
            /// Load-balancing weight.
            weight: u16,
            /// The port.
            port: u16,
            /// The target host.
            target: String,
        },
        /// A CA authorization.
        Caa {
            /// The flags byte.
            flags: u8,
            /// The property tag.
            tag: CaaTag,
            /// The property value.
            value: String,
        },
        /// An HTTPS service binding.
        Https {
            /// The priority (`0` = alias mode).
            priority: u16,
            /// The target.
            target: String,
            /// `(key, value)` SvcParams in presentation form.
            params: Vec<(String, String)>,
        },
        /// A generic service binding.
        Svcb {
            /// The priority (`0` = alias mode).
            priority: u16,
            /// The target.
            target: String,
            /// `(key, value)` SvcParams in presentation form.
            params: Vec<(String, String)>,
        },
        /// A delegation (never at the zone apex).
        Ns(String),
        /// A reverse pointer.
        Ptr(String),
        /// A TLS association.
        Tlsa {
            /// Certificate usage.
            usage: u8,
            /// Selector.
            selector: u8,
            /// Matching type.
            matching: u8,
            /// Hex association data.
            data: String,
        },
    }

    /// One record: its owner name, TTL and data.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct Record {
        /// The owner name.
        pub name: String,
        /// The TTL in seconds.
        pub ttl: u32,
        /// The data.
        pub data: Rdata,
    }

    impl Record {
        /// A record with TTL 300.
        #[must_use]
        pub fn new(name: impl Into<String>, data: Rdata) -> Self {
            Self {
                name: name.into(),
                ttl: 300,
                data,
            }
        }

        /// An `A` record.
        #[must_use]
        pub fn a(name: impl Into<String>, ip: impl Into<String>) -> Self {
            Self::new(name, Rdata::A(ip.into()))
        }

        /// An `AAAA` record.
        #[must_use]
        pub fn aaaa(name: impl Into<String>, ip: impl Into<String>) -> Self {
            Self::new(name, Rdata::Aaaa(ip.into()))
        }

        /// A `CNAME` record.
        #[must_use]
        pub fn cname(name: impl Into<String>, target: impl Into<String>) -> Self {
            Self::new(name, Rdata::Cname(target.into()))
        }

        /// A `TXT` record with one string.
        #[must_use]
        pub fn txt(name: impl Into<String>, text: impl Into<String>) -> Self {
            Self::new(name, Rdata::Txt(vec![text.into()]))
        }

        /// An `MX` record.
        #[must_use]
        pub fn mx(name: impl Into<String>, preference: u16, exchange: impl Into<String>) -> Self {
            Self::new(
                name,
                Rdata::Mx {
                    preference,
                    exchange: exchange.into(),
                },
            )
        }

        /// An `NS` delegation.
        #[must_use]
        pub fn ns(name: impl Into<String>, target: impl Into<String>) -> Self {
            Self::new(name, Rdata::Ns(target.into()))
        }

        /// Set the TTL.
        #[must_use]
        pub fn ttl(mut self, ttl: u32) -> Self {
            self.ttl = ttl;
            self
        }
    }

    /// A DNS provider whose credential a tenant registers for its own zone.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Provider {
        /// Cloudflare.
        Cloudflare,
        /// AWS Route 53.
        Route53,
        /// Oracle Cloud DNS.
        Oci,
        /// Akamai Edge DNS.
        Akamai,
        /// DNSimple.
        Dnsimple,
        /// Google Cloud DNS.
        Gcp,
        /// Azure DNS.
        Azure,
        /// DigitalOcean.
        DigitalOcean,
        /// Hetzner DNS.
        Hetzner,
        /// NS1.
        Ns1,
    }

    /// A provider credential bundle: `(field, value)` pairs (e.g. `("token", …)`). Every value is a
    /// [`SecretString`]: never printed, zeroed when dropped.
    #[derive(Debug, Clone, Default)]
    pub struct Credential {
        fields: Vec<(String, SecretString)>,
    }

    impl Credential {
        /// An empty bundle.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Add a field.
        #[must_use]
        pub fn field(mut self, name: impl Into<String>, value: impl Into<SecretString>) -> Self {
            self.fields.push((name.into(), value.into()));
            self
        }
    }

    /// Create or replace one record (idempotent).
    pub fn upsert(record: &Record) -> Result<(), PublishError> {
        super::host::upsert(record)
    }

    /// Remove one record (absent is success).
    pub fn delete(record: &Record) -> Result<(), PublishError> {
        super::host::delete(record)
    }

    /// Upsert a whole set: every record is validated before any is written (one bad record writes
    /// nothing).
    pub fn upsert_set(records: &[Record]) -> Result<(), PublishError> {
        super::host::upsert_set(records)
    }

    /// Register this tenant's OWN provider credential for `zone_root`. The host validates the
    /// bundle against the provider's schema, seals it, and keys it to THIS invocation's resolved
    /// project and tenant — no value is ever returned or logged.
    pub fn register_zone_credential(
        zone_root: &str,
        provider: Provider,
        credential: &Credential,
    ) -> Result<(), PublishError> {
        super::host::register(zone_root, provider, credential)
    }

    /// Remove this tenant's registered credential for `zone_root` (idempotent).
    pub fn unregister_zone_credential(zone_root: &str) -> Result<(), PublishError> {
        super::host::unregister(zone_root)
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn credential_fields(c: &Credential) -> &[(String, SecretString)] {
        &c.fields
    }
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::publish::{CaaTag, Credential, Provider, PublishError, Rdata, Record};
    use super::{Mx, ResolveError};
    use crate::raw::boatramp::handlers::dns_publish as p;
    use crate::raw::boatramp::handlers::dns_resolve as r;

    fn rerr(e: r::DnsError) -> ResolveError {
        match e {
            r::DnsError::AccessDenied => ResolveError::AccessDenied,
            r::DnsError::InvalidName(m) => ResolveError::InvalidName(m),
            r::DnsError::NotFound => ResolveError::NotFound,
            r::DnsError::Failed(m) => ResolveError::Failed(m),
            r::DnsError::RateLimited => ResolveError::RateLimited,
        }
    }

    pub(super) fn resolve_mx(d: &str) -> Result<Vec<Mx>, ResolveError> {
        r::resolve_mx(d)
            .map(|v| {
                v.into_iter()
                    .map(|m| Mx {
                        preference: m.preference,
                        exchange: m.exchange,
                    })
                    .collect()
            })
            .map_err(rerr)
    }
    pub(super) fn resolve_addr(h: &str) -> Result<Vec<String>, ResolveError> {
        r::resolve_addr(h).map_err(rerr)
    }
    pub(super) fn resolve_txt(n: &str) -> Result<Vec<String>, ResolveError> {
        r::resolve_txt(n).map_err(rerr)
    }

    fn perr(e: p::PublishError) -> PublishError {
        match e {
            p::PublishError::AccessDenied => PublishError::AccessDenied,
            p::PublishError::NotAuthorized(m) => PublishError::NotAuthorized(m),
            p::PublishError::Unsupported(m) => PublishError::Unsupported(m),
            p::PublishError::ApexRefused(m) => PublishError::ApexRefused(m),
            p::PublishError::InvalidRecord(m) => PublishError::InvalidRecord(m),
            p::PublishError::RateLimited => PublishError::RateLimited,
            p::PublishError::Backend(m) => PublishError::Backend(m),
        }
    }

    fn params(v: &[(String, String)]) -> Vec<p::SvcParam> {
        v.iter()
            .map(|(k, v)| p::SvcParam {
                key: k.clone(),
                value: v.clone(),
            })
            .collect()
    }

    fn wire(r: &Record) -> p::DnsRecord {
        let data = match &r.data {
            Rdata::A(s) => p::Rdata::A(s.clone()),
            Rdata::Aaaa(s) => p::Rdata::Aaaa(s.clone()),
            Rdata::Cname(s) => p::Rdata::Cname(s.clone()),
            Rdata::Txt(v) => p::Rdata::Txt(v.clone()),
            Rdata::Mx {
                preference,
                exchange,
            } => p::Rdata::Mx(p::MxData {
                preference: *preference,
                exchange: exchange.clone(),
            }),
            Rdata::Srv {
                priority,
                weight,
                port,
                target,
            } => p::Rdata::Srv(p::SrvData {
                priority: *priority,
                weight: *weight,
                port: *port,
                target: target.clone(),
            }),
            Rdata::Caa { flags, tag, value } => p::Rdata::Caa(p::CaaData {
                flags: *flags,
                tag: match tag {
                    CaaTag::Issue => p::CaaTag::Issue,
                    CaaTag::IssueWild => p::CaaTag::IssueWild,
                    CaaTag::Iodef => p::CaaTag::Iodef,
                },
                value: value.clone(),
            }),
            Rdata::Https {
                priority,
                target,
                params: ps,
            } => p::Rdata::Https(p::SvcbData {
                priority: *priority,
                target: target.clone(),
                params: params(ps),
            }),
            Rdata::Svcb {
                priority,
                target,
                params: ps,
            } => p::Rdata::Svcb(p::SvcbData {
                priority: *priority,
                target: target.clone(),
                params: params(ps),
            }),
            Rdata::Ns(s) => p::Rdata::Ns(s.clone()),
            Rdata::Ptr(s) => p::Rdata::Ptr(s.clone()),
            Rdata::Tlsa {
                usage,
                selector,
                matching,
                data,
            } => p::Rdata::Tlsa(p::TlsaData {
                usage: *usage,
                selector: *selector,
                matching: *matching,
                data: data.clone(),
            }),
        };
        p::DnsRecord {
            name: r.name.clone(),
            ttl: r.ttl,
            data,
        }
    }

    pub(super) fn upsert(r: &Record) -> Result<(), PublishError> {
        p::upsert(&wire(r)).map_err(perr)
    }
    pub(super) fn delete(r: &Record) -> Result<(), PublishError> {
        p::delete(&wire(r)).map_err(perr)
    }
    pub(super) fn upsert_set(rs: &[Record]) -> Result<(), PublishError> {
        let v: Vec<_> = rs.iter().map(wire).collect();
        p::upsert_set(&v).map_err(perr)
    }
    pub(super) fn register(
        zone: &str,
        provider: Provider,
        c: &Credential,
    ) -> Result<(), PublishError> {
        let kind = match provider {
            Provider::Cloudflare => p::ProviderKind::Cloudflare,
            Provider::Route53 => p::ProviderKind::Route53,
            Provider::Oci => p::ProviderKind::Oci,
            Provider::Akamai => p::ProviderKind::Akamai,
            Provider::Dnsimple => p::ProviderKind::Dnsimple,
            Provider::Gcp => p::ProviderKind::Gcp,
            Provider::Azure => p::ProviderKind::Azure,
            Provider::DigitalOcean => p::ProviderKind::Digitalocean,
            Provider::Hetzner => p::ProviderKind::Hetzner,
            Provider::Ns1 => p::ProviderKind::Ns1,
        };
        // The wire copy holds the values only for the call, then is wiped.
        let mut fields: Vec<p::CredentialField> = super::publish::credential_fields(c)
            .iter()
            .map(|(n, v)| p::CredentialField {
                name: n.clone(),
                value: v.expose().to_string(),
            })
            .collect();
        let r = p::register_zone_credential(zone, kind, &fields).map_err(perr);
        for f in &mut fields {
            drop(crate::secret::SecretString::new(std::mem::take(
                &mut f.value,
            )));
        }
        r
    }
    pub(super) fn unregister(zone: &str) -> Result<(), PublishError> {
        p::unregister_zone_credential(zone).map_err(perr)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::publish::{Credential, Provider, PublishError, Record};
    use super::{Mx, ResolveError};

    fn roff<T>() -> Result<T, ResolveError> {
        Err(ResolveError::Failed(
            "boatramp:handlers/dns-resolve is only available inside a boatramp host".into(),
        ))
    }
    fn poff<T>() -> Result<T, PublishError> {
        Err(PublishError::Backend(
            "boatramp:handlers/dns-publish is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn resolve_mx(_: &str) -> Result<Vec<Mx>, ResolveError> {
        roff()
    }
    pub(super) fn resolve_addr(_: &str) -> Result<Vec<String>, ResolveError> {
        roff()
    }
    pub(super) fn resolve_txt(_: &str) -> Result<Vec<String>, ResolveError> {
        roff()
    }
    pub(super) fn upsert(_: &Record) -> Result<(), PublishError> {
        poff()
    }
    pub(super) fn delete(_: &Record) -> Result<(), PublishError> {
        poff()
    }
    pub(super) fn upsert_set(_: &[Record]) -> Result<(), PublishError> {
        poff()
    }
    pub(super) fn register(_: &str, _: Provider, _: &Credential) -> Result<(), PublishError> {
        poff()
    }
    pub(super) fn unregister(_: &str) -> Result<(), PublishError> {
        poff()
    }
}

#[cfg(test)]
mod tests {
    use super::publish::{Credential, PublishError, Record};

    #[test]
    fn credentials_never_print() {
        let c = Credential::new().field("token", "cf-secret-123");
        assert!(!format!("{c:?}").contains("cf-secret-123"));
    }

    #[test]
    fn records_and_error_kinds() {
        let r = Record::mx("app.example.com", 10, "mx.example.net").ttl(60);
        assert_eq!(r.ttl, 60);
        assert_eq!(PublishError::ApexRefused("x".into()).kind(), "apex-refused");
        assert_eq!(PublishError::RateLimited.to_string(), "rate-limited");
    }
}
