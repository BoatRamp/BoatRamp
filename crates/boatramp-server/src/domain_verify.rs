//! Server side of domain ownership verification.
//!
//! Holds the real network [`DomainProbe`] and the control-plane endpoints that
//! issue a challenge, check it, and — on success — attach the host to the
//! site's [`SiteConfig`] so it routes and becomes eligible for ACME.
//!
//! The HTTP-token method works in every build (it only needs an outbound HTTP
//! client). The DNS-TXT method needs a stub resolver and is compiled in only
//! with the `domain-verify-dns` feature (a public-DNS lookup is a live network
//! call — its mechanism is built here and tested via the core fake probe; the
//! against-the-internet leg is exercised in live testing). Without the feature the DNS
//! method returns a clear, actionable error instead of silently failing.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use tokio::sync::Semaphore;

use boatramp_core::time::now_unix;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use boatramp_core::deploy::DeployStore;
use boatramp_core::domain_verify::{
    CheckResult, DomainProbe, VerificationMethod, VerifyError, check_ownership,
};
use boatramp_core::project::ProjectRef;
use boatramp_core::record_verify::{RecordProbe, RecordSpec, evaluate, resolve_specs};
use serde::Deserialize;

use crate::deploy_error_response;

/// The real ownership probe: fetch over HTTP (always), resolve TXT over DNS
/// (only with the `domain-verify-dns` feature). Injected into
/// [`check_ownership`].
pub struct ServerDomainProbe {
    http: reqwest::Client,
    /// Permit HTTP challenges to non-global hosts. The strict
    /// default is `false`: a challenge may only target a globally-routable host,
    /// so an authorized site user can't turn the verifier into a blind SSRF
    /// against localhost / metadata / private services. Set from the posture.
    allow_private: bool,
}

impl ServerDomainProbe {
    /// A probe with a short-timeout HTTP client dedicated to challenge fetches.
    /// It never carries the operator's API token (challenges are non-secret).
    pub fn new(allow_private: bool) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("boatramp-domain-verify")
            // Never follow redirects: a challenge token is served directly (200),
            // and the resolve-once address pin only covers the first hop — a 3xx
            // to a different host would be re-resolved via the system resolver,
            // defeating the SSRF guard (e.g. a redirect to 169.254.169.254).
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self {
            http,
            allow_private,
        }
    }

    /// An HTTP client pinned to the challenge URL's resolved address, refusing a
    /// non-global target unless `allow_private`. Resolving once and
    /// pinning closes the DNS-rebinding window. When private targets are allowed
    /// (single-operator / dev posture) the shared client is reused as-is.
    async fn pinned_client_for(&self, url: &str) -> Result<reqwest::Client, VerifyError> {
        if self.allow_private {
            return Ok(self.http.clone());
        }
        let parsed = reqwest::Url::parse(url)
            .map_err(|e| VerifyError::Probe(format!("bad challenge url: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| VerifyError::Probe("challenge url has no host".into()))?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut pinned = None;
        match tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(addrs) => {
                for addr in addrs {
                    if !boatramp_core::access::is_global_ip(addr.ip()) {
                        return Err(VerifyError::Probe(format!(
                            "challenge host {host} resolves to a non-global address \
                             ({}) — refused",
                            addr.ip()
                        )));
                    }
                    pinned.get_or_insert(addr);
                }
            }
            Err(e) => return Err(VerifyError::Probe(format!("resolving {host}: {e}"))),
        }
        let addr = pinned
            .ok_or_else(|| VerifyError::Probe(format!("challenge host {host} did not resolve")))?;
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("boatramp-domain-verify")
            .resolve(&host, addr)
            // No redirects — the pin is first-hop only (see `new`).
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| VerifyError::Probe(e.to_string()))
    }
}

impl Default for ServerDomainProbe {
    fn default() -> Self {
        Self::new(false)
    }
}

#[async_trait::async_trait]
impl DomainProbe for ServerDomainProbe {
    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>, VerifyError> {
        #[cfg(feature = "domain-verify-dns")]
        {
            resolve_txt(name).await
        }
        #[cfg(not(feature = "domain-verify-dns"))]
        {
            let _ = name;
            Err(VerifyError::Unsupported(VerificationMethod::Dns))
        }
    }

    async fn fetch_http(&self, url: &str) -> Result<String, VerifyError> {
        // Follow redirects **manually**, re-validating every hop — a
        // TLS-terminating platform (fly, Cloudflare, a reverse proxy) commonly
        // 301/308s `:80→:443`, and the token then lives on `:443`. Each hop goes
        // back through `pinned_client_for`, which resolves the target, refuses a
        // non-global address, and pins to it — so following a redirect can't be
        // turned into an SSRF to `169.254.169.254`/localhost/internal (the reason
        // the reqwest clients set `redirect::Policy::none()`; we do the hops here
        // with per-hop validation, like ACME HTTP-01).
        const MAX_HOPS: usize = 5;
        let mut current = url.to_string();
        for _ in 0..=MAX_HOPS {
            let client = self.pinned_client_for(&current).await?;
            let resp = client
                .get(&current)
                .send()
                .await
                .map_err(|e| VerifyError::Probe(e.to_string()))?;
            if resp.status().is_redirection() {
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        VerifyError::Probe(format!("redirect {} without a Location", resp.status()))
                    })?;
                // Resolve a relative `Location` against the current URL.
                let next = reqwest::Url::parse(&current)
                    .and_then(|base| base.join(location))
                    .map_err(|e| VerifyError::Probe(format!("bad redirect Location: {e}")))?;
                if !matches!(next.scheme(), "http" | "https") {
                    return Err(VerifyError::Probe(format!(
                        "refusing non-HTTP redirect to {next}"
                    )));
                }
                current = next.into();
                continue;
            }
            let resp = resp
                .error_for_status()
                .map_err(|e| VerifyError::Probe(e.to_string()))?;
            let body = resp
                .text()
                .await
                .map_err(|e| VerifyError::Probe(e.to_string()))?;
            // A token is tiny; cap what we read so a bogus host can't stream forever.
            return Ok(body.chars().take(4096).collect());
        }
        Err(VerifyError::Probe(format!(
            "too many redirects (more than {MAX_HOPS})"
        )))
    }
}

/// Resolve TXT records over public DNS (the `domain-verify-dns` mechanism).
/// A name with no TXT records resolves to an empty list (verification then
/// cleanly fails), not an error.
#[cfg(feature = "domain-verify-dns")]
async fn resolve_txt(name: &str) -> Result<Vec<String>, VerifyError> {
    // hickory-resolver 0.26 replaced the old infallible `TokioAsyncResolver::tokio_from_system_conf`
    // / `TokioAsyncResolver::tokio` constructors with a fallible builder (`TokioResolver::
    // builder_tokio()` reads the system config; `Resolver::builder_with_config` + `.build()` is the
    // explicit fallback) — both legs of the former `match` now return a `Result`, so this chains
    // the same system-conf-or-default fallback through `.and_then`/`.or_else`.
    use hickory_resolver::Resolver;
    use hickory_resolver::config::ResolverConfig;
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::rr::RData;

    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .and_then(hickory_resolver::ResolverBuilder::build)
        .or_else(|_| {
            Resolver::builder_with_config(
                ResolverConfig::default(),
                TokioRuntimeProvider::default(),
            )
            .build()
        })
        .map_err(|e| VerifyError::Probe(format!("building the DNS resolver: {e}")))?;
    let lookup = match resolver.txt_lookup(name).await {
        Ok(lookup) => lookup,
        Err(err) if err.is_no_records_found() => {
            return Ok(Vec::new());
        }
        Err(err) => return Err(VerifyError::Probe(err.to_string())),
    };
    // A single TXT record may arrive as several ≤255-byte chunks; join them. 0.26 dropped the
    // specialized `TxtLookup::iter()` (yielding `&TXT` directly) in favor of the generic
    // `Lookup::answers()` (`&[Record]`), so each record's `RData` is matched explicitly; `txt_data`
    // is now a plain public field (was a `txt_data()` method).
    let values = lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::TXT(txt) => Some(
                txt.txt_data
                    .iter()
                    .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                    .collect::<String>(),
            ),
            _ => None,
        })
        .collect();
    Ok(values)
}

/// The real generic DNS record probe (Phase 1 of the record-set verifier): resolve
/// TXT/MX/CNAME/A over hickory **DoH** against a pinned, operator-allowlisted
/// endpoint. The resolver — and its positive/negative cache — is built **once**
/// (at [`ServerRecordProbe::new`]) and reused, so an operator who publishes a
/// record then re-checks sees it without each call paying a fresh resolver build.
///
/// Like [`ServerDomainProbe`], the live resolver is compiled only with the
/// `domain-verify-dns` feature; without it the lookups return a clear
/// [`VerifyError::Unsupported`] rather than silently failing.
pub struct ServerRecordProbe {
    #[cfg(feature = "domain-verify-dns")]
    resolver: hickory_resolver::TokioResolver,
}

impl ServerRecordProbe {
    /// Build the probe, constructing the DoH resolver once (feature-gated).
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "domain-verify-dns")]
            resolver: build_doh_resolver(),
        }
    }
}

impl Default for ServerRecordProbe {
    fn default() -> Self {
        Self::new()
    }
}

/// A pinned, operator-allowlisted DoH endpoint. The IPs are checked with the
/// shared [`is_global_ip`](boatramp_core::access::is_global_ip) SSRF floor at
/// construction — a non-global endpoint is refused — so the verifier can never be
/// aimed at an internal/metadata resolver.
#[cfg(feature = "domain-verify-dns")]
struct DohEndpoint {
    ips: Vec<std::net::IpAddr>,
    port: u16,
    /// The TLS server name the endpoint's certificate is verified against.
    tls_name: String,
}

#[cfg(feature = "domain-verify-dns")]
impl DohEndpoint {
    /// Cloudflare `1.1.1.1` / `1.0.0.1` (the default).
    fn cloudflare() -> Self {
        use std::net::{IpAddr, Ipv4Addr};
        Self {
            ips: vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
            ],
            port: 443,
            tls_name: "cloudflare-dns.com".to_string(),
        }
    }

    /// Google `8.8.8.8` / `8.8.4.4`.
    fn google() -> Self {
        use std::net::{IpAddr, Ipv4Addr};
        Self {
            ips: vec![
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
            ],
            port: 443,
            tls_name: "dns.google".to_string(),
        }
    }

    /// The configured endpoint. `BOATRAMP_DNS_VERIFY_DOH` selects it: `cloudflare`
    /// (default) / `google`, or a custom `ip[,ip]@tls_name[:port]`. Any non-global
    /// endpoint IP is dropped (the SSRF floor); if nothing global remains the
    /// default (Cloudflare) is used — the endpoint is always a public resolver.
    fn configured() -> Self {
        let endpoint = match std::env::var("BOATRAMP_DNS_VERIFY_DOH").ok().as_deref() {
            Some("google") => Self::google(),
            Some("cloudflare") | None | Some("") => Self::cloudflare(),
            Some(custom) => Self::parse(custom).unwrap_or_else(Self::cloudflare),
        };
        endpoint.allowlisted()
    }

    /// Parse a custom `ip[,ip]@tls_name[:port]` endpoint.
    fn parse(spec: &str) -> Option<Self> {
        let (ips_part, name_part) = spec.split_once('@')?;
        let (tls_name, port) = match name_part.rsplit_once(':') {
            Some((name, p)) => (name.to_string(), p.parse().ok()?),
            None => (name_part.to_string(), 443u16),
        };
        if tls_name.is_empty() {
            return None;
        }
        let ips: Vec<std::net::IpAddr> = ips_part
            .split(',')
            .filter_map(|ip| ip.trim().parse().ok())
            .collect();
        if ips.is_empty() {
            return None;
        }
        Some(Self {
            ips,
            port,
            tls_name,
        })
    }

    /// Drop any non-global endpoint IP (SSRF floor); fall back to Cloudflare if
    /// that leaves nothing.
    fn allowlisted(self) -> Self {
        let ips: Vec<std::net::IpAddr> = self
            .ips
            .into_iter()
            .filter(|ip| boatramp_core::access::is_global_ip(*ip))
            .collect();
        if ips.is_empty() {
            tracing::warn!(
                "record-verify DoH endpoint had no globally-routable IP; falling back to default"
            );
            return Self::cloudflare();
        }
        Self {
            ips,
            port: self.port,
            tls_name: self.tls_name,
        }
    }
}

/// Build the single, reused DoH resolver for the record verifier. The positive
/// cache honors each record's TTL but is capped at 5 min (so an operator who just
/// changed a record isn't pinned to a stale answer), and the negative cache has a
/// short 5-15s floor (so a freshly-published name that was NXDOMAIN moments ago is
/// re-queried quickly — the "publish then verify" loop).
#[cfg(feature = "domain-verify-dns")]
fn build_doh_resolver() -> hickory_resolver::TokioResolver {
    use hickory_resolver::Resolver;
    use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;

    let endpoint = DohEndpoint::configured();
    // 0.26 dropped `NameServerConfigGroup::from_ips_https` (which built every IP's DoH config at
    // once); `NameServerConfig::https` now builds one IP's config, TLS-verified against
    // `tls_name` (SNI + cert name) so the pinned endpoint is authenticated — the port defaults to
    // 443 but is overridden on each connection below to honor a custom endpoint port.
    let tls_name: Arc<str> = Arc::from(endpoint.tls_name.as_str());
    let name_servers: Vec<NameServerConfig> = endpoint
        .ips
        .iter()
        .map(|ip| {
            let mut ns = NameServerConfig::https(*ip, tls_name.clone(), None);
            for conn in &mut ns.connections {
                conn.port = endpoint.port;
            }
            ns
        })
        .collect();
    let config = ResolverConfig::from_parts(None, Vec::new(), name_servers);

    let mut opts = ResolverOpts::default();
    opts.positive_max_ttl = Some(Duration::from_secs(300));
    opts.negative_min_ttl = Some(Duration::from_secs(5));
    opts.negative_max_ttl = Some(Duration::from_secs(15));
    // DoH only — never silently fall back to cleartext UDP/TCP on the system
    // resolver (that would defeat the pinned, verified endpoint).
    opts.try_tcp_on_error = false;

    // This is our own fixed, deterministic config (no system conf involved), so a build failure
    // means a genuine environment/TLS-backend problem — fail fast at startup rather than silently
    // serve a broken DNS-record verifier.
    Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .unwrap_or_else(|err| panic!("building the pinned DoH resolver: {err}"))
}

/// Map a hickory lookup error to an empty result when the name simply has no
/// records of the queried kind (verification then reports `Missing`, not an
/// error), else a [`VerifyError::Probe`].
#[cfg(feature = "domain-verify-dns")]
fn empty_or_probe_err<T>(err: hickory_resolver::net::NetError) -> Result<Vec<T>, VerifyError> {
    if err.is_no_records_found() {
        Ok(Vec::new())
    } else {
        Err(VerifyError::Probe(err.to_string()))
    }
}

#[cfg(feature = "domain-verify-dns")]
impl ServerRecordProbe {
    async fn resolve_txt_doh(&self, name: &str) -> Result<Vec<String>, VerifyError> {
        use hickory_resolver::proto::rr::RData;
        let lookup = match self.resolver.txt_lookup(name).await {
            Ok(lookup) => lookup,
            Err(err) => return empty_or_probe_err(err),
        };
        // A single TXT record may arrive as several ≤255-byte chunks; join them
        // (same reconstruction the ownership TXT path uses). 0.26 dropped the
        // specialized `TxtLookup::iter()` for the generic `Lookup::answers()`
        // (`&[Record]`), so each record's `RData` is matched explicitly.
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::TXT(txt) => Some(
                    txt.txt_data
                        .iter()
                        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                        .collect::<String>(),
                ),
                _ => None,
            })
            .collect())
    }

    async fn resolve_mx_doh(&self, name: &str) -> Result<Vec<String>, VerifyError> {
        use hickory_resolver::proto::rr::RData;
        let lookup = match self.resolver.mx_lookup(name).await {
            Ok(lookup) => lookup,
            Err(err) => return empty_or_probe_err(err),
        };
        // The exchange host (preference is not part of the match; see the matcher).
        // `MX::exchange` is now a plain public field (was an `exchange()` method).
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::MX(mx) => Some(mx.exchange.to_utf8()),
                _ => None,
            })
            .collect())
    }

    async fn resolve_cname_doh(&self, name: &str) -> Result<Vec<String>, VerifyError> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        // A direct CNAME query — the canonical-name target is reported verbatim and
        // never chased to an address (that is the `A` kind's job).
        let lookup = match self.resolver.lookup(name, RecordType::CNAME).await {
            Ok(lookup) => lookup,
            Err(err) => return empty_or_probe_err(err),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::CNAME(cname) => Some(cname.0.to_utf8()),
                _ => None,
            })
            .collect())
    }

    async fn resolve_a_doh(&self, name: &str) -> Result<Vec<String>, VerifyError> {
        use hickory_resolver::proto::rr::RData;
        let lookup = match self.resolver.ipv4_lookup(name).await {
            Ok(lookup) => lookup,
            Err(err) => return empty_or_probe_err(err),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(a) => Some(a.0.to_string()),
                _ => None,
            })
            .collect())
    }
}

#[async_trait::async_trait]
impl RecordProbe for ServerRecordProbe {
    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>, VerifyError> {
        #[cfg(feature = "domain-verify-dns")]
        {
            self.resolve_txt_doh(name).await
        }
        #[cfg(not(feature = "domain-verify-dns"))]
        {
            let _ = name;
            Err(VerifyError::Unsupported(VerificationMethod::Dns))
        }
    }

    async fn lookup_mx(&self, name: &str) -> Result<Vec<String>, VerifyError> {
        #[cfg(feature = "domain-verify-dns")]
        {
            self.resolve_mx_doh(name).await
        }
        #[cfg(not(feature = "domain-verify-dns"))]
        {
            let _ = name;
            Err(VerifyError::Unsupported(VerificationMethod::Dns))
        }
    }

    async fn lookup_cname(&self, name: &str) -> Result<Vec<String>, VerifyError> {
        #[cfg(feature = "domain-verify-dns")]
        {
            self.resolve_cname_doh(name).await
        }
        #[cfg(not(feature = "domain-verify-dns"))]
        {
            let _ = name;
            Err(VerifyError::Unsupported(VerificationMethod::Dns))
        }
    }

    async fn lookup_a(&self, name: &str) -> Result<Vec<String>, VerifyError> {
        #[cfg(feature = "domain-verify-dns")]
        {
            self.resolve_a_doh(name).await
        }
        #[cfg(not(feature = "domain-verify-dns"))]
        {
            let _ = name;
            Err(VerifyError::Unsupported(VerificationMethod::Dns))
        }
    }
}

/// `?method=dns|http` on the start endpoint (default `http`, which works in
/// every build).
#[derive(Debug, Deserialize)]
pub(crate) struct StartQuery {
    method: Option<String>,
}

/// `GET …/verification` — the current challenge for `(site, host)`, or 404.
pub(crate) async fn get_domain_verification(
    State(deploy): State<DeployStore>,
    Extension(project): Extension<crate::ProjectContext>,
    Path((site, host)): Path<(String, String)>,
) -> Response {
    match deploy
        .get_domain_verification(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
            &host,
        )
        .await
    {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            "no verification challenge; start one with `domain add`\n",
        )
            .into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// `GET /api/sites/:site/domain-verifications` — every challenge for the site
/// (pending and verified), so the CLI can show in-progress verifications.
pub(crate) async fn list_domain_verifications(
    State(deploy): State<DeployStore>,
    Extension(project): Extension<crate::ProjectContext>,
    Path(site): Path<String>,
) -> Response {
    match deploy
        .list_domain_verifications(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
        )
        .await
    {
        Ok(list) => Json(list).into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// The most names counted per zone by [`domain_ondemand_usage`].
const ONDEMAND_USAGE_COUNT_LIMIT: usize = 100_000;

/// `GET /api/sites/:site/domain-ondemand` — for each DNS-verified zone of the site: how many names
/// under it the on-demand TLS engine issued certificates for, against the node's per-zone cap
/// (`[serve.on_demand_tls] max_names_per_zone`). Backs `boatramp domain ls`.
pub(crate) async fn domain_ondemand_usage(
    State(deploy): State<DeployStore>,
    Extension(project): Extension<crate::ProjectContext>,
    Path(site): Path<String>,
) -> Response {
    let verifications = match deploy
        .list_domain_verifications(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
        )
        .await
    {
        Ok(list) => list,
        Err(err) => return deploy_error_response(err),
    };
    let mut usage = Vec::new();
    for v in verifications
        .iter()
        .filter(|v| v.verified && v.method == VerificationMethod::Dns)
    {
        match boatramp_core::cert::ondemand_zone_usage(
            deploy.kv().as_ref(),
            &v.host,
            ONDEMAND_USAGE_COUNT_LIMIT,
        )
        .await
        {
            Ok(zone) => usage.push(zone),
            Err(err) => {
                return (StatusCode::SERVICE_UNAVAILABLE, format!("{err}\n")).into_response();
            }
        }
    }
    Json(usage).into_response()
}

/// `POST …/verification?method=` — start (or return) a challenge.
pub(crate) async fn start_domain_verification(
    State(deploy): State<DeployStore>,
    Extension(project): Extension<crate::ProjectContext>,
    Path((site, host)): Path<(String, String)>,
    Query(query): Query<StartQuery>,
) -> Response {
    let method = match query.method.as_deref() {
        None => VerificationMethod::Http,
        Some(raw) => match raw.parse::<VerificationMethod>() {
            Ok(method) => method,
            Err(err) => return (StatusCode::BAD_REQUEST, format!("{err}\n")).into_response(),
        },
    };
    match deploy
        .start_domain_verification(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
            &host,
            method,
            now_unix(),
        )
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// `POST …/domains/:host/attach-unverified` — **admin-only** (gated at
/// `system·admin` in [`crate::authz`]): attach a host to the site **without** an
/// ownership proof. The admin asserts ownership out-of-band; boatramp records a
/// verified (operator-asserted) challenge and attaches it, so the strict serving
/// gate then treats the host as a normal verified virtualhost. A site-scoped
/// publisher cannot reach this route — only an admin can claim an arbitrary host.
pub(crate) async fn attach_domain_unverified(
    State(deploy): State<DeployStore>,
    Extension(project): Extension<crate::ProjectContext>,
    Path((site, host)): Path<(String, String)>,
) -> Response {
    // A wildcard needs the DNS method to satisfy `attach_verified_domain`'s
    // wildcard rule; an exact host uses HTTP. Either way the proof is skipped.
    let method = if host.starts_with("*.") {
        VerificationMethod::Dns
    } else {
        VerificationMethod::Http
    };
    if let Err(err) = deploy
        .start_domain_verification(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
            &host,
            method,
            now_unix(),
        )
        .await
    {
        return deploy_error_response(err);
    }
    if let Err(err) = deploy
        .mark_domain_verified(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
            &host,
        )
        .await
    {
        return deploy_error_response(err);
    }
    match deploy
        .attach_verified_domain(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
            &host,
        )
        .await
    {
        Ok(_) => (
            StatusCode::OK,
            format!("attached {host} to site {site} without verification (admin override)\n"),
        )
            .into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// `DELETE …/verification` — drop a host's challenge (used when detaching the
/// host). 204 whether or not one existed.
pub(crate) async fn remove_domain_verification(
    State(deploy): State<DeployStore>,
    Extension(project): Extension<crate::ProjectContext>,
    Path((site, host)): Path<(String, String)>,
) -> Response {
    match deploy
        .remove_domain_verification(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
            &host,
        )
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// `DELETE /api/sites/{site}/domains/{host}` — atomically DETACH a host: clear it from routing AND
/// drop its ownership-verification record under one `domain_claim_lock` (the server backing for
/// `boatramp domain rm`). Unlike a cooperative config `apply` that merely omits a host (which
/// preserves a still-verified one), a detach always drops it. Site-scoped `Config·Write`, via the
/// same `domains/*` authz mapping as the verification DELETE.
pub(crate) async fn detach_domain(
    State(deploy): State<DeployStore>,
    Extension(project): Extension<crate::ProjectContext>,
    Path((site, host)): Path<(String, String)>,
) -> Response {
    match deploy
        .detach_domain(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
            &host,
        )
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// `POST …/verification/check` — run the probe; on success mark verified and
/// attach the host to the site's config.
pub(crate) async fn check_domain_verification(
    State(deploy): State<DeployStore>,
    Extension(probe): Extension<Arc<dyn DomainProbe>>,
    Extension(project): Extension<crate::ProjectContext>,
    Path((site, host)): Path<(String, String)>,
) -> Response {
    let verification = match deploy
        .get_domain_verification(
            project.as_ref(),
            &boatramp_core::site::SiteName::new(site.as_str()),
            &host,
        )
        .await
    {
        Ok(Some(v)) => v,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                "no verification challenge; start one with `domain add`\n",
            )
                .into_response();
        }
        Err(err) => return deploy_error_response(err),
    };

    match check_ownership(probe.as_ref(), &verification).await {
        Ok(true) => {
            let verified = match deploy
                .mark_domain_verified(
                    project.as_ref(),
                    &boatramp_core::site::SiteName::new(site.as_str()),
                    &host,
                )
                .await
            {
                Ok(v) => v,
                Err(err) => return deploy_error_response(err),
            };
            let attached = match deploy
                .attach_verified_domain(
                    project.as_ref(),
                    &boatramp_core::site::SiteName::new(site.as_str()),
                    &host,
                )
                .await
            {
                Ok(_) => true,
                Err(err) => return deploy_error_response(err),
            };
            Json(CheckResult {
                verification: verified,
                passed: true,
                attached,
                detail: None,
            })
            .into_response()
        }
        Ok(false) => Json(CheckResult {
            verification,
            passed: false,
            attached: false,
            detail: Some("challenge token not found at the expected location yet".into()),
        })
        .into_response(),
        // The method isn't compiled into this build (DNS without the feature).
        Err(VerifyError::Unsupported(method)) => (
            StatusCode::NOT_IMPLEMENTED,
            format!(
                "verification method `{method}` is not supported by this build; \
                 use `--method http` or rebuild with the `domain-verify-dns` feature\n"
            ),
        )
            .into_response(),
        // The probe itself failed (network/resolver) — upstream, not our fault.
        Err(err) => (StatusCode::BAD_GATEWAY, format!("{err}\n")).into_response(),
    }
}

/// The request body for `POST …/verify-records`: the set of expected DNS records
/// to check. The `(site, host)` are taken from the path (as the other
/// domain-verification endpoints take them), for operator context/logging — the
/// records to resolve are named explicitly by each spec.
#[derive(Debug, Deserialize)]
pub(crate) struct VerifyRecordsRequest {
    specs: Vec<RecordSpec>,
}

/// The maximum specs one `verify-records` request may carry — the per-request
/// analogue of the reconcile sweep's `MAX_PROBES_PER_TICK` fan-out cap, so a
/// single operator call can't be turned into an unbounded DNS-probe burst.
const MAX_RECORD_SPECS: usize = 64;

/// A modest cap on **concurrent in-flight** `verify-records` resolutions,
/// process-wide. The endpoint is already `System·Admin`-gated and capped at
/// [`MAX_RECORD_SPECS`] per request, but nothing otherwise bounds *sustained*
/// fan-out: a rogue/compromised admin token — or a future authz regression —
/// could drive back-to-back requests and keep the DoH resolver saturated. This
/// semaphore bounds the blast radius: once this many verifications are already
/// running, a further request is refused (429) rather than piling on. A global
/// concurrency floor (not per-caller tuning) — deliberately simple.
const MAX_CONCURRENT_VERIFY_RECORDS: usize = 4;

/// Guards the concurrent-resolution count for [`verify_records`] (see
/// [`MAX_CONCURRENT_VERIFY_RECORDS`]).
static VERIFY_RECORDS_SEMAPHORE: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(MAX_CONCURRENT_VERIFY_RECORDS));

/// `POST /api/sites/{site}/domains/{host}/verify-records` — the generic, **operator
/// -only** multi-record DNS verifier (Phase 1). Resolve every spec over DNS and
/// report, per record, whether what's published matches. Stateless and read-only:
/// it attaches nothing and persists nothing (unlike the ownership check). Gated at
/// `System·Admin` in [`crate::authz`] (it resolves arbitrary record names, so it
/// must never be reachable by a site-scoped publisher).
pub(crate) async fn verify_records(
    Extension(record_probe): Extension<Arc<dyn RecordProbe>>,
    Path((site, host)): Path<(String, String)>,
    Json(req): Json<VerifyRecordsRequest>,
) -> Response {
    if req.specs.is_empty() {
        return (StatusCode::BAD_REQUEST, "no record specs to verify\n").into_response();
    }
    if req.specs.len() > MAX_RECORD_SPECS {
        return (
            StatusCode::BAD_REQUEST,
            format!(
                "too many record specs ({}, max {MAX_RECORD_SPECS})\n",
                req.specs.len()
            ),
        )
            .into_response();
    }
    // Reject an illegal `(kind, mode)` pair at the boundary (`Contains`/`Prefix`
    // only on TXT) with a clear 400, rather than a silently-never-matching record.
    for spec in &req.specs {
        if let Err(err) = spec.validate() {
            return (StatusCode::BAD_REQUEST, format!("{err}\n")).into_response();
        }
    }
    tracing::debug!(%site, %host, specs = req.specs.len(), "verify-records");

    // Blast-radius bound: refuse immediately (don't queue) once the concurrent-
    // resolution cap is reached, so sustained calls can't keep the DoH resolver
    // saturated. The permit is held across the resolve and released on return.
    let _permit = match VERIFY_RECORDS_SEMAPHORE.try_acquire() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "too many concurrent record verifications in flight; retry shortly\n",
            )
                .into_response();
        }
    };

    match resolve_specs(record_probe.as_ref(), &req.specs).await {
        Ok(resolved) => Json(evaluate(&req.specs, &resolved)).into_response(),
        // The DNS resolver isn't compiled into this build (no `domain-verify-dns`).
        Err(VerifyError::Unsupported(_)) => (
            StatusCode::NOT_IMPLEMENTED,
            "DNS record verification is not supported by this build; rebuild with the \
             `domain-verify-dns` feature\n",
        )
            .into_response(),
        // The resolver itself failed (network/DoH) — upstream, not our fault.
        Err(err) => (StatusCode::BAD_GATEWAY, format!("{err}\n")).into_response(),
    }
}

/// The reconcile-loop interval shown on the pending page — keep in sync with the
/// serve loop's `DOMAIN_VERIFY_RECONCILE_TICK` (60s) so the "just wait" promise is
/// honest.
const RECONCILE_HINT_SECS: u32 = 60;

/// HTML-escape a value substituted into the pending page (the host and token are
/// attacker-influenced, so this runs on every interpolation).
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The "verification pending" holding page — an **HTTP 421 Misdirected Request**
/// served for a non-local `Host` that isn't a verified, attached virtualhost
/// (DV-2's mandatory-verification gate). It looks up any pending challenge for the
/// host to show the exact token / record + path; otherwise it shows generic
/// guidance. Self-contained HTML (no JS, no external assets) — safe on an
/// unverified host.
pub async fn verification_pending_page(deploy: &DeployStore, host: &str) -> Response {
    let host_norm = host.trim_end_matches('.').to_ascii_lowercase();
    // A pending challenge for this exact host (any site), if the operator started
    // one — so the page can show the real token + record to publish.
    let pending = deploy
        .list_all_domain_verifications()
        .await
        .ok()
        .and_then(|all| {
            all.into_iter()
                .find(|(_, _, v)| !v.verified && v.host == host_norm)
        });
    let (token, http_path) = match &pending {
        Some((_, _, v)) => (v.token.clone(), v.http_challenge_path()),
        None => (
            "run `boatramp domain add` to start".to_string(),
            "/.well-known/boatramp-domain-verification/<token>".to_string(),
        ),
    };
    let html = include_str!("verification_pending.html")
        .replace("{{HOST}}", &html_escape(&host_norm))
        .replace(
            "{{VERIFY_DNS_NAME}}",
            &html_escape(&format!("_boatramp-verify.{host_norm}")),
        )
        .replace("{{VERIFY_TOKEN}}", &html_escape(&token))
        .replace("{{VERIFY_HTTP_PATH}}", &html_escape(&http_path))
        .replace("{{RECONCILE_SECONDS}}", &RECONCILE_HINT_SECS.to_string())
        .replace("{{DNS_PROVIDER}}", "cloudflare")
        .replace(
            "{{DOCS_URL}}",
            "https://docs.boatramp.dev/how-to/custom-domain.html",
        );
    (
        StatusCode::MISDIRECTED_REQUEST,
        [
            (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
            // No JS, no external fetches — lock it down so a future regression
            // can't introduce a sink on this attacker-adjacent host.
            (
                axum::http::header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'",
            ),
            (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        html,
    )
        .into_response()
}

/// One reconcile sweep: enumerate every site's **pending** (unverified, unexpired)
/// verification and re-run the ownership probe, attaching any that now pass.
/// Returns the count newly attached. Per-host failures are logged and skipped so
/// one unreachable host never stalls the sweep.
async fn reconcile_domain_verifications(
    deploy: &DeployStore,
    probe: &dyn DomainProbe,
) -> Result<usize, boatramp_core::error::DeployError> {
    // Bound the outbound-probe fan-out per tick even across many sites: any
    // remaining pending hosts are simply retried on the next tick. Combined with
    // the per-site pending cap (`start_domain_verification`) this keeps the sweep
    // from being turned into a high-rate egress amplifier.
    const MAX_PROBES_PER_TICK: usize = 256;
    let now = now_unix();
    let mut attached = 0usize;
    let mut probes = 0usize;
    for (project, site, v) in deploy.list_all_domain_verifications().await? {
        if v.verified || v.is_expired(now) {
            continue;
        }
        if probes >= MAX_PROBES_PER_TICK {
            tracing::debug!(
                probed = probes,
                "domain-verify reconcile: probe budget reached; remaining hosts next tick"
            );
            break;
        }
        probes += 1;
        let project = ProjectRef::new(&project);
        // Not satisfied yet, or the probe/method failed (network / a DNS method on
        // a build without the resolver) ⇒ leave it pending and retry next tick.
        if let Ok(true) = check_ownership(probe, &v).await {
            if let Err(err) = deploy
                .mark_domain_verified(
                    project,
                    &boatramp_core::site::SiteName::new(site.as_str()),
                    &v.host,
                )
                .await
            {
                tracing::debug!(%site, host = %v.host, %err, "domain-verify reconcile: mark failed");
                continue;
            }
            match deploy
                .attach_verified_domain(
                    project,
                    &boatramp_core::site::SiteName::new(site.as_str()),
                    &v.host,
                )
                .await
            {
                Ok(_) => {
                    attached += 1;
                    tracing::info!(%site, host = %v.host, "domain-verify reconcile: verified + attached");
                }
                Err(err) => {
                    tracing::debug!(%site, host = %v.host, %err, "domain-verify reconcile: attach failed");
                }
            }
        }
    }
    Ok(attached)
}

/// Spawn the domain-verification **auto-complete reconcile loop**: every `tick`,
/// on the leader, re-check all pending challenges and attach any that now pass —
/// so a challenge whose HTTP/DNS token is published (e.g. by `domain add
/// --provider`) but never finished with `domain verify` self-heals with no
/// operator action, and no persistent background daemon is needed beyond this
/// tick. Mirrors [`crate::spawn_compute_reconcile`]; the leader gate makes it a
/// single-writer in a cluster.
pub fn spawn_domain_verify_reconcile(
    deploy: DeployStore,
    allow_private: bool,
    is_leader: crate::CronLeaderGate,
    tick: std::time::Duration,
) -> tokio::task::JoinHandle<()> {
    // One stateless probe for the loop's lifetime; `allow_private` follows the
    // posture (a strict fleet verifies only globally-routable hosts).
    let probe: Arc<dyn DomainProbe> = Arc::new(ServerDomainProbe::new(allow_private));
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tick);
        // `interval` fires immediately; skip that first tick so the sweep waits a
        // full period before its first run (the router is already serving).
        interval.tick().await;
        loop {
            interval.tick().await;
            if !is_leader() {
                continue;
            }
            match reconcile_domain_verifications(&deploy, probe.as_ref()).await {
                Ok(n) if n > 0 => {
                    tracing::info!(
                        attached = n,
                        "domain-verify reconcile: attached pending hosts"
                    );
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(%err, "domain-verify reconcile tick failed"),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With the strict posture, an HTTP challenge to a non-global
    /// host (here loopback) is refused before any connection — no blind SSRF.
    #[tokio::test]
    async fn http_probe_refuses_non_global_host() {
        let probe = ServerDomainProbe::new(false);
        let err = probe
            .fetch_http("http://127.0.0.1:9/.well-known/boatramp-challenge")
            .await
            .expect_err("loopback must be refused");
        let VerifyError::Probe(msg) = err else {
            panic!("expected a Probe rejection, got {err:?}");
        };
        assert!(
            msg.contains("non-global"),
            "rejection should name the non-global refusal, got: {msg}"
        );
    }

    /// The probe follows a `:80→:443`-style redirect (here a plain 302 to another
    /// path) to fetch the token — so a host behind a TLS-terminating platform that
    /// redirects to HTTPS still verifies. `allow_private` lets the loopback test
    /// server through the SSRF guard (each hop is still resolved + `is_global_ip`-
    /// checked in production).
    #[tokio::test]
    async fn http_probe_follows_a_redirect_to_the_token() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    // Keep-alive: handle each request on the connection.
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let resp = if req.contains("GET /redirect") {
                            "HTTP/1.1 302 Found\r\nLocation: /token\r\nContent-Length: 0\r\n\r\n"
                                .to_string()
                        } else {
                            let body = "verify-token-xyz";
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            )
                        };
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = sock.flush().await;
                    }
                });
            }
        });

        let probe = ServerDomainProbe::new(true);
        let body = probe
            .fetch_http(&format!("http://127.0.0.1:{port}/redirect"))
            .await
            .expect("the redirect must be followed to the token");
        assert_eq!(body, "verify-token-xyz");
    }

    /// A blob store the reconcile path never touches (verifications + attached
    /// hostnames live in the KV, not in blob storage).
    struct NullStorage;
    #[async_trait::async_trait]
    impl boatramp_core::Storage for NullStorage {
        async fn get(
            &self,
            _: &str,
        ) -> Result<boatramp_core::GetObject, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn get_range(
            &self,
            _: &str,
            _: u64,
            _: Option<u64>,
        ) -> Result<boatramp_core::GetObject, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn put(
            &self,
            _: &str,
            _: boatramp_core::ByteStream,
            _: boatramp_core::PutMeta,
        ) -> Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::unsupported("null"))
        }
        async fn head(
            &self,
            _: &str,
        ) -> Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn delete(&self, _: &str) -> Result<(), boatramp_core::StorageError> {
            Ok(())
        }
        async fn list(
            &self,
            _: &str,
        ) -> Result<Vec<boatramp_core::ObjectMeta>, boatramp_core::StorageError> {
            Ok(Vec::new())
        }
    }

    /// A probe that serves the challenge token for both HTTP and TXT — so the
    /// challenge it's asked about always passes.
    struct TokenProbe {
        token: String,
    }
    #[async_trait::async_trait]
    impl DomainProbe for TokenProbe {
        async fn lookup_txt(&self, _: &str) -> Result<Vec<String>, VerifyError> {
            Ok(vec![self.token.clone()])
        }
        async fn fetch_http(&self, _: &str) -> Result<String, VerifyError> {
            Ok(self.token.clone())
        }
    }

    #[tokio::test]
    async fn reconcile_attaches_a_now_passing_pending_host() {
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::domain_verify::VerificationMethod;
        use boatramp_core::kv::MemoryKv;

        let deploy = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        // A pending HTTP challenge for a host on site `www` — not yet attached.
        let v = deploy
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &boatramp_core::site::SiteName::new("www"),
                "example.com",
                VerificationMethod::Http,
                now_unix(),
            )
            .await
            .unwrap();
        assert!(!v.verified);
        assert!(
            deploy
                .resolve_site_by_host("example.com")
                .await
                .unwrap()
                .is_none()
        );

        // The token is now served → one reconcile sweep verifies + attaches it.
        let probe = TokenProbe {
            token: v.token.clone(),
        };
        assert_eq!(
            reconcile_domain_verifications(&deploy, &probe)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            deploy
                .resolve_site_by_host("example.com")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("www")
        );
        // Idempotent: a second sweep sees it already verified and attaches nothing.
        assert_eq!(
            reconcile_domain_verifications(&deploy, &probe)
                .await
                .unwrap(),
            0
        );
    }
}
