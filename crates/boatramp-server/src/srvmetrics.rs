//! Process-wide HTTP/lifecycle metrics: request-level
//! dimensions (status class + cache result + response bytes) plus deploy and
//! certificate-renewal counters. These complement the per-`(site, trigger,
//! route)` handler counters in [`crate::metrics`] (which exist only with the
//! `handlers` feature) and are always-on, so the Prometheus endpoint reports
//! serving health even on a build without handlers.
//!
//! Server metrics are genuinely *process*-global (one HTTP listener, one deploy
//! store), so they live in a [`std::sync::LazyLock`] reached via
//! [`server_metrics`] rather than threaded through every handler signature —
//! the access-log middleware, the deploy handlers, and the certificate-renewal
//! path (in the CLI crate) all record against the same registry.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

/// The process-wide server-metrics registry.
pub static SERVER_METRICS: LazyLock<ServerMetrics> = LazyLock::new(ServerMetrics::default);

/// The process-wide [`ServerMetrics`]. Cheap to call (no allocation).
pub fn server_metrics() -> &'static ServerMetrics {
    &SERVER_METRICS
}

/// Which engine obtained a TLS certificate (the `source` label of `boatramp_cert_renewals_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertSource {
    /// The static `--acme-domain` set (and its preview wildcard).
    Static = 0,
    /// The on-demand per-SNI engine (`[serve.on_demand_tls]`).
    OnDemand = 1,
}

impl CertSource {
    fn label(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::OnDemand => "on_demand",
        }
    }
}

/// Whether a certificate order was the name's first or replaced a stored certificate (the `kind`
/// label of `boatramp_cert_renewals_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertOrderKind {
    /// No certificate had been issued for the name before.
    Issue = 0,
    /// A certificate had been issued for the name before (valid or expired).
    Renewal = 1,
}

impl CertOrderKind {
    fn label(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Renewal => "renewal",
        }
    }
}

/// Always-on HTTP + lifecycle counters. Request cells are keyed by
/// `(status_class, cache_result)`; the rest are scalar totals.
#[derive(Default)]
pub struct ServerMetrics {
    requests: Mutex<std::collections::BTreeMap<(&'static str, &'static str), u64>>,
    response_bytes: AtomicU64,
    deployments: AtomicU64,
    activations: AtomicU64,
    /// Certificate orders the CA fulfilled, by `[source][kind]` (see [`CertSource`], [`CertOrderKind`]).
    cert_renewals: [[AtomicU64; 2]; 2],
    unbound_token_honoured: AtomicU64,
    unbound_token_refused: AtomicU64,
    /// On-demand TLS orders not placed, by (reason, scope): `budget` (scope = project) and
    /// `zone_cap` (scope = zone).
    ondemand_refusals: Mutex<std::collections::BTreeMap<(&'static str, String), u64>>,
}

impl ServerMetrics {
    /// Record a finished HTTP request: its status class (`2xx`…), the coarse
    /// cache result derived from the status, and the bytes streamed back.
    pub fn record_request(&self, status: u16, bytes: u64) {
        self.response_bytes.fetch_add(bytes, Ordering::Relaxed);
        let mut map = self.requests.lock().unwrap();
        *map.entry((status_class(status), cache_result(status)))
            .or_insert(0) += 1;
    }

    /// Record a deployment manifest having been created.
    pub fn record_deployment(&self) {
        self.deployments.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a deployment activation (the live/alias pointer flip).
    pub fn record_activation(&self) {
        self.activations.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an on-demand TLS order that was not placed: `reason` is `budget` (the project's or the
    /// node's issuance budget is spent; `scope` = project) or `zone_cap` (the covering zone reached its
    /// name cap; `scope` = zone).
    pub fn record_ondemand_refusal(&self, reason: &'static str, scope: &str) {
        if let Ok(mut map) = self.ondemand_refusals.lock() {
            if map.len() >= 4096 && !map.contains_key(&(reason, scope.to_string())) {
                return;
            }
            *map.entry((reason, scope.to_string())).or_insert(0) += 1;
        }
    }

    /// Record a TLS certificate the CA issued: by which engine (`source`) and whether it was a first
    /// issuance or a renewal (`kind`). Rendered as `boatramp_cert_renewals_total{source,kind}`.
    pub fn record_cert_renewal(&self, source: CertSource, kind: CertOrderKind) {
        self.cert_renewals[source as usize][kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// The `boatramp_cert_renewals_total` count for one `(source, kind)` cell.
    pub fn cert_renewals(&self, source: CertSource, kind: CertOrderKind) -> u64 {
        self.cert_renewals[source as usize][kind as usize].load(Ordering::Relaxed)
    }

    /// Record a pre-0.78 role token (no project incarnation bindings) presented with
    /// project-scoped grants: `honoured` when any of them was kept.
    pub fn record_unbound_token_use(&self, honoured: bool) {
        if honoured {
            self.unbound_token_honoured.fetch_add(1, Ordering::Relaxed);
        } else {
            self.unbound_token_refused.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The `(honoured, refused)` unbound-token use counts.
    pub fn unbound_token_uses(&self) -> (u64, u64) {
        (
            self.unbound_token_honoured.load(Ordering::Relaxed),
            self.unbound_token_refused.load(Ordering::Relaxed),
        )
    }

    /// Render the counters in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str(
            "# HELP boatramp_http_requests_total HTTP requests by status class and cache result.\n\
             # TYPE boatramp_http_requests_total counter\n",
        );
        for ((class, cache), value) in self.requests.lock().unwrap().iter() {
            out.push_str(&format!(
                "boatramp_http_requests_total{{status_class=\"{class}\",cache_result=\"{cache}\"}} {value}\n"
            ));
        }
        out.push_str(
            "# HELP boatramp_unbound_token_uses_total Pre-0.78 role tokens (no project incarnation \
             bindings) presented with project-scoped grants, by whether a grant was honoured. Zero \
             `honoured` for a while means `[security] honour_unbound_tokens` can be turned off.\n\
             # TYPE boatramp_unbound_token_uses_total counter\n",
        );
        out.push_str(
            "# HELP boatramp_ondemand_refusals_total On-demand TLS orders not placed, by reason \
             (budget: the project's or node's issuance budget is spent, scope = project; zone_cap: the \
             zone reached max_names_per_zone, scope = zone).\n\
             # TYPE boatramp_ondemand_refusals_total counter\n",
        );
        for ((reason, scope), value) in self.ondemand_refusals.lock().unwrap().iter() {
            out.push_str(&format!(
                "boatramp_ondemand_refusals_total{{reason=\"{reason}\",scope=\"{}\"}} {value}\n",
                scope.replace('\\', "\\\\").replace('"', "\\\"")
            ));
        }
        let (honoured, refused) = self.unbound_token_uses();
        out.push_str(&format!(
            "boatramp_unbound_token_uses_total{{outcome=\"honoured\"}} {honoured}\n\
             boatramp_unbound_token_uses_total{{outcome=\"refused\"}} {refused}\n"
        ));
        for (name, help, value) in [
            (
                "boatramp_http_response_bytes_total",
                "Total response body bytes streamed.",
                self.response_bytes.load(Ordering::Relaxed),
            ),
            (
                "boatramp_deployments_total",
                "Deployment manifests created.",
                self.deployments.load(Ordering::Relaxed),
            ),
            (
                "boatramp_activations_total",
                "Deployment activations (live/alias pointer flips).",
                self.activations.load(Ordering::Relaxed),
            ),
        ] {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"
            ));
        }
        out.push_str(
            "# HELP boatramp_cert_renewals_total TLS certificates the ACME CA issued, by engine \
             (source: static = the --acme-domain set, on_demand = the per-SNI engine) and kind \
             (issue = first certificate for the name, renewal = a certificate had been issued for it before, valid or expired).\n\
             # TYPE boatramp_cert_renewals_total counter\n",
        );
        for source in [CertSource::Static, CertSource::OnDemand] {
            for kind in [CertOrderKind::Issue, CertOrderKind::Renewal] {
                out.push_str(&format!(
                    "boatramp_cert_renewals_total{{source=\"{}\",kind=\"{}\"}} {}\n",
                    source.label(),
                    kind.label(),
                    self.cert_renewals(source, kind)
                ));
            }
        }
        out
    }
}

/// The status class label (`2xx`, `3xx`, …) for a response code.
fn status_class(status: u16) -> &'static str {
    match status / 100 {
        1 => "1xx",
        2 => "2xx",
        3 => "3xx",
        4 => "4xx",
        5 => "5xx",
        _ => "other",
    }
}

/// A coarse cache outcome derived from the status: a conditional/range hit vs a
/// full body vs a redirect/error. Shared with the access-log line so the log and
/// the metric agree on the classification.
pub fn cache_result(status: u16) -> &'static str {
    match status {
        304 => "not-modified",
        206 => "partial",
        200 => "full",
        s if (300..400).contains(&s) => "redirect",
        s if s >= 400 => "error",
        _ => "-",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On-demand refusals render by reason and scope.
    #[test]
    fn ondemand_refusals_render_by_reason_and_scope() {
        let m = ServerMetrics::default();
        m.record_ondemand_refusal("zone_cap", "z.example");
        m.record_ondemand_refusal("zone_cap", "z.example");
        m.record_ondemand_refusal("budget", "acme");
        let out = m.render_prometheus();
        assert!(
            out.contains(
                "boatramp_ondemand_refusals_total{reason=\"zone_cap\",scope=\"z.example\"} 2"
            ),
            "{out}"
        );
        assert!(
            out.contains("boatramp_ondemand_refusals_total{reason=\"budget\",scope=\"acme\"} 1"),
            "{out}"
        );
    }

    #[test]
    fn records_and_renders_request_dimensions() {
        let m = ServerMetrics::default();
        m.record_request(200, 1024);
        m.record_request(200, 512);
        m.record_request(304, 0);
        m.record_request(404, 48);
        m.record_deployment();
        m.record_activation();
        m.record_cert_renewal(CertSource::Static, CertOrderKind::Renewal);
        m.record_cert_renewal(CertSource::OnDemand, CertOrderKind::Issue);
        m.record_cert_renewal(CertSource::OnDemand, CertOrderKind::Issue);

        let out = m.render_prometheus();
        assert!(out.contains("# TYPE boatramp_http_requests_total counter"));
        assert!(out.contains(
            "boatramp_http_requests_total{status_class=\"2xx\",cache_result=\"full\"} 2"
        ));
        assert!(out.contains(
            "boatramp_http_requests_total{status_class=\"3xx\",cache_result=\"not-modified\"} 1"
        ));
        assert!(out.contains(
            "boatramp_http_requests_total{status_class=\"4xx\",cache_result=\"error\"} 1"
        ));
        assert!(out.contains("boatramp_http_response_bytes_total 1584"));
        assert!(out.contains("boatramp_deployments_total 1"));
        assert!(out.contains("boatramp_activations_total 1"));
        assert!(
            out.contains("boatramp_cert_renewals_total{source=\"static\",kind=\"renewal\"} 1"),
            "{out}"
        );
        assert!(
            out.contains("boatramp_cert_renewals_total{source=\"static\",kind=\"issue\"} 0"),
            "{out}"
        );
        assert!(
            out.contains("boatramp_cert_renewals_total{source=\"on_demand\",kind=\"issue\"} 2"),
            "{out}"
        );
        assert!(
            out.contains("boatramp_cert_renewals_total{source=\"on_demand\",kind=\"renewal\"} 0"),
            "{out}"
        );
        assert_eq!(
            out.matches("# TYPE boatramp_cert_renewals_total counter")
                .count(),
            1
        );
    }

    #[test]
    fn cache_result_classifies_status() {
        assert_eq!(cache_result(200), "full");
        assert_eq!(cache_result(206), "partial");
        assert_eq!(cache_result(304), "not-modified");
        assert_eq!(cache_result(301), "redirect");
        assert_eq!(cache_result(500), "error");
    }
}
