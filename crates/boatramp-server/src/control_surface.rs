//! THE control-surface path predicate — one definition for every place that must agree on what the
//! control surface is: the public listener's control-surface tombstone (split
//! `[serve.control_listen]` build), the `serve_by_host` hot-path classifier
//! ([`FastServe::eligible`](crate::serve_pipeline::FastServe)) and the splice fast path's
//! "the router owns this" check. A drift between them is a security bug (a path one of them
//! treats as control surface and another hands to host routing / a gateway upstream), so none of
//! them hand-rolls the list.

/// The control-surface API paths: `/api`, `/api/*`, `/mcp`, `/mcp/*` (exact or a sub-path — never a
/// mere prefix such as `/apix`).
pub(crate) fn is_control_api_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/") || path == "/mcp" || path.starts_with("/mcp/")
}

/// Whether `path` on `host` is the control surface: an [API path](is_control_api_path) or a path the
/// live embedded-console mount would serve (the SAME `console::would_intercept` predicate the console
/// middleware uses). `eff` is the live daemon config; `None` (no runtime wired) checks the API paths
/// alone.
pub(crate) fn is_control_surface_path(
    eff: Option<&boatramp_core::daemon_config::EffectiveConfig>,
    host: &str,
    path: &str,
) -> bool {
    if is_control_api_path(path) {
        return true;
    }
    #[cfg(feature = "console")]
    if let Some(eff) = eff
        && crate::console::would_intercept(eff, host, path)
    {
        return true;
    }
    #[cfg(not(feature = "console"))]
    let _ = (eff, host);
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_paths_are_exact_or_sub_paths() {
        for p in ["/api", "/api/", "/api/sites", "/mcp", "/mcp/", "/mcp/x"] {
            assert!(is_control_api_path(p), "{p}");
        }
        for p in ["/apix", "/mcpx", "/", "/x/api", "/_sites/a/api"] {
            assert!(!is_control_api_path(p), "{p}");
        }
    }
}
