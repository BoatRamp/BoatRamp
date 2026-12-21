//! Debug output that never carries a credential: header values whose name marks them sensitive
//! print as `[redacted]`.

/// Whether a header's value is a credential (by name, case-insensitively).
pub(crate) fn sensitive(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    ) || n.contains("token")
        || n.contains("secret")
        || n.contains("password")
        || n.contains("api-key")
        || n.contains("apikey")
        || n.ends_with("-key")
        || n.contains("signature")
}

/// A header list for `Debug`: names kept, sensitive values replaced.
pub(crate) struct Headers<'a, V>(pub(crate) &'a [(String, V)]);

impl<V: AsRef<[u8]>> std::fmt::Debug for Headers<'_, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(n, v)| {
                let shown = if sensitive(n) {
                    "[redacted]".to_string()
                } else {
                    String::from_utf8_lossy(v.as_ref()).into_owned()
                };
                (n.clone(), shown)
            }))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    /// No request type of the SDK prints a credential in `Debug`.
    #[test]
    fn request_debug_redacts_credentials() {
        let secret = "s3cret-value";
        let shown = [
            format!(
                "{:?}",
                crate::http::ClientRequest::get(format!("https://u:{secret}@h/p?token={secret}"))
                    .header("Authorization", format!("Bearer {secret}"))
                    .header("x-api-key", secret)
                    .header("accept", "text/plain")
            ),
            format!(
                "{:?}",
                crate::http::dynamic::Request::get(format!("/p?sig={secret}"))
                    .header("cookie", format!("sid={secret}"))
            ),
            format!(
                "{:?}",
                crate::invoke::Call::get("t", format!("/p?k={secret}"))
                    .header("proxy-authorization", secret)
                    .header("X-Auth-Token", secret)
            ),
            format!(
                "{:?}",
                crate::graphql::Query::new("{ me { name } }")
                    .authorization(Some(format!("Bearer {secret}")))
            ),
        ];
        for s in &shown {
            assert!(!s.contains(secret), "{s}");
        }
        assert!(shown[0].contains("text/plain"), "{}", shown[0]);
    }
}

#[cfg(test)]
mod shared_vectors {
    /// The same vectors the TypeScript SDK's `isSensitiveHeader` is tested against.
    #[test]
    fn one_rule_for_both_sdks() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../packages/sdk/test/fixtures/sensitive-headers.json"
        ))
        .unwrap();
        for n in v["sensitive"].as_array().unwrap() {
            assert!(super::sensitive(n.as_str().unwrap()), "{n}");
        }
        for n in v["not_sensitive"].as_array().unwrap() {
            assert!(!super::sensitive(n.as_str().unwrap()), "{n}");
        }
    }
}
