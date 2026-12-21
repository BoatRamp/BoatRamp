//! `admin` — project self-configuration (`boatramp:handlers/admin`): domains, SMTP profiles, site
//! config, and write-only project secrets.
//!
//! Each surface is its own grant (`admin:domains`, `admin:email`, `admin:site`, `admin:secrets`);
//! every mutation is rate-limited per project and audited, and every read is a redacted view — no
//! call ever returns a password or secret value. Sites must be the guest's own project's sites.
//!
//! ```ignore
//! use boatramp_sdk::admin::{self, ChallengeMethod};
//!
//! let challenge = admin::domains::add("shop", "shop.example.com", ChallengeMethod::Dns)?;
//! // publish challenge.token, then:
//! let attached = admin::domains::verify("shop", "shop.example.com")?;
//! ```

use crate::error::Error;

/// Why an admin operation was refused (the host's `admin-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdminError {
    /// The surface is not granted (or the posture disables it).
    AccessDenied,
    /// The input was rejected (client-safe reason).
    InvalidInput(String),
    /// A domain attach before its ownership was proven.
    NotVerified(String),
    /// The named resource does not exist.
    NotFound(String),
    /// The per-project admin quota is exhausted.
    RateLimited,
    /// Any other backend error.
    Other(String),
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "admin surface not granted"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::NotVerified(m) => write!(f, "not verified: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::RateLimited => write!(f, "admin rate limit exceeded"),
            Self::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for AdminError {}

impl From<AdminError> for Error {
    fn from(e: AdminError) -> Self {
        Self::Admin(e)
    }
}

/// How domain ownership is proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChallengeMethod {
    /// A token served at `/.well-known/…`.
    Http,
    /// A TXT record.
    Dns,
}

/// A pending ownership challenge: publish `token`, then [`domains::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Challenge {
    /// The host being verified.
    pub host: String,
    /// `http` or `dns`.
    pub method: String,
    /// The token to publish.
    pub token: String,
}

/// Domains of the project's sites (`admin:domains`).
pub mod domains {
    use super::{AdminError, Challenge, ChallengeMethod};

    /// Begin verifying `host` for `site`; the challenge to publish (nothing is attached yet).
    pub fn add(site: &str, host: &str, method: ChallengeMethod) -> Result<Challenge, AdminError> {
        super::host::domain_add(site, host, method)
    }

    /// Probe ownership of `host`; `true` = verified and attached, `false` = not proven yet.
    pub fn verify(site: &str, host: &str) -> Result<bool, AdminError> {
        super::host::domain_verify(site, host)
    }

    /// Detach `host` from `site` (destructive).
    pub fn remove(site: &str, host: &str) -> Result<(), AdminError> {
        super::host::domain_remove(site, host)
    }

    /// `site`'s attached and verifying domains.
    pub fn list(site: &str) -> Result<Vec<String>, AdminError> {
        super::host::domain_list(site)
    }
}

/// An SMTP profile update (partial: an unset field keeps the stored value). The password is a
/// [`SecretString`](crate::secret::SecretString): sealed host-side, never printed, never returned.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EmailProfile {
    /// SMTP host.
    pub host: Option<String>,
    /// SMTP port.
    pub port: Option<u16>,
    /// `starttls`, `tls` or `plaintext`.
    pub security: Option<String>,
    /// Username.
    pub username: Option<String>,
    /// Password.
    pub password: Option<crate::secret::SecretString>,
    /// Default `From`.
    pub from: Option<String>,
    /// Durable spool by default.
    pub durable: Option<bool>,
    /// Drop username + password (an unauthenticated relay).
    pub clear_auth: bool,
}

impl EmailProfile {
    /// An empty (no-op) update.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the SMTP endpoint.
    #[must_use]
    pub fn server(mut self, host: impl Into<String>, port: u16) -> Self {
        self.host = Some(host.into());
        self.port = Some(port);
        self
    }

    /// Set the transport security (`starttls`, `tls`, `plaintext`).
    #[must_use]
    pub fn security(mut self, s: impl Into<String>) -> Self {
        self.security = Some(s.into());
        self
    }

    /// Set the credentials.
    #[must_use]
    pub fn auth(
        mut self,
        username: impl Into<String>,
        password: impl Into<crate::secret::SecretString>,
    ) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    /// Set the default `From`.
    #[must_use]
    pub fn from(mut self, from: impl Into<String>) -> Self {
        self.from = Some(from.into());
        self
    }
}

/// The project's SMTP profiles (`admin:email`).
pub mod email {
    use super::{AdminError, EmailProfile};

    /// Create or merge the profile `name`.
    pub fn set(name: &str, profile: &EmailProfile) -> Result<(), AdminError> {
        super::host::email_set(name, profile)
    }

    /// Delete the profile `name` (destructive).
    pub fn delete(name: &str) -> Result<(), AdminError> {
        super::host::email_delete(name)
    }

    /// The profile names (no configuration, no password).
    pub fn list() -> Result<Vec<String>, AdminError> {
        super::host::email_list()
    }
}

/// A site's configuration (`admin:site`), as its JSON `SiteConfig` wire form.
pub mod site {
    use super::AdminError;

    /// The site's current config (JSON).
    pub fn get(site: &str) -> Result<serde_json::Value, AdminError> {
        let text = super::host::site_get(site)?;
        serde_json::from_str(&text).map_err(|e| AdminError::Other(format!("site config: {e}")))
    }

    /// Replace the site's config (a newly referenced domain must already be verified).
    pub fn put(site: &str, config: &serde_json::Value) -> Result<(), AdminError> {
        super::host::site_put(site, &config.to_string())
    }
}

/// The project's environment secrets (`admin:secrets`): WRITE-ONLY — there is no read.
pub mod secrets {
    use super::AdminError;
    use crate::secret::SecretString;

    /// Set the project secret `name`.
    pub fn set(name: &str, value: &SecretString) -> Result<(), AdminError> {
        super::host::secret_set(name, value)
    }

    /// Delete the project secret `name`.
    pub fn delete(name: &str) -> Result<(), AdminError> {
        super::host::secret_delete(name)
    }

    /// The secret names (never values).
    pub fn list() -> Result<Vec<String>, AdminError> {
        super::host::secret_list()
    }
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{AdminError, Challenge, ChallengeMethod, EmailProfile};
    use crate::raw::boatramp::handlers::admin as a;
    use crate::raw::boatramp::handlers::admin_types as t;
    use crate::secret::SecretString;

    fn err(e: t::AdminError) -> AdminError {
        match e {
            t::AdminError::AccessDenied => AdminError::AccessDenied,
            t::AdminError::InvalidInput(m) => AdminError::InvalidInput(m),
            t::AdminError::NotVerified(m) => AdminError::NotVerified(m),
            t::AdminError::NotFound(m) => AdminError::NotFound(m),
            t::AdminError::RateLimited => AdminError::RateLimited,
            t::AdminError::Other(m) => AdminError::Other(m),
        }
    }

    pub(super) fn domain_add(
        site: &str,
        host: &str,
        method: ChallengeMethod,
    ) -> Result<Challenge, AdminError> {
        let m = match method {
            ChallengeMethod::Http => "http",
            ChallengeMethod::Dns => "dns",
        };
        a::domain_add(site, host, m)
            .map(|c| Challenge {
                host: c.host,
                method: c.method,
                token: c.token,
            })
            .map_err(err)
    }
    pub(super) fn domain_verify(site: &str, host: &str) -> Result<bool, AdminError> {
        a::domain_verify(site, host).map_err(err)
    }
    pub(super) fn domain_remove(site: &str, host: &str) -> Result<(), AdminError> {
        a::domain_remove(site, host).map_err(err)
    }
    pub(super) fn domain_list(site: &str) -> Result<Vec<String>, AdminError> {
        a::domain_list(site).map_err(err)
    }
    pub(super) fn email_set(name: &str, p: &EmailProfile) -> Result<(), AdminError> {
        let wire = t::EmailProfile {
            host: p.host.clone(),
            port: p.port,
            security: p.security.clone(),
            username: p.username.clone(),
            password: p.password.as_ref().map(|s| s.expose().to_string()),
            from: p.from.clone(),
            durable: p.durable,
            clear_auth: p.clear_auth,
        };
        let r = a::email_set(name, &wire).map_err(err);
        drop(wire.password.map(SecretString::new));
        r
    }
    pub(super) fn email_delete(name: &str) -> Result<(), AdminError> {
        a::email_delete(name).map_err(err)
    }
    pub(super) fn email_list() -> Result<Vec<String>, AdminError> {
        a::email_list().map_err(err)
    }
    pub(super) fn site_get(site: &str) -> Result<String, AdminError> {
        a::site_config_get(site).map_err(err)
    }
    pub(super) fn site_put(site: &str, config: &str) -> Result<(), AdminError> {
        a::site_config_put(site, config).map_err(err)
    }
    pub(super) fn secret_set(name: &str, value: &SecretString) -> Result<(), AdminError> {
        a::secret_set(name, value.expose()).map_err(err)
    }
    pub(super) fn secret_delete(name: &str) -> Result<(), AdminError> {
        a::secret_delete(name).map_err(err)
    }
    pub(super) fn secret_list() -> Result<Vec<String>, AdminError> {
        a::secret_list().map_err(err)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{AdminError, Challenge, ChallengeMethod, EmailProfile};
    use crate::secret::SecretString;

    fn off<T>() -> Result<T, AdminError> {
        Err(AdminError::Other(
            "boatramp:handlers/admin is only available inside a boatramp host".into(),
        ))
    }
    pub(super) fn domain_add(
        _: &str,
        _: &str,
        _: ChallengeMethod,
    ) -> Result<Challenge, AdminError> {
        off()
    }
    pub(super) fn domain_verify(_: &str, _: &str) -> Result<bool, AdminError> {
        off()
    }
    pub(super) fn domain_remove(_: &str, _: &str) -> Result<(), AdminError> {
        off()
    }
    pub(super) fn domain_list(_: &str) -> Result<Vec<String>, AdminError> {
        off()
    }
    pub(super) fn email_set(_: &str, _: &EmailProfile) -> Result<(), AdminError> {
        off()
    }
    pub(super) fn email_delete(_: &str) -> Result<(), AdminError> {
        off()
    }
    pub(super) fn email_list() -> Result<Vec<String>, AdminError> {
        off()
    }
    pub(super) fn site_get(_: &str) -> Result<String, AdminError> {
        off()
    }
    pub(super) fn site_put(_: &str, _: &str) -> Result<(), AdminError> {
        off()
    }
    pub(super) fn secret_set(_: &str, _: &SecretString) -> Result<(), AdminError> {
        off()
    }
    pub(super) fn secret_delete(_: &str) -> Result<(), AdminError> {
        off()
    }
    pub(super) fn secret_list() -> Result<Vec<String>, AdminError> {
        off()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_smtp_password_never_prints() {
        let p = super::EmailProfile::new().auth("mailer", "pw-very-secret");
        assert!(!format!("{p:?}").contains("pw-very-secret"));
    }
}
