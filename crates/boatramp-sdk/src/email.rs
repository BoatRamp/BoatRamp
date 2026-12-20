//! `email` — submit a finished message through one of the project's SMTP profiles
//! (`boatramp:handlers/email-sender`).
//!
//! The guest renders its own text/HTML (boatramp does no templating); the host delivers it through
//! an operator-configured profile whose credentials the guest never sees. [`Email::send`] returns
//! once the message is **accepted for delivery** (spooled), not once it is delivered.
//!
//! ```ignore
//! use boatramp_sdk::email::Email;
//!
//! Email::new()
//!     .to("ada@example.com")
//!     .subject("Your order shipped")
//!     .text("It is on its way.")
//!     .html("<p>It is on its way.</p>")
//!     .send()?;
//! ```

use crate::error::Error;

/// Why a send was refused (the host's `email-error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EmailError {
    /// The email capability was not granted to this component.
    AccessDenied,
    /// No SMTP profile under the requested name.
    UnknownProfile(String),
    /// Rejected before spooling (no recipient / subject / body, or a `from` the profile forbids).
    InvalidMessage(String),
    /// The message could not be enqueued.
    SpoolFailed(String),
    /// Any other backend error.
    Other(String),
}

impl std::fmt::Display for EmailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "email capability not granted"),
            Self::UnknownProfile(p) => write!(f, "no SMTP profile named `{p}`"),
            Self::InvalidMessage(m) => write!(f, "invalid message: {m}"),
            Self::SpoolFailed(m) => write!(f, "spool failed: {m}"),
            Self::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for EmailError {}

impl From<EmailError> for Error {
    fn from(e: EmailError) -> Self {
        Self::Email(e)
    }
}

/// One outbound message (at least one recipient, a subject, and a text and/or HTML body).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Email {
    /// The SMTP profile (`None` = `default`).
    pub profile: Option<String>,
    /// Recipients.
    pub to: Vec<String>,
    /// Carbon-copy recipients.
    pub cc: Vec<String>,
    /// Blind-carbon-copy recipients.
    pub bcc: Vec<String>,
    /// The `From` address (`None` = the profile's default; must be one the profile permits).
    pub from: Option<String>,
    /// The `Reply-To` address.
    pub reply_to: Option<String>,
    /// The subject.
    pub subject: String,
    /// The `text/plain` body.
    pub text: Option<String>,
    /// The `text/html` body.
    pub html: Option<String>,
    /// Use the durable (persisted, retried) spool instead of best-effort delivery
    /// (`None` = the profile's default).
    pub durable: Option<bool>,
}

impl Email {
    /// An empty message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Send through the SMTP profile `name`.
    #[must_use]
    pub fn profile(mut self, name: impl Into<String>) -> Self {
        self.profile = Some(name.into());
        self
    }

    /// Add a recipient.
    #[must_use]
    pub fn to(mut self, address: impl Into<String>) -> Self {
        self.to.push(address.into());
        self
    }

    /// Add a carbon-copy recipient.
    #[must_use]
    pub fn cc(mut self, address: impl Into<String>) -> Self {
        self.cc.push(address.into());
        self
    }

    /// Add a blind-carbon-copy recipient.
    #[must_use]
    pub fn bcc(mut self, address: impl Into<String>) -> Self {
        self.bcc.push(address.into());
        self
    }

    /// Set the `From` address.
    #[must_use]
    pub fn from(mut self, address: impl Into<String>) -> Self {
        self.from = Some(address.into());
        self
    }

    /// Set the `Reply-To` address.
    #[must_use]
    pub fn reply_to(mut self, address: impl Into<String>) -> Self {
        self.reply_to = Some(address.into());
        self
    }

    /// Set the subject.
    #[must_use]
    pub fn subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    /// Set the plain-text body.
    #[must_use]
    pub fn text(mut self, body: impl Into<String>) -> Self {
        self.text = Some(body.into());
        self
    }

    /// Set the HTML body.
    #[must_use]
    pub fn html(mut self, body: impl Into<String>) -> Self {
        self.html = Some(body.into());
        self
    }

    /// Opt in (or out) of the durable spool.
    #[must_use]
    pub fn durable(mut self, durable: bool) -> Self {
        self.durable = Some(durable);
        self
    }

    /// Submit it; `Ok` once accepted for delivery.
    pub fn send(self) -> Result<(), EmailError> {
        host::send(self)
    }
}

#[cfg(target_arch = "wasm32")]
mod host {
    use super::{Email, EmailError};
    use crate::raw::boatramp::handlers::email_sender;
    use crate::raw::boatramp::handlers::email_types as t;

    pub(super) fn send(m: Email) -> Result<(), EmailError> {
        let msg = t::EmailMessage {
            profile: m.profile,
            to: m.to,
            cc: m.cc,
            bcc: m.bcc,
            from: m.from,
            reply_to: m.reply_to,
            subject: m.subject,
            text: m.text,
            html: m.html,
            durable: m.durable,
        };
        email_sender::send(&msg).map_err(|e| match e {
            t::EmailError::AccessDenied => EmailError::AccessDenied,
            t::EmailError::UnknownProfile(p) => EmailError::UnknownProfile(p),
            t::EmailError::InvalidMessage(r) => EmailError::InvalidMessage(r),
            t::EmailError::SpoolFailed(r) => EmailError::SpoolFailed(r),
            t::EmailError::Other(r) => EmailError::Other(r),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::{Email, EmailError};

    pub(super) fn send(_: Email) -> Result<(), EmailError> {
        Err(EmailError::Other(
            "boatramp:handlers/email-sender is only available inside a boatramp host".into(),
        ))
    }
}
