//! The `token` subcommand: manage control-plane tokens.
//!
//! Tokens are minted **server-side** (the issuing node holds the root private
//! key) and returned once; only their metadata (`authz/tokens/<id>`) is stored,
//! so `ls` reports the metadata and `rm` revokes by the metadata id.

use boatramp_core::authz::{GrantedRole, TokenMeta};
use clap::Subcommand;
use serde::Deserialize;

use crate::client;
use crate::config::ProjectConfig;

/// A failure in the `token` subcommand.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Resolving the server failed.
    #[error(transparent)]
    Client(#[from] crate::client::ClientError),
    /// An HTTP request to the control plane failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// A key or credential for offline attenuation failed to parse / sign.
    #[error("delegation: {0}")]
    Delegation(String),
    /// `token bootstrap` was run without the bootstrap secret in the environment.
    #[error(
        "set BOATRAMP_BOOTSTRAP_SECRET to the secret configured on the server \
         (the value passed to `serve --bootstrap-secret`)"
    )]
    MissingBootstrapSecret,
    /// `token mint` could not resolve a signer (no env key, no `[serve.signer]` /
    /// `auth_root_private_key` in the config).
    #[error(
        "no signer for offline mint: set BOATRAMP_AUTH_ROOT_PRIVATE_KEY, or point \
         --config at a boatramp.cfg with [serve.signer] / auth_root_private_key"
    )]
    MissingSigner,
    /// Building / loading the offline-mint signer failed.
    #[error("signer: {0}")]
    Signer(String),
    /// A requested role carried a non-conforming target (audit A8): the offline
    /// signer refuses to mint it, exactly as the server feeders reject it at issue
    /// time — a `publisher:${PROJECT}` token must never be produced.
    #[error("refusing to mint: {0}")]
    InvalidRoleTarget(String),
}

/// `token` module result; `Err` is [`Error`].
type Result<T> = std::result::Result<T, Error>;

/// Arguments for `boatramp token`.
#[derive(Debug, clap::Args)]
pub struct TokenArgs {
    /// boatramp server base URL (overrides [deploy].server).
    #[arg(long, env = "BOATRAMP_SERVER", global = true)]
    server: Option<String>,

    #[command(subcommand)]
    command: TokenCommand,
}

#[derive(Debug, Subcommand)]
enum TokenCommand {
    /// Mint a new token (printed once — not recoverable).
    Create {
        /// Human label for the token.
        label: String,
        /// Role (repeatable): `<role>` (global) or `<role>:<site>` (scoped) —
        /// e.g. `admin`, `publisher:blog`, `viewer:blog`.
        #[arg(long = "role", required = true)]
        roles: Vec<String>,
        /// Optional time-to-live in seconds (omit for no expiry).
        #[arg(long)]
        ttl_secs: Option<u64>,
        /// Make the token **delegatable**: embed this holder public key
        /// (`"<alg>:<hex>"`, from `boatramp auth init`) as the `cnf`, so the holder
        /// of the matching private key can `token attenuate` it offline.
        #[arg(long)]
        holder_pub: Option<String>,
        /// Make the token **PoP-bound** (DPoP): generate a fresh holder keypair,
        /// mint the token against its public half (`cnf`), and print the holder
        /// **private** key as `BOATRAMP_TOKEN_HOLDER_KEY` so the client can sign a
        /// per-request proof. A leaked token alone is then inert without this key.
        /// Also set `BOATRAMP_POP_ORIGIN` to the server's `[serve] pop_origin`.
        #[arg(long, conflicts_with = "holder_pub")]
        pop: bool,
        /// Mint the `--pop` holder keypair as **Ed25519** instead of the default
        /// ES256, so the printed `BOATRAMP_TOKEN_HOLDER_KEY` can also be presented as
        /// the RFC 7250 TLS **client** identity for **channel binding** (Stage 5): the
        /// CLI offers it on an `--tls rpk` channel, and a server with
        /// `require_channel_bound_tokens` on binds the token to that channel. Requires
        /// `--pop`.
        #[arg(long, requires = "pop")]
        channel_bind: bool,
    },
    /// Mint the FIRST control-plane token on a fresh deploy by presenting the
    /// single-use bootstrap secret (`BOATRAMP_BOOTSTRAP_SECRET`) — no admin token
    /// needed. The server mints via its own root key (nothing sensitive leaves it)
    /// and records the token (revocable). Use it to configure + mint scoped tokens,
    /// then unset the secret on the server.
    Bootstrap {
        /// Role for the bootstrap token (repeatable). Defaults to `admin`.
        #[arg(long = "role")]
        roles: Vec<String>,
        /// Optional time-to-live in seconds (default: 3600 = 1 h).
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    /// Mint a token **offline** — sign locally via the configured signer (local key
    /// or KMS/HSM), no server. The key-holder's recovery / air-gap path; prefer
    /// `token bootstrap` for the normal first-token flow. The token is unlisted (no
    /// server round-trip records it) but still revocable by its id.
    Mint {
        /// Role (repeatable): `<role>` (global) or `<role>:<site>` (scoped).
        #[arg(long = "role", required = true)]
        roles: Vec<String>,
        /// Optional time-to-live in seconds (omit for no expiry).
        #[arg(long)]
        ttl_secs: Option<u64>,
        /// Make it delegatable: embed this holder public key (`"<alg>:<hex>"`) as
        /// the `cnf` so it can be narrowed with `token attenuate`.
        #[arg(long)]
        holder_pub: Option<String>,
        /// The incarnation of a project a scoped role targets (repeatable,
        /// `<project>=<incarnation>`; `boatramp project show <project>` prints it). Required for
        /// every project but `default` a role targets: a project-scoped grant holds only for the
        /// project incarnation it was minted for, never for a later project created under the
        /// same name.
        #[arg(long = "incarnation", value_name = "PROJECT=ID")]
        incarnations: Vec<String>,
        /// `boatramp.cfg` supplying the signer (`[serve.signer]` /
        /// `auth_root_private_key`). Ignored when `BOATRAMP_AUTH_ROOT_PRIVATE_KEY`
        /// is set in the environment.
        #[arg(long, default_value = "boatramp.cfg")]
        config: std::path::PathBuf,
    },
    /// Narrow a (delegatable) token **offline** — no server, no root key — by
    /// signing a restrict-only delegation block with the holder key. The
    /// result is a longer credential; present it in place of the original.
    Attenuate {
        /// The token / credential to narrow.
        credential: String,
        /// The holder private key (`"<alg>:<hex>"`) that the parent block's `cnf`
        /// authorized.
        #[arg(long, env = "BOATRAMP_HOLDER_KEY")]
        holder_key: String,
        /// Restrict to a single site (denies every other target).
        #[arg(long)]
        only_site: Option<String>,
        /// Restrict to read-only operations.
        #[arg(long)]
        read_only: bool,
        /// Shorten the lifetime to this Unix second.
        #[arg(long)]
        not_after: Option<u64>,
        /// Permit one further attenuation by this holder public key
        /// (`"<alg>:<hex>"`); omit to make this the last block.
        #[arg(long)]
        next_holder_pub: Option<String>,
    },
    /// List issued tokens (short id, label, roles, expiry).
    Ls,
    /// Revoke a token by its id or a unique id prefix.
    Rm {
        /// Token id (or prefix).
        id: String,
    },
}

#[derive(serde::Serialize)]
struct CreateRequest {
    label: String,
    roles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    holder_pubkey: Option<String>,
}

#[derive(Deserialize)]
struct CreateResponse {
    token: String,
    id: String,
}

#[derive(serde::Serialize)]
struct BootstrapRequest {
    roles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
}

fn render_role(role: &GrantedRole) -> String {
    match &role.target {
        Some(t) => format!("{}:{}", role.name, t),
        None => role.name.clone(),
    }
}

/// The result of a `token` subcommand, rendered by [`crate::output`].
///
/// A freshly-minted `token` (and, for `--pop`, the `holder_key`) is shown ONCE and is
/// not recoverable — it is the data the user must capture, so it is both the human
/// stdout line and a JSON field here. The id + "store it now" guidance that used to go
/// to stderr are diagnostics and move to `tracing`.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum TokenOutput {
    /// `token create` — a freshly minted token (shown once).
    Created { token: String, id: String },
    /// `token create --pop` — a PoP-bound token plus its holder private key (both
    /// shown once; both must be captured).
    CreatedPop {
        token: String,
        holder_key: String,
        id: String,
    },
    /// `token bootstrap` — the first token minted via the bootstrap secret (shown once).
    Bootstrapped { token: String, id: String },
    /// `token mint` — a token signed offline (shown once; unlisted but revocable).
    Minted { token: String },
    /// `token attenuate` — the narrowed credential.
    Attenuated { credential: String },
    /// `token ls` — issued tokens (value-free metadata).
    List { tokens: Vec<TokenMeta> },
    /// A token was revoked.
    Revoked { id: String },
}

impl crate::output::Rendered for TokenOutput {
    fn render_human(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        match self {
            Self::Created { token, .. } => writeln!(w, "{token}"),
            Self::CreatedPop {
                token, holder_key, ..
            } => {
                // Ready-to-export shell lines, byte-for-byte as before.
                writeln!(w, "BOATRAMP_TOKEN={token}")?;
                writeln!(w, "BOATRAMP_TOKEN_HOLDER_KEY={holder_key}")
            }
            Self::Bootstrapped { token, .. } => writeln!(w, "{token}"),
            Self::Minted { token } => writeln!(w, "{token}"),
            Self::Attenuated { credential } => writeln!(w, "{credential}"),
            Self::List { tokens } => {
                if tokens.is_empty() {
                    return writeln!(w, "no tokens");
                }
                for token in tokens {
                    let roles = token
                        .roles
                        .iter()
                        .map(render_role)
                        .collect::<Vec<_>>()
                        .join(",");
                    let short = &token.revocation_id[..token.revocation_id.len().min(12)];
                    let expiry = match token.expires_at {
                        Some(t) => format!("  expires@{t}"),
                        None => String::new(),
                    };
                    writeln!(w, "{short}  {}  [{roles}]{expiry}", token.label)?;
                }
                Ok(())
            }
            Self::Revoked { id } => writeln!(w, "revoked {id}"),
        }
    }
}

/// Entry point for `boatramp token`.
pub async fn run(args: TokenArgs, config: &ProjectConfig) -> Result<TokenOutput> {
    // Attenuation is fully offline — no server or root key needed. Handle it
    // before resolving the control-plane endpoint.
    if let TokenCommand::Attenuate {
        credential,
        holder_key,
        only_site,
        read_only,
        not_after,
        next_holder_pub,
    } = &args.command
    {
        return attenuate(
            credential,
            holder_key,
            only_site.clone(),
            *read_only,
            *not_after,
            next_holder_pub.as_deref(),
        )
        .await;
    }

    // Bootstrap authenticates with the single-use bootstrap secret (not the
    // config/admin token), so handle it before the shared token-bearing client.
    if let TokenCommand::Bootstrap { roles, ttl_secs } = &args.command {
        return bootstrap(args.server.clone(), config, roles, *ttl_secs).await;
    }

    // Offline mint signs locally via the configured signer — no server.
    if let TokenCommand::Mint {
        roles,
        ttl_secs,
        holder_pub,
        incarnations,
        config: signer_config,
    } = &args.command
    {
        return mint_offline(
            roles,
            *ttl_secs,
            holder_pub.as_deref(),
            incarnations,
            signer_config,
        )
        .await;
    }

    let server = client::resolve_server(args.server, config)?;
    let http = client::http_client(client::token(config).as_deref());

    match args.command {
        TokenCommand::Create {
            label,
            roles,
            ttl_secs,
            holder_pub,
            pop,
            channel_bind,
        } => {
            // `--pop`: generate a holder keypair and bind the token to its public
            // half; the printed private key is the per-request signing key. With
            // `--channel-bind` the keypair is Ed25519 (RFC 7250-presentable as a TLS
            // client identity for Stage-5 channel binding) instead of the default
            // ES256; the same key then serves both the DPoP proof and the channel bind.
            let pop_alg = if channel_bind {
                boatramp_core::cose::TokenAlg::Ed25519
            } else {
                boatramp_core::cose::TokenAlg::Es256
            };
            let pop_holder = pop.then(|| boatramp_core::cose::LocalSigner::generate(pop_alg));
            let holder_pubkey = match &pop_holder {
                Some(holder) => {
                    use boatramp_core::cose::Signer;
                    Some(holder.public_key().to_hex())
                }
                None => holder_pub,
            };
            let response: CreateResponse = http
                .post(format!("{server}/api/tokens"))
                .json(&CreateRequest {
                    label,
                    roles,
                    ttl_secs,
                    holder_pubkey,
                })
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if let Some(holder) = pop_holder {
                // Both secrets are the data to capture (human stdout + JSON fields);
                // id + guidance are diagnostics (stderr → tracing).
                let holder_key = holder.private_hex();
                tracing::info!("id: {}", response.id);
                tracing::info!(
                    "PoP-bound token. Also set BOATRAMP_POP_ORIGIN to the server's \
                     [serve] pop_origin so the client binds the right origin."
                );
                if channel_bind {
                    tracing::info!(
                        "channel-bindable (Ed25519) holder key. On an --tls rpk channel, also set \
                         BOATRAMP_SERVER_PUBKEY; the CLI then presents this key as the TLS client \
                         identity so a server with require_channel_bound_tokens binds the token to \
                         the channel."
                    );
                }
                tracing::warn!("store both secrets now — they cannot be recovered");
                Ok(TokenOutput::CreatedPop {
                    token: response.token,
                    holder_key,
                    id: response.id,
                })
            } else {
                tracing::info!("id: {}", response.id);
                tracing::warn!("store the token now — it cannot be recovered");
                Ok(TokenOutput::Created {
                    token: response.token,
                    id: response.id,
                })
            }
        }
        TokenCommand::Attenuate { .. }
        | TokenCommand::Bootstrap { .. }
        | TokenCommand::Mint { .. } => {
            unreachable!("handled above")
        }
        TokenCommand::Ls => {
            let tokens: Vec<TokenMeta> = http
                .get(format!("{server}/api/tokens"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            Ok(TokenOutput::List { tokens })
        }
        TokenCommand::Rm { id } => {
            http.delete(format!("{server}/api/tokens/{id}"))
                .send()
                .await?
                .error_for_status()?;
            Ok(TokenOutput::Revoked { id })
        }
    }
}

use boatramp_core::time::now_unix;

/// `token mint`: sign a control-plane token offline via the configured signer.
async fn mint_offline(
    roles: &[String],
    ttl_secs: Option<u64>,
    holder_pub: Option<&str>,
    incarnations: &[String],
    signer_config: &std::path::Path,
) -> Result<TokenOutput> {
    use boatramp_core::cose::{self, Claims};
    let parsed: Vec<boatramp_core::authz::GrantedRole> = roles
        .iter()
        .map(|s| boatramp_core::authz::GrantedRole::parse(s))
        .collect();
    // A8: refuse a non-conforming role target BEFORE resolving the signer or signing,
    // so an offline mint can never produce a `publisher:${PROJECT}` token. Mirrors the
    // four server feeders; the authz-match backstop still covers any older/offline
    // token that predates this check.
    for role in &parsed {
        if let Some(target) = &role.target {
            boatramp_core::project::validate_role_target(target)
                .map_err(|err| Error::InvalidRoleTarget(err.to_string()))?;
        }
    }
    let project_incarnations = offline_incarnation_bindings(&parsed, incarnations)?;
    let signer = resolve_signer(signer_config).await?;
    let claims = Claims {
        roles: parsed,
        kind: cose::KIND_ROLE.to_string(),
        ttl_secs,
        now_unix: now_unix(),
        project_incarnations,
    };
    let token = match holder_pub {
        Some(hex) => {
            let holder = cose::TokenPublicKey::from_hex(hex)
                .map_err(|e| Error::Delegation(e.to_string()))?;
            cose::mint_delegatable(&claims, &holder, &*signer).await
        }
        None => cose::mint(&claims, &*signer).await,
    }
    .map_err(|e| Error::Delegation(e.to_string()))?;
    tracing::info!("minted offline — unlisted (no server record) but revocable by id");
    Ok(TokenOutput::Minted { token })
}

/// The project incarnation bindings of an offline mint, from `--incarnation <project>=<id>`: exactly
/// one for every project (but `default`) a scoped role targets — a missing one is refused (the grant
/// would bind to nothing), and so is one for a project no role targets (a typo).
fn offline_incarnation_bindings(
    roles: &[boatramp_core::authz::GrantedRole],
    specs: &[String],
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut bindings = std::collections::BTreeMap::new();
    for spec in specs {
        let Some((project, id)) = spec
            .split_once('=')
            .map(|(p, i)| (p.trim(), i.trim()))
            .filter(|(p, i)| !p.is_empty() && !i.is_empty())
        else {
            return Err(Error::InvalidRoleTarget(format!(
                "--incarnation {spec:?}: expected <project>=<incarnation>"
            )));
        };
        bindings.insert(project.to_string(), id.to_string());
    }
    // The projects the server's authorizer will see the grants target: normalized (a legacy bare
    // site target `publisher:blog` is the `default` project's `default/blog`, which needs no
    // binding). Offline there is no stored policy to read, so the built-in one decides.
    let normalized = boatramp_core::authz::AuthzPolicy::default_policy().normalize_grants(roles);
    let targeted = boatramp_core::authz::bound_grant_projects(&normalized);
    for project in &targeted {
        if !bindings.contains_key(project) {
            return Err(Error::InvalidRoleTarget(format!(
                "a role targets project `{project}`, which needs `--incarnation \
                 {project}=<incarnation>` (`boatramp project show {project}` prints it): a \
                 project-scoped grant holds only for the project incarnation it was minted for"
            )));
        }
    }
    if let Some(extra) = bindings.keys().find(|p| !targeted.contains(*p)) {
        return Err(Error::InvalidRoleTarget(format!(
            "--incarnation names project `{extra}`, which no role targets"
        )));
    }
    Ok(bindings)
}

/// Resolve the offline-mint signer: `BOATRAMP_AUTH_ROOT_PRIVATE_KEY` (local) first,
/// else `[serve.signer]` / `auth_root_private_key` from `boatramp.cfg` — so KMS/HSM
/// works identically to the server.
pub(crate) async fn resolve_signer(
    config_path: &std::path::Path,
) -> Result<std::sync::Arc<dyn boatramp_core::cose::Signer>> {
    use boatramp_core::cose::{LocalSigner, Signer};
    use std::sync::Arc;
    if let Ok(hex) = std::env::var("BOATRAMP_AUTH_ROOT_PRIVATE_KEY")
        && !hex.is_empty()
    {
        let signer =
            LocalSigner::from_private_hex(&hex).map_err(|e| Error::Signer(e.to_string()))?;
        return Ok(Arc::new(signer) as Arc<dyn Signer>);
    }
    let serve = crate::config::ServerConfig::load(config_path, None)
        .map_err(|e| Error::Signer(e.to_string()))?
        .serve
        .unwrap_or_default();
    if let Some(sig) = serve.signer {
        return boatramp_server::signer::build_signer(&sig.to_signer_config())
            .await
            .map_err(|e| Error::Signer(e.to_string()));
    }
    if let Some(hex) = serve.auth_root_private_key {
        let signer =
            LocalSigner::from_private_hex(&hex).map_err(|e| Error::Signer(e.to_string()))?;
        return Ok(Arc::new(signer) as Arc<dyn Signer>);
    }
    Err(Error::MissingSigner)
}

/// `token bootstrap`: mint the first control-plane token by presenting the
/// single-use bootstrap secret (`BOATRAMP_BOOTSTRAP_SECRET`) as the bearer to the
/// RBAC-exempt `/api/tokens/bootstrap` route (the handler verifies the secret).
async fn bootstrap(
    server: Option<String>,
    config: &ProjectConfig,
    roles: &[String],
    ttl_secs: Option<u64>,
) -> Result<TokenOutput> {
    let server = client::resolve_server(server, config)?;
    let secret = std::env::var("BOATRAMP_BOOTSTRAP_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or(Error::MissingBootstrapSecret)?;
    let http = client::http_client(Some(secret.as_str()));
    let response: CreateResponse = http
        .post(format!("{server}/api/tokens/bootstrap"))
        .json(&BootstrapRequest {
            roles: roles.to_vec(),
            ttl_secs,
        })
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    tracing::info!("id: {}", response.id);
    tracing::warn!(
        "store the token now — it cannot be recovered; then unset the bootstrap \
         secret on the server"
    );
    Ok(TokenOutput::Bootstrapped {
        token: response.token,
        id: response.id,
    })
}

/// `token attenuate`: sign a restrict-only delegation block offline and print the
/// narrowed credential.
async fn attenuate(
    credential: &str,
    holder_key: &str,
    only_site: Option<String>,
    read_only: bool,
    not_after: Option<u64>,
    next_holder_pub: Option<&str>,
) -> Result<TokenOutput> {
    use boatramp_core::cose::{self, Caveats, LocalSigner, TokenPublicKey};

    let signer = LocalSigner::from_private_hex(holder_key)
        .map_err(|e| Error::Delegation(format!("holder key: {e}")))?;
    let next = next_holder_pub
        .map(TokenPublicKey::from_hex)
        .transpose()
        .map_err(|e| Error::Delegation(format!("next holder key: {e}")))?;
    let caveats = Caveats::restrict(only_site, read_only, not_after);
    if caveats.is_empty() {
        return Err(Error::Delegation(
            "an attenuation must narrow something (--only-site / --read-only / --not-after)".into(),
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let narrowed = cose::attenuate(credential, &signer, &caveats, next.as_ref(), now)
        .await
        .map_err(|e| Error::Delegation(e.to_string()))?;
    Ok(TokenOutput::Attenuated {
        credential: narrowed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A8 (offline mint feeder): `mint_offline` refuses a non-conforming role target
    /// BEFORE resolving the signer or signing — a `publisher:${PROJECT}` token can never
    /// be produced offline. The check runs first, so a bogus signer path is never
    /// touched (the error is `InvalidRoleTarget`, not `MissingSigner`/`Signer`).
    /// Mutation: drop the target screen in `mint_offline` ⇒ it proceeds to
    /// `resolve_signer` and returns a different error ⇒ this test FAILS.
    #[tokio::test]
    async fn offline_mint_refuses_nonconforming_role_target() {
        let nowhere = std::path::Path::new("/nonexistent/boatramp.cfg");
        for bad in ["publisher:${PROJECT}", "publisher:acme/../evil"] {
            let err = mint_offline(&[bad.to_string()], None, None, &[], nowhere)
                .await
                .expect_err("a non-conforming role target must be refused");
            assert!(
                matches!(err, Error::InvalidRoleTarget(_)),
                "expected InvalidRoleTarget for {bad:?}, got {err:?}"
            );
        }
        // A GLOBAL role (no target) is never rejected by the target screen — it proceeds
        // past validation. Whatever the outcome (Ok if a signer happens to be resolvable
        // in the env, else a signer error), it must NOT be an `InvalidRoleTarget`. This
        // proves the screen is target-scoped, not a blanket deny.
        let outcome = mint_offline(&["admin".to_string()], None, None, &[], nowhere).await;
        assert!(
            !matches!(outcome, Err(Error::InvalidRoleTarget(_))),
            "a global role must not be rejected by the target screen, got {outcome:?}"
        );
    }

    /// MEDIUM-1 (round 5): an offline mint binds every project-scoped role to the incarnation the
    /// operator names (`--incarnation <project>=<id>`) — refused when one is missing (the grant
    /// would bind to nothing), malformed, or names a project no role targets; `default` and global
    /// roles need none.
    #[tokio::test]
    async fn offline_mint_binds_project_roles_to_their_incarnation() {
        use boatramp_core::authz::GrantedRole;
        let roles = [
            GrantedRole::global("admin"),
            GrantedRole::scoped("publisher", "default/blog"),
            GrantedRole::scoped("publisher", "acme/web"),
        ];
        let ok = offline_incarnation_bindings(&roles, &["acme=0123".into()]).unwrap();
        let want: std::collections::BTreeMap<String, String> =
            [("acme".to_string(), "0123".to_string())].into();
        assert_eq!(ok, want);
        for bad in [
            vec![],
            vec!["acme".to_string()],
            vec!["acme=".to_string()],
            vec!["acme=0123".to_string(), "globex=9".to_string()],
        ] {
            assert!(
                matches!(
                    offline_incarnation_bindings(&roles, &bad),
                    Err(Error::InvalidRoleTarget(_))
                ),
                "{bad:?}"
            );
        }
        assert!(
            offline_incarnation_bindings(&roles[..2], &[])
                .unwrap()
                .is_empty()
        );
        // Round 6 LOW-2: a legacy bare site target is the `default` project's — no binding needed.
        assert!(
            offline_incarnation_bindings(&[GrantedRole::scoped("publisher", "blog")], &[])
                .unwrap()
                .is_empty()
        );
        // Refused before the signer is ever resolved.
        let nowhere = std::path::Path::new("/nonexistent/boatramp.cfg");
        assert!(matches!(
            mint_offline(
                &["publisher:acme/web".to_string()],
                None,
                None,
                &[],
                nowhere
            )
            .await,
            Err(Error::InvalidRoleTarget(_))
        ));
    }
}
