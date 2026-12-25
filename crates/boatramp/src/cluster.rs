//! The `cluster` subcommand: operate a self-hosted cluster's mesh membership.
//! `join-token` mints a **single-use bearer** mesh join token server-side (the
//! issuing node holds the root private key). The token carries no node id or key:
//! the joining node self-identifies from its own mesh keypair and proves
//! possession of it at join time, so a stolen token can admit only a node that
//! also completes the possession proof — and only once (single-use `jti`).
//!
//! This is a thin control-plane HTTP client (no cluster runtime), so it is
//! available on every build: an operator mints a join token against the cluster's
//! control-plane API from anywhere.

use clap::Subcommand;
use serde::Deserialize;

use crate::client;
use crate::config::ProjectConfig;

/// A failure in the `cluster` subcommand.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Resolving the server failed.
    #[error(transparent)]
    Client(#[from] crate::client::ClientError),
    /// An HTTP request to the control plane failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// Encoding the join ticket failed.
    #[cfg(feature = "cluster")]
    #[error("join ticket: {0}")]
    Ticket(String),
    /// `cluster remove <address>` found no member with that address.
    #[error("no cluster member with address {0} (see `cluster status`)")]
    NoSuchMember(String),
}

/// `cluster` module result; `Err` is [`Error`].
type Result<T> = std::result::Result<T, Error>;

/// Arguments for `boatramp cluster`.
#[derive(Debug, clap::Args)]
pub struct ClusterArgs {
    /// boatramp server base URL (overrides [deploy].server).
    #[arg(long, env = "BOATRAMP_SERVER", global = true)]
    server: Option<String>,

    #[command(subcommand)]
    command: ClusterCommand,
}

#[derive(Debug, Subcommand)]
enum ClusterCommand {
    /// Print a one-paste **join ticket** for a new node: a single-use join token
    /// bundled with the seed address + the cluster root anchor, so the joiner
    /// self-identifies and joins with no peer map. Run against any existing node.
    #[cfg(feature = "cluster")]
    Add {
        /// The cluster **root public key** (`es256:`/`ed25519:` hex) — the anchor
        /// the joiner verifies the seed + members against. From `auth pubkey`.
        #[arg(long)]
        root_pubkey: String,
        /// The seed control-plane address the joiner should reach (defaults to
        /// `--server`). This is where the joiner POSTs its `/api/cluster/join`.
        #[arg(long)]
        seed: Option<String>,
        /// Token time-to-live in seconds (default: the server's short window).
        #[arg(long)]
        ttl_secs: Option<u64>,
        /// Print only the raw single-use token (scripting escape hatch), not the
        /// full ticket.
        #[arg(long)]
        print_token_only: bool,
    },
    /// Mint a single-use **bearer** mesh join token (printed once). Any node can
    /// redeem it, but only by proving possession of its own mesh key at join
    /// time, and only once — hand it to exactly one joining node. (Prefer
    /// `cluster add`, which bundles the token into a one-paste join ticket.)
    JoinToken {
        /// Token time-to-live in seconds (default: the server's short window).
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    /// Show the cluster membership — address-primary: ADDRESS, ROLE, a short
    /// node-id label, and STATE (ready/lagging). Target the leader for accurate
    /// learner catch-up.
    Status {
        /// Show full node ids instead of the short 8-hex label.
        #[arg(long)]
        full: bool,
    },
    /// Promote a caught-up learner to a **voter** (adds it to the quorum). The
    /// target is a **mesh address** (as shown by `status`) or a raw node id.
    /// Target the leader's API. Use this to build a voting quorum on bare metal
    /// (in Kubernetes the operator promotes automatically).
    Promote {
        /// The node to promote: its mesh address (preferred) or its raw node id.
        target: String,
    },
    /// Rotate the `--server` node's own mesh key, make-before-break.
    /// Node-local: rotation happens on the node whose API you target (only
    /// it holds and mints its private key), so this rotates that node's key.
    RotateKey,
    /// Remove a node from the cluster (subsumes `revoke`): its trust is deleted
    /// cluster-wide (it can no longer authenticate) and it is dropped from the
    /// quorum. The target is a **mesh address** (as shown by `status`) or a raw
    /// node id. Target the leader's API so the quorum change applies.
    Remove {
        /// The node to remove: its mesh address (preferred) or its raw node id.
        target: String,
    },
    /// Revoke a node from the mesh by raw node id (low-level; prefer `remove`,
    /// which accepts an address). Target the leader's API.
    Revoke {
        /// The node id to revoke.
        node: u64,
    },
    /// Show or pin the cluster **wire protocol** — the replicated-op set every member can
    /// decode. The leader raises it once every node runs a binary that supports it; pin a lower
    /// ceiling before downgrading (see the cluster docs' downgrade procedure).
    #[command(subcommand)]
    Protocol(ProtocolCommand),
}

#[derive(Debug, Subcommand)]
enum ProtocolCommand {
    /// Show the active protocol, the ceiling, and each node's advertised protocol.
    Show,
    /// Pin a protocol ceiling: the active protocol drops to it now and is never raised above it.
    /// The first step of a downgrade.
    Pin {
        /// The ceiling (e.g. `0` before rolling back to a v0.78 binary).
        ceiling: u32,
    },
    /// Clear the ceiling; the leader raises the protocol again once every node supports it.
    Unpin,
    /// Downgrade drain on the `--server` node: snapshot its state, purge its Raft log, and report
    /// whether any entry an older binary can't decode remains. Run against EVERY node after `pin 0`
    /// and before rolling any node back; repeat until each reports ready.
    Compact,
}

/// `POST /api/cluster/protocol/compact` (mirrors the cluster's `CompactReport`).
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub(crate) struct CompactRow {
    active: u32,
    #[serde(default)]
    snapshot_index: Option<u64>,
    #[serde(default)]
    purged_index: Option<u64>,
    undecodable_entries: usize,
    ready: bool,
}

#[derive(serde::Serialize)]
struct ProtocolPinRequest {
    ceiling: Option<u32>,
}

/// One node's advertisement in `GET /api/cluster/protocol`.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub(crate) struct ProtocolAdvertRow {
    protocol: u32,
    #[serde(default)]
    version: String,
    #[serde(default)]
    boot_ts_ms: u64,
}

/// One node in `GET /api/cluster/protocol`.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub(crate) struct NodeProtocolRow {
    node: u64,
    #[serde(default)]
    advert: Option<ProtocolAdvertRow>,
}

/// `GET /api/cluster/protocol` (mirrors the cluster's `ProtocolStatus`).
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub(crate) struct ProtocolStatusRow {
    active: u32,
    #[serde(default)]
    ceiling: Option<u32>,
    supported: u32,
    target: u32,
    #[serde(default)]
    nodes: Vec<NodeProtocolRow>,
    #[serde(default)]
    blocking: Vec<u64>,
}

/// Render the protocol summary (a pure fn so it is unit-tested).
fn format_protocol(p: &ProtocolStatusRow) -> String {
    let mut out = format!("protocol: active {}", p.active);
    if let Some(ceiling) = p.ceiling {
        out.push_str(&format!(", pinned at {ceiling}"));
    }
    out.push_str(&format!(" (this node supports {})\n", p.supported));
    if !p.blocking.is_empty() && p.active < p.supported {
        out.push_str("waiting on:\n");
        for node in &p.blocking {
            let advert = p
                .nodes
                .iter()
                .find(|n| n.node == *node)
                .and_then(|n| n.advert.as_ref());
            match advert {
                Some(a) => out.push_str(&format!(
                    "  {:016x}  protocol {}  {}\n",
                    node,
                    a.protocol,
                    if a.version.is_empty() {
                        "(version not yet reported)"
                    } else {
                        &a.version
                    },
                )),
                None => out.push_str(&format!(
                    "  {node:016x}  no advertisement (runs a release before 0.79)\n"
                )),
            }
        }
    }
    out
}

#[derive(serde::Serialize)]
struct JoinTokenRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
}

#[derive(Deserialize)]
struct JoinTokenResponse {
    token: String,
    #[serde(default)]
    expires_at: Option<u64>,
}

#[derive(Deserialize)]
struct RotateKeyResponse {
    pubkey: String,
}

#[derive(serde::Serialize)]
struct RevokeRequest {
    node_id: u64,
}

/// One row from `GET /api/cluster/members` (mirrors the server's `MeshMember`).
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub(crate) struct MemberRow {
    node: u64,
    #[serde(default)]
    voter: bool,
    #[serde(default)]
    caught_up: bool,
    #[serde(default)]
    leader: bool,
    #[serde(default)]
    addr: Option<String>,
}

/// A member's role for display.
fn role(m: &MemberRow) -> &'static str {
    if m.leader {
        "leader"
    } else if m.voter {
        "voter"
    } else {
        "learner"
    }
}

/// A learner's readiness for display (voters/leaders are always "ready").
fn state(m: &MemberRow) -> &'static str {
    if m.voter || m.caught_up {
        "ready"
    } else {
        "lagging"
    }
}

/// Render the address-primary status table (a pure fn so it is unit-tested).
/// `full` shows the whole node id; otherwise a short 8-hex label.
fn format_status(members: &[MemberRow], full: bool) -> String {
    let id_label = |node: u64| {
        if full {
            node.to_string()
        } else {
            // Short label: the top 8 hex of the id (its display fingerprint).
            format!("{:016x}", node)[..8].to_string()
        }
    };
    let mut out = format!(
        "{:<28}  {:<8}  {:<16}  {}\n",
        "ADDRESS", "ROLE", "NODE", "STATE"
    );
    for m in members {
        out.push_str(&format!(
            "{:<28}  {:<8}  {:<16}  {}\n",
            m.addr.as_deref().unwrap_or("(unknown)"),
            role(m),
            id_label(m.node),
            state(m),
        ));
    }
    out
}

/// Resolve a `remove`/`promote` target to a node id: a bare integer is a raw
/// node id; anything else is a mesh address looked up in the membership.
async fn resolve_node(http: &client::ApiClient, server: &str, target: &str) -> Result<u64> {
    if let Ok(id) = target.parse::<u64>() {
        return Ok(id);
    }
    let members: Vec<MemberRow> = http
        .get(format!("{server}/api/cluster/members"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    members
        .iter()
        .find(|m| m.addr.as_deref() == Some(target))
        .map(|m| m.node)
        .ok_or_else(|| Error::NoSuchMember(target.to_string()))
}

/// The result of a `cluster` subcommand, rendered by [`crate::output`]. The raw
/// token / ticket / pubkey and the membership table are the command's result
/// (stdout); the former stderr hints become `tracing` lines.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ClusterOutput {
    /// `cluster add` — a one-paste join ticket (or the raw token with
    /// `--print-token-only`). The human view prints the ticket, or the token
    /// when `ticket` is `None`.
    #[cfg(feature = "cluster")]
    JoinTicket {
        token: String,
        ticket: Option<String>,
        expires_at: Option<u64>,
    },
    /// `cluster join-token` — a single-use bearer mesh join token.
    JoinToken {
        token: String,
        expires_at: Option<u64>,
    },
    /// `cluster status` — the mesh membership, plus the wire protocol when the node reports it
    /// (`None` from a node older than 0.79).
    Status {
        members: Vec<MemberRow>,
        full: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        protocol: Option<ProtocolStatusRow>,
    },
    /// `cluster protocol show|pin|unpin` — the cluster wire protocol.
    Protocol { protocol: ProtocolStatusRow },
    /// `cluster protocol compact` — the downgrade drain on one node.
    Compacted { report: CompactRow },
    /// `cluster remove` — a node removed from the cluster.
    Removed { target: String, node: u64 },
    /// `cluster promote` — a learner promoted to a voter.
    Promoted { target: String, node: u64 },
    /// `cluster rotate-key` — the node's new mesh public key.
    RotatedKey { pubkey: String },
    /// `cluster revoke` — a node revoked from the mesh by id.
    Revoked { node: u64 },
}

impl crate::output::Rendered for ClusterOutput {
    fn render_human(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        match self {
            #[cfg(feature = "cluster")]
            Self::JoinTicket { token, ticket, .. } => match ticket {
                Some(ticket) => writeln!(w, "{ticket}"),
                None => writeln!(w, "{token}"),
            },
            Self::JoinToken { token, .. } => writeln!(w, "{token}"),
            Self::Status {
                members,
                full,
                protocol,
            } => {
                write!(w, "{}", format_status(members, *full))?;
                match protocol {
                    Some(p) => write!(w, "\n{}", format_protocol(p)),
                    None => Ok(()),
                }
            }
            Self::Protocol { protocol } => write!(w, "{}", format_protocol(protocol)),
            Self::Compacted { report } => {
                if report.ready {
                    writeln!(
                        w,
                        "ready: this node's log holds nothing an older binary can't read"
                    )
                } else if report.active > 0 {
                    writeln!(
                        w,
                        "not ready: the cluster protocol is still {} — run `cluster protocol pin 0` first",
                        report.active
                    )
                } else {
                    writeln!(
                        w,
                        "not ready: {} newer entries remain in this node's log (purged up to {}); run it again shortly",
                        report.undecodable_entries,
                        report
                            .purged_index
                            .map_or_else(|| "nothing".to_string(), |i| i.to_string())
                    )
                }
            }
            Self::Removed { target, node } => {
                writeln!(w, "removed {target} (node {node}) from the cluster")
            }
            Self::Promoted { target, node } => {
                writeln!(w, "promoted {target} (node {node}) to a voter")
            }
            Self::RotatedKey { pubkey } => writeln!(w, "{pubkey}"),
            Self::Revoked { node } => writeln!(w, "node {node} revoked from the mesh"),
        }
    }
}

/// Entry point for `boatramp cluster`.
pub async fn run(args: ClusterArgs, config: &ProjectConfig) -> Result<ClusterOutput> {
    let server = client::resolve_server(args.server, config)?;
    let http = client::http_client(client::token(config).as_deref());

    let out = match args.command {
        #[cfg(feature = "cluster")]
        ClusterCommand::Add {
            root_pubkey,
            seed,
            ttl_secs,
            print_token_only,
        } => {
            let response: JoinTokenResponse = http
                .post(format!("{server}/api/cluster/join-token"))
                .json(&JoinTokenRequest { ttl_secs })
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let expires_at = response.expires_at;
            let out = if print_token_only {
                ClusterOutput::JoinTicket {
                    token: response.token,
                    ticket: None,
                    expires_at,
                }
            } else {
                // The seed the joiner reaches defaults to the node we just minted
                // against (its control plane serves `/api/cluster/join`).
                let seed_addr = seed.unwrap_or_else(|| server.clone());
                let token = response.token.clone();
                let ticket = crate::join::JoinTicket {
                    seeds: vec![seed_addr.clone()],
                    root_pubkeys: vec![root_pubkey.trim().to_string()],
                    token: response.token,
                }
                .encode()
                .map_err(|e| Error::Ticket(e.to_string()))?;
                tracing::info!("single-use join ticket — hand it to exactly one new node, e.g.:");
                tracing::info!("  boatramp serve --cluster-join {}", ticket);
                ClusterOutput::JoinTicket {
                    token,
                    ticket: Some(ticket),
                    expires_at,
                }
            };
            if let Some(exp) = expires_at {
                tracing::info!("expires at (unix): {}", exp);
            }
            out
        }
        ClusterCommand::JoinToken { ttl_secs } => {
            let response: JoinTokenResponse = http
                .post(format!("{server}/api/cluster/join-token"))
                .json(&JoinTokenRequest { ttl_secs })
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if let Some(exp) = response.expires_at {
                tracing::info!("expires at (unix): {}", exp);
            }
            tracing::info!(
                "single-use bearer — hand it to exactly one joining node; it cannot be recovered"
            );
            ClusterOutput::JoinToken {
                token: response.token,
                expires_at: response.expires_at,
            }
        }
        ClusterCommand::Status { full } => {
            let members: Vec<MemberRow> = http
                .get(format!("{server}/api/cluster/members"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            // A node older than 0.79 has no protocol endpoint — show membership alone.
            let protocol = match http
                .get(format!("{server}/api/cluster/protocol"))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => resp.json().await.ok(),
                _ => None,
            };
            ClusterOutput::Status {
                members,
                full,
                protocol,
            }
        }
        ClusterCommand::Protocol(command) => {
            let status_at = format!("{server}/api/cluster/protocol");
            let request = match command {
                ProtocolCommand::Compact => {
                    let report: CompactRow = http
                        .post(format!("{status_at}/compact"))
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    return Ok(ClusterOutput::Compacted { report });
                }
                ProtocolCommand::Show => http.get(status_at),
                ProtocolCommand::Pin { ceiling } => {
                    http.post(status_at).json(&ProtocolPinRequest {
                        ceiling: Some(ceiling),
                    })
                }
                ProtocolCommand::Unpin => http
                    .post(status_at)
                    .json(&ProtocolPinRequest { ceiling: None }),
            };
            let protocol: ProtocolStatusRow =
                request.send().await?.error_for_status()?.json().await?;
            ClusterOutput::Protocol { protocol }
        }
        ClusterCommand::Remove { target } => {
            let node = resolve_node(&http, &server, &target).await?;
            http.post(format!("{server}/api/cluster/revoke"))
                .json(&RevokeRequest { node_id: node })
                .send()
                .await?
                .error_for_status()?;
            ClusterOutput::Removed { target, node }
        }
        ClusterCommand::Promote { target } => {
            let node = resolve_node(&http, &server, &target).await?;
            http.post(format!("{server}/api/cluster/promote"))
                .json(&RevokeRequest { node_id: node })
                .send()
                .await?
                .error_for_status()?;
            ClusterOutput::Promoted { target, node }
        }
        ClusterCommand::RotateKey => {
            let response: RotateKeyResponse = http
                .post(format!("{server}/api/cluster/rotate-key"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            tracing::info!(
                "mesh key rotated (make-before-break); update this node's `pubkey` in peer config"
            );
            ClusterOutput::RotatedKey {
                pubkey: response.pubkey,
            }
        }
        ClusterCommand::Revoke { node } => {
            http.post(format!("{server}/api/cluster/revoke"))
                .json(&RevokeRequest { node_id: node })
                .send()
                .await?
                .error_for_status()?;
            ClusterOutput::Revoked { node }
        }
    };
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The status table is address-primary, labels roles + learner readiness, and
    /// shortens node ids unless `--full`.
    #[test]
    fn status_table_is_address_primary_and_role_labelled() {
        let members = vec![
            MemberRow {
                node: 0x1122_3344_5566_7788,
                voter: true,
                caught_up: true,
                leader: true,
                addr: Some("https://a:7000".into()),
            },
            MemberRow {
                node: 0xAABB_CCDD_EEFF_0011,
                voter: false,
                caught_up: false,
                leader: false,
                addr: None,
            },
        ];
        let short = format_status(&members, false);
        assert!(short.contains("ADDRESS"));
        assert!(short.contains("https://a:7000"));
        assert!(short.contains("leader"));
        assert!(short.contains("11223344")); // short 8-hex label
        assert!(short.contains("(unknown)")); // the learner has no address
        assert!(short.contains("lagging")); // not caught up
        assert!(short.contains("learner"));

        // `--full` shows the entire id.
        let full = format_status(&members, true);
        assert!(full.contains(&0x1122_3344_5566_7788u64.to_string()));
    }

    /// The protocol summary names the active protocol and, while a raise is pending, every node
    /// holding it back — including one that advertises nothing (a pre-0.79 binary).
    #[test]
    fn protocol_summary_names_the_nodes_holding_it_back() {
        let status = ProtocolStatusRow {
            active: 0,
            ceiling: None,
            supported: 1,
            target: 0,
            nodes: vec![
                NodeProtocolRow {
                    node: 1,
                    advert: Some(ProtocolAdvertRow {
                        protocol: 1,
                        version: "0.79.0".into(),
                        boot_ts_ms: 1,
                    }),
                },
                NodeProtocolRow {
                    node: 2,
                    advert: None,
                },
            ],
            blocking: vec![2],
        };
        let text = format_protocol(&status);
        assert!(
            text.contains("protocol: active 0 (this node supports 1)"),
            "{text}"
        );
        assert!(
            text.contains("0000000000000002  no advertisement"),
            "{text}"
        );
        assert!(
            !text.contains("0000000000000001"),
            "a ready node isn't listed: {text}"
        );

        let pinned = ProtocolStatusRow {
            ceiling: Some(0),
            blocking: vec![],
            ..status
        };
        assert!(format_protocol(&pinned).contains("pinned at 0"));
    }
}
