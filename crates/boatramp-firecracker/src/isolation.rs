//! **Per-project L3 isolation on the shared compute bridge** — the pure ruleset builder
//! (host-testable) and the node-wide [`IsolationFabric`] that applies it.
//!
//! Every guest port on the compute bridge — a native container's host-side veth (`vth-*`) and an
//! embedded-VMM tap (`tap-*`) — hangs off ONE bridge. Without a filter a guest reaches any other
//! guest on it by IP (or by routing through the host), so project isolation used to rest on the
//! internal DNS refusing foreign names plus the per-port anti-spoof. This adds the L3 wall, in one
//! nftables transaction over two tables:
//!
//! - **`bridge boatramp_iso`, forward** (frames bridged to or from a guest port) — allowed only:
//!   - between two guests of the SAME project (a shared managed-DB server is a guest of the
//!     `default` project like any other: other projects do not reach it);
//!   - from one of boatramp's own export/import one-shots to the ONE database it was started
//!     against (TCP to that address and port), and that database's replies;
//!   - ARP (address resolution only; spoofing is the per-port anti-spoof filter's job).
//!
//!   Everything else to or from a guest port — another project's guest, a guest port nobody
//!   registered or two projects claim (fail closed), ICMP or IPv6 across projects — is dropped.
//!   Frames on other bridges (docker's, …) are not touched.
//! - **`bridge boatramp_iso`, input**: a guest may not reach another bridge-subnet address by
//!   routing through the gateway.
//! - **`inet boatramp_iso_host`** (when the node declared the bridge's host services): a packet
//!   from the bridge subnet to ANY of the host's own addresses is accepted only for the host
//!   services guests use — the internal DNS (53/udp+tcp) and ICMP on the gateway address, and the
//!   declared TCP service ports (the binding shims, the public edge) — or as a reply to a
//!   connection the host opened; everything else is dropped. A packet DNAT'ed from the bridge back
//!   into it (a hairpin through the host) is dropped unless both guests are in the same project;
//!   such a same-project hairpin is source-NATed to the gateway so its replies come back through
//!   the host (a plain routed hairpin is already stopped by the bridge table's input chain);
//!   bridge-to-bridge traffic otherwise passes, because with
//!   `br_netfilter` loaded (any docker host) BRIDGED frames between two guests reach this hook
//!   too, and their filtering is the bridge table's job. IPv6 from
//!   the bridge to the host beyond neighbour discovery. A packet the host ROUTES INTO the bridge
//!   from any other interface (a docker network, the uplink, an overlay) is accepted only as part
//!   of a connection a guest opened (NAT egress replies); anything else is dropped — host-routed
//!   traffic leaves through the bridge's output path, which the bridge table never sees.
//!
//! The same-project hairpin's source-NAT is a `nat` chain in the inet table: the kernel needs
//! inet-family NAT (Linux 5.2+, `nf_nat` + `nft_masq`). Without it the transaction is rejected,
//! which fails closed like any apply failure (the old tables stay, admits and launches fail).
//!
//! The tables are rebuilt from the whole model and swapped in ONE `nft -f` transaction (a partial
//! ruleset is never live), only once EVERY registered backend has synced since start — before
//! that the tables the previous run left in force stay (a partial model would cut guests nobody
//! has re-declared yet).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

// The fabric (behind `build` / `backend`) is the only non-test user of the module path.
#[cfg(any(feature = "build", feature = "backend"))]
use boatramp_types::compute::nft_generation;
pub use boatramp_types::compute::nft_generation::{generation_of, stamp_generation};

/// After this many consecutive failed applies the fabric installs a table without any one-shot
/// grant (fail closed) and raises an alert.
pub const APPLY_FAILURES_BEFORE_REVOKE: u32 = 3;

/// The `conntrack -D` invocations [`flush_conntrack`] runs for `ip`: the address as the original
/// source and destination (`-s`/`-d`) AND as the reply source and destination (`-r`/`-q`). The
/// reply side matters: in a same-project DNAT hairpin (source-NATed to the gateway) the target
/// guest appears ONLY in the reply tuple, so an original-tuple flush would leave that connection
/// tracked for whoever gets the address next.
pub fn conntrack_flush_args(ip: Ipv4Addr) -> [[String; 3]; 4] {
    ["-s", "-d", "-r", "-q"].map(|dir| ["-D".to_string(), dir.to_string(), ip.to_string()])
}

/// Forget the conntrack entries of a guest address that is being released (`conntrack -D` for it
/// in every position of both tuples, see [`conntrack_flush_args`]; best-effort — a missing tool is
/// reported once), so a later guest given the same address never inherits a flow of the previous
/// one.
pub fn flush_conntrack(ip: Ipv4Addr) {
    static MISSING: std::sync::Once = std::sync::Once::new();
    for args in conntrack_flush_args(ip) {
        match std::process::Command::new("conntrack")
            .args(&args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
        {
            // `conntrack -D` exits 1 when there was nothing to delete: fine.
            Ok(out) if out.status.success() || out.status.code() == Some(1) => {}
            Ok(out) => eprintln!(
                "boatramp isolation: conntrack {} failed ({}): {}",
                args.join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Err(e) => MISSING.call_once(|| {
                eprintln!(
                    "boatramp isolation: WARNING: cannot run `conntrack` ({e}); a released guest \
                     address keeps its tracked connections until they expire — install \
                     conntrack-tools"
                );
            }),
        }
    }
}

/// The bridge-family nftables table this module owns.
pub const ISOLATION_TABLE: &str = "boatramp_iso";
/// The inet-family nftables table guarding the host's own addresses from the bridge.
pub const HOST_TABLE: &str = "boatramp_iso_host";

/// The host-side port-name pattern of a native container (see the container backend's veth).
pub const CONTAINER_PORTS: &str = "vth-*";
/// The host-side port-name pattern of an embedded-VMM guest (its tap).
pub const VM_PORTS: &str = "tap-*";

/// The host services guests on the bridge may use (see the module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostServices {
    /// The bridge interface (the packets' input interface on the host).
    pub bridge: String,
    /// TCP ports guests may reach on the host's addresses (shims, the public edge). DNS (53) on
    /// the gateway is always allowed.
    pub tcp_ports: BTreeSet<u16>,
}

/// Everything the ruleset is derived from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IsolationModel {
    /// The guest port-name patterns the table governs (one per registered backend).
    pub governed: BTreeSet<String>,
    /// Host-side port name → the project of the guest behind it.
    pub members: BTreeMap<String, String>,
    /// Ports claimed by two different projects: in no set, so they reach nothing (fail closed).
    pub conflicted: BTreeSet<String>,
    /// The ports of live operator one-shots → the one database (`address`, TCP port) each may
    /// reach. `None`: the target is not a guest on this bridge, so no guest is reachable.
    pub ephemeral: BTreeMap<String, Option<(Ipv4Addr, u16)>>,
    /// Host-side port name → the guest's address (the per-project address sets of the host
    /// table's DNAT-hairpin rule).
    pub addresses: BTreeMap<String, Ipv4Addr>,
    /// The host-services guard, when the node declared it.
    pub host: Option<HostServices>,
    /// Bridge connection tracking is unavailable: the one-shots' reply rules cannot be expressed,
    /// so those grants are left out entirely (fail closed).
    pub no_bridge_conntrack: bool,
}

/// Quote an interface name as an nft string (names are `[A-Za-z0-9-*]`).
fn q(name: &str) -> String {
    let clean: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '*' | '.'))
        .collect();
    format!("\"{clean}\"")
}

/// An ifname set definition (an empty set is legal and matches nothing).
fn set_def(name: &str, elements: &BTreeSet<String>) -> String {
    if elements.is_empty() {
        format!("    set {name} {{ type ifname; }}\n")
    } else {
        let els: Vec<String> = elements.iter().map(|e| q(e)).collect();
        format!(
            "    set {name} {{ type ifname; elements = {{ {} }}; }}\n",
            els.join(", ")
        )
    }
}

/// The complete `nft -f` script that atomically (re)builds the isolation tables for `model` on a
/// bridge whose subnet is `subnet` (e.g. `10.0.0.0/24`) with gateway `gateway`.
pub fn ruleset(model: &IsolationModel, subnet: &str, gateway: Ipv4Addr) -> String {
    // Group members by project (each project gets a set; index-named so a project name never
    // has to be an nft identifier).
    let mut projects: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (port, project) in &model.members {
        if model.conflicted.contains(port) {
            continue;
        }
        projects
            .entry(project.as_str())
            .or_default()
            .insert(port.clone());
    }

    let mut sets = String::new();
    for (i, ports) in projects.values().enumerate() {
        sets.push_str(&set_def(&format!("p{i}"), ports));
    }

    let mut hook = String::from("        type filter hook forward priority 0; policy accept;\n");
    for pattern in &model.governed {
        hook.push_str(&format!("        iifname {} jump iso_guest\n", q(pattern)));
        hook.push_str(&format!("        oifname {} jump iso_guest\n", q(pattern)));
    }

    // A reply on a connection the other side opened (bridge conntrack; it also reassembles
    // fragments before these rules see them).
    let reply = "ct state established,related accept";
    let mut guest = String::new();
    guest.push_str("        ether type arp accept\n");
    for (port, target) in &model.ephemeral {
        let Some((ip, tcp)) = target else { continue };
        if model.no_bridge_conntrack {
            continue;
        }
        let port = q(port);
        guest.push_str(&format!(
            "        iifname {port} ip daddr {ip} tcp dport {tcp} accept\n"
        ));
        guest.push_str(&format!(
            "        oifname {port} ip saddr {ip} tcp sport {tcp} {reply}\n"
        ));
    }
    for i in 0..projects.len() {
        guest.push_str(&format!("        iifname @p{i} oifname @p{i} accept\n"));
    }
    guest.push_str("        counter drop\n");

    let mut inp = String::from("        type filter hook input priority 0; policy accept;\n");
    for pattern in &model.governed {
        inp.push_str(&format!(
            "        iifname {} ip daddr {subnet} ip daddr != {gateway} counter drop\n",
            q(pattern)
        ));
    }

    let mut out = format!(
        "table bridge {ISOLATION_TABLE}\n\
         delete table bridge {ISOLATION_TABLE}\n\
         table bridge {ISOLATION_TABLE} {{\n\
         {sets}    chain iso_guest {{\n{guest}    }}\n    chain iso_forward {{\n{hook}    }}\n    \
         chain iso_input {{\n{inp}    }}\n}}\n\
         table inet {HOST_TABLE}\n\
         delete table inet {HOST_TABLE}\n"
    );
    if let Some(host) = &model.host {
        let br = q(&host.bridge);
        let ports = if host.tcp_ports.is_empty() {
            String::new()
        } else {
            let list: Vec<String> = host.tcp_ports.iter().map(u16::to_string).collect();
            format!("        tcp dport {{ {} }} accept\n", list.join(", "))
        };
        // Per-project guest addresses: a DNAT hairpin (a guest reaching a host-published port that
        // forwards to another guest) is allowed when both ends are in the same project.
        // An address two projects' guests claim (a stale record of a released, reused address)
        // is in no set: such a hairpin is dropped, never accepted across projects.
        let mut claimants: BTreeMap<Ipv4Addr, BTreeSet<&str>> = BTreeMap::new();
        for (project, ports) in &projects {
            for addr in ports.iter().filter_map(|p| model.addresses.get(p)) {
                claimants.entry(*addr).or_default().insert(project);
            }
        }
        let mut addr_sets = String::new();
        let mut hairpins = String::new();
        // The accepted hairpin is also source-NATed to the gateway. Without that, the reply
        // (guest → guest, one subnet) is BRIDGED straight back, never passes the host's
        // conntrack, and keeps the destination guest's own address as its source; the client
        // expects the published address, so it resets the connection. That is every host
        // without `br_netfilter` (no docker), the native default. The masquerade sends the
        // reply back through the host, where conntrack reverses both translations.
        let mut hairpin_nat = String::new();
        for (i, ports) in projects.values().enumerate() {
            let addrs: BTreeSet<String> = ports
                .iter()
                .filter_map(|p| model.addresses.get(p))
                .filter(|a| claimants.get(a).is_some_and(|c| c.len() == 1))
                .map(Ipv4Addr::to_string)
                .collect();
            if addrs.is_empty() {
                continue;
            }
            addr_sets.push_str(&format!(
                "    set a{i} {{ type ipv4_addr; elements = {{ {} }}; }}\n",
                addrs.into_iter().collect::<Vec<_>>().join(", ")
            ));
            hairpins.push_str(&format!(
                "        iifname {br} oifname {br} ct status dnat ip saddr @a{i} ip daddr @a{i} accept\n"
            ));
            hairpin_nat.push_str(&format!(
                "        iifname {br} oifname {br} ct status dnat ip saddr @a{i} ip daddr @a{i} masquerade\n"
            ));
        }
        let hairpin_nat = if hairpin_nat.is_empty() {
            String::new()
        } else {
            format!(
                "\x20   chain iso_hairpin_nat {{\n\
                 \x20       type nat hook postrouting priority 100; policy accept;\n\
                 {hairpin_nat}\
                 \x20   }}\n"
            )
        };
        out.push_str(&format!(
            "table inet {HOST_TABLE} {{\n\
             {addr_sets}\
             \x20   chain iso_host_input {{\n\
             \x20       type filter hook input priority 0; policy accept;\n\
             \x20       iifname {br} ip saddr {subnet} jump iso_guest_host\n\
             \x20       iifname {br} meta nfproto ipv6 jump iso_guest_host6\n\
             \x20   }}\n\
             \x20   chain iso_guest_host {{\n\
             \x20       ct state established,related accept\n\
             \x20       ip daddr {gateway} udp dport 53 accept\n\
             \x20       ip daddr {gateway} tcp dport 53 accept\n\
             \x20       ip daddr {gateway} ip protocol icmp accept\n\
             {ports}\
             \x20       counter drop\n\
             \x20   }}\n\
             \x20   chain iso_guest_host6 {{\n\
             \x20       icmpv6 type {{ 133, 135, 136 }} accept\n\
             \x20       ct state established,related accept\n\
             \x20       counter drop\n\
             \x20   }}\n\
             \x20   chain iso_host_forward {{\n\
             \x20       type filter hook forward priority 0; policy accept;\n\
             {hairpins}\
             \x20       iifname {br} oifname {br} ct status dnat counter drop\n\
             \x20       iifname {br} oifname {br} accept\n\
             \x20       oifname {br} ct state established,related accept\n\
             \x20       oifname {br} counter drop\n\
             \x20   }}\n\
             {hairpin_nat}\
             }}\n"
        ));
    }
    stamp_generation(&out, ISOLATION_TABLE, "bridge")
}

/// One backend's contribution to the model.
#[cfg(any(feature = "build", feature = "backend"))]
#[derive(Debug, Clone, Default)]
struct OwnerSlice {
    pattern: String,
    synced: bool,
    members: OwnerMembership,
    /// One-shot port → (its target, when it was admitted).
    ephemeral: BTreeMap<String, (Option<(Ipv4Addr, u16)>, std::time::Instant)>,
}

/// How long a one-shot entry is kept regardless of whether its port exists yet: it is admitted
/// BEFORE its interface is created, so a prune in between must not drop it.
#[cfg(any(feature = "build", feature = "backend"))]
const EPHEMERAL_PRUNE_GRACE: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(any(feature = "build", feature = "backend"))]
#[derive(Debug, Default)]
struct FabricState {
    /// Consecutive failed applies (see [`APPLY_FAILURES_BEFORE_REVOKE`]).
    failures: u32,
    /// How many grant-less fallback applies were attempted (observability + tests).
    revocations: u32,
    owners: BTreeMap<String, OwnerSlice>,
    host: Option<HostServices>,
    no_bridge_conntrack: bool,
    /// The latest apply put the tables in force (cleared by a failed apply or a detected wipe
    /// until the re-apply succeeds).
    in_force: bool,
}

#[cfg(any(feature = "build", feature = "backend"))]
impl FabricState {
    fn model(&self) -> IsolationModel {
        let mut m = IsolationModel {
            host: self.host.clone(),
            no_bridge_conntrack: self.no_bridge_conntrack,
            ..Default::default()
        };
        for slice in self.owners.values() {
            m.governed.insert(slice.pattern.clone());
            for (port, project) in &slice.members.members {
                match m.members.get(port) {
                    Some(other) if other != project => {
                        m.conflicted.insert(port.clone());
                    }
                    _ => {
                        m.members.insert(port.clone(), project.clone());
                    }
                }
            }
            m.conflicted
                .extend(slice.members.conflicted.iter().cloned());
            m.addresses
                .extend(slice.members.addresses.iter().map(|(p, a)| (p.clone(), *a)));
            m.ephemeral
                .extend(slice.ephemeral.iter().map(|(k, (t, _))| (k.clone(), *t)));
        }
        m
    }

    fn ready(&self) -> bool {
        !self.owners.is_empty() && self.owners.values().all(|s| s.synced)
    }
}

/// One backend's full membership for [`IsolationFabric::sync`]. Two different projects claiming
/// one port (two `(project, workload)` pairs whose derived port names coincide) leaves that port
/// in no set: it reaches nothing until the clash is gone.
#[derive(Debug, Clone, Default)]
pub struct OwnerMembership {
    members: BTreeMap<String, String>,
    conflicted: BTreeSet<String>,
    addresses: BTreeMap<String, Ipv4Addr>,
}

impl OwnerMembership {
    /// Record that `port` is a guest of `project`.
    pub fn insert_member(&mut self, port: String, project: String) {
        match self.members.get(&port) {
            Some(other) if *other != project => {
                warn_clash(&port);
                self.conflicted.insert(port);
            }
            _ => {
                self.members.insert(port, project);
            }
        }
    }

    /// Record that `port` is a guest of `project` reachable at `addr` (its address joins the
    /// project's address set: a DNAT hairpin through the host is allowed within a project).
    pub fn insert_member_at(&mut self, port: String, project: String, addr: Option<Ipv4Addr>) {
        if let Some(addr) = addr {
            self.addresses.insert(port.clone(), addr);
        }
        self.insert_member(port, project);
    }
}

/// A port clash is a control-plane invariant violation (the deploy store refuses colliding
/// instance ids); it is reported on stderr since this crate does not depend on `tracing`.
fn warn_clash(port: &str) {
    eprintln!(
        "boatramp isolation: interface {port} is claimed by two projects; it is isolated from \
         every guest until the clash is resolved"
    );
}

/// The node-wide isolation table for ONE compute bridge, shared by every backend whose guests sit
/// on it (the native container backend and the embedded VMM). Each backend [`register`]s its port
/// pattern at construction, replaces its own slice every reconcile tick ([`sync`]) and admits a
/// guest before its port joins the bridge ([`admit`]); the table is rendered from the union.
///
/// [`register`]: Self::register
/// [`sync`]: Self::sync
/// [`admit`]: Self::admit
#[cfg(any(feature = "build", feature = "backend"))]
#[derive(Clone)]
pub struct IsolationFabric {
    state: std::sync::Arc<std::sync::Mutex<FabricState>>,
    /// Serializes render+apply so the last applied table is always the latest state, and holds
    /// the script last applied (an unchanged table is not re-created every tick).
    apply_lock: std::sync::Arc<tokio::sync::Mutex<Option<String>>>,
    subnet: String,
    gateway: Ipv4Addr,
    /// The `nft` binary (a test points it at a missing one).
    nft: String,
}

#[cfg(any(feature = "build", feature = "backend"))]
impl IsolationFabric {
    /// A fabric for the bridge with `gateway` on `subnet` (CIDR, e.g. `10.0.0.0/24`).
    pub fn new(subnet: &str, gateway: Ipv4Addr) -> Self {
        let subnet = subnet
            .parse::<ipnet::Ipv4Net>()
            .map(|n| n.trunc().to_string())
            .unwrap_or_else(|_| subnet.to_string());
        Self {
            state: Default::default(),
            apply_lock: Default::default(),
            subnet,
            gateway,
            nft: "nft".to_string(),
        }
    }

    /// Run `program` instead of `nft` (a test fakes the firewall with it). Gated like its only
    /// caller, the embedded backend's tests (Linux x86_64 with `backend` + `embedded`), so a test
    /// build elsewhere (macOS) has no dead code.
    #[cfg(all(
        test,
        target_os = "linux",
        target_arch = "x86_64",
        feature = "backend",
        feature = "embedded"
    ))]
    #[must_use]
    pub(crate) fn with_nft_program(mut self, program: &str) -> Self {
        self.nft = program.to_string();
        self
    }

    /// Guard the host's own addresses from the bridge (see the module docs): only DNS and ICMP
    /// on the gateway plus `tcp_ports` (the binding shims, the public edge) are reachable.
    #[must_use]
    pub fn with_host_services(self, bridge: &str, tcp_ports: BTreeSet<u16>) -> Self {
        self.lock().host = Some(HostServices {
            bridge: bridge.to_string(),
            tcp_ports,
        });
        self
    }

    /// Record whether bridge connection tracking works on this host ([`probe_bridge_conntrack`]);
    /// without it the one-shot grants are left out (fail closed) and a gauge
    /// says so.
    #[must_use]
    pub fn with_bridge_conntrack(self, available: bool) -> Self {
        self.lock().no_bridge_conntrack = !available;
        if !available {
            boatramp_types::compute::isolation_metrics::BRIDGE_CONNTRACK_MISSING
                .store(1, std::sync::atomic::Ordering::Relaxed);
        }
        self
    }

    /// Whether the isolation tables are in force as of the latest apply / check (false before the
    /// first apply, after a failed one, and between detecting a wipe and re-applying). The
    /// database relay trusts guests' source addresses only while this holds.
    pub fn in_force(&self) -> bool {
        self.lock().in_force
    }

    /// Check NOW that the applied tables are still installed and complete (a wipe since the last
    /// tick is seen at once, not at the next apply), and that every guest port present on the host
    /// still has its per-port anti-spoof table (`brl2-<port>`, which is what makes a guest's source
    /// address trustworthy); records and returns the answer.
    pub async fn verify(&self) -> bool {
        let applied = self.apply_lock.lock().await.clone();
        let mut ok = match applied {
            Some(script) => in_force(&self.nft, &script).await,
            None => false,
        };
        if ok {
            let ports: Vec<(String, Option<Ipv4Addr>)> = {
                let st = self.lock();
                st.owners
                    .values()
                    .flat_map(|o| {
                        o.members
                            .members
                            .keys()
                            .map(|p| (p.clone(), o.members.addresses.get(p).copied()))
                    })
                    .collect()
            };
            ok = anti_spoof_in_force(&self.nft, ports).await;
        }
        self.lock().in_force = ok;
        ok
    }

    /// The bridge subnet this fabric guards (CIDR).
    pub fn subnet(&self) -> &str {
        &self.subnet
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FabricState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Register backend `owner` whose guest ports match `pattern` (e.g. [`CONTAINER_PORTS`]). The
    /// table is applied only once every registered owner has synced.
    pub fn register(&self, owner: &str, pattern: &str) {
        self.lock()
            .owners
            .entry(owner.to_string())
            .or_default()
            .pattern = pattern.to_string();
    }

    /// Replace `owner`'s whole membership (rebuilt from control-plane state each tick), then apply.
    pub async fn sync(&self, owner: &str, membership: OwnerMembership) -> Result<(), String> {
        {
            let mut st = self.lock();
            let slice = st.owners.entry(owner.to_string()).or_default();
            slice.members = membership;
            slice.synced = true;
        }
        self.apply().await
    }

    /// Admit `port` (a guest of `project`) BEFORE it joins the bridge. Fails closed: until every
    /// backend on the bridge has synced (the reconcile syncs before it launches anything, so this
    /// only bites when that sync failed) there is no complete table to put the guest behind; a
    /// port another project already holds is refused; and an apply failure fails the launch too.
    ///
    /// `addr` is the guest's address: it joins the project's hairpin address set right away, so
    /// an address another project's (stale, not yet re-synced) guest still claims lands in no set
    /// BEFORE the new guest is on the bridge, instead of at the next sync.
    pub async fn admit(
        &self,
        owner: &str,
        port: &str,
        project: &str,
        addr: Option<Ipv4Addr>,
    ) -> Result<(), String> {
        {
            let mut st = self.lock();
            if !st.ready() {
                return Err(
                    "the per-project isolation table has not been synced from control-plane \
                     state yet (refusing to start a guest outside it; the next reconcile tick \
                     retries)"
                        .into(),
                );
            }
            let held_elsewhere = st.owners.values().any(|s| {
                s.members
                    .members
                    .get(port)
                    .is_some_and(|other| other != project)
            });
            if held_elsewhere {
                return Err(format!(
                    "interface {port} already belongs to a guest of another project; refusing to \
                     start this guest on it"
                ));
            }
            st.owners
                .entry(owner.to_string())
                .or_default()
                .members
                .insert_member_at(port.to_string(), project.to_string(), addr);
        }
        self.apply().await
    }

    /// Admit an operator one-shot's port, allowed to reach only `target` (the database it runs
    /// against; `None` when that is not a guest on this bridge).
    pub async fn admit_ephemeral(
        &self,
        owner: &str,
        port: &str,
        target: Option<(Ipv4Addr, u16)>,
    ) -> Result<(), String> {
        self.lock()
            .owners
            .entry(owner.to_string())
            .or_default()
            .ephemeral
            .insert(port.to_string(), (target, std::time::Instant::now()));
        self.apply().await
    }

    /// Drop `owner`'s one-shot entries whose port no longer exists (`live` says which do), so an
    /// entry left by a one-shot whose teardown never ran does not linger. An entry younger than
    /// [`EPHEMERAL_PRUNE_GRACE`] is always kept (its interface may not exist yet).
    pub fn retain_ephemeral(&self, owner: &str, live: impl Fn(&str) -> bool) {
        let now = std::time::Instant::now();
        if let Some(slice) = self.lock().owners.get_mut(owner) {
            slice.ephemeral.retain(|port, (_, at)| {
                now.duration_since(*at) < EPHEMERAL_PRUNE_GRACE || live(port)
            });
        }
    }

    /// Retire an operator one-shot's port.
    pub async fn retire_ephemeral(&self, owner: &str, port: &str) -> Result<(), String> {
        self.lock()
            .owners
            .entry(owner.to_string())
            .or_default()
            .ephemeral
            .remove(port);
        self.apply().await
    }

    /// The current rendered table, or `None` while not every owner has synced.
    pub fn script(&self) -> Option<String> {
        let st = self.lock();
        st.ready()
            .then(|| ruleset(&st.model(), &self.subnet, self.gateway))
    }

    async fn apply(&self) -> Result<(), String> {
        let mut applied = self.apply_lock.lock().await;
        let Some(script) = self.script() else {
            return Ok(()); // not every backend has declared its guests yet: keep the old table
        };
        if applied.as_deref() == Some(script.as_str()) {
            if in_force(&self.nft, &script).await {
                self.lock().in_force = true;
                return Ok(()); // already in force
            }
            self.lock().in_force = false;
            boatramp_types::compute::isolation_metrics::inc(
                &boatramp_types::compute::isolation_metrics::REAPPLIED_AFTER_WIPE,
            );
            eprintln!(
                "boatramp isolation: ALERT: the isolation tables are no longer in force (a \
                 firewall reload or `nft flush ruleset`?); re-applying"
            );
        }
        match apply_script(&self.nft, script.clone()).await {
            Ok(()) => {
                let mut st = self.lock();
                st.failures = 0;
                st.in_force = true;
                drop(st);
                *applied = Some(script);
                Ok(())
            }
            Err(e) => {
                *applied = None;
                self.lock().in_force = false;
                boatramp_types::compute::isolation_metrics::inc(
                    &boatramp_types::compute::isolation_metrics::APPLY_FAILURES,
                );
                let failures = {
                    let mut st = self.lock();
                    st.failures = st.failures.saturating_add(1);
                    st.failures
                };
                // The table in force may still carry one-shot grants that ended since. After a few
                // failures in a row, try to install the table WITHOUT any one-shot grant (fail
                // closed), and say so loudly.
                if failures >= APPLY_FAILURES_BEFORE_REVOKE {
                    let fallback = {
                        let mut st = self.lock();
                        st.revocations = st.revocations.saturating_add(1);
                        boatramp_types::compute::isolation_metrics::inc(
                            &boatramp_types::compute::isolation_metrics::GRANT_REVOCATIONS,
                        );
                        let mut m = st.model();
                        m.ephemeral.clear();
                        ruleset(&m, &self.subnet, self.gateway)
                    };
                    let revoked = apply_script(&self.nft, fallback).await;
                    eprintln!(
                        "boatramp isolation: ALERT: {failures} consecutive ruleset applies failed \
                         ({e}); one-shot grants revoked: {}",
                        match &revoked {
                            Ok(()) => "yes".to_string(),
                            Err(e2) => format!("no ({e2})"),
                        }
                    );
                }
                Err(format!("{e} ({failures} consecutive failures)"))
            }
        }
    }
}

/// Whether the tables `script` defines are still installed as applied (see
/// [`nft_generation::in_force`]).
#[cfg(any(feature = "build", feature = "backend"))]
async fn in_force(nft: &str, script: &str) -> bool {
    let nft = nft.to_string();
    let script = script.to_string();
    tokio::task::spawn_blocking(move || {
        nft_generation::in_force(&script, "bridge", ISOLATION_TABLE, |args| {
            std::process::Command::new(&nft)
                .args(args)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        })
    })
    .await
    .unwrap_or(false)
}

/// Whether every one of `ports` that exists on the host has its per-port anti-spoof table with
/// exactly the production rules: the ones `net::antispoof_install_commands` installs for the port
/// and its pinned address (the MAC is derived from it), nothing more and nothing less. A flushed,
/// partial, altered or extended table counts as not in force. A port whose address is not known
/// here is checked against the rules' shape (every address and MAC field present).
#[cfg(any(feature = "build", feature = "backend"))]
async fn anti_spoof_in_force(nft: &str, ports: Vec<(String, Option<Ipv4Addr>)>) -> bool {
    let nft = nft.to_string();
    tokio::task::spawn_blocking(move || {
        ports
            .iter()
            .filter(|(p, _)| std::path::Path::new("/sys/class/net").join(p).exists())
            .all(|(p, ip)| {
                std::process::Command::new(&nft)
                    .args(["list", "table", "bridge", &format!("brl2-{p}")])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .is_some_and(|o| {
                        antispoof_rules_match(&String::from_utf8_lossy(&o.stdout), p, *ip)
                    })
            })
    })
    .await
    .unwrap_or(false)
}

/// One nft rule in a comparable form: lowercase, single-spaced, the elements of every `{ … }`
/// set sorted (`nft list` reorders them), and — `wildcard` — every IPv4 address and MAC replaced
/// by a placeholder.
#[cfg(any(feature = "build", feature = "backend", test))]
fn normalize_rule(rule: &str, wildcard: bool) -> String {
    let lower = rule.to_ascii_lowercase();
    let mut out = String::new();
    let mut rest = lower.as_str();
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let Some(close) = rest[open..].find('}') else {
            break;
        };
        let mut items: Vec<&str> = rest[open + 1..open + close]
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        items.sort_unstable();
        out.push_str(&format!("{{ {} }}", items.join(", ")));
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out.split_whitespace()
        .map(|t| {
            let is_mac = t.len() == 17 && t.split(':').count() == 6;
            if wildcard && (is_mac || t.parse::<Ipv4Addr>().is_ok()) {
                "<v>"
            } else {
                t
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The rules (as [`normalize_rule`]) of the production anti-spoof chain for `port` pinned to
/// `ip` — taken from `net::antispoof_install_commands` itself, so the check cannot drift.
#[cfg(any(feature = "build", feature = "backend", test))]
fn expected_antispoof_rules(port: &str, ip: Option<Ipv4Addr>) -> Vec<String> {
    let addr = ip.unwrap_or(Ipv4Addr::new(10, 0, 0, 2));
    let mut rules: Vec<String> = crate::net::antispoof_install_commands(
        port,
        &format!("brl2-{port}"),
        &addr.to_string(),
        &boatramp_types::compute::guest_mac(addr),
    )
    .iter()
    .map(ToString::to_string)
    .filter(|c| c.starts_with("nft add rule "))
    .filter_map(|c| {
        c.split_once(" antispoof ")
            .map(|(_, r)| normalize_rule(r, ip.is_none()))
    })
    .collect();
    rules.sort_unstable();
    rules
}

/// Whether an `nft list table bridge brl2-<port>` listing is exactly the production anti-spoof
/// chain for `port` (pinned to `ip`): a prerouting filter chain whose rules are the expected ones,
/// as a set and in number.
#[cfg(any(feature = "build", feature = "backend", test))]
fn antispoof_rules_match(listing: &str, port: &str, ip: Option<Ipv4Addr>) -> bool {
    let mut in_chain = false;
    let mut hooked = false;
    let mut rules = Vec::new();
    for line in listing.lines().map(str::trim) {
        if line.starts_with("chain antispoof") {
            in_chain = true;
        } else if in_chain && line == "}" {
            in_chain = false;
        } else if in_chain && line.starts_with("type ") {
            hooked = line.starts_with("type filter hook prerouting ");
        } else if in_chain && !line.is_empty() {
            rules.push(normalize_rule(line, ip.is_none()));
        }
    }
    rules.sort_unstable();
    hooked && rules == expected_antispoof_rules(port, ip)
}

/// Whether bridge-family connection tracking works here (the reply rules need it — the
/// `nf_conntrack_bridge` module): install and remove a throwaway table using it. `Err` says why.
#[cfg(any(feature = "build", feature = "backend"))]
pub fn probe_bridge_conntrack() -> Result<(), String> {
    use std::io::Write;
    let script = "table bridge boatramp_ct_probe\n\
                  delete table bridge boatramp_ct_probe\n\
                  table bridge boatramp_ct_probe {\n\
                  \x20   chain probe { type filter hook forward priority 0; policy accept; ct state established accept; }\n\
                  }\n\
                  delete table bridge boatramp_ct_probe\n";
    let mut child = std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn nft: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("nft stdin")?
        .write_all(script.as_bytes())
        .map_err(|e| format!("write nft script: {e}"))?;
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait nft: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "bridge connection tracking is unavailable (load `nf_conntrack_bridge`): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Atomically replace the isolation tables with `script` (`nft -f -`).
#[cfg(any(feature = "build", feature = "backend"))]
async fn apply_script(nft: &str, script: String) -> Result<(), String> {
    let nft = nft.to_string();
    use std::io::Write;
    use std::process::{Command, Stdio};
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new(&nft)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn nft: {e}"))?;
        child
            .stdin
            .take()
            .ok_or("nft stdin")?
            .write_all(script.as_bytes())
            .map_err(|e| format!("write nft script: {e}"))?;
        let out = child
            .wait_with_output()
            .map_err(|e| format!("wait nft: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "nft rejected the isolation ruleset ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    })
    .await
    .map_err(|e| format!("nft task join: {e}"))?
}

/// The database a one-shot client may reach, from the reserved target hint the node attaches to
/// its environment (`host:port`, see `boatramp_core::compute::EPHEMERAL_TARGET_ENV`), when the
/// host is an IPv4 address inside `subnet`. `None` otherwise (an external database, a name, or no
/// hint): the one-shot then reaches no guest.
pub fn ephemeral_target(hint: Option<&str>, subnet: &str) -> Option<(Ipv4Addr, u16)> {
    let (host, port) = hint?.rsplit_once(':')?;
    let ip: Ipv4Addr = host.parse().ok()?;
    let port: u16 = port.parse().ok()?;
    let net: ipnet::Ipv4Net = subnet.parse().ok()?;
    net.contains(&ip).then_some((ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_production_anti_spoof_chain_is_in_force() {
        // As `nft list table bridge brl2-vth-a` prints the installed chain (nftables 1.1).
        let full = "table bridge brl2-vth-a {\n\tchain antispoof {\n\t\ttype filter hook prerouting priority dstnat; policy accept;\n\t\tiifname \"vth-a\" ether saddr != 02:00:0a:00:00:02 drop\n\t\tiifname \"vth-a\" arp saddr ip != 10.0.0.2 drop\n\t\tiifname \"vth-a\" arp saddr ether != 02:00:0a:00:00:02 drop\n\t\tiifname \"vth-a\" ip saddr != 10.0.0.2 drop\n\t\tiifname \"vth-a\" ether type != { ip, arp } drop\n\t}\n}\n";
        let ip = Some(Ipv4Addr::new(10, 0, 0, 2));
        assert!(antispoof_rules_match(full, "vth-a", ip));
        assert!(
            antispoof_rules_match(full, "vth-a", None),
            "shape-only when the address is unknown"
        );
        let flushed = "table bridge brl2-vth-a {\n\tchain antispoof {\n\t\ttype filter hook prerouting priority dstnat; policy accept;\n\t}\n}\n";
        assert!(
            !antispoof_rules_match(flushed, "vth-a", ip),
            "a flushed table is not in force"
        );
        let partial: String = full
            .lines()
            .filter(|l| !l.contains("ip saddr"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !antispoof_rules_match(&partial, "vth-a", ip),
            "a missing rule"
        );
        // The same number of drops, but one pins another address (or another port's name).
        let other_ip = full.replace("ip saddr != 10.0.0.2", "ip saddr != 10.0.0.9");
        assert!(
            !antispoof_rules_match(&other_ip, "vth-a", ip),
            "an altered address"
        );
        let other_mac = full.replace(
            "ether saddr != 02:00:0a:00:00:02",
            "ether saddr != 02:00:0a:00:00:09",
        );
        assert!(
            !antispoof_rules_match(&other_mac, "vth-a", ip),
            "an altered MAC"
        );
        let neutered = full.replace("ip saddr != 10.0.0.2 drop", "ip saddr != 10.0.0.2 accept");
        assert!(
            !antispoof_rules_match(&neutered, "vth-a", ip),
            "a rule that no longer drops"
        );
        assert!(!antispoof_rules_match(&neutered, "vth-a", None));
        let extra = full.replace("\t}\n}", "\t\tiifname \"vth-a\" accept\n\t}\n}");
        assert!(!antispoof_rules_match(&extra, "vth-a", ip), "an added rule");
        assert!(
            !antispoof_rules_match(full, "vth-b", ip),
            "another port's chain"
        );
        let unhooked = full.replace("hook prerouting", "hook postrouting");
        assert!(
            !antispoof_rules_match(&unhooked, "vth-a", ip),
            "another hook"
        );
    }

    fn model() -> IsolationModel {
        IsolationModel {
            governed: BTreeSet::from([CONTAINER_PORTS.to_string(), VM_PORTS.to_string()]),
            members: BTreeMap::from([
                ("vth-a1".to_string(), "acme".to_string()),
                ("tap-a2".to_string(), "acme".to_string()),
                ("vth-b1".to_string(), "beta".to_string()),
                ("vth-db".to_string(), "default".to_string()),
                ("vth-ops".to_string(), "default".to_string()),
                ("vth-x".to_string(), "acme".to_string()),
            ]),
            conflicted: BTreeSet::from(["vth-x".to_string()]),
            addresses: BTreeMap::from([
                ("vth-a1".to_string(), Ipv4Addr::new(10, 0, 0, 2)),
                ("tap-a2".to_string(), Ipv4Addr::new(10, 0, 0, 3)),
                ("vth-b1".to_string(), Ipv4Addr::new(10, 0, 0, 4)),
                ("vth-x".to_string(), Ipv4Addr::new(10, 0, 0, 99)),
            ]),
            ephemeral: BTreeMap::from([
                (
                    "vth-eph1".to_string(),
                    Some((Ipv4Addr::new(10, 0, 0, 9), 5432)),
                ),
                ("vth-eph2".to_string(), None),
            ]),
            host: Some(HostServices {
                bridge: "br-boatramp".into(),
                tcp_ports: BTreeSet::from([8082, 443]),
            }),
            no_bridge_conntrack: false,
        }
    }

    #[test]
    fn ruleset_allows_same_project_and_drops_the_rest() {
        let s = ruleset(&model(), "10.0.0.0/24", Ipv4Addr::new(10, 0, 0, 1));
        if let Ok(path) = std::env::var("BOATRAMP_DUMP_ISOLATION_RULESET") {
            std::fs::write(path, &s).unwrap();
        }
        // Atomic swap idiom: ensure, delete, recreate — both tables in one transaction.
        assert!(s.starts_with(
            "table bridge boatramp_iso\ndelete table bridge boatramp_iso\ntable bridge boatramp_iso {"
        ));
        assert!(s.contains("table inet boatramp_iso_host\ndelete table inet boatramp_iso_host\n"));
        // Projects sorted: acme=p0 (a container AND a VM), beta=p1, default=p2 (its managed
        // database server is a `default` guest like any other).
        assert!(s.contains("set p0 { type ifname; elements = { \"tap-a2\", \"vth-a1\" }; }"));
        assert!(s.contains("set p1 { type ifname; elements = { \"vth-b1\" }; }"));
        assert!(s.contains("set p2 { type ifname; elements = { \"vth-db\", \"vth-ops\" }; }"));
        assert!(!s.contains("set s0"), "no cross-project grant");
        // A port two projects claim is in no set.
        assert!(!s.contains("\"vth-x\""));
        assert!(s.contains("iifname @p0 oifname @p0 accept"));
        assert!(s.contains("iifname @p1 oifname @p1 accept"));
        assert!(s.contains("iifname @p2 oifname @p2 accept"));
        // No rule lets one project's set reach another's.
        for (a, b) in [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)] {
            assert!(!s.contains(&format!("iifname @p{a} oifname @p{b}")));
        }
        // A one-shot reaches exactly its database; one without a bridge target reaches nothing.
        assert!(s.contains("iifname \"vth-eph1\" ip daddr 10.0.0.9 tcp dport 5432 accept"));
        assert!(s.contains(
            "oifname \"vth-eph1\" ip saddr 10.0.0.9 tcp sport 5432 ct state established,related accept"
        ));
        assert!(!s.contains("vth-eph2"));
        // Nothing else to or from a guest port: the guest chain ends in a drop.
        let guest = s
            .split("chain iso_guest {")
            .nth(1)
            .unwrap()
            .split("chain iso_forward")
            .next()
            .unwrap();
        assert!(
            guest
                .trim_end()
                .trim_end_matches('}')
                .trim_end()
                .ends_with("counter drop")
        );
        // Both guest kinds are governed, in both directions; other bridges are not touched.
        for p in ["vth-*", "tap-*"] {
            assert!(s.contains(&format!("iifname \"{p}\" jump iso_guest")));
            assert!(s.contains(&format!("oifname \"{p}\" jump iso_guest")));
            assert!(s.contains(&format!(
                "iifname \"{p}\" ip daddr 10.0.0.0/24 ip daddr != 10.0.0.1 counter drop"
            )));
        }
        // The host guard: DNS + ICMP on the gateway, the declared ports, replies; nothing else;
        // no hairpin back into the bridge.
        assert!(s.contains("iifname \"br-boatramp\" ip saddr 10.0.0.0/24 jump iso_guest_host"));
        assert!(s.contains("ip daddr 10.0.0.1 udp dport 53 accept"));
        assert!(s.contains("tcp dport { 443, 8082 } accept"));
        assert!(s.contains(
            "iifname \"br-boatramp\" oifname \"br-boatramp\" ct status dnat counter drop"
        ));
        // A DNAT hairpin within one project is allowed (its address set), across projects not.
        assert!(s.contains("set a0 { type ipv4_addr; elements = { 10.0.0.2, 10.0.0.3 }; }"));
        assert!(s.contains("set a1 { type ipv4_addr; elements = { 10.0.0.4 }; }"));
        assert!(s.contains(
            "iifname \"br-boatramp\" oifname \"br-boatramp\" ct status dnat ip saddr @a0 ip daddr @a0 accept"
        ));
        assert!(!s.contains("ip saddr @a0 ip daddr @a1"));
        assert!(
            !s.contains("10.0.0.99"),
            "a conflicted port's address is in no set"
        );
        let same = s.find("ip saddr @a0 ip daddr @a0 accept").unwrap();
        assert!(same < s.find("ct status dnat counter drop").unwrap());
        // The same-project hairpin is source-NATed to the gateway (its reply would otherwise be
        // bridged straight back without the reverse DNAT); a cross-project pair never is.
        assert!(s.contains(
            "    chain iso_hairpin_nat {\n        type nat hook postrouting priority 100; policy accept;\n"
        ));
        for i in [0, 1] {
            assert!(s.contains(&format!(
                "iifname \"br-boatramp\" oifname \"br-boatramp\" ct status dnat ip saddr @a{i} ip daddr @a{i} masquerade"
            )));
        }
        assert_eq!(s.matches("masquerade").count(), 2, "{s}");
        // Bridged frames reach this hook under br_netfilter: they pass (the bridge table filters
        // them), before the catch-all drop of host-routed traffic.
        let bridged = s
            .find("iifname \"br-boatramp\" oifname \"br-boatramp\" accept")
            .unwrap();
        assert!(bridged < s.find("oifname \"br-boatramp\" counter drop").unwrap());
        // Host-routed traffic INTO the bridge: only replies on guest-opened connections.
        assert!(s.contains("oifname \"br-boatramp\" ct state established,related accept"));
        assert!(s.contains("oifname \"br-boatramp\" counter drop"));
        let host = s.split("chain iso_guest_host {").nth(1).unwrap();
        assert!(
            host.split("\n    }")
                .next()
                .unwrap()
                .trim_end()
                .ends_with("counter drop")
        );
    }

    #[test]
    fn an_address_two_projects_claim_is_in_no_hairpin_set() {
        // A stale record: beta's port still names 10.0.0.2, now acme's.
        let mut m = model();
        m.addresses
            .insert("vth-b1".to_string(), Ipv4Addr::new(10, 0, 0, 2));
        let s = ruleset(&m, "10.0.0.0/24", Ipv4Addr::new(10, 0, 0, 1));
        assert!(
            s.contains("set a0 { type ipv4_addr; elements = { 10.0.0.3 }; }"),
            "{s}"
        );
        // beta's only address was the conflicting one: it has no set, so no hairpin accept.
        assert!(!s.contains("set a1"));
        assert!(!s.contains("ip saddr @a1"));
    }

    #[test]
    fn rule_counts_cover_every_chain_of_both_tables() {
        let s = ruleset(&model(), "10.0.0.0/24", Ipv4Addr::new(10, 0, 0, 1));
        let counts = boatramp_types::compute::nft_generation::rule_counts(&s);
        let bridge = counts[&("bridge".to_string(), ISOLATION_TABLE.to_string())];
        let inet = counts[&("inet".to_string(), HOST_TABLE.to_string())];
        // Every non-hook chain line of each table is a rule.
        let body_rules = |table: &str| {
            let start = s.find(&format!("{table} {{\n")).unwrap();
            let end = start + s[start..].find("\n}\n").unwrap();
            s[start..end]
                .lines()
                .map(str::trim)
                .filter(|l| {
                    !l.is_empty()
                        && !l.starts_with("table ")
                        && !l.starts_with("set ")
                        && !l.starts_with("chain ")
                        && !l.starts_with("type ")
                        && *l != "}"
                })
                .count()
        };
        assert_eq!(
            bridge,
            body_rules(&format!("table bridge {ISOLATION_TABLE}"))
        );
        assert_eq!(inet, body_rules(&format!("table inet {HOST_TABLE}")));
        assert!(bridge > 5 && inet > 5, "{counts:?}");
    }

    #[test]
    fn every_ruleset_carries_a_generation_marker_of_its_content() {
        let a = ruleset(&model(), "10.0.0.0/24", Ipv4Addr::new(10, 0, 0, 1));
        let marker = generation_of(&a).expect("a generation marker");
        assert!(marker.starts_with('g') && marker.len() == 15, "{marker}");
        assert!(a.contains(&format!(
            "set gen {{ type ifname; elements = {{ \"{marker}\" }}; }}"
        )));
        // A different model, a different generation.
        let b = ruleset(
            &IsolationModel::default(),
            "10.0.0.0/24",
            Ipv4Addr::new(10, 0, 0, 1),
        );
        assert_ne!(generation_of(&b), Some(marker));
    }

    #[test]
    fn without_bridge_conntrack_no_reply_grant_is_rendered() {
        let mut m = model();
        m.no_bridge_conntrack = true;
        let s = ruleset(&m, "10.0.0.0/24", Ipv4Addr::new(10, 0, 0, 1));
        assert!(!s.contains("vth-eph1"), "no one-shot grant");
        // Same-project traffic is unaffected.
        assert!(s.contains("iifname @p0 oifname @p0 accept"));
    }

    #[test]
    fn empty_model_governs_nothing() {
        let s = ruleset(
            &IsolationModel::default(),
            "10.0.0.0/24",
            Ipv4Addr::new(10, 0, 0, 1),
        );
        assert!(!s.contains("jump iso_guest"));
        assert!(!s.contains("@p0"));
        // No host services declared: the host table is removed, not recreated.
        assert!(s.ends_with("delete table inet boatramp_iso_host\n"));
    }

    #[test]
    fn interface_names_cannot_inject_nft_syntax() {
        assert_eq!(q("vth-a\"; flush ruleset; \""), "\"vth-aflushruleset\"");
    }

    #[test]
    fn a_port_claimed_by_two_projects_is_isolated() {
        let mut m = OwnerMembership::default();
        m.insert_member("vth-a".into(), "acme".into());
        m.insert_member("vth-a".into(), "acme".into()); // same project: fine
        m.insert_member("vth-c".into(), "acme".into());
        m.insert_member("vth-c".into(), "acme-prod".into()); // a clash
        assert!(m.conflicted.contains("vth-c"));
        assert!(!m.conflicted.contains("vth-a"));
    }

    #[test]
    fn ephemeral_target_is_the_bridge_database_the_hint_names() {
        let net = "10.0.0.0/24";
        assert_eq!(
            ephemeral_target(Some("10.0.0.7:5432"), net),
            Some((Ipv4Addr::new(10, 0, 0, 7), 5432))
        );
        assert_eq!(
            ephemeral_target(Some("10.0.0.8:3306"), net),
            Some((Ipv4Addr::new(10, 0, 0, 8), 3306))
        );
        // Off the bridge, a name, malformed, or no hint: no guest is reachable.
        for bad in [
            "192.168.1.5:5432",
            "db.example.com:5432",
            "10.0.0.7",
            "10.0.0.7:x",
        ] {
            assert_eq!(ephemeral_target(Some(bad), net), None, "{bad}");
        }
        assert_eq!(ephemeral_target(None, net), None);
    }

    #[cfg(any(feature = "build", feature = "backend"))]
    #[test]
    fn repeated_apply_failures_are_counted_and_trigger_the_grant_revocation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut f = IsolationFabric::new("10.0.0.0/24", Ipv4Addr::new(10, 0, 0, 1));
        f.nft = "/nonexistent/nft".into();
        f.register("container", CONTAINER_PORTS);
        f.lock().owners.get_mut("container").unwrap().synced = true;
        for n in 1..=APPLY_FAILURES_BEFORE_REVOKE {
            assert_eq!(f.lock().revocations, 0);
            let err = rt.block_on(f.apply()).unwrap_err();
            assert!(err.contains(&format!("{n} consecutive failures")), "{err}");
        }
        assert_eq!(f.lock().failures, APPLY_FAILURES_BEFORE_REVOKE);
        assert_eq!(
            f.lock().revocations,
            1,
            "the grant-less table was attempted once"
        );
    }

    #[cfg(any(feature = "build", feature = "backend"))]
    #[test]
    fn a_fresh_one_shot_entry_survives_a_prune_before_its_interface_exists() {
        let f = IsolationFabric::new("10.0.0.0/24", Ipv4Addr::new(10, 0, 0, 1));
        f.register("container", CONTAINER_PORTS);
        f.lock()
            .owners
            .get_mut("container")
            .unwrap()
            .ephemeral
            .insert("vth-new".into(), (None, std::time::Instant::now()));
        let old = std::time::Instant::now()
            .checked_sub(EPHEMERAL_PRUNE_GRACE * 2)
            .unwrap();
        f.lock()
            .owners
            .get_mut("container")
            .unwrap()
            .ephemeral
            .insert("vth-gone".into(), (None, old));
        f.retain_ephemeral("container", |_| false);
        let st = f.lock();
        let eph = &st.owners["container"].ephemeral;
        assert!(
            eph.contains_key("vth-new"),
            "a just-admitted one-shot is kept"
        );
        assert!(!eph.contains_key("vth-gone"), "a stale one-shot is pruned");
    }

    #[cfg(any(feature = "build", feature = "backend"))]
    #[test]
    fn fabric_renders_only_once_every_backend_has_synced_and_unions_their_slices() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let f = IsolationFabric::new("10.0.0.0/24", Ipv4Addr::new(10, 0, 0, 1));
        f.register("container", CONTAINER_PORTS);
        f.register("vmm", VM_PORTS);
        // Admitting before every backend synced is refused (fail closed); nothing is applied.
        assert!(
            rt.block_on(f.admit("container", "vth-a1", "acme", None))
                .is_err()
        );
        assert!(f.script().is_none());
        {
            let mut st = f.lock();
            st.owners.get_mut("container").unwrap().synced = true;
        }
        assert!(f.script().is_none(), "the VMM has not synced yet");
        {
            let mut st = f.lock();
            let s = st.owners.get_mut("vmm").unwrap();
            s.members.insert_member("tap-b1".into(), "beta".into());
            s.members.insert_member("tap-db".into(), "default".into());
            s.synced = true;
            st.owners
                .get_mut("container")
                .unwrap()
                .members
                .insert_member("vth-a1".into(), "acme".into());
        }
        let s = f.script().expect("every owner synced");
        assert!(s.contains("\"vth-a1\""), "{s}");
        assert!(s.contains("\"tap-b1\""), "{s}");
        assert!(s.contains("\"tap-db\""), "{s}");
        assert!(s.contains("iifname \"vth-*\" jump iso_guest"));
        assert!(s.contains("iifname \"tap-*\" jump iso_guest"));
        // A port another project holds is refused at admit (checked before any apply).
        let err = rt
            .block_on(f.admit("container", "tap-b1", "acme", None))
            .unwrap_err();
        assert!(err.contains("another project"), "{err}");
    }

    #[test]
    fn a_released_address_is_flushed_from_both_tuples() {
        let ip = Ipv4Addr::new(10, 0, 0, 7);
        let args: Vec<String> = conntrack_flush_args(ip)
            .iter()
            .map(|a| a.join(" "))
            .collect();
        assert_eq!(
            args,
            [
                "-D -s 10.0.0.7",
                "-D -d 10.0.0.7",
                "-D -r 10.0.0.7",
                "-D -q 10.0.0.7"
            ],
            "original source/destination AND reply source/destination (a hairpin's target is \
             only in the reply tuple)"
        );
    }

    #[cfg(any(feature = "build", feature = "backend"))]
    #[test]
    fn an_admitted_guest_takes_its_address_into_the_sets_before_the_next_sync() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let f = IsolationFabric::new("10.0.0.0/24", Ipv4Addr::new(10, 0, 0, 1))
            .with_host_services("br-boatramp", BTreeSet::new());
        f.register("container", CONTAINER_PORTS);
        {
            let mut st = f.lock();
            let s = st.owners.get_mut("container").unwrap();
            // acme's guest on 10.0.0.7 was just released; the slice still names it until the
            // next sync.
            s.members.insert_member_at(
                "vth-old".into(),
                "acme".into(),
                Some(Ipv4Addr::new(10, 0, 0, 7)),
            );
            s.members.insert_member_at(
                "vth-a2".into(),
                "acme".into(),
                Some(Ipv4Addr::new(10, 0, 0, 8)),
            );
            s.synced = true;
        }
        let before = f.script().unwrap();
        assert!(
            before.contains("elements = { 10.0.0.7, 10.0.0.8 }"),
            "{before}"
        );
        // beta's new guest gets the reused 10.0.0.7 (the apply itself may fail here: no nft).
        let _ = rt.block_on(f.admit(
            "container",
            "vth-new",
            "beta",
            Some(Ipv4Addr::new(10, 0, 0, 7)),
        ));
        // acme's own new guest joins acme's set at admit time.
        let _ = rt.block_on(f.admit(
            "container",
            "vth-a3",
            "acme",
            Some(Ipv4Addr::new(10, 0, 0, 9)),
        ));
        let s = f.script().unwrap();
        // Claimed by two projects: in no set, so no hairpin is accepted or source-NATed for it.
        assert!(!s.contains("10.0.0.7"), "{s}");
        assert!(s.contains("elements = { 10.0.0.8, 10.0.0.9 }"), "{s}");
    }
}
