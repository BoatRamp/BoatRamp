# NixOS service module: `services.boatramp`. Enable in a downstream
# flake:
#
#   { inputs.boatramp.url = "github:BoatRamp/BoatRamp"; }
#   # in the host config:
#   imports = [ inputs.boatramp.nixosModules.default ];
#   nixpkgs.overlays = [ inputs.boatramp.overlays.default ];
#   services.boatramp = {
#     enable = true;
#     configFile = pkgs.writeText "boatramp.cfg" ''(serve: (addr: "0.0.0.0:8080"))'';
#   };
#
# The systemd hardening mirrors packaging/systemd/boatramp.service: a dedicated
# system user, CAP_NET_BIND_SERVICE only, and a full ProtectSystem/Restrict*
# sandbox tuned for the static/handler/TLS/cluster profile. `compute = true`
# relaxes exactly the knobs the NATIVE (microVM/container) Linux backends need —
# the DOCKER backend needs none of that relaxation. The compute-shim env +
# firewall opening are therefore driven by `computeShimUrls`/`computeShimPorts`/
# `computeTrustBridges` INDEPENDENTLY of `compute`, so a docker-only node gets
# turnkey shim networking while keeping the tight sandbox.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.boatramp;

  # Compute-shim firewall derivation (S1 — least-privilege by default). The shim
  # URLs the operator sets in `computeShimUrls` are the SINGLE source: they are fed
  # to the server as `BOATRAMP_COMPUTE_<KIND>_SHIM_URL` env (which figment layers over
  # the RON config), AND their `:port` is parsed out here to open EXACTLY those ports
  # on the boatramp compute bridges — so the turnkey default never trusts a whole
  # interface and the operator never hand-lists ports.
  # Reconstruct an explicit map of ONLY the four known kinds (a submodule config also
  # carries a hidden `_module` attr; iterating it directly would feed that to `portOf`).
  shimUrls = lib.filterAttrs (_: v: v != null) {
    inherit (cfg.computeShimUrls)
      sql
      blob
      messaging
      kv
      ;
  };
  # Parse the port from `scheme://host:port[/…]` (handles an IPv6 `[::1]:port` host —
  # the greedy `.*` backtracks to the last `:` before the port). No port ⇒ null (skipped).
  portOf =
    url:
    let
      m = builtins.match "[a-z][a-z0-9+.-]*://.*:([0-9]+)(/.*)?" url;
    in
    if m == null then null else lib.toInt (lib.head m);
  derivedPorts = lib.filter (p: p != null) (map portOf (lib.attrValues shimUrls));
  # Effective firewall ports: the ports derived from the shim URLs PLUS any explicit
  # `computeShimPorts` the operator adds/overrides with — sorted + deduped so the
  # rendered rule is deterministic.
  shimPorts = lib.sort (a: b: a < b) (lib.unique (derivedPorts ++ cfg.computeShimPorts));
  # The env that configures the server's shims from the SAME `computeShimUrls`.
  shimEnv = lib.mapAttrsToList (k: v: "BOATRAMP_COMPUTE_${lib.toUpper k}_SHIM_URL=${v}") shimUrls;
  # The host-side database relay: its own unit (so its sessions outlive a restart of the server),
  # reached by the server over this control socket.
  dbRelaySocket = "/run/boatramp-db-relay/control.sock";
  # The relay runs as its own system user, never the server's: a compromised relay holds none of
  # the server's files, keys or credentials. The server reaches its control socket (0660) and
  # shares the projects' socket directories through this group (see the relay's DESIGN.md).
  dbRelayUser = "boatramp-relay";
  # ONE condition for the relay unit, the server's relay env and the firewall opening. A host whose
  # guests can reach a relay here: native compute (`container` / `vmm-embedded`), a LOCAL Docker
  # daemon (the docker backend's guests; a rootless daemon's bridges are not this host's, so the
  # node serves them no relay), or compute shims configured (a compute node either way). The node's
  # own gate additionally needs a `[secrets]` envelope (an idle relay without one pushes nothing).
  dbRelayHost = cfg.compute || config.virtualisation.docker.enable || shimEnv != [ ];
  dbRelayOn = cfg.dbRelay && dbRelayHost;
  dbRelayRange = lib.splitString "-" cfg.dbRelayPorts;
  # Off here ⇒ the server is told so: it never starts a relay of its own (it would run as the
  # server's unprivileged user, outside the unit's sandbox and without the firewall opening).
  dbRelayEnv =
    if dbRelayOn then
      [
        "BOATRAMP_COMPUTE_DB_RELAY=true"
        "BOATRAMP_COMPUTE_DB_RELAY_PORTS=${cfg.dbRelayPorts}"
        "BOATRAMP_COMPUTE_DB_RELAY_SOCKET=${dbRelaySocket}"
      ]
    else
      [ "BOATRAMP_COMPUTE_DB_RELAY=false" ];
  serviceEnv = shimEnv ++ dbRelayEnv;
in
{
  options.services.boatramp = {
    enable = lib.mkEnableOption "the boatramp server (streaming-first static hosting + edge compute)";

    package = lib.mkPackageOption pkgs "boatramp" { };

    configFile = lib.mkOption {
      type = lib.types.path;
      description = ''
        Path to the boatramp server config (`boatramp.cfg`, RON). Managed as a file
        because the format is RON; use `pkgs.writeText` for an inline config or
        point at a deployed secret path.
      '';
      example = lib.literalExpression ''pkgs.writeText "boatramp.cfg" "(serve: (addr: \"0.0.0.0:8080\"))"'';
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "boatramp";
      description = "System user the service runs as (created when left at the default).";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "boatramp";
      description = "System group the service runs as (created when left at the default).";
    };

    dataDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/boatramp";
      description = "State directory: KV, blobs, the ACME cache, and mesh identity keys.";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open TCP 80 and 443 in the firewall.";
    };

    compute = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Relax the systemd sandbox so the **native** Linux compute backends
        (microVM/container: `/dev/kvm`, namespaces, mounts) can run. Off by default — a
        hardened static/handler/TLS node needs none of it, and NEITHER does a docker-only
        compute node (the docker backend runs through the docker daemon and needs no
        in-process cap/sandbox relaxation).

        This is an opt-in operator posture change: it grants the (non-root) service
        the **ambient** capabilities `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_SETUID`
        and `CAP_SETGID`, and allows the `AF_NETLINK` address family — all required
        for boatramp to create the `br-boatramp` compute bridge and per-guest
        veths/taps over rtnetlink, unshare the container network namespace, mount +
        pivot the guest rootfs, and write the user-namespace uid/gid map. (Ambient,
        not merely bounding-set, because `NoNewPrivileges` + a non-root `User` make a
        bounding-set-only capability ineffective.) It also grants `DeviceAllow` for
        `/dev/kvm` + `/dev/net/tun` and relaxes `PrivateDevices`/`RestrictNamespaces`.
        `CAP_SYS_ADMIN` is broad; enable this only on a node you intend to run NATIVE
        compute workloads on.

        NOTE: the compute-shim firewall opening and the `BOATRAMP_COMPUTE_*_SHIM_URL`
        env are driven by `computeShimUrls` / `computeShimPorts` / `computeTrustBridges`
        and take effect **independently of this flag** — a docker-only node sets those
        (with `compute = false`) and gets its shims configured + its bridges admitted
        while keeping the tight sandbox. The rule is scoped to the boatramp bridges
        (`br-boatramp` + the per-project docker `boatramp-*` bridges) and port-scoped to
        the shim ports, so it never admits the LAN/public interface or an unrelated
        docker bridge (`br-<hash>`); on a docker-only node the `br-boatramp` arm simply
        never matches. See `computeShimUrls` / `computeShimPorts` / `computeTrustBridges`.
      '';
    };

    computeShimUrls = lib.mkOption {
      type = lib.types.submodule {
        options = lib.genAttrs [ "sql" "blob" "messaging" "kv" ] (
          kind:
          lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Guest-reachable base URL of the compute ${kind}-shim (e.g. `http://172.17.0.1:8084`).";
          }
        );
      };
      default = { };
      example = {
        sql = "http://172.17.0.1:8083";
        kv = "http://172.17.0.1:8084";
      };
      description = ''
        The compute-shim base URLs this node serves — the SINGLE source for both the
        server config and the firewall. Each non-null URL is (1) exported to the server
        as `BOATRAMP_COMPUTE_<KIND>_SHIM_URL` (figment layers it over the RON config),
        and (2) parsed for its `:<port>`, which the `compute` firewall then opens on the
        boatramp compute bridges ONLY. So set a shim's URL here (not in the RON) and it
        is both enabled AND reachable — no separate `computeShimPorts` to hand-list. For
        the docker backend, bind on the host-gateway IP (`http://172.17.0.1:<port>`); the
        backend rewrites the guest's view to `host.docker.internal` automatically.
        Unset ⇒ that shim is off. Takes effect independently of `compute`: the docker
        backend needs no cap/sandbox relaxation, so setting this on a docker-only node
        (`compute = false`) both exports the shim env AND opens the firewall for the
        boatramp bridges. (`compute` is only for the native container/microVM backends.)
      '';
    };

    computeShimPorts = lib.mkOption {
      type = lib.types.listOf lib.types.port;
      default = [ ];
      example = [
        8083
        8084
      ];
      description = ''
        EXTRA TCP ports to open on the boatramp compute bridges, added on top of the
        ports auto-derived from `computeShimUrls`. Use it only when a shim URL is set
        outside this module (e.g. in the RON config) so its port is not auto-derived.
        Normally leave empty and let `computeShimUrls` drive both. Opens the firewall
        independently of `compute` (the docker backend needs no cap/sandbox relaxation).
      '';
    };

    dbRelay = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Run the host-side database relay as its own unit (`boatramp-db-relay`): compute guests
        reach a `tenant: shared` managed database through it, each connection authorised by the
        guest's identity and its project's tenancy. Its own unit (not a child of the server)
        keeps open database sessions alive across a restart of `boatramp`, and it is not
        restarted on a configuration switch (it serves sessions with the binary it started
        with; restart it in a maintenance window to upgrade it). The relay ports are admitted
        on the boatramp compute bridges only. It runs on a compute host: `compute` set, a local
        Docker daemon (`virtualisation.docker.enable`, the docker backend), or compute shim URLs
        configured; elsewhere the server is told the relay is off and never starts one itself.
      '';
    };

    dbRelayPorts = lib.mkOption {
      type = lib.types.strMatching "[0-9]+-[0-9]+";
      default = "15432-15531";
      description = ''
        The relay's port range (`compute.db_relay_ports`), one port per shared server. The relay
        holds the whole range from its start, and a server whose port it cannot hold gets no
        consumer DSN. A range below 1024 (the unit has `CAP_NET_BIND_SERVICE`), e.g. `"900-919"`
        on a host that serves nothing there, also keeps every unprivileged local process off it.
      '';
    };

    computeTrustBridges = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Opt OUT of port-scoping: trust ALL TCP traffic on the boatramp compute bridges
        instead of opening only the shim ports. Still scoped to the boatramp bridges
        (never the LAN/public interface), so the off-node boundary is unchanged, but it
        widens the container→host surface to every host port. Prefer leaving this off
        and letting `computeShimUrls` open only the shim ports. Takes effect
        independently of `compute` (the docker backend needs no cap/sandbox relaxation).
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    users.users = lib.mkMerge [
      (lib.mkIf (cfg.user == "boatramp") {
        boatramp = {
          isSystemUser = true;
          inherit (cfg) group;
          home = cfg.dataDir;
          description = "boatramp server";
        };
      })
      (lib.mkIf dbRelayOn {
        ${dbRelayUser} = {
          isSystemUser = true;
          group = dbRelayUser;
          description = "boatramp database relay";
        };
      })
    ];
    users.groups = lib.mkMerge [
      (lib.mkIf (cfg.group == "boatramp") { boatramp = { }; })
      (lib.mkIf dbRelayOn { ${dbRelayUser} = { }; })
    ];

    networking.firewall = lib.mkMerge [
      (lib.mkIf cfg.openFirewall {
        allowedTCPPorts = [
          80
          443
        ];
      })
      # Gap B — firewall coherence. A compute node creates per-project/static bridges
      # whose gateway is the host and binds its shims host-side, but a default-firewall
      # host still DROPs the container→host:shim-port packet at INPUT. Admit the
      # compute-shim data plane on the boatramp compute
      # bridges ONLY: the static `br-boatramp` (native-container/firecracker) and the
      # per-project docker bridges, whose Linux interface names boatramp pins to the
      # `boatramp-` prefix (boatramp-docker's `project_bridge_name` /
      # `PROJECT_BRIDGE_PREFIX`). Matching that scoped prefix — never the broad `br-+`
      # — is the crux of the off-node invariant: the rule accepts traffic ARRIVING on
      # a boatramp bridge (the project's own containers → the host), and admits
      # nothing on the LAN/public interface or on an unrelated docker bridge. By
      # default it opens ONLY the shim ports (least privilege); see below.
      #
      # Two firewall backends, two syntaxes for the per-project docker bridges'
      # name-prefix match (the hash suffix is per-project, so an exact name is
      # impossible): nftables uses an `iifname "boatramp-*"` glob; iptables uses the
      # `boatramp-+` interface wildcard. `br-boatramp` is a fixed name in both. The
      # DEFAULT is port-scoped (the shim ports derived from `computeShimUrls`, plus any
      # `computeShimPorts`); `computeTrustBridges` opts out to a bare-protocol accept on
      # the interfaces; with no ports and no opt-out there is nothing to admit, so no
      # rule is emitted (the enclosing `mkIf` is false).
      #
      # NOT gated on `cfg.compute`: the DOCKER compute backend needs no cap/sandbox
      # relaxation (that's what `compute` is for — the native container/microVM backends),
      # yet a docker-only node still binds host-side shims its per-project `boatramp-*`
      # bridges must reach. So this admit rule fires whenever shim ports are configured
      # (or `computeTrustBridges`), regardless of `compute`. On a docker-only node the
      # `br-boatramp` arm simply never matches (that interface only exists for the native
      # backends) and is harmless; the `boatramp-*` arm matches the docker per-project
      # bridges. The off-node boundary is UNCHANGED either way — the rule is still
      # interface-scoped to the boatramp bridges and port-scoped to the shim ports, so an
      # off-node peer on the LAN/public interface is still default-DROPped.
      (lib.mkIf (cfg.computeTrustBridges || shimPorts != [ ] || dbRelayOn) (
        let
          useNft = config.networking.nftables.enable;
          trust = cfg.computeTrustBridges;
          # nftables: a port-scoped `tcp dport { … }`, else a bare-protocol match.
          # `meta l4proto tcp` — NOT a bare `tcp`, which is not a valid nft match (it
          # needs a header field) and fails `checkRuleset` at nixos-rebuild.
          # The relay's port range (when it runs) rides the same bridge-scoped rule.
          relayNft = lib.optional dbRelayOn cfg.dbRelayPorts;
          relayIpt = lib.optional dbRelayOn (lib.concatStringsSep ":" dbRelayRange);
          nftMatch =
            if trust then
              "meta l4proto tcp"
            else
              "tcp dport { ${lib.concatStringsSep ", " ((map toString shimPorts) ++ relayNft)} }";
          nftRule = ifaceSel: "${ifaceSel} ${nftMatch} accept";
          # iptables: `-p tcp -m multiport --dports 8083,8084` when scoped, else `-p tcp`.
          iptMatch =
            if trust then
              "-p tcp"
            else
              "-p tcp -m multiport --dports ${lib.concatStringsSep "," ((map toString shimPorts) ++ relayIpt)}";
          iptRule = iface: "iptables -A nixos-fw -i ${iface} ${iptMatch} -j nixos-fw-accept";
          iptDel =
            iface: "iptables -D nixos-fw -i ${iface} ${iptMatch} -j nixos-fw-accept 2>/dev/null || true";
        in
        if useNft then
          {
            extraInputRules = ''
              ${nftRule "iifname \"br-boatramp\""}
              ${nftRule "iifname \"boatramp-*\""}
            '';
          }
        else
          {
            extraCommands = ''
              ${iptRule "br-boatramp"}
              ${iptRule "boatramp-+"}
            '';
            # Remove our rules on firewall stop/reload so they don't accumulate.
            extraStopCommands = ''
              ${iptDel "br-boatramp"}
              ${iptDel "boatramp-+"}
            '';
          }
      ))
    ];

    # Native compute's per-project isolation matches bridged replies by connection tracking, which
    # needs `nf_conntrack_bridge`. Load it at boot rather than relying on autoload; without it
    # boatramp leaves out the export/import grants (fail closed) and reports the module missing.
    boot.kernelModules = lib.mkIf cfg.compute [ "nf_conntrack_bridge" ];

    # ProtectSystem=strict makes the FS read-only; the data dir is the one writable
    # path, created + owned before start.
    systemd.tmpfiles.rules = [
      "d '${cfg.dataDir}' 0750 ${cfg.user} ${cfg.group} - -"
    ]
    ++ lib.optionals dbRelayOn [
      # The projects' database socket directories (`transport: unix` bindings): the relay
      # creates its sockets here; each project's directory is mounted into its containers.
      # The root is the server's, setgid to the relay's group and never group-writable: each
      # project directory the server creates is in the relay's group and 0775 (the relay creates
      # its sockets in it), while only the server can create, rename or replace the project
      # directories themselves. The relay sees no other part of the data directory (its unit
      # mounts only this root over an empty one).
      "d '${cfg.dataDir}/compute' 0750 ${cfg.user} ${cfg.group} - -"
      "d '${cfg.dataDir}/compute/dbsock' 2711 ${cfg.user} ${dbRelayUser} - -"
    ];

    systemd.services.boatramp = {
      description = "boatramp — streaming-first static hosting + edge compute";
      documentation = [ "https://github.com/BoatRamp/BoatRamp" ];
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];

      # Native compute installs its per-port and per-project nftables rules and forgets a released
      # guest address's conntrack entries.
      path = lib.optionals cfg.compute [
        pkgs.nftables
        pkgs.conntrack-tools
      ];

      serviceConfig = {
        Type = "exec";
        ExecStart = "${lib.getExe cfg.package} serve --config ${cfg.configFile}";
        Restart = "on-failure";
        RestartSec = "2s";
        User = cfg.user;
        Group = cfg.group;
        WorkingDirectory = cfg.dataDir;
        ReadWritePaths = [ cfg.dataDir ];

        # Bind :80/:443 without root — the only capability the default profile needs.
        # Under `cfg.compute` the net/sys/setuid/setgid caps must be AMBIENT, not just
        # in the bounding set: `User=` is non-root and `NoNewPrivileges=true`, so a
        # bounding-set cap alone grants nothing — only an ambient cap is actually
        # effective (and is inherited by the re-exec'd `__sandbox`/VMM workers). These
        # mirror the `cfg.compute` bounding-set additions below: `CAP_NET_ADMIN` +
        # `CAP_SYS_ADMIN` for the rtnetlink bridge/veth ops + the container netns
        # unshare / rootfs mount / pivot_root, and `CAP_SETUID`/`CAP_SETGID` for the
        # userns uid/gid map.
        AmbientCapabilities = [
          "CAP_NET_BIND_SERVICE"
        ]
        ++ lib.optionals cfg.compute [
          "CAP_NET_ADMIN"
          "CAP_SYS_ADMIN"
          "CAP_SETUID"
          "CAP_SETGID"
        ];
        CapabilityBoundingSet = [
          "CAP_NET_BIND_SERVICE"
        ]
        ++ lib.optionals cfg.compute [
          "CAP_SYS_ADMIN"
          "CAP_NET_ADMIN"
          "CAP_SETUID"
          "CAP_SETGID"
        ];

        # ---- sandbox (mirrors packaging/systemd/boatramp.service) ----
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = !cfg.compute;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectProc = "invisible";
        RestrictNamespaces = !cfg.compute;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ]
        # The compute backends create the `br-boatramp` bridge + per-guest veths over
        # rtnetlink (an `AF_NETLINK` socket); without this the socket fails EAFNOSUPPORT
        # (`os error 97`) and all container/VMM backends are disabled at node init.
        ++ lib.optionals cfg.compute [ "AF_NETLINK" ];
        SystemCallFilter = [
          "@system-service"
        ]
        ++ lib.optionals cfg.compute [
          "@sandbox"
          "@mount"
        ];
        SystemCallErrorNumber = "EPERM";
        SystemCallArchitectures = "native";
        UMask = "0077";
      }
      // lib.optionalAttrs cfg.compute {
        # Device access for the native backends ONLY (microVM/container): `/dev/kvm` and
        # `/dev/net/tun`. Genuinely `compute`-gated — a docker-only node must NOT get it.
        DeviceAllow = [
          "/dev/kvm rw"
          "/dev/net/tun rw"
        ];
      }
      # Feed the compute shim URLs set in `computeShimUrls` to the server as
      # `BOATRAMP_COMPUTE_<KIND>_SHIM_URL` (figment layers env over the RON config), so the
      # SAME option that opens the firewall ports also enables the shims. NOT gated on
      # `cfg.compute`: the docker backend needs the shim env too and needs no cap/sandbox
      # relaxation. Merged via `//` so it composes with any other serviceConfig env; empty
      # `shimEnv` (no `computeShimUrls`) ⇒ no `Environment` key at all (unchanged — the RON
      # config, if any, stands).
      // lib.optionalAttrs (serviceEnv != [ ]) {
        Environment = serviceEnv;
      }
      // lib.optionalAttrs dbRelayOn {
        # The relay's control socket: the server is in the relay's group, which may traverse
        # its runtime directory (0750) and connect to the socket (0660).
        ReadWritePaths = [
          cfg.dataDir
          "/run/boatramp-db-relay"
        ];
        SupplementaryGroups = [ dbRelayUser ];
      };
    };

    # The database relay, as its own unit: a restart of the server (or of its sandbox) never
    # drops the database sessions the relay carries; a configuration switch leaves it running.
    systemd.services.boatramp-db-relay = lib.mkIf dbRelayOn {
      description = "boatramp database relay (compute guests to shared managed databases)";
      wantedBy = [ "multi-user.target" ];
      before = [ "boatramp.service" ];
      after = [ "network.target" ];
      restartIfChanged = false;
      serviceConfig = {
        Type = "exec";
        ExecStart = "${lib.getExe cfg.package} __db-relay --control ${dbRelaySocket} --group-access";
        Restart = "always";
        RestartSec = "1s";
        User = dbRelayUser;
        Group = dbRelayUser;
        RuntimeDirectory = "boatramp-db-relay";
        RuntimeDirectoryMode = "0750";
        RuntimeDirectoryPreserve = true;
        # The projects' socket directories (`transport: unix`).
        # Only the projects' socket root of the data directory: an empty read-only tmpfs over the
        # data directory, with the root bound back into it (the data directory itself is the
        # server's, 0750, and stays out of reach).
        TemporaryFileSystem = [ "${cfg.dataDir}:ro" ];
        BindPaths = [ "${cfg.dataDir}/compute/dbsock" ];
        # Interface-bound listeners (one per compute bridge), and a relay range below 1024 when
        # `dbRelayPorts` is set to one (no unprivileged local process can hold those ports).
        AmbientCapabilities = [
          "CAP_NET_RAW"
          "CAP_NET_BIND_SERVICE"
        ];
        CapabilityBoundingSet = [
          "CAP_NET_RAW"
          "CAP_NET_BIND_SERVICE"
        ];
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        # No namespace of its own: every socket it holds or is handed lives in the host's network
        # namespace (the node also refuses a handed descriptor from another one).
        RestrictNamespaces = true;
      };
    };
  };
}
