# Reusable NixOS-VM real-path test helper.
#
# Institutionalizes the class of verification that needs a real (and optionally
# constrained) Linux VM — replacing ad-hoc lighthouse runs with versioned,
# `nix build`-able checks. Extends the flake's EXISTING `pkgs.testers.runNixOSTest`
# pattern (the `nixos-service` check): same service module + flake-built binary
# wiring. See boatramp-roadmap/plans/PLAN-nixos-vm-testing.md.
#
# `mkBoatrampVmTest` boots a boatramp VM (the service module + the flake-built
# binary) with optional constrained cores/memory and optional sidecar nodes
# (e.g. a `pg` node), driven by a Python `testScript`:
#
#   mkBoatrampVmTest {
#     name       = "my-check";
#     cores      = 2;            # -> virtualisation.cores (null = default)
#     memoryMB   = 2048;         # -> virtualisation.memorySize (null = default)
#     extraNodes = { pg = {...}; };   # sidecar NixOS nodes (e.g. a postgres node)
#     services   = { ... };      # a NixOS module merged into the primary node:
#                                #   override services.boatramp.*, add packages, etc.
#     testScript = '' ... '';    # the Python driver (drives the REAL path)
#     kind       = "gate";       # "gate" | "bench"
#   }
#
# kind semantics (convention enforced by the instance's testScript):
#   "gate"  -> the testScript ASSERTS; a regression fails the check (nightly/cut gate).
#   "bench" -> the testScript DRIVES the real path and RECORDS numbers as a build
#              artifact (write to $out); it must NOT assert a hard latency threshold
#              (host variance).
#
# Fidelity caveat (state it wherever a bench number is cited): `cores = 2`
# constrains the guest to a small box, but a QEMU guest does NOT reproduce cloud
# hypervisor CPU-steal — and this framework does not attempt to (no steal
# injection). A bench records the mechanism + direction on the real path,
# reproducibly and in-repo; it is NOT a prod number, and is a regression/bench
# harness, not a release gate.
{
  pkgs,
  lib,
  boatrampPackage,
  boatrampModule,
}:
let
  # Minimal default config so an `enable`d boatramp service boots out of the box
  # (overridable via the `services` module arg). Mirrors the `nixos-service` check.
  defaultConfig = pkgs.writeText "boatramp.cfg" ''
    (serve: (addr: "127.0.0.1:8080", data_dir: "/var/lib/boatramp/data"))
  '';

  # Every VM gate runs on a SHARED, oversubscribed CI pool (nested VMs + builds on one host), so
  # the guest must TOLERATE heavy CPU steal, and a VM that dies must say how. Imported into every
  # node by `mkBoatrampVmTest`.
  stressTolerantGuest =
    { lib, pkgs, ... }:
    {
      # Starvation (steal) may stall the guest for a long time; that must stay a delay, never a
      # self-inflicted reboot. (These are the kernel defaults, pinned so nothing flips them.)
      boot.kernelParams = [
        "softlockup_panic=0"
        "hung_task_panic=0"
        "panic_on_warn=0"
      ];
      boot.kernel.sysctl = {
        "kernel.softlockup_panic" = 0;
        "kernel.hung_task_panic" = 0;
      };
      # dhcpcd manages every interface by default, including each short-lived container veth
      # and bridge — and dhcpcd 10.3.2 use-after-frees a removed interface in its IPv6
      # neighbour-discovery expiry (SIGSEGV + a core dump each time: 38 crash/restart/core-dump
      # cycles in one export-import run on a 1-vCPU guest). Keep it to the VM's own NICs.
      networking.dhcpcd.denyInterfaces = [
        "veth*"
        "docker*"
        "br-*"
        "vth-*"
        "cth-*"
      ];
      # A heartbeat on the console every 15 s: load, CPU pressure and the steal counter, so a run
      # that dies shows whether the guest was alive and how starved it was right up to the end.
      systemd.services.vm-heartbeat = {
        wantedBy = [ "multi-user.target" ];
        path = [
          pkgs.coreutils
          pkgs.gawk
        ];
        serviceConfig.Restart = "always";
        script = ''
          while true; do
            steal=$(awk '/^cpu /{print $9}' /proc/stat)
            echo "vm-heartbeat: load=[$(cut -d' ' -f1-3 /proc/loadavg)] steal_ticks=$steal psi_cpu=[$(head -n1 /proc/pressure/cpu 2>/dev/null)]" > /dev/kmsg
            sleep 15
          done
        '';
      };
    };

  # Prepended to every VM gate's test script: when a machine call fails because the VM went
  # away (the driver's shell socket hit EOF / a broken pipe), report HOW qemu ended before the
  # driver's cleanup kills it — its exit status distinguishes a guest reset or poweroff (0: the
  # driver runs qemu with -no-reboot, and a triple fault prints nothing in the guest), an
  # external kill (negative: the signal) and a qemu error (positive).
  postmortemPreamble = ''
    def _vm_postmortem(m, err):
        proc = getattr(m, "process", None)
        rc = None
        if proc is not None:
            try:
                rc = proc.wait(timeout=20)
            except Exception:
                rc = proc.poll()
        if rc is None:
            how = "qemu is still running (the shell connection broke, not the VM)"
        elif rc == 0:
            how = "qemu exited cleanly: the guest reset or powered off (-no-reboot; a triple fault prints nothing in the guest)"
        elif rc < 0:
            how = f"qemu was killed by signal {-rc} (from outside the VM: OOM killer, runner teardown, ...)"
        else:
            how = f"qemu exited with error status {rc} (see its stderr above)"
        m.log(f"VM POSTMORTEM ({type(err).__name__}: {err}): qemu exit status {rc}: {how}")
        tail = getattr(m, "full_console_log", [])[-40:]
        m.log("VM POSTMORTEM: last guest console lines:\n" + "\n".join(tail))

    def _vm_watch(m):
        orig = m.execute

        def execute(*args, **kwargs):
            try:
                return orig(*args, **kwargs)
            # A dead VM surfaces as a broken pipe, or as a truncated reply (bad base64 / an
            # empty status line → ValueError).
            except (BrokenPipeError, ConnectionResetError, EOFError, ValueError) as err:
                _vm_postmortem(m, err)
                raise

        setattr(m, "execute", execute)

    for _m in machines:
        _vm_watch(_m)

  '';
in
{
  # Docker-in-VM that TOLERATES a loaded nested-VM first boot. Import it (instead of a bare
  # `virtualisation.docker.enable = true;`) in every VM test that runs containers.
  #
  # Why: NixOS's docker unit drops upstream's `--containerd=/run/containerd/containerd.sock`, so
  # dockerd spawns its OWN "managed" containerd and gives it a HARD-CODED ~15s startup window
  # (not configurable). On a 1-vCPU guest under the pool's concurrent load that window is missed
  # ("failed to start containerd: timeout waiting for containerd to start"): dockerd exits, systemd
  # restart-loops it, and every failed attempt leaves a stray containerd behind (run 50072945502,
  # test-orm-tenancy-sqlx: 4 failed starts, docker up only ~2 min late, the whole guest ~5x slow).
  #
  # Fix (upstream's own model): containerd runs as its OWN `Type=notify` systemd unit — readiness
  # is EVENT-driven (sd_notify once its plugins load), with a generous start timeout and
  # containerd's restart policy — and dockerd is ordered after it and connects to its socket instead
  # of racing a fixed timer. A slow-but-eventual containerd is waited for, never a failure.
  dockerDaemonModule =
    { ... }:
    {
      virtualisation.docker.enable = true;
      virtualisation.containerd.enable = true;
      virtualisation.docker.daemon.settings.containerd = "/run/containerd/containerd.sock";
      # Generous ceiling on the (event-driven) readiness wait: only a genuinely wedged containerd
      # ever hits it. The NixOS default would be systemd's 90s.
      systemd.services.containerd.serviceConfig.TimeoutStartSec = "15min";
      # Ordering + hard dependency: dockerd starts only once containerd has signalled READY (upstream
      # docker.service already `Wants=`/`After=` it; `requires` makes a containerd failure explicit).
      # docker.service keeps upstream's `TimeoutStartSec=0` (no start timeout of its own).
      systemd.services.docker = {
        after = [ "containerd.service" ];
        requires = [ "containerd.service" ];
      };
    };

  mkBoatrampVmTest =
    {
      name,
      cores ? null,
      memoryMB ? null,
      extraNodes ? { },
      services ? { },
      testScript,
      kind ? "gate",
      # The driver's whole-test deadline in seconds (null = the driver default, 1 h). A long
      # serial suite on a shared, oversubscribed pool needs room well beyond its quiet-host time.
      globalTimeout ? null,
    }:
    assert lib.assertMsg (
      kind == "gate" || kind == "bench"
    ) ''mkBoatrampVmTest ("${name}"): kind must be "gate" or "bench", got "${kind}"'';
    pkgs.testers.runNixOSTest (
      {
        inherit name;
        testScript = postmortemPreamble + testScript;
      }
      // lib.optionalAttrs (globalTimeout != null) { inherit globalTimeout; }
      // {
        nodes = {
          machine =
            { lib, ... }:
            {
              # The boatramp service module + the caller's extra machine-node module.
              # `services` can override the defaults below (it is a full module), e.g.
              # `services.boatramp.enable = false;` for a bench that only needs the VM,
              # or `environment.systemPackages = [ driver ];` to ship a load driver.
              imports = [
                boatrampModule
                stressTolerantGuest
                services
              ];
              # Point the service straight at the flake-built binary (the overlay
              # pins `nixpkgs.overlays`, which `runNixOSTest` already sets — so the
              # package is wired directly rather than through the overlay).
              services.boatramp = {
                enable = lib.mkDefault true;
                package = lib.mkDefault boatrampPackage;
                configFile = lib.mkDefault defaultConfig;
              };
              virtualisation = lib.mkMerge [
                (lib.mkIf (cores != null) { cores = cores; })
                (lib.mkIf (memoryMB != null) { memorySize = memoryMB; })
              ];
            };
        }
        // lib.mapAttrs (
          _: node:
          { ... }:
          {
            imports = [
              stressTolerantGuest
              node
            ];
          }
        ) extraNodes;
      }
    );
}
