//! The Firecracker machine configuration.
//!
//! Serializes to the JSON Firecracker accepts via `--config-file` (and the same
//! shapes its HTTP API uses): `boot-source`, `drives`, `machine-config`,
//! `network-interfaces`. [`FcMachine::from_spec`] assembles it from a
//! [`ComputeSpec`] plus the host resources the executor allocated (image paths +
//! the tap device). Building this is pure and host-agnostic; only *applying* it
//! (spawning Firecracker) needs KVM.

use boatramp_types::compute::ComputeSpec;
use serde::{Deserialize, Serialize};

/// The kernel + boot args.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSource {
    /// Host path to the `vmlinux` kernel image.
    pub kernel_image_path: String,
    /// Kernel cmdline.
    pub boot_args: String,
}

/// A block device exposed to the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drive {
    /// Firecracker drive id.
    pub drive_id: String,
    /// Host path to the backing image.
    pub path_on_host: String,
    /// Whether this is the guest's root device.
    pub is_root_device: bool,
    /// Whether the guest sees it read-only.
    pub is_read_only: bool,
}

/// vCPU + memory sizing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineConfig {
    /// Virtual CPUs.
    pub vcpu_count: u32,
    /// Memory in MiB.
    pub mem_size_mib: u32,
    /// Simultaneous multithreading (hyperthreading) — off for predictability.
    pub smt: bool,
}

/// A guest network interface backed by a host tap device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    /// Firecracker interface id.
    pub iface_id: String,
    /// The guest's MAC.
    pub guest_mac: String,
    /// The host tap device name.
    pub host_dev_name: String,
}

/// A full Firecracker machine config (the `--config-file` document).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcMachine {
    /// Kernel + cmdline.
    #[serde(rename = "boot-source")]
    pub boot_source: BootSource,
    /// Block devices (root rootfs + ephemeral scratch).
    pub drives: Vec<Drive>,
    /// CPU/memory.
    #[serde(rename = "machine-config")]
    pub machine_config: MachineConfig,
    /// Network interfaces.
    #[serde(rename = "network-interfaces")]
    pub network_interfaces: Vec<NetworkInterface>,
}

/// The host-side resources the executor allocated for one microVM, fed into
/// [`FcMachine::from_spec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineResources {
    /// Host path to the kernel image (resolved from the spec's kernel blob).
    pub kernel_path: String,
    /// Host path to the read-only rootfs image (the spec's rootfs blob).
    pub rootfs_path: String,
    /// Host path to a writable ephemeral scratch image.
    pub scratch_path: String,
    /// The tap device name on the host.
    pub tap_name: String,
    /// The guest MAC (from the IPAM allocation).
    pub guest_mac: String,
    /// The guest IP (informational; configured via the kernel cmdline / init).
    pub guest_ip: String,
}

/// The default kernel cmdline: serial console on, root on the first virtio
/// block device, read-only. The guest IP is appended (`ip=…`) so the init can
/// bring up networking without DHCP.
fn default_cmdline(guest_ip: &str) -> String {
    format!(
        "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro ip={guest_ip}::{0}:255.255.255.0::eth0:off",
        gateway_ip(guest_ip)
    )
}

/// Encode a workload's runtime `env` as a ` boatramp.env=<hex>` kernel-cmdline
/// fragment the guest init (`vminit`) decodes and merges over the baked
/// `/etc/boatramp/env` — the launch-time env channel for microVMs, since the rootfs
/// env is baked read-only at `compute build` time. The payload is the hex of the
/// NUL-joined `KEY=VALUE\0…` pairs (hex avoids cmdline quoting); empty env ⇒ empty
/// string. Non-secret env: the cmdline is world-readable in the guest
/// (`/proc/cmdline`); a secret binding token wants MMDS/vsock (a later refinement).
pub(crate) fn env_cmdline_fragment(env: &std::collections::BTreeMap<String, String>) -> String {
    if env.is_empty() {
        return String::new();
    }
    let mut blob = Vec::new();
    for (k, v) in env {
        blob.extend_from_slice(k.as_bytes());
        blob.push(b'=');
        blob.extend_from_slice(v.as_bytes());
        blob.push(0);
    }
    let mut hex = String::with_capacity(blob.len() * 2);
    for b in blob {
        hex.push(char::from_digit(u32::from(b >> 4), 16).unwrap());
        hex.push(char::from_digit(u32::from(b & 0xf), 16).unwrap());
    }
    format!(" boatramp.env={hex}")
}

/// The maximum length (bytes) of the ` boatramp.env=<hex>` cmdline fragment (U18).
/// The x86_64 kernel `COMMAND_LINE_SIZE` is 2048 bytes (incl. the NUL) and the base
/// cmdline + virtio-MMIO `device=` fragments already consume several hundred; cap the
/// env fragment well under that (1024) so a large env fails FAST at launch with a
/// clear error instead of being appended into an over-long cmdline the guest kernel
/// silently truncates — a cryptic boot failure. (The guest-secret env ultimately
/// wants an off-cmdline channel — MMDS/vsock — so it isn't world-readable in the
/// guest's `/proc/cmdline` at all; this bound guards the interim cmdline path.)
// Only the embedded VMM backend (x86_64 Linux, `backend` + `embedded`) uses it; unit-tested on
// every host.
#[cfg_attr(
    not(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "backend",
        feature = "embedded"
    )),
    allow(dead_code)
)]
pub(crate) const MAX_ENV_CMDLINE_LEN: usize = 1024;

/// Build the ` boatramp.env=<hex>` fragment and **reject** it if it exceeds
/// [`MAX_ENV_CMDLINE_LEN`]. The embedded VMM launch path uses this (rather than the
/// raw [`env_cmdline_fragment`]) so an over-large env surfaces as a clean launch
/// error, not a silent guest boot failure.
// Only the embedded VMM backend (x86_64 Linux, `backend` + `embedded`) uses it; unit-tested on
// every host.
#[cfg_attr(
    not(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "backend",
        feature = "embedded"
    )),
    allow(dead_code)
)]
pub(crate) fn env_cmdline_fragment_bounded(
    env: &std::collections::BTreeMap<String, String>,
) -> Result<String, String> {
    let frag = env_cmdline_fragment(env);
    if frag.len() > MAX_ENV_CMDLINE_LEN {
        return Err(format!(
            "workload env is too large for the kernel cmdline: the `boatramp.env=` \
             fragment is {} bytes (max {MAX_ENV_CMDLINE_LEN}); reduce the workload env \
             or the assembled cmdline would exceed COMMAND_LINE_SIZE and the guest \
             would fail to boot",
            frag.len()
        ));
    }
    Ok(frag)
}

/// Encode a workload's declared **ephemeral mounts** as a ` boatramp.tmpfs=<hex>`
/// kernel-cmdline fragment the guest init (`vminit`) decodes and mounts: a per-workload,
/// size-capped `tmpfs` at each declared path (the micro-VM analogue of the container
/// backend's ephemeral tmpfs mounts). The payload is the hex of the NUL-joined
/// `target\0size=<N>m\0…` pairs — a target followed by its `mount(2)` data option, so
/// `vminit` passes the option verbatim with no integer formatting in freestanding C. Hex
/// avoids cmdline quoting. Empty ⇒ empty string (no fragment).
///
/// The mount is best-effort in the guest (like the persistent-volume mounts there): the
/// mount point must exist on the read-only root, so this targets a path already present in
/// the image. The tmpfs is `nosuid,nodev` + the `size=` cap, so it is bounded and
/// non-escalating — multi-tenant-safe inside the guest.
pub(crate) fn tmpfs_cmdline_fragment(mounts: &[boatramp_types::compute::EphemeralMount]) -> String {
    if mounts.is_empty() {
        return String::new();
    }
    let mut blob = Vec::new();
    for m in mounts {
        blob.extend_from_slice(m.mount.as_bytes());
        blob.push(0);
        blob.extend_from_slice(format!("size={}m", m.size_mib.max(1)).as_bytes());
        blob.push(0);
    }
    let mut hex = String::with_capacity(blob.len() * 2);
    for b in blob {
        hex.push(char::from_digit(u32::from(b >> 4), 16).unwrap());
        hex.push(char::from_digit(u32::from(b & 0xf), 16).unwrap());
    }
    format!(" boatramp.tmpfs={hex}")
}

/// The maximum length (bytes) of the ` boatramp.tmpfs=<hex>` cmdline fragment. Shares the
/// kernel `COMMAND_LINE_SIZE` budget with [`MAX_ENV_CMDLINE_LEN`]; cap it the same so a huge
/// ephemeral-mount list fails FAST at launch with a clear error rather than silently
/// overflowing the cmdline into a cryptic boot failure.
// Only the embedded VMM backend (x86_64 Linux, `backend` + `embedded`) uses it; unit-tested on
// every host.
#[cfg_attr(
    not(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "backend",
        feature = "embedded"
    )),
    allow(dead_code)
)]
pub(crate) const MAX_TMPFS_CMDLINE_LEN: usize = 1024;

/// Build the ` boatramp.tmpfs=<hex>` fragment and **reject** it if it exceeds
/// [`MAX_TMPFS_CMDLINE_LEN`]. The embedded VMM launch path uses this so an over-large mount
/// list surfaces as a clean launch error, not a silent guest boot failure.
// Only the embedded VMM backend (x86_64 Linux, `backend` + `embedded`) uses it; unit-tested on
// every host.
#[cfg_attr(
    not(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "backend",
        feature = "embedded"
    )),
    allow(dead_code)
)]
pub(crate) fn tmpfs_cmdline_fragment_bounded(
    mounts: &[boatramp_types::compute::EphemeralMount],
) -> Result<String, String> {
    let frag = tmpfs_cmdline_fragment(mounts);
    if frag.len() > MAX_TMPFS_CMDLINE_LEN {
        return Err(format!(
            "workload ephemeral mounts are too large for the kernel cmdline: the \
             `boatramp.tmpfs=` fragment is {} bytes (max {MAX_TMPFS_CMDLINE_LEN}); reduce the \
             number or path length of ephemeral mounts",
            frag.len()
        ));
    }
    Ok(frag)
}

/// The conventional gateway for a `/24`: the `.1` of the guest's network.
fn gateway_ip(guest_ip: &str) -> String {
    match guest_ip.rsplit_once('.') {
        Some((net, _)) => format!("{net}.1"),
        None => guest_ip.to_string(),
    }
}

impl FcMachine {
    /// Assemble the machine config for `spec` on the allocated `resources`.
    ///
    /// Drives: the rootfs is the read-only root device; a writable ephemeral
    /// scratch is a second drive. The boot args use the spec's cmdline override
    /// or a sane default that brings up the guest IP.
    pub fn from_spec(spec: &ComputeSpec, resources: &MachineResources) -> Self {
        let boot_args = format!(
            "{}{}{}",
            spec.kernel_cmdline
                .clone()
                .unwrap_or_else(|| default_cmdline(&resources.guest_ip)),
            env_cmdline_fragment(&spec.env),
            tmpfs_cmdline_fragment(&spec.ephemeral_mounts),
        );
        Self {
            boot_source: BootSource {
                kernel_image_path: resources.kernel_path.clone(),
                boot_args,
            },
            drives: vec![
                Drive {
                    drive_id: "rootfs".to_string(),
                    path_on_host: resources.rootfs_path.clone(),
                    is_root_device: true,
                    is_read_only: true,
                },
                Drive {
                    drive_id: "scratch".to_string(),
                    path_on_host: resources.scratch_path.clone(),
                    is_root_device: false,
                    is_read_only: false,
                },
            ],
            machine_config: MachineConfig {
                vcpu_count: spec.vcpus.max(1),
                mem_size_mib: spec.mem_mib.max(1),
                smt: false,
            },
            network_interfaces: vec![NetworkInterface {
                iface_id: "eth0".to_string(),
                guest_mac: resources.guest_mac.clone(),
                host_dev_name: resources.tap_name.clone(),
            }],
        }
    }

    /// Render the config as the JSON Firecracker reads from `--config-file`.
    pub fn to_config_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("FcMachine serializes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_types::compute::RootSource;
    use std::collections::BTreeMap;

    fn spec() -> ComputeSpec {
        ComputeSpec::builder(RootSource::Rootfs("r".repeat(64)), 2, 512, 8080)
            .kernel("k".repeat(64))
            .entrypoint(vec!["/app".into()])
            .build()
    }

    fn resources() -> MachineResources {
        MachineResources {
            kernel_path: "/var/lib/boatramp/kernels/vmlinux".into(),
            rootfs_path: "/var/lib/boatramp/rootfs/abc.ext4".into(),
            scratch_path: "/var/lib/boatramp/scratch/vm1.ext4".into(),
            tap_name: "tap-vm1".into(),
            guest_mac: "02:00:0a:00:00:05".into(),
            guest_ip: "10.0.0.5".into(),
        }
    }

    #[test]
    fn builds_root_and_scratch_drives() {
        let m = FcMachine::from_spec(&spec(), &resources());
        assert_eq!(m.drives.len(), 2);
        assert!(m.drives[0].is_root_device && m.drives[0].is_read_only);
        assert!(!m.drives[1].is_root_device && !m.drives[1].is_read_only);
        assert_eq!(m.machine_config.vcpu_count, 2);
        assert_eq!(m.network_interfaces[0].host_dev_name, "tap-vm1");
    }

    #[test]
    fn default_cmdline_brings_up_guest_ip_with_dot1_gateway() {
        let m = FcMachine::from_spec(&spec(), &resources());
        assert!(m.boot_source.boot_args.contains("ip=10.0.0.5::10.0.0.1:"));
        assert!(m.boot_source.boot_args.contains("root=/dev/vda ro"));
    }

    #[test]
    fn cmdline_override_is_respected() {
        let mut s = spec();
        s.kernel_cmdline = Some("custom args".into());
        let m = FcMachine::from_spec(&s, &resources());
        assert_eq!(m.boot_source.boot_args, "custom args");
    }

    #[test]
    fn runtime_env_is_appended_as_a_hex_cmdline_fragment() {
        // Empty env ⇒ no fragment (the cmdline is unchanged).
        let mut s0 = spec();
        s0.kernel_cmdline = Some("base".into());
        assert_eq!(
            FcMachine::from_spec(&s0, &resources())
                .boot_source
                .boot_args,
            "base"
        );
        // `K=v\0` = bytes 4b 3d 76 00 ⇒ the hex `vminit` decodes back to `K=v`.
        let mut s = spec();
        s.kernel_cmdline = Some("base".into());
        s.env = BTreeMap::from([("K".to_string(), "v".to_string())]);
        assert_eq!(
            FcMachine::from_spec(&s, &resources()).boot_source.boot_args,
            "base boatramp.env=4b3d7600"
        );
    }

    #[test]
    fn env_cmdline_fragment_is_length_bounded() {
        // A modest env is accepted and byte-identical to the raw fragment.
        let small = BTreeMap::from([("K".to_string(), "v".to_string())]);
        assert_eq!(
            env_cmdline_fragment_bounded(&small).unwrap(),
            env_cmdline_fragment(&small)
        );
        // An env whose hex fragment would blow past MAX_ENV_CMDLINE_LEN is REFUSED
        // (fail fast) rather than silently overflowing COMMAND_LINE_SIZE at boot.
        let big = BTreeMap::from([("BIG".to_string(), "x".repeat(MAX_ENV_CMDLINE_LEN))]);
        assert!(env_cmdline_fragment(&big).len() > MAX_ENV_CMDLINE_LEN);
        assert!(env_cmdline_fragment_bounded(&big).is_err());
    }

    #[test]
    fn ephemeral_mounts_append_a_tmpfs_cmdline_fragment() {
        use boatramp_types::compute::EphemeralMount;
        // Empty ⇒ no fragment (the cmdline is unchanged / byte-identical to before).
        assert_eq!(tmpfs_cmdline_fragment(&[]), "");
        let mut s = spec();
        s.kernel_cmdline = Some("base".into());
        assert_eq!(
            FcMachine::from_spec(&s, &resources()).boot_source.boot_args,
            "base"
        );

        // `/x\0size=8m\0` ⇒ the init decodes back to a mount of `tmpfs` at `/x` with `size=8m`.
        s.ephemeral_mounts = vec![EphemeralMount::new("/x", 8)];
        let args = FcMachine::from_spec(&s, &resources()).boot_source.boot_args;
        let expect_hex = {
            let mut blob = Vec::new();
            blob.extend_from_slice(b"/x");
            blob.push(0);
            blob.extend_from_slice(b"size=8m");
            blob.push(0);
            blob.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        assert_eq!(args, format!("base boatramp.tmpfs={expect_hex}"));

        // Both env + tmpfs fragments coexist on the cmdline.
        s.env = BTreeMap::from([("K".to_string(), "v".to_string())]);
        let args2 = FcMachine::from_spec(&s, &resources()).boot_source.boot_args;
        assert!(args2.contains("boatramp.env="));
        assert!(args2.contains("boatramp.tmpfs="));
    }

    #[test]
    fn tmpfs_cmdline_fragment_is_length_bounded() {
        use boatramp_types::compute::EphemeralMount;
        let small = [EphemeralMount::new("/cache", 64)];
        assert_eq!(
            tmpfs_cmdline_fragment_bounded(&small).unwrap(),
            tmpfs_cmdline_fragment(&small)
        );
        // A mount list whose hex fragment blows past the cap is REFUSED (fail fast).
        let big: Vec<EphemeralMount> = (0..200)
            .map(|i| EphemeralMount::new(format!("/scratch/long/path/number/{i}"), 8))
            .collect();
        assert!(tmpfs_cmdline_fragment(&big).len() > MAX_TMPFS_CMDLINE_LEN);
        assert!(tmpfs_cmdline_fragment_bounded(&big).is_err());
    }

    #[test]
    fn config_json_uses_firecracker_keys() {
        let json = FcMachine::from_spec(&spec(), &resources()).to_config_json();
        for key in [
            "boot-source",
            "machine-config",
            "network-interfaces",
            "kernel_image_path",
            "vcpu_count",
            "host_dev_name",
        ] {
            assert!(json.contains(key), "missing {key} in {json}");
        }
    }

    #[test]
    fn vcpu_and_mem_floored_at_one() {
        let mut s = spec();
        s.vcpus = 0;
        s.mem_mib = 0;
        let m = FcMachine::from_spec(&s, &resources());
        assert_eq!(m.machine_config.vcpu_count, 1);
        assert_eq!(m.machine_config.mem_size_mib, 1);
    }
}
