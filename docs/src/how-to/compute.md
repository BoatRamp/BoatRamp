# Run a container or microVM

**For: operators & app developers**

A **compute workload** runs a long-lived server — a container image or a
microVM — behind a route, next to your static content and Wasm handlers. Use it
when a Wasm handler is not enough: an existing container image, a language
runtime, or code that needs a full OS. For the choice between a handler, a
container, and a microVM, see
[Compute: handlers vs containers vs microVMs](../explanation/compute-model.md).

Compute backends are Linux-only and capability-detected at startup: a container
backend where the host allows it, and a microVM backend where `/dev/kvm` exists.
Enable compute by adding a `compute:` section to `boatramp.cfg` (see the
[schema](../reference/boatramp-cfg.md#compute)).

## Provision a kernel

Every workload boots in a microVM, which needs a **kernel** as well as a root
filesystem. Supply a Firecracker-compatible uncompressed Linux kernel (`vmlinux`)
— build one, or use a released microVM kernel — provisioned once and shared across
every workload.

`--kernel` (like `--tar` / `--rootfs`) accepts any of three forms: a **local file**, a
**URL**, or a **blob hash** already in the store. Point it straight at a file or
URL and the CLI uploads it for you:

```sh
boatramp compute build web --image nginx:1.27 --kernel ./vmlinux --port 80
# or a URL:
boatramp compute build web --image nginx:1.27 \
  --kernel https://example.com/vmlinux-6.12 --port 80
```

To upload a kernel once and reuse its hash across commands, use
[`blob put`](../reference/cli.md#boatramp-blob):

```sh
boatramp blob put ./vmlinux
```

```text
1a2b3c4d…    # the content-address; pass it as --kernel 1a2b3c4d…
```

## The kernel and its trust

You do not have to pass `--kernel` on every workload. A node has a **fleet default
kernel** — a [dynamic setting](../reference/daemon-config.md) you change without a
restart. boatramp distributes a first-party signed microVM kernel
([`boatramp-vmlinux`](https://github.com/BoatRamp/boatramp-vmlinux/releases)); set
it up once by uploading the released `vmlinux` as a blob and pointing the default
kernel at that content hash:

```sh
# 1. fetch the signed release (kernel + its .sha256 + .sig) and upload the kernel as a blob
base=https://github.com/BoatRamp/boatramp-vmlinux/releases/latest/download
curl -fsSLO "$base/boatramp-vmlinux-x86_64"
curl -fsSLO "$base/boatramp-vmlinux-x86_64.sha256"
curl -fsSLO "$base/boatramp-vmlinux-x86_64.sig"
boatramp blob put boatramp-vmlinux-x86_64        # prints the blob hash == its sha256

# 2. point the fleet default at it (source = the blob hash; sha256 + sig from the release
#    artifacts, so this stays correct across releases)
boatramp config set compute.default_kernel "{
  \"source\": \"$(cat boatramp-vmlinux-x86_64.sha256)\",
  \"sha256\": \"$(cat boatramp-vmlinux-x86_64.sha256)\",
  \"sig\":    \"$(cat boatramp-vmlinux-x86_64.sig)\"
}"
```

`source` is the **blob hash** the backend stages (not the release URL). A workload
that omits `--kernel` uses this default. Changing it retargets **new** microVMs and
reboots; in-flight guests keep their kernel until they cycle.

The kernel is **verified before boot**, scaled by the [security posture](./security-posture.md):

- **Always:** the kernel bytes must hash to the pinned `sha256` — a mismatch never
  boots.
- **`multi-tenant` (strict):** the hash must be on the static
  `[compute].kernel_allowed_hashes` allow-list **and** carry a signature verifying
  against a static `[compute].kernel_signing_pubkeys` key. So an admin token can
  only *select* a kernel the host operator pre-vetted and signed — never introduce
  a new one.
- **`single-tenant` / `dev`:** a verified hash pin suffices.

boatramp ships a first-party signing public key built in, so the signed default
kernel it distributes verifies out of the box. `boatramp security explain` shows
the resolved kernel-trust bar.

### Kernels are per guest-arch (macOS `vmm-vz`)

The guest kernel matches the backend's guest architecture: the Linux/KVM embedded
VMM boots an **x86_64** `vmlinux`, while the macOS Virtualization.framework backend
(`vmm-vz`, Apple silicon) boots a raw **arm64** `Image`. An x86_64 kernel can't boot
an arm64 VM, so `[compute].kernel_allowed_hashes` is arch-scoped — an Apple-silicon
node trusts only `boatramp-vmlinux-aarch64` releases, an x86_64 node only the
`x86_64` ones — and `--kernel` / `compute.default_kernel` on macOS must point at an
arm64 kernel (the release's `boatramp-vmlinux-aarch64` asset, or any uncompressed
arm64 `Image`). Everything else — `--kernel`, the fleet default, verify-before-boot
— is identical. Under `single-tenant` / `dev` the content-hash pin alone suffices,
so `vmm-vz` runs with any operator-supplied arm64 kernel; the strict posture on
Apple silicon needs the signed `boatramp-vmlinux-aarch64` release (its hash is baked
into the arch-scoped allow-list on release). An operator-supplied arm64 kernel must
enable the **generic PCIe host + virtio-pci** (`CONFIG_PCI`, `CONFIG_PCI_HOST_GENERIC`,
`CONFIG_VIRTIO_PCI`): Virtualization.framework presents its virtio disk/net/console
over a PCIe host bridge, so a `CONFIG_PCI`-off kernel finds no devices and never boots.
The `boatramp-vmlinux-aarch64` release is built this way.

## Deploy a container image

`compute build` takes an OCI image reference, builds an ext4 root filesystem from
it, uploads it, and registers the workload in one step. It needs the `mke2fs`
tool (`e2fsprogs`) on the host and a kernel blob provisioned once.

```sh
boatramp compute build web \
  --image nginx:1.27 \
  --kernel <vmlinux-blob-hash> \
  --port 80 \
  --vcpus 1 --mem-mib 256 --replicas 2
```

```text
built ext4 rootfs from nginx:1.27 (1024 MiB) — blob sha256:1a2b…
workload web set: 2 replicas, port 80, isolation trusted
```

The scheduler places the replicas on nodes that advertise compute capacity and
reconciles them toward the desired count. Check status:

```sh
boatramp compute ls
```

```text
NAME  REPLICAS  PORT  ISOLATION  STATE
web   2/2       80    trusted    Healthy
```

## Pull from a private registry

An `--image` in a private registry pulls with a **sealed** credential — boatramp never
stores a registry username/password in `boatramp.cfg` or `project.cfg` in the clear. A
credential is `{username, password}`, sealed at rest with the same `[secrets]` key envelope
that seals a managed-DB credential, and unsealed host-side only at pull time. (The live
authenticated pull is on the `docker` backend; the native `container` backend cannot yet
apply a credential and refuses a private-image workload rather than pull it anonymously.)

**Project author (your own project).** Set a sealed credential in this project's secret
store, then reference it from the workload with `--pull-secret`:

```sh
# Seal the credential (the token never hits argv / shell history with --password-stdin):
printf '%s' "$GHCR_TOKEN" | boatramp compute registry-auth set ghcr-pull \
  --username acme-bot --password-stdin

# Reference it when setting the workload:
boatramp compute set worker \
  --image ghcr.io/acme/private-worker:1 --port 8080 --pull-secret ghcr-pull
```

List or rotate/remove credentials (the value is never shown):

```sh
boatramp compute registry-auth ls
boatramp compute registry-auth rm ghcr-pull
```

The credential is scoped to your project: a workload can only ever resolve a pull secret
from its **own** project, never another tenant's.

**Operator (node-wide fleet images).** An operator can map a registry host to a sealed
credential once, so every workload pulling from that host is authenticated without each
author setting a `--pull-secret`. Set the credential with System·Admin authority:

```sh
printf '%s' "$TOKEN" | boatramp compute registry-auth set fleet-ghcr \
  --username fleet-bot --password-stdin --operator
```

then map the host to it in `[compute].registry_auth` (a daemon setting):

```toml
[compute.registry_auth]
"ghcr.io" = "fleet-ghcr"
```

**Fail-closed.** A workload that references a credential which is missing or unauthorized
fails the pull **closed** — it is never silently downgraded to an anonymous pull. An
anonymous pull happens only when no `--pull-secret` is set AND no operator host entry
matches (a public image). A wrong/failed credential never echoes the token in an error.

> **Registry pulls are SSRF-screened — an internal/localhost registry is refused.** The
> image pull runs in the node process (root, on a tenant-controlled reference), so boatramp
> screens the registry host, the `WWW-Authenticate` auth realm, **and every redirect hop**
> against an SSRF block-list and requires **https**. Any name that resolves to a
> loopback, private (RFC-1918), link-local, CGNAT, ULA, or v4-mapped / 6to4 / Teredo /
> v4-compat IPv6, or multicast address is refused (the vetted address is pinned against
> DNS-rebinding; a legitimate blob→CDN redirect is re-screened and allowed). By default a
> **private registry reachable only on an internal/localhost address is refused** — host it
> on an externally-resolvable public address, preload the image into the node's local store
> and launch it with [`--pull-policy if-not-present`/`never`](#use-a-locally-loaded-image---pull-policy),
> or allow-list it (below).
>
> **Allow-list a trusted internal registry (`[compute].allow_private_registries`).** An
> operator can exempt NAMED private registries from the screen — an exact host and/or a CIDR:
>
> ```ron
> [compute]
> allow_private_registries: (
>     hosts: ["registry.internal"],   // this exact host only (precise)
>     cidrs: ["10.42.0.0/16"],        // any address in this range (coarse)
> )
> ```
>
> This is **operator** config only (System·Admin, node-side — never influenced by a tenant's
> image reference) and the screen stays **block-by-default**: an unset/empty allow-list
> refuses every non-global address, exactly as before. Cloud instance-metadata endpoints
> (`169.254.169.254` and the whole link-local range, Alibaba `100.100.100.200`, AWS IMDSv6
> `fd00:ec2::254`) stay **always blocked** even if a broad CIDR would contain them. A `cidrs`
> entry is **coarse** — any name a tenant image reference resolves into the range becomes
> reachable (an SSRF window across that range) — so prefer an exact `hosts` entry, or the
> narrowest CIDR. A malformed CIDR fails config load closed (the screen stays fully
> block-by-default until corrected).
>
> **Digest-pinned pulls are verified.** A `repo@sha256:…` or `@sha512:…` reference has its
> manifest and layer bytes hashed and checked against the pinned digest before boatramp
> trusts them (an unknown/malformed digest algorithm is rejected, not waved through), so a
> malicious or MITM registry cannot serve different bytes under a pinned reference.

## Use a locally-loaded image (`--pull-policy`)

By default boatramp **re-pulls** an `--image` from its registry on every launch. To run an
image that lives only in the node's **local** image store — a `nix dockerTools` tarball you
`docker load`'d, a `k3d image import`'d image, an air-gapped node — set a **pull policy** so
the backend reuses the local image instead of reaching for a registry:

```sh
# Load a locally-built image, then deploy it without any registry round-trip:
docker load < result            # nix dockerTools tarball -> acme/app:local
boatramp compute set app --image acme/app:local --port 8080 \
  --pull-policy if-not-present
```

| `--pull-policy` | Behavior | Equivalent |
| --- | --- | --- |
| `always` *(default)* | Re-pull from the registry every launch. | k8s `imagePullPolicy: Always` |
| `if-not-present` | Reuse a locally-present image; pull only when absent. | `IfNotPresent` |
| `never` | Require the image present locally; fail the launch if absent. | `Never` |

The policy is honored on both the **docker** and **Kubernetes** backends (on k8s it maps
straight to the pod's `imagePullPolicy`). A `--tar`/`--rootfs` source is staged from the
content-addressed blob store and never pulled, so the policy is moot there.

> **Tenancy caveat — prefer a digest.** A node's image store is **shared across every
> tenant** on that node. Keyed by a *mutable* `name:tag`, a locally-cached image is ambient
> state another tenant (or a stale earlier pull) can have populated with *different* bytes —
> so `if-not-present`/`never` reuse is only **sound** for a **digest-pinned** reference
> (`repo@sha256:…`, an immutable manifest). boatramp does not *refuse* a mutable-tag opt-in
> (a locally-built image often has no registry digest), but it **logs a warning** at
> `compute set` time. The default `always` is always safe. Pin by digest wherever you can:
>
> ```sh
> boatramp compute set app --image acme/app@sha256:1a2b… --port 8080 \
>   --pull-policy if-not-present      # sound reuse, no warning
> ```

## Choose the isolation level

`--isolation` decides which backend may run the workload:

| `--isolation` | Runs on | Use for |
| --- | --- | --- |
| `trusted` (default) | a container (shared kernel) or a microVM | your own images |
| `untrusted` | a microVM only (never a shared kernel) | third-party or tenant code |

```sh
boatramp compute build tenant-app --image ghcr.io/acme/app:1.4 \
  --kernel <vmlinux-blob-hash> --port 8080 --isolation untrusted
```

Under the strict `multi-tenant` security posture, shared-kernel (container)
compute is disabled, so every workload runs in a microVM regardless of
`--isolation`. See [Choose a security posture](./security-posture.md).

## Node networking: nftables anti-spoof (required for multi-tenant)

Every bridge-based compute backend — the microVM VMM taps and the native
`container` veths — shares one node bridge (`br-boatramp`), so a workload could
otherwise ARP- or source-IP-spoof a neighbor (including a co-located managed
Postgres) at layer 2. boatramp closes that by installing a **per-port nftables
anti-spoof filter** on each tap/veth, pinned to a deterministic per-IP guest MAC,
**before** the port joins the bridge (fail-closed — a port whose filter cannot be
installed never carries traffic).

The filter needs a usable `nft` (nftables) on the host. The node probes it once at
startup and gates on the [security posture](./security-posture.md):

| nftables | Posture | Behavior |
| --- | --- | --- |
| usable | any | Filter installed on every launch/restore (fail-closed if an install fails). |
| unusable | `multi-tenant` | **Every compute launch is refused** (fail-closed) — the node will not run a container/microVM without L2 isolation from its neighbors. |
| unusable | `single-tenant` / `dev` | A startup **WARN** is logged and launches proceed (operator-trusted). |

So **nftables is effectively required for multi-tenant compute**: install the `nft`
binary and grant the node `CAP_NET_ADMIN` (on NixOS, set
[`services.boatramp.compute = true`](./install.md#nix--nixos)), or run the node
single-tenant. A refused multi-tenant launch reports it plainly (see
[Diagnose compute issues](./diagnose-compute.md#launches-refused-nftables-anti-spoof-unavailable)).
The Kubernetes backend does not use this bridge — it isolates workloads with
[NetworkPolicies](#network-isolation-networkpolicy--cni) instead.

### Per-project isolation on the bridge

The same nftables gate also walls projects off from each other at layer 3. One table
(`bridge boatramp_iso`) governs every container veth and microVM tap on the bridge and
allows only:

- traffic between guests of the **same project** (any protocol);
- boatramp's own export/import clients reaching the one database they work on.

Everything else between guests is dropped: another project's container or microVM by IP
(TCP, UDP, ICMP, IPv6), and routing through the host to reach one. Nothing the host routes
INTO the bridge from another interface (a docker network, the uplink, an overlay) reaches a
guest either, except the replies to a connection the guest opened. Replies are matched by
connection tracking, which also reassembles fragmented packets before the rules see them.

Towards the host itself, a guest may reach only the services meant for it: the internal
DNS (and ping) on the bridge gateway, the configured binding-shim ports, and the node's
public edge ports. Any other port on any of the host's addresses is dropped (replies to
connections the host opened are unaffected); a second table, `inet boatramp_iso_host`, holds
these host rules. The table is rebuilt
from control-plane state on every reconcile tick, so it survives a node restart and drops
removed workloads; a guest is added to it before its port joins the bridge, and a launch
whose rules cannot be installed is refused. Every tick also checks that the tables are still
installed and complete (a firewall reload, `nft flush ruleset` or `nft flush table` removes
or empties them) and re-applies them. If the table fails to apply three times in a row,
every export/import grant is dropped (fail closed) and the node logs an alert. The reply
rules need bridge connection tracking (the `nf_conntrack_bridge` kernel module), which the
node checks once at startup: without it the export/import grants are left out entirely (fail
closed, so project export/import cannot reach its database), an error is logged and the
`boatramp_isolation_bridge_conntrack_missing` gauge is `1`. On NixOS, `compute = true` loads the module at boot
(`boot.kernelModules`); elsewhere, load it yourself (`modprobe nf_conntrack_bridge`, and list it
in `/etc/modules-load.d/`). The
`boatramp_isolation_*` metrics count these events. A released guest address's connection-tracking entries are
flushed in both directions of every connection, including the ones where the address only
appears as the replying side (`conntrack` from conntrack-tools; on NixOS `compute = true` puts
it on the path).

**Host port forwards (DNAT).** boatramp never installs a port forward to a guest itself; the
supported way to expose a workload is the site gateway (a `compute: "<workload>"` upstream, see
[Expose a container's HTTP port on a domain](#expose-a-containers-http-port-on-a-domain)). If you
add your own DNAT rule on the host:

- a guest reaching a host port that forwards to a guest of its **own project** works with
  nothing but the DNAT rule: boatramp source-NATs that hairpin to the bridge gateway, so the
  reply comes back through the host (the target guest sees the gateway as the client);
- a hairpin to a guest of **another project** is dropped;
- a DNAT to a guest from any interface other than the bridge (the uplink, a docker network, an
  overlay) is dropped by design: outside traffic reaches guests through the gateway, never by
  being routed into the bridge.

The hairpin source-NAT is a `nat` chain in the `inet boatramp_iso_host` table, so the kernel
needs inet-family NAT (Linux 5.2 or newer, with `nf_nat` and `nft_masq`). Where it is missing
the isolation tables fail to apply, and that fails closed like any other apply failure: launches
are refused and the node logs an alert.

It follows the anti-spoof posture above: enforced wherever nftables is usable; without
nftables a `multi-tenant` node refuses every launch anyway; a `single-tenant` / `dev` node
without nftables (one operator owns every project) runs without it and logs a warning.
The `docker` backend gets the same separation from its per-project networks (see
[Reach a sibling workload by name](#reach-a-sibling-workload-by-name-internal-dns)).

A [`tenant: shared` managed database](#reachability--tenancy) server is a guest of the
`default` project that these tables wall off from every other project; containers in any
project reach it only through the
[database relay](#the-database-relay-shared-managed-databases).

> **The microVM (`firecracker`/VMM) backend hard-requires `nft` under every posture.** Beyond
> the per-port anti-spoof filter above, the microVM backend also builds its guest **egress
> NAT** with `nft` (an `nft` NAT table per node). So even on a `single-tenant` / `dev` node a
> microVM has **no outbound connectivity** without a usable `nft` binary on the host `PATH`
> (the native `container` backend uses the same bridge but does not add the NAT table). Install
> `nftables` wherever the microVM backend runs — on NixOS, `services.boatramp.compute = true`
> pulls it in.

## The Kubernetes backend (boatramp on k8s)

When boatramp **runs as a pod** on Kubernetes/k3s — where k8s is already the
orchestrator — the microVM, native-container, and remote-docker backends don't
fit inside a pod. The **`kubernetes`** compute backend instead delegates
boatramp's own managed compute to **native k8s objects** through the in-cluster
API (using the serve pod's own ServiceAccount — the same in-cluster config the
[operator](./kubernetes.md) uses, no second credential):

| Compute spec | Kubernetes objects |
| --- | --- |
| Managed database / stateful | a `StatefulSet` (stable identity, the operand image) + a `Service` named for the workload (the `pg-<ident>` in-cluster DNS the sql-shim/bindings resolve) + a `PersistentVolumeClaim` on the default (or configured) `StorageClass` |
| Generic stateless workload | a `Deployment` + a ClusterIP `Service` |

All objects land in the serve pod's **own namespace**, which **must be a dedicated
compute namespace, distinct from the operator's release namespace** (see
*Dedicated namespace* below) — it holds the serve pod + its managed compute, never
the operator's Site/Function/TLS Secrets. PVCs on a CSI `StorageClass` are
snapshottable, resizable, and cross-node — so a managed DB's data has k8s-native
durability (no node-local volume caveat). A pod is shared-kernel, classified like
the container / docker backends, so the strict `multi-tenant` posture excludes it
from *strong-isolation* placement exactly as it excludes those — but when it IS the
node's backend (boatramp-on-k8s), the multi-tenant posture is still enforced on
every pod it launches: a tenant `cap_add` is **dropped**, the container root
filesystem is **read-only** (with writable `/tmp` + `/run` `emptyDir` scratch so a
stock image still boots, mirroring the docker backend's `/tmp`+`/run` tmpfs), and
per-workload **NetworkPolicies** isolate each workload's Service (see *Network
isolation* below).

**Selection.** The backend is used when it is explicitly pinned *or*
auto-detected in-cluster:

```sh
# Explicit (any of these):
boatramp serve --compute-backend kubernetes
BOATRAMP_COMPUTE_BACKEND=kubernetes boatramp serve
# …or in boatramp.cfg:  [compute]  backend: "kubernetes"
```

Left unset, the node still **auto-detects** an in-cluster environment
(`KUBERNETES_SERVICE_HOST` present + a mounted ServiceAccount token) and defaults
to the Kubernetes backend there. When the Kubernetes backend is used it is the
node's **sole** compute backend (the capability-detected docker / native-container
/ VMM backends are suppressed — they can't run inside a pod). It is only effective
in a build with the `k8s-backend` cargo feature (on by default in the released
binary; inert until selected).

**RBAC.** The serve pod needs a **least-privilege, namespace-scoped** `Role`
(never a `ClusterRole`) to manage its own workloads. The
[`boatramp-operator` helm chart](./kubernetes.md) ships it, gated on
`computeBackend.kubernetes.enabled` (off by default):

```yaml
computeBackend:
  kubernetes:
    enabled: true
    namespace: boatramp-compute            # DEDICATED namespace (see below) — not the operator's
    createNamespace: true
    serviceAccountName: boatramp-compute   # the serve pod runs as this SA
    createServiceAccount: true
```

**Dedicated namespace (F4).** The compute ServiceAccount holds namespace-wide
`create/patch/delete` on Secrets (it mints the per-workload credential `Secret`), so
it must **not** share a namespace with the operator's Site/Function/TLS Secrets. The
chart therefore creates the SA/Role/RoleBinding in a **dedicated** namespace
(`computeBackend.kubernetes.namespace`, default `boatramp-compute`) and **refuses to
render** if that equals the operator's release namespace (override only with
`allowOperatorNamespace: true`). When the operator deploys a compute-hosting cluster
(a `BoatRampCluster` with `spec.computeBackend`, created in that namespace), it runs
the serve pods under this SA and labels them `boatramp.dev/compute-consumer=true` —
see [Hosting managed compute](./kubernetes.md#hosting-managed-compute-boatramp-on-k8s).
Because the operator applies `spec.computeBackend.serviceAccountName` verbatim (and
k8s does not RBAC-gate a pod's *use* of a ServiceAccount), authority to create/edit a
`BoatRampCluster` is effectively ServiceAccount-selection authority in that namespace:
a `BoatRampCluster` is a **cluster-admin / infra** artifact and its write access must
**not** be delegated to tenant principals.

The Role grants only the verbs the backend uses on `statefulsets`/`deployments`
(apps), `services`/`persistentvolumeclaims`/`pods` (pods read-only), `pods/log`,
`pods/exec`, `networkpolicies`, and `volumesnapshots` — no wildcards and no
cluster-scoped grants.
The one secret authority is a **write-only** `secrets: [create, patch, delete]`
(no `get`/`list`/`watch`, so the token can neither enumerate nor read secret
*values*) for the per-workload credential `Secret` (below). For a non-helm install,
apply the equivalent `Role` + `RoleBinding` from the chart template by hand. The
cluster-scoped `StorageClass`/`VolumeSnapshotClass` are a separate operator step
(not granted to boatramp).

**Config knobs** (all under `[compute]`, each also
[env-settable](../reference/env.md#compute-backend)):

| Key | Purpose |
| --- | --- |
| `k8s_storage_class` | PVC `StorageClass` for managed-DB volumes (unset ⇒ the cluster default, which must allow volume expansion). |
| `k8s_retain_pvc` | Keep a managed DB's PVC on `stop` (default `true`). |
| `k8s_image_pull_secret` | Name of a `dockerconfigjson` `Secret` to attach to pods for a private registry (managed out-of-band; a per-project sealed pull credential is **refused** here). |
| `k8s_volume_snapshot_class` | CSI `VolumeSnapshotClass` for volume snapshot/restore (unset ⇒ a clean "unsupported"). |

With the backend selected, the managed-database experience is unchanged — declare
`databases:` and boatramp provisions the `StatefulSet`+`Service`+`PVC`, waits for
readiness, and injects the DSN — see
[Use a managed Postgres/MySQL](#use-a-managed-postgresmysql-from-a-compute-workload-a-real-dsn).
The database credential (and any workload env) is written to a per-workload
`Opaque` `Secret` (`<workload>-env`, deleted on teardown) and referenced from the
pod by `secretKeyRef`, so **no credential is a plaintext value in the
StatefulSet/Pod spec**. Launched pods are hardened (privilege escalation denied,
all Linux capabilities dropped, the runtime default seccomp profile, and no
auto-mounted ServiceAccount token); a managed DB runs **rootless** as the image's
DB user, so a one-shot minimal init container (root, only `CHOWN`) pre-owns the
data volume to that user — the k8s equivalent of boatramp's volume pre-chown on
the other backends.

### Network isolation (NetworkPolicy + CNI)

For every managed workload the backend applies **NetworkPolicies**: a namespace
**default-deny-ingress** (targeting every boatramp-managed workload pod) plus a
**per-workload allow** that admits ingress to that workload's pods only from
authorized consumers — a boatramp-managed sibling (`app.kubernetes.io/managed-by=boatramp`)
or the serve pod (`boatramp.dev/compute-consumer=true`) — on the workload's service
port. So a managed-DB `Service` is **not** reachable namespace- or cluster-wide; only
the serve pod and sibling managed workloads can reach it. (The operator stamps the
`boatramp.dev/compute-consumer` label on a compute-hosting cluster's serve pods
automatically — see [Hosting managed compute](./kubernetes.md#hosting-managed-compute-boatramp-on-k8s).)

> **HARD REQUIREMENT — a NetworkPolicy-enforcing CNI.** NetworkPolicy is only
> *enforced* by CNI plugins that implement it (Calico, Cilium, Antrea, Weave,
> Kube-router, …). On a **non-enforcing CNI** — notably **stock flannel** (the k3s
> default is flannel) — the apiserver still *accepts* these policies but **nothing
> enforces them**: they are silent no-ops and a managed-DB Service stays reachable
> namespace-wide. **Compute tenant isolation therefore depends on running a
> NetworkPolicy-enforcing CNI.** Under the multi-tenant posture boatramp logs a
> startup **WARN** stating this dependency (it cannot detect enforcement from inside
> a pod); verify your cluster's CNI enforces NetworkPolicy before hosting multiple
> tenants' compute. True per-*project* micro-segmentation (keying the allow on a
> project label) is a documented follow-up; today the allow is per-workload keyed on
> the managed-by/consumer labels.

## Set a workload from an existing source

`compute set` registers a workload from a **root-filesystem source** — exactly one
of, matched to the substrate you want:

- `--image <ref>` — an OCI image reference the runtime pulls (`docker` / `cloudflare`).
- `--tar <hash|file|url>` — a tar rootfs archive the native `container` runtime unpacks.
- `--rootfs <hash|file|url>` — a rootfs filesystem image (a block device; `ext4` by
  default) the `firecracker` micro-VM attaches.

```sh
# A registry image on the docker backend (e.g. a database):
boatramp compute set pg --image pgvector/pgvector:pg16 --port 5432 --env POSTGRES_PASSWORD=pw

# A pre-built ext4 rootfs + kernel on the micro-VM backend:
boatramp compute set api \
  --rootfs <rootfs-blob-hash> --kernel <vmlinux-blob-hash> \
  --port 8080 --replicas 3 \
  --entrypoint /usr/bin/api --env LOG=info
```

Inspect a workload's desired state:

```sh
boatramp compute get api
```

## No-ingress workers (`--port 0`)

`--port` is mandatory, but a workload that takes **no inbound traffic** — a pure bus
consumer, a cron-style loop, a background worker that only *reaches out* (to a `--bind`ed
store or the project bus) — has no port to serve. Pass **`--port 0`**: boatramp publishes
no host port and the gateway never routes to it. (There is no separate `--worker` /
`--no-ingress` flag; `0` is the no-ingress value.)

```sh
# A queue consumer with no HTTP surface:
boatramp compute set mailroom --image acme/mail-consumer:1 --port 0 \
  --bind messaging:deliver --bind blob
```

With no port there is nothing to probe, so the replica counts as healthy while its process is
up — a no-port consumer does not need a listener. (A workload that *does* declare a port must
be listening on it before it gets traffic; see [Expose an HTTP port](#expose-an-http-port-readiness).)

## Docker workloads: read-only root, writable root, and volumes

A docker (or native-container) workload runs **hardened** by default: a read-only
root filesystem, all Linux capabilities dropped, no privilege escalation, and a PID
cap. The idiomatic path for app writes is a **persistent volume**, not a writable
root — attach one (in-guest mount → named backing) via the API or a `project.cfg`
manifest, and the data persists across restarts.

For an image that insists on writing outside a declared volume, `--writable-root`
relaxes *only* the read-only-root default (every other hardening stays on):

```sh
boatramp compute set legacy-app --image acme/legacy:1 --port 8080 --writable-root
```

`--writable-root` is honored **only under the single-tenant security posture** — the
strict `multi-tenant` guard forces the hardened read-only root back on (and, being
shared-kernel, won't place the workload on docker at all). See
[Choose a security posture](./security-posture.md).

How the docker backend stores a volume is set by `[compute].docker_volume_mode`:
`named` (default) uses a daemon-managed `docker volume` (portable across daemons and
Docker Desktop / macOS); `bind` uses a host directory under
`<data_dir>/compute/volumes/<name>` (local daemon only). Either way the volume is
**node-local** — it is not part of the blob-snapshot durability story the microVM
backend's volumes get, and does not follow a workload across nodes.

### Ephemeral scratch mounts (`--mount`)

For **throwaway** scratch or cache space — a build dir, a render cache, a tmpfile
area — an **ephemeral mount** is the right tool, not a persistent volume. It is a
sized, RAM-backed `tmpfs` at a declared in-guest path, set up **fresh per replica**
and reclaimed when the workload stops (never persisted, never snapshotted — the
cheap counterpart to a persistent volume). Declare one (repeatable) with `--mount
<path>[:<size_mib>]`:

```sh
boatramp compute set builder --image acme/builder:1 --port 8080 \
  --mount /cache \            # 64 MiB (the default) at /cache
  --mount /work:512           # 512 MiB at /work
```

Each mount is `nosuid,nodev` and its `<size_mib>` becomes the tmpfs `size=` cap, so
it can never grow without bound; the pages are charged to the **workload's own
memory** (the container memory cgroup, or the micro-VM's guest RAM), so a mount is
bounded both by its explicit `size=` and by the workload's memory ceiling — size
your `--mem-mib` to cover the mounts you declare.

**This is the multi-tenant-safe way to get a writable path on the hardened
read-only root.** Unlike [`--writable-root`](#docker-workloads-read-only-root-writable-root-and-volumes)
and `--cap-add` (honored only single-tenant), an ephemeral mount is a per-workload
tmpfs inside the workload's own mount namespace that can never reach another tenant,
so it needs **no posture gating** — it is honored under **any** security posture, on
the container, Docker, and micro-VM backends alike.

The declarative surface is `ComputeSpec.ephemeral_mounts` in a `project.cfg`
`compute` spec (the same record `--mount` builds):

```ron
spec: (
    root: image("acme/builder:1"), vcpus: 1, mem_mib: 1024, port: 8080,
    ephemeral_mounts: [ ( mount: "/cache", size_mib: 64 ), ( mount: "/work", size_mib: 512 ) ],
),
```

Bounds, validated fail-closed at `compute set` **and** server-side at apply (a
violation is a `400`, never a silently dead mount):

| Rule | Value |
| --- | --- |
| Default size when `:<size_mib>` is omitted | **64 MiB** |
| Max size per mount | **8 GiB** (`8192` MiB); `0` is rejected |
| Max mounts per workload | **16** |
| Path | absolute, canonical, no `..`; **not** a reserved mount (`/`, `/proc`, `/sys`, `/dev`, `/tmp`, `/run`) |
| Collisions | no duplicate mount point, and no overlap with a persistent `volumes` mount at the same path |

On a **micro-VM** backend the mount point must already exist in the guest image
(best-effort); container backends honor any path. `compute build` does not take
`--mount` — ephemeral mounts are a `compute set` / manifest concern; declaring none
leaves the spec hash unchanged (an all-defaults spec round-trips byte-identically).

## Running a stock image that needs privileges (e.g. a database)

Because every capability is dropped, a stock image whose entrypoint runs as root and
then **`chown`s a data dir and drops to its own user** (the classic `postgres` /
`mysql` init) can't initialize on the shared-kernel backends out of the box — the
`chown` needs `CAP_CHOWN`/`CAP_FOWNER` and the privilege-drop needs
`CAP_SETUID`/`CAP_SETGID`. Two ways to make it work, cleanest first:

**Run it rootless (preferred).** Point the entrypoint at the image's own DB user with
`--user`, backed by a persistent volume boatramp pre-owns for that uid — the entrypoint
then skips both the `chown` and the privilege-drop, so it needs **no capabilities** and
works under **any** posture:

```sh
boatramp compute set pg --image postgres:16 --port 5432 \
    --user 999:999 --volume pgdata:/var/lib/postgresql/data
```

**Add back the capabilities (fallback).** For an image that won't run rootless,
`--cap-add` grants specific capabilities on top of the dropped-`ALL` default. It is
honored **only under the single-tenant posture** (the multi-tenant guard strips it,
same as `--writable-root`); on the native-container backend the caps are bounded by the
workload's user namespace:

```sh
boatramp compute set pg --image postgres:16 --port 5432 \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
    --cap-add SETUID --cap-add SETGID \
    --volume pgdata:/var/lib/postgresql/data
```

**Managed databases do this for you.** When a handler `sql` binding is sourced from a
database boatramp runs (see [Managed SQL](./handler-binding-sql.md#managed-sql-on-a-database-boatramp-runs)), boatramp applies a
privilege strategy automatically — no `--user`/`--cap-add` needed. The strategy is
`[compute].managed_db_privilege`: `rootless` (the default — run as the image's DB user
against its pre-owned volume, no capabilities, any posture) or `caps` (add the minimal
set; single-tenant only).

## Startup grace (slow-starting images)

A freshly launched replica gets a **startup grace**: the reconcile loop leaves a
still-unhealthy replica alone until the grace elapses, treating it as *starting* rather
than a broken launch to stop and relaunch. This keeps a slow-initializing image — a stock
database doing its first `initdb` — from being killed mid-init into a crash loop. Only
after the grace does a replica that is still unhealthy get stopped + relaunched (the
self-heal for a genuinely broken launch).

`--startup-grace-secs` sets it on any workload; omit it for the default (**30s**):

```sh
boatramp compute set worker --image acme/slow-boot:1 --port 8080 --startup-grace-secs 90
```

**Managed databases raise it automatically.** A managed co-located database uses a
larger per-engine default — **Postgres 60s**, **MySQL 120s** — because a stock database's
first boot runs `initdb` before it opens its port. Override it per binding with
`startup_grace_secs` (or the env var
`BOATRAMP_HANDLERS_SQL_DB_<NAME>_STARTUP_GRACE_SECS`); omit it for the engine default.

## Expose an HTTP port (readiness)

A workload with a `--port` is routed through the site gateway (`compute: <workload>` on an
upstream; see [Gateway](./gateway.md)). A replica gets traffic only once it is **ready**:

- **By default**, ready means the backend runs it **and its port accepts connections**. Every
  backend checks the port — including docker, which used to report a container healthy as soon
  as its process started, so a container was sent requests during the seconds before its app
  bound the port (each one a `502`).
- **With a readiness probe** (`readiness` in the spec, or the `--readiness-*` flags), the probe
  must pass as well. Point it at a cheap endpoint that answers only when the app can serve:

```sh
boatramp compute set web --image acme/web:3 --port 8080 \
  --readiness-http /healthz --readiness-interval-secs 2
```

```ron
compute: [
    (
        name: "web",
        spec: (
            root: image("acme/web:3"),
            vcpus: 1, mem_mib: 256, port: 8080,
            readiness: (
                http: "/healthz",       // GET; a 2xx/3xx answer passes. Omit `http` for a TCP check.
                interval_secs: 2,       // between probes while not ready (default 2)
                timeout_secs: 2,        // per probe (default 2)
                success_threshold: 1,   // consecutive passes before it is ready (default 1)
            ),
        ),
    ),
],
```

The probe runs from the node, against the same address the gateway proxies to.

**What changes for clients:**

- **No `502`s while a replica starts.** A request that finds no ready replica, while one is
  launched and inside its startup grace (or is waking from [scale to zero](./scale-to-zero.md)),
  is **held** until a replica is ready — up to 30 seconds — instead of failing. A freshly launched
  replica is probed every `interval_secs`, so held requests are released as soon as the app answers.
  Holding is bounded: a replica counts as starting for at most 10 minutes of its startup grace, at
  most 256 requests wait on one workload at a time (the rest get an immediate `502`), and once a
  hold for a starting workload has timed out, its requests are answered at once for the next 15
  seconds — a crash-looping workload does not park every request.
- **A replica that stops answering leaves the pool.** When its probe fails, the gateway stops
  sending it requests; it returns once the probe passes again. A replica that stays unready past
  its [startup grace](#startup-grace-slow-starting-images) is restarted, like any unhealthy
  replica — so probe an endpoint that does not depend on other services being up.

A workload that is genuinely down (no replica, or a failed launch) is not held: requests to it
still get an immediate `502`. Validation: a probe needs a non-zero `port`; the `http` path starts
with `/`; `interval_secs` is 1–300, `timeout_secs` 1–10, `success_threshold` 1–20. Probes run
concurrently from the node, off the reconcile loop, and one project holds at most 16 of the node's
64 probe workers, so a slow or unreachable endpoint of one workload never stalls another's. (This probe is
unrelated to a managed database's `readiness_gate`, which sets how far a database must be
provisioned before each surface uses it.)

## Run a command inside a workload (`compute exec`)

`compute exec` runs a one-off command inside a running workload replica, docker-exec
style — the practical way to run a migration, take a `pg_dump`, or drop into a shell
to debug. It is available on the **container** and **docker** backends (not the
microVM backend), and is gated by the server's `allow_compute_exec` security posture
knob (a `501` when it is off). Since 0.3.9.

Everything after `--` is the command's argv, so flags pass through untouched:

```sh
boatramp compute exec pg -- psql -U app -d appdb -c '\dt'
```

Pipe a file into the command's standard input with `--stdin` — the classic way to
apply a migration or restore a dump:

```sh
boatramp compute exec pg --stdin -- psql -U app -d appdb < migration.sql
boatramp compute exec pg --stdin -- pg_restore -U app -d appdb < dump.pgc
```

The command's stdout and stderr are printed and `boatramp` exits with the command's
own exit code. It runs against a live, healthy replica; there is no guarantee of
which replica for a multi-replica workload, so target a single-replica workload (a
managed database is one) for state-changing commands.

## Bind a workload to a managed data store (`--bind`)

A native compute workload (container/microVM/docker — not a wasm handler) can reach
the **same** per-site managed data stores a wasm handler sees through
`wasi:keyvalue`/`wasi:blobstore`/`wasi:messaging`/`sql`, via `compute set --bind
<kind>[:<name>][@<site>][=<ENV_VAR>]` (repeatable):

```sh
boatramp compute set app --image myapp:latest --port 8080 \
  --bind sql --bind kv:cache --bind blob:assets --bind messaging:deliver
```

| Kind | Reaches | Injected env |
| --- | --- | --- |
| `sql` / `sql:<name>` | The site's default database, or a named external one. | `BOATRAMP_SQL_URL` |
| `kv` / `kv:<bucket>` | The per-site `hkv/{site}/…` key/value store (default bucket, or one named bucket). | `BOATRAMP_KV_URL` |
| `blob` / `blob:<container>` | The workload's PRIVATE `hblob/{project}/_compute/{workload}/…` blob namespace (whole, or one named container); share a site's tape with `@<site>` — see below. | `BOATRAMP_BLOB_URL` |
| `messaging` / `messaging:<topic>` | BOTH halves of the project bus — publish AND consume (claim/ack/nack). | `BOATRAMP_MESSAGING_URL` |
| `invoke` | Compute → function calls. **Declared only** — it parses and round-trips, but no shim backs it yet, so no env is injected (Phase 3). | — |

The `sql` endpoint above is the libsql / hrana shim. When the `sql` target is a
**managed co-located Postgres/MySQL** database instead, boatramp injects a real
`postgres://` / `mysql://` **DSN** (operator-templatable) — see [Use a managed
Postgres/MySQL from a compute workload](#use-a-managed-postgresmysql-from-a-compute-workload-a-real-dsn)
below.

> **A `blob` binding is PRIVATE by default; share a site's tape with `@<site>`.** As of
> v0.73.0 a `blob` binding resolves to the workload's **own private namespace**
> `hblob/{project}/_compute/{workload}/…`, disjoint from every site's blob tape — a compute
> worker named like a site no longer silently shares that site's blobs. To deliberately
> share a site's tape, append `@<site>`: `--bind blob@mailroom` (whole site tape) or
> `--bind blob:assets@mailroom` (one container) resolves to `hblob/{project}/mailroom/…`, the
> exact objects a `wasi:blobstore` handler for that site sees. The site must exist in **this
> workload's own project** and you must hold its blob-write right; `compute set` rejects an
> unknown or cross-project site. (`@<site>` is blob-only.)
>
> **`kv` still uses the workload-name-as-site convention.** A `kv` binding resolves its
> namespace under **this workload's name** as the site-identity segment
> (`hkv/{project}/{workload}/…`), so a `kv`-bound worker shares a site's key/value store only
> when it is **named after that site**.

**Binding tokens survive a node restart with a `[secrets]` envelope.** A replica keeps running
when its node restarts (its container belongs to the runtime), and the node re-registers the
token the replica already holds, so it keeps reaching its bindings. That needs the node's token
key, which is stored sealed with the `[secrets]` envelope. Without one, the key changes at every
restart, and the node relaunches each shim-bound replica once after a restart, one replica per
reconcile pass and only while the rest of the workload is ready, logging why. Configure
`[secrets]` to avoid those relaunches. The same one-time relaunch happens for a replica whose
tokens came from a different key: one launched before 0.79, or one launched before the node's key
record was lost or replaced. A binding's scope is fixed when the replica launches; a changed
binding reaches a running replica only when it is relaunched (changing the spec relaunches it).

**Each binding needs its own env names.** A binding injects its endpoint as its kind's default
variable (the table above) and its token as that name plus `_AUTH_TOKEN`; a trailing
`=<ENV_VAR>` on `--bind` (`url_env` in a spec) names another. Only one value per name can reach
the workload, so `compute set` (and `PUT …/compute`, `apply`) **refuses** two bindings that would
inject the same name — several named `blob:<container>` binds without their own names, or a bare
`blob` beside a named one — and a binding whose name `env` also sets as a literal. Pick one:

```sh
# one env pair per container
boatramp compute set uploads --image app:1 --port 8080 \
  --bind blob:avatars=AVATARS_URL --bind blob:exports=EXPORTS_URL
#   → AVATARS_URL + AVATARS_URL_AUTH_TOKEN, EXPORTS_URL + EXPORTS_URL_AUTH_TOKEN

# or ONE namespace-wide binding that reaches every container of the workload's namespace
boatramp compute set uploads --image app:1 --port 8080 --bind blob
```

or template what each client reads from the named binding's variables
(`env: {"AVATARS_TOKEN": "{{blob.avatars.token}}"}` — see the template table below). A workload
stored by an earlier version with such a collision keeps running (the first value wins) and
raises the `compute_env_collision` node-health alert until you fix its spec.

A bare `kv`/`blob` (no `:<name>`) is **namespace-wide** — the workload can read/write
every bucket/container in its namespace; a bare `messaging` is
**project-bus-wide** (any topic). Name a target (`kv:cache`, `blob:assets`,
`messaging:deliver`) to confine the credential. Each shim binds only the host its
`[compute].<kind>_shim_url` names (the bridge gateway / loopback, never all
interfaces) — unset (the default), the corresponding `--bind` kind parses but
injects no env, so declaring it grants nothing until the operator configures the
shim. See [`kv_shim_url`/`blob_shim_url`/`messaging_shim_url`/`sql_shim_url` and
their `*_max_*_bytes` size caps](../reference/boatramp-cfg.md#compute) in the
config reference.

### Shim reachability from a docker workload

The `docker` backend runs every workload on a **per-project** bridge
(`boatramp-net-<project>`), so a container's `127.0.0.1` is its *own* loopback — not
the host — and with several projects there is no single bridge gateway to pin into
every guest. boatramp handles this automatically: at launch it adds
`host.docker.internal:host-gateway` to the container and rewrites any shim URL bound
on a host-local address (`127.0.0.1`, `localhost`, `0.0.0.0`, `::1`) to
`http://host.docker.internal:<port>`. `host.docker.internal` resolves — from *any*
per-project bridge — to the host's gateway IP, so the workload reaches the shims
wherever the operator bound them. A shim URL that already names a routable address
(the docker host-gateway IP `172.17.0.1`, a managed-DB DNS alias, or an external
endpoint) is left untouched.

The operator's only job is to bind the shims where that gateway lands — point each
`[compute].<kind>_shim_url` at the **docker host-gateway IP** (`http://172.17.0.1:<port>`,
the recommended least-exposure bind) or at `0.0.0.0`. The Linux bridge interface is
named with a boatramp-scoped prefix (`boatramp-<hash>`) so the host firewall can admit
the shim traffic on the boatramp bridges precisely — see [NixOS: open the compute
firewall](#nixos-open-the-compute-firewall) below. The `native container` and
`firecracker` backends share one bridge (`br-boatramp`, gateway `10.0.0.1`); point the
shim URLs there and the same firewall rule admits them.

**A shim port boatramp cannot hold fails closed.** Each shim claims its port when the node
starts. If another process already holds it, the shim renders no URL or token, a workload bound to
that kind is **not launched** (it waits, with the reason in `compute status`), and the node raises
the `port_unavailable` alert naming the shim and the port — whoever holds the port would otherwise
receive the workload's bearer token. The database relay's ports follow the same rule (see
[the database relay](#the-database-relay-shared-managed-databases)).

### NixOS: open the compute firewall

On a default-firewall NixOS host the INPUT chain DROPs the container→host:shim-port
packet, so a bridged workload can't reach its `--bind` shims until the host admits that
traffic. The module derives both the shim **env** (`BOATRAMP_COMPUTE_*_SHIM_URL`) and the
shim **firewall** rule from `services.boatramp.computeShimUrls` (plus `computeShimPorts`) —
**independent of `compute`**. Set the shim URLs and the module feeds them to the server
AND opens **only** their ports on the boatramp compute bridges (least privilege by default
— no separate port list to maintain). The rule is scoped to those bridges **only** — the
static `br-boatramp` and the per-project docker `boatramp-*` bridges — never the
LAN/public interface and never an unrelated docker `br-<hash>`.

`compute` is a **separate** switch and is **not** required for shim networking: it adds
the sandbox relaxation (ambient caps, `/dev/kvm`+`/dev/net/tun`, namespace/mount) that only
the **native** `container`/`firecracker` backends need. The **docker** backend runs through
the docker daemon and needs none of it, so a **docker-only node gets turnkey shim
networking with `compute = false`**, keeping the tight sandbox:

```nix
# Docker-only node: no `compute = true` — the docker backend needs no cap/sandbox relaxation.
services.boatramp = {
  enable = true;
  computeShimUrls = {
    # Bind host-side; the docker backend injects `host.docker.internal:<port>` into the
    # guest's `--bind` view, and the firewall admits these ports on the boatramp bridges.
    blob      = "http://0.0.0.0:8082";
    messaging = "http://0.0.0.0:8083";
  };
  # computeShimPorts = [ … ];   # add ports only for a shim URL set outside the module
  # computeTrustBridges = true; # opt out of port-scoping (trust all TCP on the boatramp bridges)
};
```

Add `compute = true` **only** when this node also runs the native `container`/`firecracker`
backends (it grants the caps + `/dev/kvm`/`/dev/net/tun` those backends require and brings up
the shared `br-boatramp` bridge):

```nix
# Native-backend node: compute relaxation PLUS the same computeShimUrls-driven shim networking.
services.boatramp = {
  enable = true;
  compute = true; # ambient caps + kvm/tun + namespace relaxation for native container/microVM
  computeShimUrls = {
    sql = "http://10.0.0.1:8083"; # the br-boatramp gateway
    kv  = "http://10.0.0.1:8084";
  };
};
```

With no `computeShimUrls`/`computeShimPorts`/`computeTrustBridges`, the firewall opens no shim
port (no bindings to admit) — regardless of `compute`. The
[database relay](#the-database-relay-shared-managed-databases)'s port range (`dbRelayPorts`,
default `15432-15531`) rides the same bridge-scoped rule whenever `dbRelay` is on (the default)
and the node is a compute host (`compute = true`, a local Docker daemon, or shim URLs). The shims stay unreachable
off-node: they are bound on a host-internal address (the bridge gateway / loopback, not a
public interface), and the firewall admits their port only on traffic arriving on the
boatramp bridges — so a LAN or internet peer is blocked at both layers.

> **Upgrade note.** The scoped docker bridge name is fixed when a per-project network is
> CREATED, so a `boatramp-net-<project>` that pre-dates the scoped bridge keeps docker's old
> `br-<hash>` bridge, which the firewall rule does not match — that workload's shim traffic is
> DROPped (fail-closed) until the network is migrated. This migration is now **automatic**: on
> launch, boatramp detects a stale unscoped bridge and, when the network has no attached
> containers, recreates it on the scoped bridge (its per-project isolation labels preserved). So
> a plain `compute restart` of a project's **last** workload migrates its network — the restart
> stops the old container (emptying the network) before launching the new one, which triggers the
> rebuild. A network that still has a live attached container is never torn down; cycle every
> workload on that project (stop them all, then relaunch) to migrate it.

## Use a managed Postgres/MySQL from a compute workload (a real DSN)

The `sql` binding above hands a **libsql / hrana** endpoint — the right shape for
the site's default per-site database, but not something an off-the-shelf
Postgres/MySQL driver can speak. When the `sql` binding instead targets a
**boatramp-managed, co-located Postgres or MySQL** database (a `databases:` entry
boatramp runs — see [Declare a managed database](./managed-databases.md)), boatramp
injects a **real `postgres://` / `mysql://` DSN** instead, so a stock app, ORM, or
migration tool with a standard driver Just Works — no boatramp shim or token to
understand.

The backend is **auto-detected** by the binding's target: a managed pg/mysql DB → a
real DSN; the per-site libsql default (or an external `url_env` database) → the
libsql shim endpoint + token, exactly as before.

### The default (simple case)

Declare the managed DB, then bind it by name. With no further configuration the
workload receives two env vars:

| Env var | What it holds |
| --- | --- |
| `BOATRAMP_SQL_URL` (or the binding's `url_env`) | the full **runtime** DSN — `postgres://<user>:<pass>@<host>:<port>/<db>` |
| the binding's `migration_url_env`, **only when you set it** | the **migration/DDL** DSN (the owner-role identity) |

The migration DSN is opt-in: a long-running replica does not carry the owner login unless
the binding names a `migration_url_env` (an app with a separate migration step). The
`{{sql.migration_dsn}}` template (below) reaches it either way.

```ron
// project.cfg (apply manifest)
(
  project: "acme",
  databases: [ ( name: "app", kind: postgres, size: medium, tenant: single ) ],
  compute: [
    ( name: "simertec",
      spec: (
        root: image("ghcr.io/acme/simertec:1"), vcpus: 1, mem_mib: 512, port: 8080,
        bindings: [ ( kind: sql, name: "app" ) ],
      ),
      replicas: 1 ),
  ],
)
```

The workload's env then carries (password redacted):

```text
BOATRAMP_SQL_URL=postgres://app:***@pg-acme_3f9c…:5432/appdb
```

#### Require SCRAM from the client (opt-in)

Set `require_auth: true` on a binding to append `?require_auth=scram-sha-256` to every
managed **Postgres** DSN it gets — the runtime DSN, the migration DSN, `{{sql.dsn}}` and
`{{sql.migration_dsn}}`. A client that enforces it then refuses a server that does not prove it
knows the password, so a server impersonating the database never collects it. It is off by
default because several common drivers reject the parameter. The managed servers themselves
already accept only SCRAM on network connections; this is a client-side check. For a
`tenant: shared` database, protection for every client, whatever its driver, comes from the
network side: containers reach it only through the [database relay](#the-database-relay-shared-managed-databases).

```ron
bindings: [ ( kind: sql, name: "app", require_auth: true ) ]
```

Tested in December 2026 with the then-current release of each, against a SCRAM server and a
server that asks for no password:

| Client | With `require_auth: true` |
| --- | --- |
| **Enforces it** (refuses a server that skips SCRAM): libpq 16 or newer (`psql` 16+; the psycopg2 / psycopg 3 binary wheels, which bundle libpq 17+; diesel on libpq 16+), pgx v5 (Go), postgres.js | turn it on |
| **Ignores it** (connects, checks nothing): sqlx 0.8 / 0.7 (also via SeaORM; 0.8 logs `ignoring unrecognized connect parameter key=require_auth`), node-postgres (`pg`), pgjdbc 42.7 | no effect |
| **Rejects it** (cannot connect): tokio-postgres 0.7 (`UnknownOption("require_auth")`; also deadpool-postgres, bb8-postgres), libpq 15 or older (`invalid URI query parameter`; also diesel on it, e.g. Debian 12), asyncpg and Go's lib/pq (`unrecognized configuration parameter`) | leave it off |

A MySQL DSN never
carries it: the common MySQL clients already refuse to send a password in cleartext by default
(`--enable-cleartext-plugin`, `allowCleartextPasswords=true`), so do not turn those on.

Rename the runtime var, and opt in to the migration DSN under a name of your choice:

```ron
bindings: [ ( kind: sql, name: "app",
              url_env: "SIMERTEC_DATABASE_URL",
              migration_url_env: "SIMERTEC_MIGRATE_URL" ) ]
```

### Operator-templatable env (the general mechanism)

The operator decides **exactly** what env the workload receives. The resolved
connection is exposed as **template variables** you reference from the workload's
own `env:` map (or `compute set --env K=V`); a value containing a `{{…}}`
placeholder is rendered **server-side** at launch and replaces the template:

| Variable | Value |
| --- | --- |
| `{{sql.host}}` | the managed DB's internal-DNS name; for a `tenant: shared` DB reached through the [database relay](#the-database-relay-shared-managed-databases), `<server>.shared.<dns_domain>` (with `transport: unix`, the socket directory `/run/boatramp/db`) |
| `{{sql.port}}` | the engine port (`5432` / `3306`); through the relay, the server's relay port |
| `{{sql.socket}}` | with `transport: unix` only: the socket path (`/run/boatramp/db/.s.PGSQL.<port>` / `.s.MYSQL.<port>`) |
| `{{sql.user}}` `{{sql.password}}` `{{sql.database}}` | the runtime role, its password, the database |
| `{{sql.dsn}}` | the ready-made runtime DSN |
| `{{sql.migration_user}}` `{{sql.migration_password}}` `{{sql.migration_dsn}}` | the migration/DDL identity |
| `{{sql.<name>.*}}` | the same for a *named* binding (e.g. `{{sql.analytics.host}}`) |
| `{{secret.<NAME>}}` | a sealed project secret, unsealed server-side |

```ron
env: {
  // one DSN with your own query params
  "SIMERTEC_DATABASE_URL": "postgres://{{sql.user}}:{{sql.password}}@{{sql.host}}:{{sql.port}}/{{sql.database}}?connect_timeout=10",
  // …or discrete libpq-style vars
  "PGHOST": "{{sql.host}}", "PGPORT": "{{sql.port}}", "PGUSER": "{{sql.user}}",
  "PGPASSWORD": "{{sql.password}}", "PGDATABASE": "{{sql.database}}",
  // …or a mix of DB parts, a static param, and a referenced sealed secret
  "APP_DSN": "postgres://{{sql.user}}:{{sql.password}}@{{sql.host}}:{{sql.port}}/{{sql.database}}?application_name=simertec",
  "STRIPE_KEY": "{{secret.stripe_key}}",
}
```

Always template the port (`{{sql.port}}`) rather than relying on the engine default: a
`tenant: shared` database is reached through the database relay on its own port, not `5432` /
`3306`. Managed servers serve plaintext on their private network, so leave `sslmode` at its
default (`prefer`) or set `disable`; `sslmode=require` cannot connect.

The DB password and any referenced secret are unsealed **server-side** at launch and
injected only into this workload's env; rendered secret values are never logged. A
hand-set **literal** env value (no `{{…}}`) is left untouched. A replica whose template can't
be fully rendered (an unknown placeholder, an unset secret, a database tenancy not provisioned
yet) is **not launched**: it waits, retried every reconcile pass, and `compute status` shows the
reason (`waiting for env template(s) to render: <VARS>`), so it never starts with a literal
`{{…}}`.

#### When a rendered value changes, the replica is relaunched

The env is rendered at launch. If what a running replica's bindings render changes afterwards
(a rotated credential or secret, a database that moved, a DSN that now goes through the
[database relay](#the-database-relay-shared-managed-databases)), the reconcile relaunches the
replica so it picks up the new values:

- the change must be seen on two consecutive passes (a transient lookup failure relaunches
  nothing);
- the new render must be complete and still provide every variable the replica was launched
  with (a binding that stopped resolving never takes a working replica down);
- one replica of a workload is relaunched at a time, and only once every other replica is
  healthy, ready and past its startup grace, so a multi-replica workload rolls without dropping
  more than one replica (a single-replica workload restarts, like a redeploy).

Only a digest and the variable names of the launch render are stored, never the values. A
replica started by a release without this record adopts its current render and is not
relaunched for it; a managed database server is never relaunched this way (its init env only
matters on first boot).

#### Guest-log secret redaction

boatramp forwards a workload's own stdout/stderr into observability — the per-container
file `<data_dir>/compute/logs/<id>.log` and the `boatramp::guest` tracing target (which
commonly ships to a central aggregator). A guest that prints its own environment (an
accidental `echo $DATABASE_URL`, a crash dump, a debug handler) would otherwise land its
injected credentials there. Because boatramp is the **injector**, it knows the exact
secret values and **redacts them out of the forwarded stream by default**: the resolved
`{{sql.*}}` managed-DB DSN/password, an unsealed `{{secret.<NAME>}}` / `boatramp:<name>`
value, an external-vault value, and managed-service-generated keys are each replaced with
`‹redacted›` in both sinks. Redaction is scoped by **provenance, not name**: only values
that came from a secret source are redacted — a hardcoded/literal env value
(`LOG_LEVEL=debug`) is never touched.

This is **defense-in-depth, best-effort** (mirroring CI masking like GitHub Actions
`::add-mask::` and GitLab masked variables), not the primary control — which remains
short-lived credentials and guests not printing secrets. It matches an **exact,
contiguous** occurrence of a secret value, and only values **at or above an 8-character
floor** — a short secret can't blanket-redact benign output. That floor applies to a
short `{{secret.<NAME>}}` value too: an operator-stored secret under 8 characters (a PIN,
a 6-char key) is **not** redacted, matching GitLab's refusal to mask a short variable;
treat such a value as unmaskable in logs (or lengthen it).

**Out of scope** (and *not* defended): a guest that base64/hex/URL-encodes a secret,
splits it across lines, or prints a derived substring — the exact-value match misses
those, as every CI masker does. One substring case to keep in mind: a client workload
collects its whole rendered **DSN** as one value, so a guest that prints the full
`$DATABASE_URL` is redacted, but a guest — or an ORM that logs connection parameters
individually — that prints the **bare password on its own** (a substring of the DSN,
never injected into that client as a standalone value) is **not** redacted there. (The
managed-DB *server* workload collects its `POSTGRES_PASSWORD` as its own value, so the
bare password is covered on the server side. If a client must print discrete connection
parts, inject them as discrete `{{sql.password}}` / `{{sql.user}}` env vars so each is a
redactable value in its own right.)

The opt-out is a **two-tier, admin-gated** control — never tenant-reachable at any tier:

1. **Node default** — `[compute].redact_guest_log_secrets` (env
   `BOATRAMP_COMPUTE_REDACT_GUEST_LOG_SECRETS`), default **on**. Setting it `false` forwards
   every workload's guest logs on the node unredacted. When off, nothing on the node is
   redacted and no per-project setting can re-enable it.
2. **Per-project admission gate** — `[compute].allow_per_project_redaction_override` (env
   `BOATRAMP_COMPUTE_ALLOW_PER_PROJECT_REDACTION_OVERRIDE`), default **off**. A per-project
   opt-out is honored **only** when this is on, so an operator can't opt a project out unless
   the node globally permits per-project overrides first.
3. **Per-project opt-out** — a System·Admin per-project record set with
   `PUT /api/compute/log-redaction/<project>` (`{"opt_out": true}`), read with `GET`, cleared
   with `DELETE`. Honored only under tier 2; when honored it forwards **that project's** guest
   logs unredacted — never another tenant's. A per-project opt-out can only ever *disable*
   redaction, never re-enable it past a node-global off.

The redaction decision is bound **at a replica's launch**. Changing a project's setting —
clearing an opt-out to re-enable redaction, or setting one to disable it — therefore takes
effect on each workload's **next (re)launch**, not retroactively: a replica already running
keeps the redactor (or lack of one) it was launched with, and logs already forwarded are not
re-processed. Stop and relaunch the project's workloads to apply the change immediately.

All three are **System·Admin** (node config for tiers 1–2; a node-global operator endpoint for
tier 3) — a tenant can never disable redaction of its own, or any other tenant's, logs.

### Reachability & tenancy

- **Host** is the managed DB workload's **internal-DNS name** (`pg-<ident>` — see
  [Reach a sibling workload by name](#reach-a-sibling-workload-by-name-internal-dns)),
  not a numeric IP, so the DSN survives a DB relaunch and re-resolves to the live
  healthy replica at connect time. It needs `compute.internal_dns` (on by default on
  the Linux container backend). **Port** is the engine's standard bridge port
  (`5432` / `3306`). A `tenant: shared` DB reached through the database relay is the
  exception: its host is `<server>.shared.<internal domain>` and its port the server's relay
  port (below).
- The DB is resolved for the workload's **own project** (from the workload key), so a
  workload can never compose another tenant's DSN — it is the same per-tenant database
  + credential a handler for that project's `sql.open("app")` would get.
- A **`tenant: shared`** managed DB runs one server under the reserved `default` project,
  holding one database per tenant project. Compute containers in **any** project reach their
  own tenant database through the [database relay](#the-database-relay-shared-managed-databases)
  on the node (on by default); the DSN names `<server>.shared.<internal domain>` and the relay
  port. With the relay off (`compute.db_relay = false`) only containers in the `default`
  project reach it.

### The database relay (shared managed databases)

A shared managed database server holds every tenant project's database, so no tenant's
container is put on its network. The server runs on its own network, and a container reaches
it only through the **database relay**: a small host-side process (`boatramp __db-relay`) that
listens on the compute bridges and forwards each connection that passes its checks.

**What a container sees.** Its DSN (`{{sql.dsn}}`, the binding's `url_env`) names
`<server>.shared.<internal dns domain>` (for example `pg.shared.boatramp.internal`) and the
server's relay port. The node's DNS answers that name with the container's own bridge gateway
(docker: an `ExtraHosts` entry, plus an unroutable IPv6 entry so a client never tries an
upstream resolver; native: the node's internal DNS), so the name never leaves the host. Each
shared server keeps one port from `compute.db_relay_ports` (default `15432-15531`) for good.

**What the relay checks, per connection:**

- **Who is calling.** The source address identifies the container: on docker, a container
  boatramp launched (by its labels) on the bridge the connection arrived on (the listener is
  bound to that bridge, with strict reverse-path filtering where the kernel allows it); on the
  native backend, the address the node allocated to that replica (the anti-spoof rules make the
  address trustworthy). An unknown source is refused.
- **Whether its project is a tenant** of that server. A project with no tenancy is refused.
- **Whether it logs in as itself.** Postgres: the startup packet's `user` and `database` must be
  the project's own; MySQL: the login `user`. Another tenant's database or user is refused,
  before any byte reaches the server (a Postgres server is not even dialled).
- **Whether the isolation it relies on is in force** (native: the per-project tables and every
  guest port's anti-spoof table; if they have been flushed, nothing new is admitted until a tick
  re-applies them; the relay trusts that answer for 6 seconds only) and whether its policy is
  fresh (the node pushes it every 2 seconds with a 20-second lease; a relay whose lease ran out
  refuses everything).
- **A per-project session cap** (`compute.db_relay_max_sessions_per_tenant`, default 256), and at
  most 20 Postgres cancel requests per project per second.

**The relay holds its whole port range.** From its start the relay listens on every port of
`compute.db_relay_ports` (a port with no server behind it refuses), so no other local process can
take one first and collect the logins sent to it. If it still cannot hold a server's port (it was
taken before the relay started), that server's consumers get **no DSN** and are not launched until
the relay holds it, and the node raises the `port_unavailable` alert naming the ports. To keep
unprivileged local processes off the range entirely, use a range below 1024 that the host serves
nothing on (the relay needs `CAP_NET_BIND_SERVICE`; the NixOS unit and the detached relay of a
node running as root have it). `require_auth: true` (above) adds a client-side check for drivers that support it;
it stays opt-in, because the relay's fail-closed port holding protects every driver and the
parameter breaks several common ones.

Removing a project's tenancy resets its open sessions within one tick. Every refusal is
counted (`boatramp_db_relay_refused_total{project,server,reason}`) and written to the audit log
(tracing target `boatramp::db_relay::audit`); accepted sessions, open sessions, bytes and
revocations have their own counters.

**TLS.** Postgres clients first ask whether the server speaks TLS (`SSLRequest`). The relay
always answers "no" itself, so it can read the startup packet: managed servers serve plaintext on
their private network anyway, so a client with `sslmode=prefer` (the default) continues in
plaintext, and one with `sslmode=require` fails, exactly as it would against the server
directly. **MySQL is different:** the stock `mysql` image serves TLS, and MySQL clients use it
when offered, so most MySQL sessions hide their login from the relay. Such a session is still
checked for its source and its project's tenancy, but not for the user (the server's password
check and grants still apply), and is counted in `boatramp_db_relay_uninspected_total`. The relay
does not strip TLS from the handshake: without TLS, MySQL 8's default authentication
(`caching_sha2_password`) needs an RSA key exchange many clients refuse.

**Over a Unix socket instead (`transport: unix`).** A binding can reach the relay without any
network path:

```ron
bindings: [ ( kind: sql, name: "app", transport: unix ) ]
```

The workload's container then gets its project's socket directory mounted read-only at
`/run/boatramp/db`; it holds one socket per shared server the project is a tenant of
(`.s.PGSQL.<port>` / `.s.MYSQL.<port>`). The injected DSNs point at it (Postgres
`postgres://user:pass@/db?host=%2Frun%2Fboatramp%2Fdb&port=<port>`, MySQL
`mysql://user:pass@localhost/db?socket=/run/boatramp/db/.s.MYSQL.<port>`), and `{{sql.socket}}`
is the socket path for composing your own. A connection on the socket counts as the project's
(the directory is mounted only into that project's containers, and nothing in it is writable from
a container); the login is still checked. Container backends with a local daemon only: a microVM,
or a docker daemon on another host, refuses the launch.

**Fail-closed cases.** If the relay is not running, containers cannot reach the shared server
(there is no other path). A remote docker daemon, rootless docker or Docker Desktop has bridges
the node cannot see, so the node runs no relay for it and its containers get no reach.

**Restarts.** The relay is a separate process, so restarting the node keeps every open session:
the restarted node adopts the running relay. A new boatramp version starts a new relay, which
takes over the listening ports (`SO_REUSEPORT`) while the old one finishes its open sessions and
exits. A host firewall flush does not break the path either: the server publishes no port, and
the relay reaches it directly on its network.

**Running the relay.** Without further setup the node starts the relay as a detached child (its
own process group, so stopping the node's process group leaves it running) and finds it again
after a restart. A node running as root starts it unprivileged, as a uid of its own: the
`boatramp-relay` system account if it exists — create it when you install boatramp:

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin --user-group boatramp-relay
```

— else a uid boatramp allocates once from 59200–59999 (one no account or group uses) and records
in `<data_dir>/compute/db-relay/relay-ids`. That range is inside the default `useradd` range, so
the recorded uid is checked again at every relay start: if an account has since been given it,
the relay is not started and the critical `db_relay_uid` alert says so (create the
`boatramp-relay` account, or remove the record). The relay keeps only `CAP_NET_RAW`
(interface-bound listeners) and `CAP_NET_BIND_SERVICE`, and owns only its control-socket
directory and the projects' socket directories; its log (`compute/db-relay/relay.log`) and the
rest of the node's files stay root's. The node also holds the relay's listening sockets, so a
relay that crashes or is replaced never frees its ports: connections wait for the next relay
instead of being refused, and no other process can take a port in between. After an upgrade the
old relay finishes its open sessions for up to an hour, then the node ends it (clients reconnect
through the new one).

Under an init system you can run it as its own service instead and point the node at its control
socket with `compute.db_relay_socket`: the node then only pushes the policy and never starts or
replaces it. The NixOS module does this for you: `services.boatramp.dbRelay` (on by default) runs
the `boatramp-db-relay` unit as its own `boatramp-relay` user and group (`boatramp __db-relay
--control /run/boatramp-db-relay/control.sock --group-access`; not restarted on a configuration
switch, so sessions survive it), gives the server's unit that group so it can reach the
group-accessible socket, shares the projects' socket root with the relay through the group (the
root is setgid `2711`, group `boatramp-relay`; project directories `0775`), shows the relay no
other part of the data directory, sets `compute.db_relay_socket`, and opens `dbRelayPorts` on the
compute bridges. It does so on any compute host: `compute = true`, a local Docker daemon
(`virtualisation.docker.enable`, a docker-only node included) or shim URLs (`computeShimUrls`);
on any other node it tells the server the relay is off, so the server never starts one of its
own. Elsewhere, do the same under your init (systemd, runit, s6, …): run the relay as
its own user with `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE` and `--group-access`, put the node's
user in the relay's group, make `<data_dir>/compute/dbsock` setgid to that group (`2711`), and
allow the relay port range from the compute bridges in your host firewall.

**Upgrading.** A shared server started by an earlier release stays where it is (on the default
project's network) and is not restarted for the upgrade; the node logs a warning, and the relay
reaches it there too. It moves to its own network at its next restart. Consumers an earlier
release launched keep the DSN they were launched with; restart them once onto the relay DSN before
the server restarts (see the [0.79 → 0.80 upgrade notes](./upgrade-boatramp.md#upgrading-079x--080x)).

### Dynamic per-replica credential

For a **`shared`**, non-default, project-scoped managed DB **served as the owner**
(`serve_as: owner` on the database) the runtime DSN carries a **dynamic, per-replica
role** minted at launch and dropped at stop. It logs in as itself but operates AS the
stable per-tenant owner role, so the app can run its own schema changes with the runtime
DSN and every object it creates is owned by that owner (dropping the replica's role never
orphans anything). The workload contract is unchanged — it still just reads a DSN from its
env — but the password is short-lived and scoped to that one replica. A container reaches the
`shared` server through the [database relay](#the-database-relay-shared-managed-databases), which
admits the per-replica role as one of its project's own logins.

Under the default `serve_as: non-owner`, the runtime DSN is the tenant's static
**non-owner** role: it reads and writes data (row-level security binds it) but cannot
create or alter tables. Run schema changes with the migration identity — set the binding's
`migration_url_env`, or use `{{sql.migration_dsn}}`. Every other cell (the default
tenant, a `single`-isolation DB, a bring-your-own `url_env` binding) keeps the static
per-tenant credential. The **migration/DDL** identity always stays the stable owner role.

## Templatable env for `kv`, `blob`, and `messaging`

The same `{{…}}` mechanism the managed DSN uses works for the other surfaces: each
`--bind` resolver contributes a `{surface}.*` namespace that the **one** render stage
expands server-side at launch (an operator value may interleave surfaces and sealed
secrets in a single string — `"{{kv.url}}?token={{kv.token}}"`). Every surface still
injects its back-compat default env (`BOATRAMP_<KIND>_URL` + `_AUTH_TOKEN`), so a
workload that templates nothing keeps working. The `{surface}.<name>.*` form also
answers for a named binding (e.g. `{{kv.cache.token}}`).

| Variable | Value |
| --- | --- |
| `{{kv.url}}` `{{kv.token}}` | the kv-shim base URL + the per-replica bearer token |
| `{{messaging.url}}` `{{messaging.token}}` | the messaging-shim base URL + the per-replica bearer token |
| `{{blob.url}}` `{{blob.token}}` | the blob-shim base URL + the per-replica bearer token (full R/W, via the HMAC shim) |
| `{{blob.endpoint}}` `{{blob.region}}` `{{blob.bucket}}` | direct-S3: the R2/Tigris endpoint, region, and bucket (= the container) |
| `{{blob.access_key}}` `{{blob.secret}}` `{{blob.session_token}}` `{{blob.prefix}}` | direct-S3: the short-lived STS key pair, session token, and key prefix (whole-container ⇒ empty) |

The kv/messaging/blob-HMAC tokens are per-replica bearers the shim mints at launch and
**revokes on stop** (they are registry-backed, never stateless — a token never outlives
its replica), so an off-the-shelf HTTP client in the container reaches exactly the
per-site `hkv/`/`hblob/` namespace or project bus a `wasi:*` handler sees.

### Direct-to-R2/Tigris for `blob` (the `AWS_*` convention)

When the node wires guest blob-upload minting and the workload binds a **named**
container (`--bind blob:<container>`), that binding ALSO gets short-lived S3
`TempCredentials` so an off-the-shelf S3 client (or the AWS SDK) talks **directly** to
R2/Tigris — no shim hop. The default env follows the AWS SDK convention:

| Default env var | From |
| --- | --- |
| `AWS_ENDPOINT_URL` | `{{blob.endpoint}}` |
| `AWS_ACCESS_KEY_ID` | `{{blob.access_key}}` |
| `AWS_SECRET_ACCESS_KEY` | `{{blob.secret}}` |
| `AWS_SESSION_TOKEN` | `{{blob.session_token}}` |
| `AWS_REGION` | `{{blob.region}}` |
| `BOATRAMP_BLOB_BUCKET` | `{{blob.bucket}}` (= the container) |

Notes:

- The HMAC shim (`BOATRAMP_BLOB_URL` + `_AUTH_TOKEN`, `{{blob.url}}`/`{{blob.token}}`)
  is **kept** alongside — it covers the full R/W namespace (the direct-S3 credential is
  write-scoped: `PutObject` + multipart).
- A **bare** `--bind blob` (no container) and any backend with **no real STS** (local
  `fs`/dev) fall back to the HMAC shim only — never a blank or partial credential.
- The `AWS_*` defaults are injected only when the workload has a **single** `blob`
  binding (multiple would make the unqualified `AWS_*` ambiguous — then template the
  named `{{blob.<container>.*}}` vars into whatever env each client reads).
- STS credentials are leased by a **wall-clock TTL** (the operator ceiling) rather than
  actively revoked on stop — AWS-style session credentials are stateless-verifiable, so
  they **let-expire**; a relaunch mints fresh ones. The HMAC token is the revoke-on-stop
  fallback.

## Reach a sibling workload by name (internal DNS)

A workload can reach another workload **in the same project** — or that project's
managed database — **by name**, without the control plane injecting a numeric
`ip:port`. boatramp runs a small DNS resolver on the compute bridge gateway and
points every container's `/etc/resolv.conf` at it, so a guest resolves a peer with
either the bare short name or its fully-qualified internal name:

- `web` — the bare workload name (the `search <project>.boatramp.internal` line in
  the container's resolv.conf completes it), or
- `web.acme.boatramp.internal` — the FQDN, `<workload>.<project>.<domain>`.

Either form resolves to the workload's **live, healthy replica IP** from the
current reconcile state. A managed database is a workload too, so an app container
in project `acme` can reach its co-located Postgres as `pg-<ident>` (or by the
short name of whatever `compute` its `sql` binding names) — the same address the
`sql` binding injects, now reachable by name.

Resolution is **isolated per project**. The resolver maps the querying container's
bridge IP to its `(project, workload)`, so a tenant is only ever told an address in
**its own** project:

- an internal name in another project → refused (never resolved across the tenant
  boundary),
- an internal name that currently has no healthy replica → `NXDOMAIN`,
- an external name (or a query from a source that is not a known co-located
  container) → forwarded to the upstream resolver.

External DNS keeps working: anything outside a project's internal namespace is
forwarded to `compute.dns_upstream` (default `1.1.1.1:53`).

It is **on by default** on the Linux container backend. Turn it off, point external
lookups at your own resolver, or rename the internal suffix with three knobs (all
[env-settable](../reference/env.md#compute-backend)):

```ron
// boatramp.cfg
compute: (
    internal_dns: true,             // default; false leaves the image's resolv.conf untouched
    dns_upstream: "1.1.1.1:53",     // where external names are forwarded
    dns_domain:   "boatramp.internal",
)
```

On the **remote-`docker`** backend the same name-resolution — and the same per-project
isolation — is provided by Docker's own embedded DNS instead of the bridge resolver above:
boatramp places every one of a project's workload containers on a **per-project user-defined
network** (`boatramp-net-<project>`, created on first launch) and attaches each with a network
**alias equal to its workload name**. A sibling in the same project then resolves `<workload>`
over Docker's built-in DNS (the default bridge has none — which is why a name-based managed-DB
DSN did not resolve on `docker` before v0.54.1). The network is **per-project**, so Docker's
inter-network isolation is the tenancy boundary: a container can resolve and reach only its own
project's workloads, never another project's, by name or by IP. The `compute.internal_dns`
knobs above apply to the native bridge resolver; the `docker` backend needs no configuration for
this. (Published-port host reach and the direct bridge-IP path for export/import are unchanged.)

Docker's own isolation rules disappear when the host's firewall is reloaded or flushed (`nft
flush ruleset`) and come back only when dockerd restarts. So boatramp installs its own guard on
the docker host — an nftables table, `inet boatramp_dkr_guard`, listing the bridge of every
docker network boatramp owns — that drops any new connection forwarded from one of those
networks to another. Traffic inside one network, to services on the host (the binding shims)
and out to the internet is not touched. The guard is checked every reconcile tick and
re-applied when it is missing or emptied (counted in `boatramp_isolation_reapplied_after_wipe_total`).
Under `multi-tenant` a launch is refused while the guard is not in force: on a local daemon the
node needs `nft` and `CAP_NET_ADMIN`; on a daemon whose bridges are not visible on this host (a
remote daemon, rootless Docker, Docker Desktop) boatramp cannot install it at all, so launches are
refused there unless you set `compute.docker_network_guard = "remote-acknowledged"` to vouch that
host's firewall cannot flush Docker's rules. `single-tenant` only warns. The
`boatramp_docker_network_guard_active{state}` gauge says which case holds (`active`,
`required-failing`, `single-tenant-warn`, `remote-acknowledged`).

Each per-project network draws a subnet from the Docker daemon's address pool; a network is
reclaimed when the project's last workload stops. On a host expected to run **many concurrent
projects** on the `docker` backend, size the daemon's `default-address-pools` (in
`/etc/docker/daemon.json`) for the peak number of simultaneously-active projects so new launches
never hit "all predefined address pools have been fully subnetted".

## Expose a container's HTTP port on a domain

A workload's `port` is reachable only on the node's compute bridge. To serve it on a
public hostname, point a gateway upstream at the workload (`compute: "<workload>"`): the
gateway then routes to the workload's live, healthy replicas, follows them across
restarts, and wakes a scaled-to-zero workload. The example below serves a container that
listens on port `8090`, uses a managed Postgres under its own env var name, pulls from a
private registry and reads one sealed secret, on `cad.example.com`.

```ron
// apply.cfg
(
    project: "tokenfield",
    databases: [ ( name: "app", kind: postgres, size: medium ) ],
    compute: [
        ( name: "cad",
          spec: (
            root: image("ghcr.io/example/cad:1"), vcpus: 2, mem_mib: 1024,
            port: 8090,                       // the port the container listens on
            pull_secret: "ghcr-pull",         // a sealed {"username","password"} project secret
            bindings: [ ( kind: sql, name: "app", url_env: "CAD_DATABASE_URL" ) ],
            env: { "CAD_SIGNING_KEY": "{{secret.cad_signing_key}}" },
          ),
          replicas: 1 ),
    ],
    sites: [
        ( name: "cad", path: "public",
          routing: (
            // The project-tier gateway: an upstream may target this project's own workload.
            gateway: (
              upstreams: {
                "cad": (
                  compute: "cad",
                  // Take a replica out after 3 straight failures; retry a body-less request once.
                  passive_health: ( max_fails: 3, fail_timeout_ms: 10000 ),
                  max_retries: 1,
                ),
              },
              routes: [ ( match: "/**", upstream: "cad" ) ],
            ),
          ) ),
    ],
)
```

The forwarded `Host` is rewritten to the upstream's own address by default
(`preserve_host` off); set `preserve_host: true` only for a backend that routes by the
public hostname. An operator can declare the same upstream on a site with
`boatramp gateway upstream add cad --compute cad` (see
[Load-balance & proxy upstreams](./gateway.md#proxy-a-route-to-a-compute-workload)).

Then, in this order:

```sh
export BOATRAMP_PROJECT=tokenfield

# 1. Create the project first: the secret commands below answer
#    "no project `tokenfield`; create it first" until it exists.
boatramp project create tokenfield

# 2. Seal every secret the manifest references BEFORE the first apply.
printf '%s' "$GHCR_TOKEN" | boatramp compute registry-auth set ghcr-pull \
  --username example-bot --password-stdin
boatramp secrets set cad_signing_key --stdin < signing.key

# 3. Apply.
boatramp apply -f apply.cfg

# 4. Attach the domain to the site.
boatramp domain add cad.example.com --site cad
```

Things to know:

- **Seal secrets before you apply.** A `{{secret.<NAME>}}` whose secret does not exist
  yet is not rendered: the container starts with the literal `{{secret.…}}` text in that
  var and the node logs a warning — never a half-filled value. A missing pull secret fails
  the pull closed. If you sealed late, restart the workload after sealing.
- **`domain add` finishes in one step when the name already points here.** If
  `cad.example.com` already resolves to this node's edge, the command verifies and
  attaches it immediately; otherwise it prints the challenge to complete (see
  [Attach a custom domain](./custom-domain.md)). The attached host then gets a
  certificate the way your node issues them (see
  [Get an automatic certificate](./acme-cert.md)).
- **A (re)start does not open a `502` window.** A new replica gets traffic only once its
  port accepts connections, and requests that arrive while it starts are held rather than
  answered `502`. If the app binds its port before it can serve HTTP, add a readiness probe
  (`readiness: (http: "/healthz")`) so traffic waits for a real answer; see
  [Expose an HTTP port](#expose-an-http-port-readiness).

## Known constraints

- **Compute is leader-node-only for now.** The control plane schedules and
  reconciles workloads, but a workload's replicas and its managed database do not
  yet span cluster nodes — a workload's endpoints are node-local bridge IPs on the
  node that runs it. Run compute (and managed databases) on a single node, or on
  the cluster leader, until multi-node replica spreading lands.
- **Workload names must give distinct replica ids.** A replica's id joins project,
  workload and replica with `-` (the `default` project's are just `<workload>-<n>`), so a
  new workload whose ids would equal an existing one's — project `acme-prod` workload `web`
  next to project `acme` workload `prod-web`, or project `pg` workload `shared` next to the
  `default` workload `pg-shared` — is refused (also on import and sync); pick another name.
  Outside the `default` project, names whose ids would start with `bramp-db-` are reserved
  for managed-database servers.
  Workloads an older release let collide are named in the node's error log every reconcile
  tick until one is renamed. Long ids, and interface names, are shortened with a SHA-256
  digest; containers an older release started keep their old names until relaunched.
- **Internal name resolution is within a project.** By design, a name resolves only
  inside the querying container's own project — there is no cross-project name
  resolution. That is the tenant-isolation boundary, not a limitation to work
  around; to share a service between projects, front it with a route.

## Manage persistent volumes

Unregistering a workload (`compute rm`) stops its replicas on the next reconcile pass (each is
stopped, its shim tokens released and its dynamic database credential revoked, then forgotten);
`project rm --force` waits for that before purging the project. A replica instance that no record
or workload claims any more (left by an older release, or whose records were lost) is stopped by a
backstop sweep once unclaimed for 5 minutes, when this node can prove it is its own; a docker
container launched by 0.79 or 0.80 is reported instead (the `unclaimed_instances` alert) unless
`compute.reap_unclaimed_legacy = true`.

Unregistering a workload leaves its **persistent volume** on disk, so its
data survives an accidental delete and a re-`set`. List what's on the node and reclaim a
volume you no longer need:

```bash
boatramp compute volume ls
```

```text
NAME                  SIZE    IN-USE
pg-acme_3f9c…         214 MiB yes
old-cache             12 MiB  no
```

`IN-USE` marks a volume still referenced by a registered workload's active spec.
Removing one of those would pull data out from under a running (or relaunching) replica,
so `rm` refuses it:

```bash
boatramp compute volume rm old-cache          # ok — orphaned
boatramp compute volume rm pg-acme_3f9c…       # refused: in use
boatramp compute rm pg-acme_3f9c… && \
  boatramp compute volume rm pg-acme_3f9c…     # the safe order
```

Pass `--force` to remove a still-referenced volume anyway (disposable data only — it
will be re-created empty on the next launch).

## Next steps

- [Scale compute to zero](./scale-to-zero.md) when a workload is idle.
- [Load-balance & proxy upstreams](./gateway.md) to route traffic to it.
