# boatramp.cfg schema

`boatramp.cfg` is the server config, read by `boatramp serve`. It is
[RON](https://github.com/ron-rs/ron) (or JSON — see `--format`). Every value can also be set
as an environment variable or a flag, which take precedence. The whole file is optional —
`serve` runs with defaults without it.

```sh
boatramp serve --config boatramp.cfg
```

Precedence for any value: **explicit CLI flag > environment variable > `boatramp.cfg` >
built-in default** — one layered resolver (see [the configuration
model](../explanation/config-model.md)).

The same `BOATRAMP_*` variables resolve this config for **every** subcommand, not just
`serve`: the offline operations (`boatramp migrate`, `boatramp blob …`, `boatramp token …`)
now honor them too, so e.g. `BOATRAMP_BLOBS` / `BOATRAMP_S3_BUCKET` configure `blob migrate`
with no config file. Run [`boatramp config
dump`](../explanation/config-model.md#inspecting-the-resolved-config) to print the resolved
config (secrets redacted). A malformed value (bad number/enum/address, or a `[cluster]` with
no `listen`) fails loudly at startup rather than defaulting silently.

**Unknown keys are refused (v0.78+).** A key the schema does not know, in any section and at
any depth, fails the load and names its section, with a did-you-mean for a likely typo (for
example `unknown key "control_lisen" in [serve] (did you mean "control_listen"?)`). Before 0.78
most sections silently ignored such a key, so a misspelled setting simply never took effect.
Check a file offline, listing every unknown key at once, with
[`boatramp config check`](./cli.md#boatramp-config):

```sh
boatramp config check --config boatramp.cfg
```

An unknown `BOATRAMP_*` environment variable is not a config key: the resolver reads only the
variables it maps, and ignores any other.

Top-level sections, all optional:

| Section | Purpose |
| --- | --- |
| `serve` | Bind address, data dir, auth keys, upload limits. |
| `security` | Operator security posture (profile + per-knob overrides). |
| `secrets` | Envelope encryption for cert private keys at rest. |
| `handlers` | Wasm handler runtime (needs the `handlers` feature). |
| `cluster` | Self-hosted Raft cluster (needs the `cluster` feature). |
| `overlay` | Forward-flow serve roles — relay/ingress + egress/terminator (needs the `overlay` feature). |
| `compute` | Container / microVM execution backends. |

## `serve`

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `addr` | socket address | `127.0.0.1:8080` | Bind address. Env `BOATRAMP_ADDR`. |
| `control_listen` | enum | — | Opt-in: serve the whole **control surface** (`/api` + the console + `/mcp`) on a **separate listener** (a dedicated TCP address, e.g. a mesh IP, or a local unix socket) instead of merged with the public vhosts. Absent ⇒ the control surface stays on the public `addr` listener (unchanged). Fails closed if the dedicated listener can't bind. File-only. See [`serve.control_listen`](#servecontrol_listen). |
| `data_dir` | path | `./data` | Root for the filesystem blob + KV backends. Env `BOATRAMP_DATA_DIR`. |
| `auth_root_private_key` | `"<alg>:<hex>"` | — | Root signing key: this node verifies **and** mints tokens. Env `BOATRAMP_AUTH_ROOT_PRIVATE_KEY`. |
| `auth_root_public_key` | `"<alg>:<hex>"` | — | Root verify key: this node verifies only, cannot mint. Env `BOATRAMP_AUTH_ROOT_PUBLIC_KEY`. |
| `bootstrap_secret` | string | — | Single-use secret enabling `token bootstrap`. Prefer the env var / flag so it is not written to disk. Env `BOATRAMP_BOOTSTRAP_SECRET`. |
| `signer` | signer enum | — | External signer (KMS/HSM/Vault) in place of an in-process key. See [below](#servesigner). |
| `max_upload_bytes` | integer | unlimited | Reject blob uploads larger than this. |
| `default_site` | string | — | Site served for a `Host` matching no domain, instead of `404`. |
| `protect_previews` | bool | `false` | Require a control-plane token to view `/_deploy` previews. |
| `drain_delay_secs` | int | `5` | Graceful-drain hold (seconds) on `SIGTERM`/Ctrl-C before listeners close: `/readyz` flips to `503` (not `/healthz`), then the node keeps accepting for this long so an Anycast/ECMP load balancer health-gated on `/readyz` withdraws it before it stops accepting — no rolling-restart connection blip. `0` disables the hold. Flag/env `--drain-delay` / `BOATRAMP_DRAIN_DELAY`. See [Anycast VIP](../how-to/anycast-vip.md). |
| `anycast_node_id` | int (0–255) | — | Per-node QUIC Connection-ID node id, encoded in byte 0 of every CID so an Anycast-aware L4 load balancer can steer each HTTP/3 connection back to its owning node. Absent ⇒ quinn's default random CIDs (correct for a single / non-Anycast node). `http3` feature. Flag/env `--anycast-node-id` / `BOATRAMP_ANYCAST_NODE_ID`. See [Anycast VIP](../how-to/anycast-vip.md#http3-over-anycast-quic). |
| `http3_advertise` | bool | `true` | Advertise HTTP/3 to clients via `Alt-Svc`. Set `false` behind a plain Anycast VIP with no QUIC-aware CID steering so clients stay on HTTP/2 over TCP. `http3` feature. Flag/env `--http3-advertise` / `BOATRAMP_HTTP3_ADVERTISE`. |
| `pop_origin` | string | — | The fleet's canonical public origin (e.g. `https://cp.example.com`) a per-request proof-of-possession must bind (`aud`). Required for holder-bound (`cnf`/PoP) tokens; compared against the proof, never a `Host`/`X-Forwarded-*` header. Env `BOATRAMP_POP_ORIGIN`. See [PoP-bind a token](../how-to/pop-tokens.md). |
| `blob_notify_tier` | `dry-run` \| `provision` \| `verify-only` \| `refuse` | — | Cloud blob-change notification provisioning tier for `blob` triggers on a cloud object store (S3→SQS / GCS→Pub/Sub / Azure→Event Grid). Absent ⇒ no provisioning (blob triggers work only on a self-watching backend like `fs`). See [Cloud blob triggers](../how-to/functions.md#cloud-blob-triggers-auto-provisioning). |
| `blob_notify_account_id` | string | — | Scopes the provisioned notification pipeline: the **AWS account id** (S3 queue policy) or **GCP project id** (GCS topic + notificationConfig). Unused by Azure (the queue shares the account's shared-key auth). |
| `s3_credential` | table | — | Node-level base S3 credential sourced from the sealed `[secrets]` store (shared by the S3 blob backend and the AWS ingress minter). See [`serve.s3_credential`](#serves3_credential-v061). |
| `resumable_export_dir` | path | — | Node-local base directory for **resumable** project export/import (`POST /api/project-export?resumable=<dir>`). A resumable export writes a member-object directory `<resumable_export_dir>/<dir>` (each member `.part`-then-rename, SHA-verified) so a dropped export/import resumes instead of restarting; the `<dir>` is confined to this base (an absolute/`..`-escaping name is refused). Absent ⇒ resumable export/import is unavailable (`?resumable=` is refused). |
| `blob_fallback` | table | — | A read-only secondary blob backend for a zero-downtime backend switch. See [`serve.blob_fallback`](#serveblob_fallback-v062). |
| `s3_ingress_addr` | socket address | — | Bind for the dedicated S3-upload ingress listener; see [S3 upload ingress](#serves3-upload-ingress-v059). |
| `s3_ingress_secret_file` | path | — | On-node HKDF root for the local S3 ingress face; see [S3 upload ingress](#serves3-upload-ingress-v059). |
| `s3_ingress_public_url` | string | — | Public base URL a minted upload credential embeds; see [S3 upload ingress](#serves3-upload-ingress-v059). |
| `s3_ingress_mint_max_ttl_secs` | int | `3600` | Operator ceiling on a minted upload credential's TTL; see [S3 upload ingress](#serves3-upload-ingress-v059). |
| `s3_ingress_mint_max_bytes` | int | — | Operator ceiling on a minted credential's object-size cap; see [S3 upload ingress](#serves3-upload-ingress-v059). |
| `s3_ingress_cloud` | table | — | Cloud-brokering identity for the ingress minter (upload direct to a cloud store). See [`serve.s3_ingress_cloud`](#serves3_ingress_cloud-v059). |
| `s3_ingress_containers` | list | `[]` | Per-container policy for the **local** S3-ingress face (CORS allow-list + size/concurrency/GC caps), keyed by `(project, site, container)`. Empty ⇒ same-origin-only CORS + global default caps. See [`serve.s3_ingress_containers`](#serves3_ingress_containers). |
| `blob_backends` | map | — | Per-project blob object-store backends (`[serve.blob_backends.<project>]`). See [`serve.blob_backends`](#serveblob_backends). |
| `console` | table | — | The embedded web management console's static baseline (`console` feature). See [`serve.console`](#serveconsole). |
| `kv` | table | — | Control-plane SlateDB KV durability cadence + shutdown budget. See [`serve.kv`](#servekv). |
| `listeners` | map | — | Host-owned inbound-TCP listeners (`[serve.listeners.<name>]`; `tcp-listener` feature). See [`serve.listeners`](#servelisteners). |
| `on_demand_tls` | table | — | Per-SNI on-demand ACME certificate issuance for **other** (tenant) domains — **Concept 2**, distinct from how the node gets its own cert. See [`serve.on_demand_tls`](#serveon_demand_tls). |
| `control_plane_tls` | list | `[]` | Per-control-plane-domain ACME **challenge override** (**Concept 1**): a `{ domain, challenge }` list letting each `--acme-domain` be obtained via `dns-01` or `tls-alpn-01`, overriding the node-wide `--tls` default. Empty ⇒ every domain uses the `--tls` default. `acme-dns` feature. See [`serve.control_plane_tls`](#servecontrol_plane_tls). |
| `dns_publish` | table | — (off) | Host-held DNS provider backing the guest **`dns-publish` WRITE** capability (cap-req #24/#25). **Absent ⇒ no provider is wired ⇒ every guest `dns-publish` call is `access-denied`** (fail-closed). See [`serve.dns_publish`](#servedns_publish). |
| `dns_providers` | list | `[]` | A per-zone DNS provider **list** (cap-req #27): N providers, each a `type:value`-pointer-sourced identity + credential, routed by longest-suffix `zone_root` for BOTH ACME DNS-01 and guest `dns-publish`. Empty ⇒ the single env-seeded provider path, unchanged. `acme-dns` feature. See [`serve.dns_providers`](#servedns_providers). |
| `alerts` | table | — | Node/system-health alerting (leader-gated evaluation loop + sealed webhook/email channels + orphan reaper). See [`serve.alerts`](#servealerts). |

> **Warning:** with no `auth_root_*` key configured, control-plane auth is
> disabled. Under the default `multi-tenant` posture, `serve` refuses to start
> that way on a non-loopback `addr`. Configure a key, bind `127.0.0.1`, or select
> a looser [security posture](#security).

### `serve.control_listen`

Optionally serves the whole **control surface** — the `/api` sub-router, the
embedded web console, and the in-serve `/mcp` endpoint — on a **separate listener**
instead of merged with the public vhosts. By default the control surface is merged
onto the public `addr` listener (token-gated, same transport). Set `control_listen`
and the control surface is **served only on the dedicated listener** and **removed
from the public one**. On the public listener, `/api`, `/api/*`, `/mcp`, `/mcp/*`
and the console path (+ its subpaths) answer a fixed terminal **`404`** — they are
never handed to host routing, so a stale client that still sends its bearer token,
PoP proof, bootstrap secret, or join token to the old base URL can never reach a
tenant handler, a default site, or a proxied upstream. The public listener keeps
serving the vhosts/sites, `/healthz`, `/readyz`, `/_deploy` previews, webhooks, and
`/.well-known/boatramp-bootstrap-identity`. The dedicated listener serves the
control surface plus its own `/healthz`, `/readyz`, and
`/.well-known/boatramp-bootstrap-identity` (so `boatramp cluster join` and the
`auth` pin fetch work against a split seed — they read it from the same base URL as
`/api`).

Two variants:

- **`Tcp(<addr>)`** — serve the control surface on a separate address. The dedicated
  listener uses the **same transport** as the public one: TLS with the node's
  certificate when the node serves TLS, plaintext otherwise (a **non-loopback
  plaintext** control listener logs a startup **warning** — bearer tokens would cross
  the network in clear text). One application: bind it to a **private / mesh IP** so
  the control surface is reachable only from the mesh while the public gateway keeps
  serving `:443`.
- **`Unix(path: <path>, …)`** — serve the control surface on a local **unix-domain
  socket** (always **plaintext**) for a co-located admin sidecar/CLI. The default
  mode is **`0600`** (owner-only); widen it (with `group`) only as far as a local
  sidecar needs, e.g. `0660` (a mode with *other* bits logs a warning). **The parent
  directory's permissions are the portable access gate**: some platforms (BSD/macOS)
  do not enforce the socket file's own mode on `connect()`, so put the socket in a
  directory only the intended principals can traverse. The node therefore resolves
  the parent to its real (symlink-free) path and requires **every directory on that
  path**, from `/` down, to be owned by root or the node's user and not
  group/other-writable unless it has the sticky bit (like `/tmp`); the socket is then
  published at that resolved location. On macOS, where an extended ACL can grant
  access the mode bits don't show, any directory on that path whose ACL has an
  **allow** entry is refused (deny-only ACLs, like the default `everyone deny delete`
  on a home directory, are fine), and an ACL that can't be read fails closed.
  **Inside a Linux user namespace** (a rootless container, a build sandbox) whose uid
  map is incomplete, a directory owned by a host user that isn't mapped into the
  namespace shows up as the kernel overflow uid (usually `65534`) — `/` owned by
  host root, for instance. **Unmapped owners are trusted only for the rootfs
  prefix**: such directories are accepted only as a contiguous run starting at `/`,
  above the first directory owned by root or the node's uid. Below that point every
  directory must be root- or node-owned, and the socket's own directory always must
  be. They must also not be group/other-writable (unless sticky), the overflow uid
  must not itself be a user inside the namespace, and `/proc` must be a real procfs
  mount (otherwise the rule stays strict). An unmapped owner can be another
  workload's host uid, not only host root, so a shared or host-mounted directory
  owned by one (e.g. `/run/boatramp` from another workload) is refused. **Place the
  socket under a directory owned by the node's uid.** Outside a user namespace the
  rule stays strict: root or the node's uid only. The socket is bound inside a
  private `0700` staging directory, given its group and mode there, and atomically
  `rename()`d into place, so it never appears at `path` with a looser mode (even under
  a permissive umask). A pre-existing socket is probed first: if another instance is
  **live** on it (a second instance / blue-green peer) the node refuses to start;
  only a **dead** socket is replaced. A pre-existing **non-socket** is never touched.
  On shutdown the node removes the path only if it is still *its* socket. The control
  router reports the listener as plaintext, so with `require_channel_bound_tokens`
  holder-bound (channel-bound) tokens are **refused over the socket** — there is no
  TLS client key to bind. **Console caveat:** a browser cannot reach a console served
  over a unix socket, so with a `Unix` listener the console is effectively not
  browser-reachable (use `Tcp` for a browsable console on the split listener).

**Fail-closed:** if the dedicated listener cannot bind (address in use, missing or
unsafe socket directory, a live socket at the path, chmod/chown failure, unknown
`group`), the node **refuses to serve** — a configured split that can't bind never
silently falls back to merging the control surface onto the public listener. The
control listener is bound right after the configuration and auth checks — before
any background work starts (the SIGHUP reloader, the OIDC key refresher, node
assembly, `[serve.listeners]`, the HTTP→HTTPS redirect, the S3-ingress face, ACME),
so a bind failure stops startup with nothing to undo. It is then supervised:
if it exits while the node is serving, the public listener is stopped and drained
and the node fails; if the public listener ends on its own, the control listener is
stopped and drained too; on a normal shutdown both drain (one shared drain-aware
shutdown, with the control drain bounded strictly inside the public one) before
the store is closed.

**Checks at startup** (against the *resolved* addresses, so a `--addr` /
`BOATRAMP_ADDR` override is covered):

- A `Tcp` control address must not collide with the public `addr`, the S3-ingress
  face (`s3_ingress_addr`), the HTTP→HTTPS redirect (`http_redirect_addr`), the
  cluster mesh (`cluster.listen`), or any `[serve.listeners]` bind. A wildcard
  (`0.0.0.0` / `[::]`) overlaps every specific IP on the same port. (Config load
  also refuses a `Tcp` address literally equal to `addr`.)
- With control-plane **auth disabled**, the unauthenticated-bind guard applies where
  the control surface actually lives: a non-loopback `Tcp` control address is refused
  (whatever `addr` is); a `Unix` socket mode with any group/other bit is refused; and
  a `Unix` socket is refused unless some directory on its resolved path denies
  group **and** other traversal (e.g. a `0700` socket directory) — an owner-only
  socket directly under a world-traversable path such as `/tmp` is reachable on
  platforms that ignore socket-file modes. All of these are waived only when the
  posture sets `allow_unauthenticated_public_bind` (the `dev` profile).

File-only (no flat-env encoding — an enum has no sensible flat env form), like
[`dns_providers`](#servedns_providers).

> **Recovery mode** (`serve` after a fatal control-plane KV open) is a separate,
> minimal diagnostic listener: it always binds the public `addr` and answers an
> **unauthenticated** `GET /api/kv-status` there (a value-free diagnostic — the
> auth policy lives in the store that failed to open), regardless of
> `control_listen`. `/healthz` and `/readyz` stay `200`; every other path returns `503`.

| Variant | Field | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `Tcp` | (addr) | socket address | — | Dedicated TCP bind for the control surface (e.g. a mesh IP). Must not collide with any other listener. Same transport as the public listener. |
| `Unix` | `path` | path | — | Absolute unix-socket path. Its directory must exist, and every directory on its resolved path must be owned by root or the node's user and not group/other-writable without the sticky bit. Keep the full path short (unix socket paths are limited to ~104 bytes). |
| `Unix` | `mode` | octal string | `"0600"` | Socket file mode, as an **octal string** — e.g. `"0600"` (owner-only) or `"0660"` (owner+group). Validated `<= 0o777` at load. Group/other bits are refused when auth is disabled. |
| `Unix` | `group` | string | — | Group to set on the socket (pairs with a group-readable `mode`). Absent ⇒ the creating-process group. |

```ron
// (a) separate address (here a mesh IP) — control surface off the public :443,
//     reachable only on the private interface; public vhosts unchanged
serve: (
    addr: "0.0.0.0:443",
    control_listen: Tcp("10.0.0.2:9000"),
)

// (b) local admin socket — control surface off the network entirely, fs-perms gated
//     (console not browser-reachable here; use Tcp for a browsable console)
serve: (
    addr: "0.0.0.0:443",
    control_listen: Unix(
        path: "/run/boatramp/api.sock", // /run/boatramp: root/node-owned, not world-writable
        mode: "0660",            // owner+group rw (octal string; default "0600")
        group: "boatramp-admin", // a local admin sidecar's group
    ),
)
```

### `serve.signer`

Selects an external signer so the root key never sits in process memory. Written
as a RON enum. Credentials (tokens, PINs) come from the named environment
variables, never this file.

| Variant | Fields |
| --- | --- |
| `Local` | `private_key: "<alg>:<hex>"` |
| `Vault` | `address`, `key`, `token_env`, `alg` (`Es256` \| `Ed25519`) |
| `AwsKms` | `key_id`, `region` (optional) |
| `GcpKms` | `key_version`, `access_token_env` |
| `AzureKv` | `vault_url`, `key`, `key_version`, `access_token_env` |
| `Pkcs11` | `module`, `token_label`, `key_label`, `pin_env`, `alg` |

```ron
serve: ( signer: Vault(
    address: "https://vault:8200",
    key: "boatramp-root",
    token_env: "VAULT_TOKEN",
    alg: Es256,
) )
```

See [Hold the signing key in a KMS/HSM/Vault](../how-to/external-signer.md).

### `serve.s3_credential` (v0.6.1)

A **node-level base S3 credential** sourced from the sealed [`secrets`](#secrets)
store instead of the ambient `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` env
chain. One source feeds **both** consumers — the S3 blob object backend
(`--blobs s3`) and the AWS blob-upload cloud minter
([`serve.s3_ingress_cloud`](#serves3_ingress_cloud-v059)) — because it is the same
bucket key. Absent ⇒ the ambient AWS env chain (unchanged, non-breaking).

| Field | Type | Description |
| --- | --- | --- |
| `access_key_id` | string | The AWS **access key id** — a public identifier, so it is plain config. Empty is refused at startup. |
| `secret_access_key` | string | The secret access key as a **reference**, never the raw secret in-file: `boatramp:<name>` (the project-scoped sealed store, resolved under the default project via the `[secrets]` envelope), or `env:<VAR>` / a bare `<VAR>` (the operator's own environment, honored **only** when the posture's `allow_env_secret_refs` is set). Unsealed at startup; the resolved value is redacted from `Debug`/logs. |

```ron
serve: ( s3_credential: (
    access_key_id: "tid_public_akid",              // a public identifier — plain config
    secret_access_key: "boatramp:tigris-secret",   // a sealed secret REFERENCE, not the secret
) )
```

Seal the secret once with `boatramp secrets set` (default project), then
reference it here.

- **Fail-closed:** a `boatramp:` / `env:` ref configured with **no** `[secrets]`
  envelope is a **startup error** — boatramp does not silently fall back to the
  ambient env chain (which would mask the misconfig).
- **Cluster caveat:** blob storage is built before the replicated control plane,
  so a `boatramp:` (KV-backed) ref is refused fail-closed on a **cluster** node
  (the sealed store is single-node) — use an `env:<VAR>` ref there. The AWS cloud
  minter is likewise single-node this release.

See [Encrypt secrets at rest](../how-to/secrets-at-rest.md).

### `serve.blob_fallback` (v0.6.2)

A **read-only secondary blob backend** enabling a zero-downtime blob-backend
switch (fs→cloud, provider→provider, region→region). While it is attached,
serving reads the **primary** (the `[serve]` `blobs` / `s3_*` / `gcs_*` /
`azure_*` fields) first and, only on a **definitive miss** for a boatramp-owned
key, falls through to this secondary — so there is no serving gap while the old
backend drains into the new one. A **transient** primary error propagates (never
serves stale/secondary bytes on a blip); the fall-through is
**prefix-allowlisted** to content-addressed blobs, `hblob/`, and `mqgp/` (a
control-plane-shaped key never resurrects off the secondary); keys are forwarded
byte-identical so tenant isolation is preserved. `put` and `delete` are
**primary-only** — the secondary is strictly read-only, never written.

This block takes the **same backend-descriptor shape as the primary** — a `blobs`
selector plus the matching per-backend option fields — plus its own optional
`s3_credential` and a read timeout.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `blobs` | `fs` \| `s3` \| `gcs` \| `azure` | `fs` | The secondary backend — the OLD backend to fall back to. |
| `s3_bucket` | string | — | S3 bucket (secondary `blobs = s3`). |
| `s3_endpoint` | string | — | S3 endpoint URL (a MinIO/R2/Tigris endpoint) for the secondary. |
| `s3_region` | string | — | S3 region for the secondary. |
| `s3_path_style` | bool | `false` | Path-style addressing (MinIO) for the secondary. |
| `s3_credential` | table | — | The secondary's own sealed base S3 credential ([`serve.s3_credential`](#serves3_credential-v061) shape). Absent ⇒ the ambient AWS env chain. |
| `gcs_bucket` | string | — | GCS bucket (secondary `blobs = gcs`). |
| `gcs_endpoint` | string | — | GCS endpoint URL (a `fake-gcs-server` emulator) for the secondary. |
| `gcs_anonymous` | bool | `false` | Skip GCS credential resolution (anonymous — the emulator) for the secondary. |
| `azure_account` | string | — | Azure storage account name (secondary `blobs = azure`). |
| `azure_container` | string | — | Azure container name for the secondary. |
| `azure_access_key` | string | — | Azure storage account access key (shared-key auth) for the secondary. |
| `azure_emulator` | bool | `false` | Use the Azurite emulator for the secondary. |
| `secondary_timeout_secs` | int | `5` | Bound (seconds) on each secondary read, so a wedged secondary degrades a primary miss to `NotFound` rather than hanging the serve path. |

```ron
serve: (
    blobs: s3,                                  // the NEW (primary) backend
    s3_bucket: "acme-blobs-new",
    s3_region: "auto",
    blob_fallback: (                            // the OLD backend to read through
        blobs: fs,
        secondary_timeout_secs: 5,
    ),
)
```

This is a **bounded transition aid**. Rollout: deploy `primary = new,
blob_fallback = old`, drain the old backend into the new one with
`boatramp blob migrate` (a bare `blob migrate` with a `blob_fallback` configured
drains the fallback → primary), then **remove this block and restart**. While a
fallback is attached the node logs a prominent transition-mode **WARNING** at
startup and blob GC **refuses to prune** (a prune returns `409`) — a union
`list` over a primary-only `delete` would otherwise reclaim a secondary-only
object that a read could resurrect. See
[Switch the blob backend with zero downtime](../how-to/blob-backend-migration.md).

### `serve.s3-upload-ingress` (v0.5.9)

The **external S3 upload ingress** — the daemon-config side of letting a client
outside the wasm sandbox upload directly into a project's blob container over the
S3 protocol, which the guest then reads unchanged through `wasi:blobstore`. These
are the `[serve]`-level knobs; the guest capability, operator CLI, and per-recipe
UX are covered in [Ingest large uploads over S3](../how-to/blob-ingress.md).

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `s3_ingress_addr` | socket address | — | Bind for the **dedicated** SigV4 ingress listener — a separate listener from `serve.addr` with its own auth surface (it never reaches `serve_by_host` or the `/api` router). Absent ⇒ the local S3 face is not served (opt-in; a deployment that only brokers cloud credentials never needs it). |
| `s3_ingress_secret_file` | path | — | Path to the raw 32-byte **HKDF root** the local face derives each credential's `secret_access_key` from — **distinct** from the `[secrets]` KEK and the COSE signing key (hard domain separation). Holds a path, never key material. **The same file must be present on every node in a cluster.** Absent on a single node ⇒ an ephemeral per-process root; absent on a **multi-node** deployment ⇒ the face is refused (fail-closed). |
| `s3_ingress_public_url` | string | derived | The publicly-reachable base URL a **minted** upload credential embeds (the presigned-PUT prefix, or the SDK endpoint for temp-credentials). Absent ⇒ derived from `s3_ingress_addr` as `http://<addr>` (fine for a same-host dev loop; set the TLS-terminated public URL in production). |
| `s3_ingress_mint_max_ttl_secs` | int | `3600` | Operator **ceiling** (seconds) on a minted credential's TTL — a guest/operator can only request a shorter lifetime (the mint clamps to this). `0` disables minting entirely (the binding is never attached). |
| `s3_ingress_mint_max_bytes` | int | — | Operator ceiling (bytes) on a minted credential's `max_bytes` — a guest can only request a smaller cap. Absent ⇒ no host-side clamp (the per-container face ceiling still applies). |

```ron
serve: (
    addr: "0.0.0.0:8080",                       // control plane / site edge
    s3_ingress_addr: "0.0.0.0:9000",            // the dedicated S3 face
    s3_ingress_secret_file: "/etc/boatramp/s3-ingress.key",
    s3_ingress_public_url: "https://uploads.example.com",
    s3_ingress_mint_max_ttl_secs: 3600,         // TTL ceiling (default 1h)
    s3_ingress_mint_max_bytes: 104857600,       // per-cred object cap (100 MiB)
)
```

When the node's blob backend is a **cloud** object store, add
[`serve.s3_ingress_cloud`](#serves3_ingress_cloud-v059) so the mint brokers a native,
scoped, short-lived cloud credential and the client uploads **directly** to the
real store (bytes never transit the node) instead of the local face.

### `serve.s3_ingress_cloud` (v0.5.9)

Cloud-brokering identity for the upload minter. Only the fields for the **active**
blob backend are consulted; absent ⇒ the local S3 face mints. See
[Ingest large uploads over S3 — per-cloud setup](../how-to/blob-ingress.md#per-cloud-operator-setup).

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `aws_role_arn` | string | — | **AWS:** the IAM role ARN the base credential assumes (`sts:AssumeRole`, the default) to broker the scoped session-policy credential. |
| `aws_use_federation_token` | bool | `false` | **AWS:** use `sts:GetFederationToken` instead of `AssumeRole` (an IAM-user base credential, not itself a session). |
| `gcs_client_email` | string | ADC | **GCS:** the service-account client email whose V4 signed URLs / IAM-signed uploads the minter produces. Absent ⇒ resolved from ADC. |
| `azure_account` | string | blob-arg | **Azure:** the storage account name (SAS signature + blob URL). Absent ⇒ taken from the `azure_account` blob-backend arg. |
| `azure_service_url` | string | derived | **Azure:** the blob service URL (`https://{account}.blob.core.windows.net/`). Absent ⇒ derived from the account name. |
| `azure_hns` | bool | `false` | **Azure:** declare the account has a **hierarchical namespace** (HNS/ADLS-Gen2). A directory-scoped SAS only confines to a sub-prefix on an HNS account, so a **prefix** mint is refused unless this is `true` (fail-closed). A single-key mint is unaffected. |

### `serve.s3_ingress_containers`

Per-container policy for the **local** S3-ingress face (the `s3_ingress_addr`
listener) — the operator path that makes a container's documented CORS allow-list
and size/concurrency/GC caps actually take effect. It is a **list**: each entry
registers a policy on the face for its `(project, site, container)` triple. The
face consults the **CORS allow-list** on the pre-auth `OPTIONS` preflight (unioned
by container name — a preflight carries no credential, so the `(project, site)` is
not yet known) and the **caps** on the authenticated write. **Empty (the default)
⇒ no per-container overrides**: every container falls back to **same-origin-only
CORS** (no cross-origin browser PUT) and the global default caps — byte-for-byte
the pre-existing behaviour. File-only (like [`dns_providers`](#servedns_providers)):
a list-of-struct has no flat-env encoding. This block does **not** apply to a
**cloud** container — there the
browser talks to the real store, so you set the **bucket's own** CORS.

Validated at config load (fail-closed, boot-LOUD): `project`/`site`/`container`
are all required and may not contain `/` (the policy-key separator) or surrounding
whitespace; a duplicate `(project, site, container)` triple is refused (ambiguous);
and each `cors_allowed_origins` member must be an **exact serialized origin** —
`https://` or `http://`, a lower-case host, an optional non-default port `1-65535`
(an explicit `:443` on `https` or `:80` on `http` is refused — browsers omit the
default port from `Origin`, so it would never match), and no path, trailing slash,
query, userinfo, or wildcard. `"*"`, `"null"`, and wildcard hosts
are **refused** (the face must never echo a wildcard or opaque `Origin` on this
credentialed write endpoint — it only ever echoes an exact listed origin). The face
echoes an allowed origin on the preflight **and** on every actual response
(success and error), with `Vary: Origin` and `Access-Control-Expose-Headers: ETag,
x-amz-version-id`; see [CORS (browser uploads)](../how-to/blob-ingress.md#cors-browser-uploads).

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `project` | string | — | The policy's project — the first term of the `(project, site, container)` scope triple. **Required.** |
| `site` | string | — | The policy's site — the second term of the scope triple. **Required.** |
| `container` | string | — | The policy's container — the third term of the scope triple. **Required.** |
| `cors_allowed_origins` | list | `[]` | The exact origins (`scheme://host[:port]`, lower-case, no path) the CORS preflight and actual responses may echo. **Never `*`, `null`, or a wildcard** (refused at load) and an arbitrary `Origin` is never reflected. Empty ⇒ same-origin only (no cross-origin browser PUT). |
| `max_object_bytes` | int | global | Per-container object-size ceiling (bytes). Absent ⇒ the global default. |
| `max_concurrent_uploads` | int | global | Cap on simultaneously-open multipart uploads for this container. Absent ⇒ the global default. |
| `staging_gc_ttl_secs` | int | global | Staging-GC TTL (seconds) for this container's incomplete multipart uploads. Absent ⇒ the global default. |

```ron
serve: (
    s3_ingress_addr: "0.0.0.0:9000",            // the local S3 face must be enabled
    s3_ingress_containers: [
        (
            project: "blog", site: "main", container: "photos",
            // exact origins only — never "*"; empty ⇒ same-origin only
            cors_allowed_origins: [ "https://app.example.com", "https://admin.example.com" ],
            max_object_bytes: 10485760,          // 10 MiB per object (this container)
            max_concurrent_uploads: 8,           // open multipart uploads
            staging_gc_ttl_secs: 3600,           // sweep incomplete staging after 1h
        ),
        // identity only ⇒ same-origin CORS + global default caps for this container
        ( project: "blog", site: "main", container: "videos" ),
    ],
)
```

### `serve.blob_backends`

**Per-project** blob object-store backends: a `[serve.blob_backends.<project>]`
block points one project's `wasi:blobstore` data at its **own**
bucket/endpoint/credential instead of the one node-wide `[serve]` backend. A
project with no entry — and the reserved `default` project — resolves the global
default (an all-global deployment is byte-for-byte unchanged); a
`[serve.blob_backends.default]` entry is refused at load. Operator-configured
(this config + the sealed `[secrets]` store), bound to the serve's host-resolved
project, never to guest input. Key-prefix confinement still runs on top, so a
separate bucket adds *physical* isolation, it does not replace the confinement. A
declared backend whose credential/bucket cannot be built **refuses the serve**
(fail-closed — never a silent fallback). Each block takes the same S3 descriptor
shape as the `[serve]` primary plus its own sealed credential. Env parity:
`BOATRAMP_SERVE_BLOB_BACKEND_<PROJECT>_*`.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `blobs` | `fs` \| `s3` \| `gcs` \| `azure` | — | The backend kind. **Required** — a per-project backend with no explicit kind is a startup error (so a forgotten `blobs = s3` can't silently build an unisolated `fs` backend at the shared node dir). First cut is `s3` (and the degenerate `fs`, which shares the node dir); a per-project `gcs`/`azure` is a follow-up and fails closed at build. |
| `s3_bucket` | string | — | The project's own S3 bucket (`blobs = s3`). |
| `s3_endpoint` | string | — | S3 endpoint URL (a MinIO/R2/Tigris endpoint) for this project's backend. |
| `s3_region` | string | — | S3 region for this project's backend. |
| `s3_path_style` | bool | `false` | Path-style S3 addressing (MinIO) for this project's backend. |
| `s3_credential` | table | — | This project's own sealed base S3 credential ([`serve.s3_credential`](#serves3_credential-v061) shape), resolved under THIS project's sealed `[secrets]` store. The `secret_access_key` is a `boatramp:`/`env:` **reference**, never the raw secret. Absent ⇒ the ambient AWS env chain. |

```ron
serve: ( blob_backends: {
    "acme": (
        blobs: s3,
        s3_bucket: "acme-private",
        s3_region: "auto",
        s3_credential: ( access_key_id: "tid_public", secret_access_key: "boatramp:acme-s3" ),
    ),
} )
```

### `serve.console`

The **embedded web management console** (a Wasm SPA baked in with the `console`
feature). Absent, or `enabled: false`, ⇒ not served. This is the static
**baseline** for the dynamic `console.*` daemon config, which can
enable/move it at runtime without a restart (`boatramp config set console.enabled
true`) — see the [dynamic daemon config reference](./daemon-config.md).

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Serve the embedded console. Requires the `console` build feature; enabling it in a build without the feature is a logged no-op. |
| `host` | string | `*` | Host(s) the console answers on: `*` (any host), an exact host (`console.example.com`), or a leading wildcard (`*.example.com`). |
| `path` | string | `/_console` | URL path prefix the console mounts at. Kept under the reserved `/_` namespace so it never collides with a published site path. |

### `serve.kv`

Control-plane **KV** configuration. The backend itself is selected by `--kv` /
`BOATRAMP_KV` (`slatedb` default, `sql`, `memory`, `cloudflare`); this block holds
the backend-specific settings, nested so a knob can never silently mislead under
the wrong backend. Absent ⇒ the SlateDB defaults apply.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `slatedb` | table | — | SlateDB durability knobs (see below). Nested under `slatedb` so they don't appear to apply under `--kv sql`/`memory`. |
| `sql` | table | — | The SQL KV backend's connection (`--kv sql`). Absent under `--kv sql` ⇒ configured entirely by the `BOATRAMP_KV_SQL_*` env. |

`[serve.kv.slatedb]` fields (the per-write frontier-sync durability is
unconditional and independent of these — they are backstops/tuning):

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `checkpoint_interval` | int (secs) | `10` | Periodic checkpoint cadence. `0` disables the cadence (the per-write frontier-sync still runs). |
| `close_deadline` | int (secs) | `20` | Graceful drain+close budget on shutdown. `0` is rejected (a zero budget would abandon every close and guarantee a torn tail). |
| `gc_interval` | int (secs) | `900` | Online maintenance-GC cadence. `0` disables the supervised GC task (leaving only SlateDB's embedded GC). |
| `gc_min_age` | int (secs) | `3600` | Minimum object age before maintenance-GC may reclaim it (never zero, so a reader mid-scan can't have a needed object reclaimed). |

### `serve.listeners`

Host-owned **inbound-TCP listeners**: a `[serve.listeners.<name>]` block makes the
node bind + listen + accept on an address and dispatch each accepted connection to
a guest `component`'s `tcp-connection-handler` (or, in session mode,
`session-handler`) export (with the handler SDK: `#[tcp_connection]` / `tcpConnection(...)`, or
`#[session]` / `session(...)` — [Serve sessions and TCP](../how-to/author-with-the-sdk.md#serve-sessions-and-tcp)), with tenancy **operator-pinned** here (a raw socket
carries no Host/path/principal). The guest is handed only the connection's
`wasi:io` byte streams — it holds **no** `wasi:sockets` authority. Needs the
`tcp-listener` feature, and is **posture-gated**: off unless
`allow_guest_tcp_listener` is set (off under `multi-tenant`) **and** a listener is
declared here — so compiling the feature in binds nothing by itself. Env parity:
`BOATRAMP_SERVE_LISTENER_<NAME>_*`.

A listener guest may read the connection's current wire security through the
`tcp-connection-context` capability (mailroom cap-req 16) — `security()` returns
`plaintext` / `tls` / `starttls-pending`, fail-closed — so an IMAP/SMTP guest can
refuse credentials over plaintext and advertise STARTTLS only before the upgrade.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `bind` | socket address | — | The address the node binds + accepts on (e.g. `0.0.0.0:9000`). **Required** (a blank `bind` is refused at load). |
| `component` | string | — | Path to the guest `.wasm` within the pinned site's deployment (exports the connection handler). **Required**. |
| `project` | string | — | The project whose active deployment holds `component` (host-resolved). **Required**. |
| `site` | string | — | The site within `project` whose active deployment holds `component`. **Required**. |
| `imports` | list | `[]` | Requested capability interfaces the component uses per connection (`sql`/`orm`/`kv`/…) — never raw `wasi:sockets`. To let the guest dial outbound through the host-mediated `tcp-egress` capability (see `egress_allowlist`), declare the `wasi:sockets` token here (the token `tcp-egress` maps to); a listener that omits it gets an empty allowlist and all host-mediated dials are refused. |
| `env` | map | — | Static environment variables injected into the component (never secrets). |
| `tenancy` | tenancy | plain | Operator-pinned Dimension-0 tenancy for this listener's `sql`/`orm`, carried on every connection. Absent ⇒ plain (project = database). |
| `max_conns` | int | `256` | Cap on simultaneously-live connections for this listener. `0` is refused. |
| `max_conns_per_ip_per_sec` | float | `30` | Per-source-IP connection-rate limit (cap-req 18): the sustained connections/sec one peer IP may open, atop `conn_burst_per_ip`. **ON by default** (brute-force protection is not opt-in) — a FaaS listener guest can't see the peer IP, so the host throttles at the accept loop. Set `0` to disable (the `max_conns` live-cap still applies). Behind an L4 proxy/NAT without PROXY-protocol all clients share one bucket — raise it or disable there. |
| `conn_burst_per_ip` | int | `60` | Immediate per-source-IP connection allowance (the token-bucket burst) before `max_conns_per_ip_per_sec` throttles. Ignored when the rate is `0`. |
| `conn_rate_ipv6_prefix` | int | `64` | IPv6 bucket prefix (bits, `1..=128`) for the per-source-IP rate limit: an IPv6 peer is keyed by this prefix, not its full `/128`, so the owner of a routinely-handed `/64` can't rotate through addresses to win a fresh bucket per connection (or spray the tracked map). IPv4 is always keyed in full (`/32`). Ignored when the rate limit is off. |
| `proxy_protocol` | bool | `false` | Trust a **PROXY-protocol** (v1/v2) header prepended to each accepted connection to recover the real client IP when this listener sits behind a trusted L4 proxy/load-balancer (so the per-IP limiter and the `peer` handed to the guest are the client's, not the proxy's). When enabled, a connection that does not present a well-formed header is dropped. Requires `proxy_protocol_trusted_cidrs` (or the explicit `proxy_protocol_trust_any`); set ONLY when a proxy actually fronts the port. |
| `proxy_protocol_trusted_cidrs` | list | `[]` | Source CIDRs the PROXY-protocol header is trusted from: the header is honored only when the direct TCP peer (the proxy) is inside one of these, else the connection is dropped — so a client reaching the port directly can't forge its source IP. |
| `proxy_protocol_trust_any` | bool | `false` | Explicitly trust a PROXY-protocol header from **any** source — the firewall-only mode for when the proxy's CIDRs can't be enumerated but the port is unreachable except via it. A `proxy_protocol` listener with an empty `proxy_protocol_trusted_cidrs` is **refused at config load** unless this is set. |
| `egress_allowlist` | list | `[]` | Per-listener outbound-TCP allowlist (cap-req 19) for the guest's **host-mediated** `tcp-egress` dials: the `host:port` / `ip:port` / `CIDR:port` targets the host may dial on the guest's behalf (the host dials + terminates TLS — the guest never holds a raw socket). Takes effect only when the node posture `allow_guest_tcp_egress` is on **and** `imports` declares the `wasi:sockets` token; the dial is connect-only + SSRF-floored. Enables e.g. an imap-proxy listener dialing the IMAPS upstream. |
| `idle_timeout_ms` | int | `60000` | Tear a connection down after this long with no bytes in either direction (in session mode, reinterpreted as the per-re-entry processing deadline). `0` is refused. |
| `max_conn_duration_ms` | int | `3600000` | Absolute cap on a single connection's lifetime regardless of activity. `0` is refused. |
| `max_promoted_splices` | int | `256` | **Per-listener** cap on concurrently-live **promoted** persistent splices (cap-req 22; see the escalation note below), atop the node-global `[handlers].max_promoted_splices` ceiling. A multi-tenant fairness bound so one session listener can't exhaust the whole node-global splice budget; a `promote-connection` past **either** cap is refused `capacity` (retryable). Only meaningful for a `mode = "session"` listener whose guest is granted egress. `0` is refused; absent ⇒ a small fraction of the node-global ceiling. |
| `mode` | `connection` \| `session` | `connection` | How the accepted connection is driven. `connection` pins one wasm instance per connection for its whole life (exports `tcp-connection-handler`). `session` drives it through the re-entrant session model — the host owns the socket, holds no instance between batches, and a protocol-idle-but-alive peer (IMAP IDLE) is never reaped for inactivity (exports `session-handler`). |
| `tls` | table | — | Host-side TLS termination (cap-req 06): the host terminates TLS and hands the guest a decrypted plaintext stream. Needs a cert **source** — either a static `cert_file` + `key_file` (PEM) pair **or** `use_node_cert = true` (serve the node's control-plane cert; cap-req #29); a block with neither is refused at load (fail-closed). Add a `starttls` sub-table (`trigger` / `response` / `tag_capture`) for in-band STARTTLS upgrade (SMTP/IMAP/POP3). Omit for a plaintext listener. See the `tls` sub-fields below. |

The listener's optional `tls` block takes these sub-fields:

| `tls` sub-field | Type | Default | Description |
| --- | --- | --- | --- |
| `cert_file` / `key_file` | path | — | Static PEM certificate chain + private key (a **pair** — both or neither). Serves `server_names` and SNI-less handshakes; under `use_node_cert` it demotes to the **fallback** for an SNI the node holds no control-plane cert for. Optional since cap-req #29 (omit both for a pure node-cert listener). |
| `starttls` | table | — | In-band STARTTLS grammar (`trigger` / `response` / `tag_capture`) for SMTP/IMAP/POP3. Absent ⇒ implicit TLS (handshake at accept). |
| `on_demand` | bool | `false` | Share the `[serve.on_demand_tls]` engine (**Concept 2**) to issue per-SNI for **this project's** other verified custom domains (the catch-all). Requires `[serve.on_demand_tls] enabled = true`. |
| `use_node_cert` | bool | `false` | Serve the node's **control-plane** cert (**Concept 1**) — the same `--acme-domain` cert the `:443` edge serves — for the domains in `server_names`, resolved straight from the node's shared, hot-swappable cert source (a renewal reaches the listener live) and **not** through the on-demand engine, so no tenant verify/attach gate applies: a **pure control-plane FQDN serves**. Requires a non-empty `server_names` and the node actually running `--tls acme-dns` (enforced fail-closed at serve time — a listener with no node cert source refuses to bind); it does **not** require `[serve.on_demand_tls] enabled`. Composes with `on_demand` (set both to also catch-all per-SNI for the project's other domains). |
| `server_names` | list | — | Under `use_node_cert = true`, the **allowlist** of domains this listener serves the node cert for (**required non-empty** then; an SNI outside it is never served the node cert). Under `on_demand`, the SNI names the static `cert_file` serves directly (an SNI match wins before on-demand). |

> **`use_node_cert` is Concept 1, not the on-demand engine.** Before the ACME
> concept decouple a `use_node_cert` listener was routed through the Concept-2
> on-demand engine and so required `[serve.on_demand_tls] enabled = true`. It now
> serves the node's control-plane cert **directly** and requires only the node
> running `--tls acme-dns` plus a non-empty `server_names` — see
> [`serve.control_plane_tls`](#servecontrol_plane_tls) for Concept 1 and
> [`serve.on_demand_tls`](#serveon_demand_tls) for Concept 2.

#### Session→connection escalation (`promote-connection`, cap-req 22)

A `mode = "session"` listener guest may, **after it has authenticated the
connection**, call `session::promote-connection(host, port, tls, sni, preamble)`
to escalate that one connection out of the re-entrant session model into a
**persistent duplex splice** — the transparent imap-proxy bridge. The host dials the
guest-named upstream through the **same** egress/connect gate every `tcp-egress`
dial uses (the `allow_guest_tcp_egress` posture + this listener's
`egress_allowlist` + the `is_global_ip` SSRF floor), optionally terminating TLS
(`implicit-tls`, e.g. a legacy IMAPS `:993` upstream), writes the guest's `preamble`
(e.g. a replayed, client-tagged `LOGIN`), then splices the client ↔ upstream
bidirectionally for the rest of the connection's life. After a successful promote
**no further `session-handler` re-entry** occurs on that connection.

Promotion is **fail-closed and adds no new reach**: it is authorized by the **exact
same grant a raw `tcp-egress` dial requires** — the listener must both be **granted
the `wasi:sockets` egress capability** (declare the `wasi:sockets` token in
`imports`) **and** list the upstream in `egress_allowlist`, with the
`allow_guest_tcp_egress` posture on and the `is_global_ip` SSRF floor applied. A
promote that fails any of these (no egress grant, upstream not allowlisted, posture
off, or an SSRF-floored private address) is refused `not-authorized` **before any
connect** — no bytes reach the upstream — and the session simply continues in the
re-entry model. So an imap-proxy listener bridging to a legacy IMAPS server declares
`imports = ["wasi:sockets", …]` and the IMAPS upstream in `egress_allowlist` — the
same two things a `tcp-egress` dial needs.

> **Plaintext bridges are cleartext end-to-end.** `promote-connection` with
> `tls = plaintext` splices the `preamble` (which may carry a replayed credential)
> **and the whole bridged session** to the upstream in the clear — appropriate only
> for a trusted/internal link (a loopback or private-network sidecar). Any upstream
> that is not fully trusted (anything crossing an untrusted network) **must** use
> `tls = implicit-tls`, so the host terminates TLS to the upstream and the cleartext
> never leaves the node.

The persistent splice runs on its **own** budget — a node-global ceiling
(`[handlers].max_promoted_splices`) plus a per-listener sub-cap
(`max_promoted_splices` above) — separate from the session re-entry pool and the
shared async request lane, and is torn down deterministically when either side
closes, on `max_conn_duration_ms`, or on node shutdown. A promote past either cap is
refused `capacity` (retryable).

### `serve.on_demand_tls`

**On-demand per-SNI TLS** issuance at scale. Off unless `enabled`. When on, the
edge issues + caches a certificate on the first TLS handshake for an
unknown-but-already-**verified** (`domain add`) custom domain; an arbitrary or
unverified SNI is refused (fail-closed), so a flood of unknown names can't become
an ACME storm. The ACME account + issued certs persist in the control-plane cert
store and replicate across the cluster (the leader issues; followers serve the
replicated cert).

This is **Concept 2** — how the on-demand engine proves control of **other**
(tenant) domains. It is **separate** from how the node obtains + serves its *own*
`--acme-domain` control-plane cert (**Concept 1**, driven by `--tls` /
`--acme-domain` and the per-domain
[`serve.control_plane_tls`](#servecontrol_plane_tls) override); a `use_node_cert`
listener *serves* the Concept-1 cert and never runs this challenge. Env parity:
`BOATRAMP_ON_DEMAND_TLS_*` (the `serve` segment dropped, like `alerts`) — every
scalar below, including `challenge`, is env-settable; see
[env reference](env.md#on-demand-tls-serveon_demand_tls).

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Master toggle; `false` ⇒ the whole feature is off (the static `--tls acme-dns` resolver is unchanged). |
| `challenge` | `"tls-alpn-01"` \| `"dns-01"` | `"tls-alpn-01"` | How to prove control of a name to the CA. Set as a **quoted string** in both RON (`challenge: "dns-01"`) and JSON (`"challenge": "dns-01"`), or via `BOATRAMP_ON_DEMAND_TLS_CHALLENGE`. `tls-alpn-01` validates on the 443 edge (no extra port); `dns-01` uses the node's configured ACME DNS provider. |
| `directory_url` | string | ACME client default | ACME directory URL. Absent ⇒ Let's Encrypt production. |
| `contact_email` | string | — | ACME account contact email (optional). |
| `max_inflight` | int | `4` | Max concurrent in-flight issuances (global). |
| `negative_ttl_secs` | int | `300` | How long a refused/failed SNI is negatively cached. |
| `rate_limit_per_hour` | int | `50` | Max CA orders per rolling hour (the account rate-limit floor), separately for first issuance and for renewals. One project may use at most a quarter of it; a tenth is reserved for every project even when the rest is spent (those reserved orders have their own ceiling of the same size, so each of the two budgets places at most twice this an hour). A name refused only for budget is not negatively cached; it rests 45 s. `0` ⇒ unlimited. |
| `max_names_per_zone` | int | `100` | The most distinct names under one DNS-verified ancestor zone that get on-demand certificates (a name verified on its own is not counted). Reaching it is logged once per zone, counted on `boatramp_ondemand_refusals_total{reason="zone_cap"}` and shown by `boatramp domain ls`. `0` ⇒ no cap. |
| `unserved_expiry_secs` | int | `2592000` | A name the edge hasn't served in this long (default 30 days) is disowned: no longer renewed; returning traffic adopts it again. `0` ⇒ never. |
| `propagation_wait_secs` | int | `45` | DNS-01 only: **max** seconds to wait for the `_acme-challenge` TXT to become visible before telling the CA to validate — a real readiness poll against the zone's **authoritative** nameservers (resolve the record, confirm the value), not a blind sleep. Issuance proceeds as soon as the record resolves; if this elapses first it proceeds anyway (the CA retries). Ignored for `tls-alpn-01`. |
| `propagation_poll_interval_secs` | int | `2` | DNS-01 only: how often to re-check DNS while waiting for the TXT to propagate. |
| `renew_check_interval_secs` | int | `3600` | How often the renewal sweep re-checks every certificate the engine issued: it renews one within 30 days of expiry (or a third of its lifetime, for a short-lived cert) on the leader, stops serving one whose domain is no longer attached and verified (deleting it after `unauthorized_grace_secs`), and refreshes every node's in-memory copy from the store. The soonest-expiring certificates are renewed first. `0` is treated as `1`. |
| `handshake_wait_secs` | int | `10` | How long the FIRST handshake for an authorized name may wait at the edge for its certificate — loaded from the store, or issued — before it fails and the client retries. `0` ⇒ never wait (a miss fails the handshake at once). At most `60`: a larger value is refused at config load. At most 64 handshakes wait at once. The edge's whole TLS handshake has a 75-second deadline. |
| `unauthorized_grace_secs` | int | `86400` | How long a name must stay definitely unauthorized (its domain detached or no longer verified — a failed lookup never counts) before the leader deletes its stored certificate. Its certificate stops being served as soon as the sweep finds it unauthorized. `0` ⇒ delete at once. |

Stored, still-authorized certificates are loaded from the store into memory when `serve` starts,
before the edge accepts connections. The engine never issues, loads, renews or deletes a
certificate for a name the static `--acme-domain` set or a [`serve.cert_sources`](#servecert_sources-v0770)
entry serves. On-demand issuance runs only under `--tls acme-dns`; there, with it enabled,
`--acme-domain` is optional and a node can serve purely on-demand. Under `--tls acme`,
`--acme-domain` is required and this section is inert (`serve` logs a `WARN` when it is enabled). With the default `tls-alpn-01` challenge the edge advertises `acme-tls/1` and answers a
validation handshake only with an in-flight challenge certificate. A cluster (or an Anycast posture)
refuses `tls-alpn-01` here: set `challenge: "dns-01"`.

### `serve.control_plane_tls`

A **list** of per-control-plane-domain ACME **challenge overrides** (**Concept 1** —
how the NODE obtains + serves its OWN `--acme-domain` cert). Each entry pins how ONE
control-plane domain's cert is obtained — `dns-01` or `tls-alpn-01` — overriding the
node-wide `--tls` default (`acme-dns` ⇒ DNS-01). So one `--acme-domain` can be issued
via DNS-01 and another via TLS-ALPN-01 from the same `serve`. **Empty (the default) ⇒
every domain uses the `--tls` default**, so an existing flat `--acme-domain` config is
unchanged (full backward-compat). File-only (like [`dns_providers`](#servedns_providers)).

This is **deliberately separate** from
[`serve.on_demand_tls`](#serveon_demand_tls)`.challenge` (**Concept 2**, the on-demand
engine's challenge for issuing OTHER/tenant domains' certs): an override here changes
only how the node's OWN cert is obtained.

Each entry:

- **`domain`** — the control-plane domain this override applies to; must be one of the
  node's `--acme-domain` values (an entry for a domain the node does not serve is inert).
- **`challenge`** — a quoted string, `"dns-01"` or `"tls-alpn-01"`.

Validation (fail-closed, boot-loud): an unsupported challenge token is rejected at parse,
a blank `domain` is refused, and a `"tls-alpn-01"` override on a **wildcard** domain
(`*.…`) is refused at config load — TLS-ALPN-01 proves control of one concrete name on
the `:443` edge and cannot satisfy a wildcard (only DNS-01 can). A TLS-ALPN-01
control-plane domain is validated against the node's own `:443` edge (the edge answers
the CA's `acme-tls/1` handshake), so it needs no DNS write; DNS-01 uses the node's
configured ACME DNS provider. Only usable on a build with the `acme-dns` feature.

```ron
// Node default is DNS-01 (`--tls acme-dns`); serve one control-plane host via
// TLS-ALPN-01 instead (no DNS write for it), and leave the wildcard on DNS-01.
serve: (
    control_plane_tls: [
        ( domain: "cp.example.com", challenge: "tls-alpn-01" ),
        ( domain: "*.example.com",  challenge: "dns-01" ),
    ],
)
```

### `serve.cert_sources` (v0.77.0)

A **map** of `name → cert source` that backs a served name with its OWN certificate source,
resolved **ahead of** the node's `--acme-domain` batch and independent of every other name
and of the node-wide `--tls` mode. Unlike [`control_plane_tls`](#servecontrol_plane_tls)
(which only changes HOW a `--acme-domain` name is challenged), a `cert_sources` entry is a
**first-class, isolated source** for that one name: one source failing never affects any
other name's certificate. A name with no entry keeps the node default. **Empty/absent (the
default) ⇒ behaviour byte-for-byte unchanged.** File-only (like
[`dns_providers`](#servedns_providers)). Only on a build with the `acme-dns` feature.

Two methods:

- **`byocert( cert_file, key_file )`** — serve a provided static PEM certificate + key.
  Reloaded each refresh pass; the last-good cert keeps serving across a transient read
  failure, so an atomic operator swap never drops the name. Both paths required.
- **`dns01`** — obtain an independent ACME **DNS-01** certificate for the name via the
  configured [`serve.dns_providers`](#servedns_providers) (zone-routed; fail-closed if the
  name's zone is not configured). Reuses the node's per-domain cooldown + obtain budget.

This is the mechanism for a mesh-only / control-plane name that must be served
independently of the public `--acme-domain` batch — one failing name can no longer poison
the whole batch's renewal.

```ron
serve: (
    cert_sources: {
        // a mesh-only control-plane name, obtained via DNS-01 independent of the batch
        "node7.internal.example.net": dns01,
        // a legacy host served from a provided static cert
        "legacy.example.com": byocert(
            cert_file: "/etc/boatramp/certs/legacy.pem",
            key_file:  "/etc/boatramp/certs/legacy.key",
        ),
    },
)
```

Validation (fail-closed, boot-loud): a blank name is refused, and a `byocert` entry missing
either `cert_file` or `key_file` is refused at config load.

### `serve.alerts`

**Node/system-health alerting** (node-health-alerting Stage 2). Off unless `enabled`. A
leader-gated loop evaluates the health signals on a cadence and emits an alert when a
threshold is crossed + a resolve when it clears, delivering over an operator webhook and/or
email (de-duplicated). Secrets are **sealed references**, never plaintext here. Env parity:
`BOATRAMP_ALERTS_*` (the `serve` segment dropped). See
[Alert on node & system health](../how-to/node-health-alerting.md).

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Master toggle; `false` ⇒ the loop is never spawned. |
| `interval_secs` | int | `60` | Evaluation cadence. Floored at 5s. |
| `disk` | table | — | `/data` fullness thresholds (percent used). |
| `managed_sql` | table | — | Desired-replica health grace. |
| `orphan` | table | — | Orphaned-replica alert grace. |
| `reaper` | table | — | The destructive orphan reaper (opt-in; dry-run by default). |
| `webhook` | table | — | Outbound-webhook channel (sealed URL). |
| `email` | table | — | Email channel (per-project profile). |

`disk`: `enabled` (bool, default on), `warn_pct` (float, default `75.0`), `critical_pct`
(float, default `90.0`). `managed_sql`: `enabled` (default on), `grace_secs` (default
`300`). `orphan`: `enabled` (default on), `grace_secs` (default `86400`).

`reaper`: `enabled` (bool, default `false` — opt-in), `dry_run` (bool, default `true` —
report-only until set `false`), `grace_secs` (default `604800`, ≥ the orphan alert grace),
`reclaim_volumes` (bool, default `false` — also delete the stranded volume staging).

`webhook`: `url_secret` (a `boatramp:<name>` sealed reference to the URL; the channel is off
when absent), `allow_private` (bool, default `false` — relax the SSRF floor to permit a
private webhook address).

`email`: `project` (default `default`), `profile` (the email-profile name; the channel is off
when absent), `to` (list of recipient addresses; the channel is off when empty).

## `security`

The operator security posture: a profile preset plus per-knob overrides. Absent
means the strict `multi-tenant` default. This section is operator-only — it is
never part of site config, so a site writer cannot relax it. Inspect the resolved
posture with `boatramp security explain`.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `profile` | string | `multi-tenant` | `multi-tenant` (strict), `single-tenant` (one trusted operator), `dev` (loopback-loose), or a name from `profiles`. |
| `overrides` | knob table | — | Individual knobs; a knob is the source of truth, a profile is sugar. |
| `profiles` | map | — | Custom named profiles, each a set of overrides over the strict baseline. |
| `projects` | map | — | Per-project overrides of the four tenancy/capability sub-knobs — see [Per-project posture](#securityprojects-per-project-posture-v047). |

Override knobs (byte caps: `0` = unlimited):

| Knob | Description |
| --- | --- |
| `allow_unauthenticated_public_bind` | Permit a non-loopback bind with auth off. |
| `max_upload_bytes` | Blob upload cap. |
| `allow_site_unix_upstreams` | Let a site's gateway target `unix:` sockets. |
| `allow_site_private_upstreams` | Let a site's gateway target private IPs. |
| `allow_guest_private_egress` | Let a handler guest's outbound `wasi:http` reach private/loopback IPs. Off under `multi-tenant` (the SSRF default — guests reach only public hosts); on under `single-tenant`/`dev`. A guest calling its own site or a sibling function uses the capability-gated `invoke` binding instead, which is unaffected by this knob. |
| `allow_guest_self_egress` | Let a handler guest's outbound `wasi:http` reach **this instance's own serve socket** (loopback on the serve port) even when `allow_guest_private_egress` is off — a much tighter grant, exposing only boatramp's own front door (which re-applies host routing + auth + rate-limit). Self-recursion is depth-capped. On by default in every posture. |
| `allow_guest_tcp_egress` | Permit a guest's gated `wasi:sockets` capability to open a host-mediated outbound TCP `connect` (`tcp-egress`), and a guest's `dns-resolve` capability to resolve MX/addresses. **Off under `multi-tenant`**, on under `single-tenant`/`dev`. Also needs a non-empty per-handler `egress_allowlist` (connect) — `dns-resolve` needs only this posture. |
| `allow_guest_dynamic_egress` | Permit a guest's host-mediated egress to a **runtime-resolved host** (resolved at runtime from the guest's own per-tenant config, e.g. a per-tenant OIDC issuer) validated by NAME against a per-component `dynamic_egress_hosts` glob allowlist. Gates BOTH host-mediated runtime-host verbs under the one `wasi:sockets` grant: the raw-TLS `tcp-egress` `connect-tls` dial (BR-REQ-2) and the host-framed `http-egress` `emit-http-dynamic` HTTP request (BR-REQ-3, host owns the HTTP/1 framing + a buffered response, response-size/time-bounded, redirects not followed). **HTTPS-only**, SSRF-floored, DNS-rebind-choked, deny-by-default (empty allowlist ⇒ reach nothing). **Off under `multi-tenant`** (a new egress surface — opt in explicitly), on under `single-tenant`/`dev`. Independent of `allow_guest_tcp_egress` (the static IP/CIDR/domain path). **Caveats:** a `**` entry allows *any* global host on that port (footgun — scope tightly); a suffix like `*.okta.com` makes **every** org under that multi-tenant IdP reachable (name-family, not a single IP). |
| `allow_guest_tcp_listener` | Permit a host-owned inbound-TCP **listener** (`[serve.listeners.<name>]`) to dispatch an accepted connection to a guest. **Off under `multi-tenant`**, on under `single-tenant`/`dev`. Independent of `allow_guest_tcp_egress` (inbound ≠ outbound). |
| `allow_guest_dns_publish` | Permit a guest's `dns-publish` capability to WRITE DNS records through a host-held provider credential (cap-req #24). **Off in every built-in profile** — a new, security-sensitive zone-write surface; an operator opts in explicitly. Also needs a non-empty per-handler `dns_publish_zones` writable-zone allowlist. Independent of the egress knobs (DNS write is a distinct authority). |
| `allow_guest_dynamic_dns_publish` | Permit a guest to register a RUNTIME, host-sealed, per-tenant DNS-write credential and route `dns-publish` writes through it (cap-req #31) — the dynamic analogue of the operator serve-static `dns_providers` registry (a tenant connects its OWN zone with its OWN sealed provider token). **Off under `multi-tenant`**, on under `single-tenant`/`dev`. Still fenced by a non-empty per-component `dynamic_dns_zones` allowlist, the resolved tenant, and a `[secrets]` envelope. Independent of `allow_guest_dns_publish`. See [Runtime per-tenant zone credentials](dns-providers.md#runtime-per-tenant-zone-credentials-cap-req-31). |
| `guest_dns_publish_ns` | Posture for a guest's **sub-zone `NS` delegation** via `dns-publish` (Security review MEDIUM-3): `none` (refuse all sub-zone NS, the `multi-tenant` default), `allowlist` (only an NS target on the per-handler `dns_publish_ns_targets` allowlist, the `single-tenant` default), or `any` (today's behavior, the `dev` default). |
| `allow_guest_run_streaming` | Permit the durable run-streaming surface — a granted guest's `run` capability (every call: create/emit/attach/cancel, not only streaming; a denied call is logged with its reason, and a deploy that imports `run` while this is off gets a warning) AND the external run front door (`POST /api/projects/{project}/runs` + `GET …/runs/{id}/events`, resumable). OFF in every built-in profile; an operator opts in. Needs the `run-streaming` build feature; a non-issuing node (no fleet signer) returns 501 at START. |
| `max_handler_blob_bytes` | Per-handler blobstore write cap. |
| `max_component_bytes` | Wasm component size cap. |
| `oidc_require_audience` | Require an `aud` claim on OIDC exchange. |
| `domain_verify_allow_private` | Allow domain-verification probes to private hosts. |
| `domain_verify_self_serve` | Serve pending HTTP ownership challenges from the edge (before host routing) so an unattached host can verify itself. On by default; disable to require out-of-band token placement. |
| `allow_shared_kernel_compute` | Permit container (shared-kernel) compute; off ⇒ microVM only. |
| `ratelimit_fail_open` | Serve rather than reject if the rate-limit store is unavailable. |
| `allow_implicit_routing` | Resolve an unmatched host to a site without a registered domain (first-label `<site>.host` / sole site). Off under `multi-tenant`; a loopback bind enables it regardless. See [addressing](../explanation/addressing.md). |
| `require_pop` | Require **every** control-plane token to be holder-bound (`cnf`) and present a valid per-request proof-of-possession. Off by default (a `cnf` token always requires a proof regardless; this knob additionally bans plain bearer tokens fleet-wide). Needs `pop_origin` set. See [PoP-bind a token](../how-to/pop-tokens.md). |
| `require_channel_bound_tokens` | Require **every** control-plane token to be **channel-bound**: presented over a mutual-RPK TLS channel whose client key equals the token's holder (`cnf`), so a captured token is inert off-channel. Off by default (bearer semantics preserved). When on, a plain (non-`cnf`) token and a token presented without a matching channel key are both refused — no downgrade to an unbound bearer. Needs `--tls rpk` (the listener then requires RPK-capable clients) and an Ed25519 `cnf` key. Additive to `require_pop`. See [bootstrap TLS](../how-to/bootstrap-tls.md). |
| `honour_unbound_tokens` | Keep honouring a role token minted **before 0.78** — one without project incarnation bindings — on a project created before 0.78. **On in every profile for 0.78** (a later release defaults it off). Such a token cannot tell a project from one re-created under the same name by a 0.77 node, so turn it **off** once every pre-0.78 project-scoped token has been re-minted: watch `boatramp_unbound_token_uses_total{outcome="honoured"}` (and the `boatramp::audit` log line naming each token's id) stay at zero. Off ⇒ such a token's project-scoped grants are void everywhere; its global and `default`-project grants are kept. Tokens minted by 0.78 are unaffected. See [the upgrade notes](../how-to/upgrade-boatramp.md#a-deleted-projects-name-no-longer-carries-anything-to-the-next-owner). |
| `require_domain_verification` | Refuse to serve a **non-local** `Host` that isn't a verified, attached virtualhost — the request gets the "verification pending" holding page instead of any `default_site`/implicit fallback. **On under `multi-tenant`/`single-tenant`, off under `dev`** (which serves arbitrary local test hosts). Local hosts (`localhost`/`*.localhost`/`*.local`/IP literals) always serve. Disable it fleet-wide here, or exclude one host with `domain add <host> --unverified`. |
| `allow_compute_exec` | Permit `boatramp compute exec` — running a command inside a running workload (docker-exec style), i.e. arbitrary code execution in the workload. **Off in every profile but `dev`**; opt in for migrations/backups/debug. Container + docker backends only. |
| `allow_dev_blob_bind` | Permit `boatramp compute bind-blob` — minting a blob-shim `BOATRAMP_BLOB_URL` + token for a **non-managed** local process (a dev/CI test-harness affordance). Hands a site-scoped credential to a process outside the sandboxed-workload model, so **off in every profile but `dev`**. |
| `allow_dev_messaging_bind` | Permit `boatramp compute bind-messaging` — minting a messaging-shim `BOATRAMP_MESSAGING_URL` + token (publish AND consume — claim/ack/nack) for a **non-managed** local process (a dev/CI test-harness affordance; the messaging analogue of `allow_dev_blob_bind`). Hands a project-bus-scoped credential to a process outside the sandboxed-workload model, so **off in every profile but `dev`**. |
| `allow_env_secret_refs` | Permit a handler's / function's `secrets` map to name a **bare** / `env:`-scheme reference into the serve process's own (the *operator's*) environment. **Off under `multi-tenant`** (an untrusted config author could exfiltrate any host env var — another tenant's DB password, a cloud key), on under `single-tenant`/`dev`. When off, such a reference is refused fail-closed. |
| `allow_guest_email` | Permit a guest handler/function's `email` capability to actually send. **Off under `multi-tenant`** (an untrusted tenant can't use the shared node's SMTP egress), on under `single-tenant`/`dev`. When off the `send` verb is absent and returns `access-denied`. Independent of the guest-HTTP egress knobs; the SMTP relay host is still held to the SSRF rule. |
| `allow_guest_mint_capability` | Permit a guest's `capability` capability to **mint** fleet-signed target-capability tokens. A minted token's audience is host-forced to the guest's own project and its TTL clamped to `max_guest_capability_ttl_secs`. **Off under `multi-tenant`**, on under `single-tenant`/`dev`. When off the `mint` verb is absent and returns `access-denied`. |
| `max_guest_capability_ttl_secs` | Operator ceiling (seconds) on a guest-minted capability's TTL; a `mint` requesting more is clamped to this. `0` disables minting outright. Default `900` (multi-tenant) / `3600` (single-tenant/dev). |
| `allow_guest_admin_domains` | Permit a guest's `admin` capability (`admin:domains` import) to manage the project's **domains** (add/verify/attach-verified/remove) via `boatramp:handlers/admin`. **Off under `multi-tenant`**, on under `single-tenant`/`dev`. Domain attach still runs the real ownership probe; there is no guest path to the unverified-attach route. |
| `allow_guest_admin_email` | Permit a guest's `admin` capability (`admin:email`) to manage the project's **SMTP email profiles** (set/delete). Passwords stay sealed, never returned to the guest. **Off under `multi-tenant`**, on under `single-tenant`/`dev`. |
| `allow_guest_admin_site` | Permit a guest's `admin` capability (`admin:site`) to write the project's **site config + aliases** (routing, headers, cache). A config write can't attach an unverified domain. **Off under `multi-tenant`**, on under `single-tenant`/`dev`. |
| `allow_guest_admin_secrets` | Permit a guest's `admin` capability (`admin:secrets`) to write the project's **sealed secrets** (set/rotate/delete — write-only, redacted). The most sensitive admin surface; an operator can withhold it while still allowing domains/email/site. **Off under `multi-tenant`**, on under `single-tenant`/`dev`. |
| `require_tenancy_declaration` | Require every function/handler that opens a `sql`/`orm` database to make an **explicit** in-site tenancy decision (`disabled` or `scoped`) — an undeclared importer is refused at activation, so serving a database unscoped is always a reviewed choice, never an accidental omission. **On under `multi-tenant`**, off under `single-tenant`/`dev` (which treat undeclared as `disabled`). See [Isolate tenants within a project](../how-to/tenant-isolation.md). |
| `allow_cross_tenant_db` | Permit a function/handler to declare a cross-tenant (`all`) read/write access mode — reaching every tenant's rows in a shared database. **Off under `multi-tenant`** (an `all` mode is capped down to `own`, so no guest can read across tenants even if it asks), on under `single-tenant`/`dev`. See [Isolate tenants within a project](../how-to/tenant-isolation.md). |

### `security.projects` (per-project posture, v0.4.7)

A `[security.projects.<project>]` block overrides the **four tenancy/capability sub-knobs** for one
project only, layered over the resolved fleet posture. It lets a single serve process host a
strict-isolation project beside a looser one on a shared, multi-project machine.

```ron
security: (
    profile: "multi-tenant",                 // the fleet default
    projects: {
        "acme-preview": (                     // looser, just this project
            allow_cross_tenant_db: true,
            allow_guest_mint_capability: true,
        ),
    },
)
```

| Per-project knob | Description |
| --- | --- |
| `require_tenancy_declaration` | Override the fleet `require_tenancy_declaration` for this project. |
| `allow_cross_tenant_db` | Override the fleet `allow_cross_tenant_db` for this project. |
| `allow_guest_mint_capability` | Override the fleet `allow_guest_mint_capability` for this project. |
| `max_guest_capability_ttl_secs` | Override the fleet `max_guest_capability_ttl_secs` (the mint TTL ceiling) for this project. |

Only these four in-project knobs are per-project-overridable; every other knob (egress, upload caps,
domain verification, guest-admin surfaces, …) stays fleet-wide. Each `Some` field of the override
wins; the rest fall through to the fleet posture, so the override **composes** with the global one.
**Cross-project isolation is structural** (project = database) — never a knob, so a per-project
override can only tune that project's own in-project strictness and its guests' capability-mint
ceiling, never its reach into another project. These four knobs are also `BOATRAMP_SECURITY_*`
env-settable at the **fleet** level (see [env.md](./env.md#security-posture)); per-project overrides
are config-file only.

See [Choose & inspect a security posture](../how-to/security-posture.md) and
[The security posture model](../explanation/security-posture.md).

## `secrets`

Envelope-encrypt cluster-managed certificate private keys so they are never
cleartext in the replicated control plane. Absent means keys are stored
cleartext.

| Field | Type | Description |
| --- | --- | --- |
| `envelope` | string | `local` (machine-local AES-256-GCM KEK) or `vault` (Vault Transit). |
| `kek_file` | path | Local KEK file (auto-generated `0600`). In a cluster the **same file** must be on every node. |
| `vault` | table | For `envelope: "vault"`: `addr`, `key` (a Transit key), `token_env`. |

See [Encrypt secrets at rest](../how-to/secrets-at-rest.md).

## `handlers`

Wasm handler runtime. Parsed always, consumed only with the `handlers` feature.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `pooling` | bool | `false` | Use the wasmtime pooling allocator (faster instantiation, large virtual-memory reservation). |
| `sync_max_timeout_ms` | int | `10000` | Safety-max wall-clock for a **connection-bearing** invocation (a site handler or a synchronous function/webhook invoke). A route/function may declare a *lower* timeout, never a higher one. Kept tight: a client + proxy + the shared request pool block while it runs. |
| `async_max_timeout_ms` | int | `900000` | Safety-max for a **durable async** invocation — the drain running `?mode=async` calls, workflow steps, cron/queue/blob triggers, and messaging consumers. No client is connected and the work is retried + dead-lettered, so this can be far larger (default 15 min). Runs on its own concurrency budget, so a long job never starves live traffic. |
| `async_max_concurrency` | int | `8` | Max concurrent in-flight async-lane invocations — a pool separate from (and smaller than) the request pool, so a burst of long background jobs can't exhaust the slots live site traffic needs. |
| `serve_concurrency` | int | host-derived | **Per-component serve-admission cap.** How many requests to the SAME component (keyed by content hash) may be concurrently inside the expensive build-bindings + instantiate + serve-to-head region; a burst beyond it (e.g. a gallery firing dozens of image thumbnails) queues cheaply on a semaphore instead of oversubscribing the async workers, which on a small-core node makes each request's await-resumptions pile into a multi-second scheduling stall. Absent ⇒ `available_parallelism × 4` (floored at 8), so a small node is bounded out of the box; `0` disables the gate (legacy unbounded serve). Raise on a big node, or lower if one hot component should be tighter. Read once at startup (a change needs a restart); the node logs the effective cap. A re-entrant self-egress call (a guest making a blocking HTTP call back to its own node) is exempt, so it can't deadlock against the outer request's permit. |
| `sync_max_concurrency` | int | host-derived | **Global sync-lane concurrency ceiling.** The node-wide cap on concurrent *connection-bearing* serves (site handlers, synchronous invokes, and the `/graphql` gateway's subgraph fan-out) — the aggregate ceiling the per-component `serve_concurrency` gate hands off to. Absent ⇒ `available_parallelism × 4` floored at **64**, so it is unchanged (64) on nodes up to ~16 vCPU and scales only ABOVE that; before this knob the lane was pinned at 64 regardless of host size, so adding vCPUs past ~16 bought no extra concurrent live throughput. Raise it on a big node to let the sync lane use more cores. Unlike `serve_concurrency`, `0` is **not** "disable" — the global sync lane is a required safety ceiling, so a configured `0` is rejected and falls back to the host default with a loud startup WARN. Read once at startup (a change needs a restart); the node logs the effective cap. With `pooling` on, the shared instance pool is sized off the summed lane concurrencies, so a larger value enlarges the up-front virtual reservation. |
| `serve_compile_concurrency` | int | host-derived | **Serve-path cold-compile cap.** How many DISTINCT components may be cold-compiled at once on the request path (the cranelift compile a request pays when its component is not warm — after a deploy, restart, or cache eviction). Concurrent requests to the SAME cold component always share ONE compile (the rest wait for it, then serve warm), and a compile that FAILS is replayed to those waiters for a few seconds instead of being re-run by each; this knob bounds a mass cold start across many components so it can't spawn one compile thread + working set per component. Independent of bulk precompile (an apply's uploads), so a live request never queues behind it. Absent ⇒ the host's available parallelism; `0` is treated as `1`. Env: `BOATRAMP_HANDLERS_SERVE_COMPILE_CONCURRENCY`. Read once at startup. |
| `server_timing` | bool | `false` | Emit the per-phase `Server-Timing` **response header** to clients. Default **off**: the breakdown (`session`/`bindings`/`bindgap`/`secretget`/`serve`/…) always goes to the structured phase-timing LOG, but putting it on the wire exposes internal phase structure + a timing side-channel to every caller. Turn it on for a debugging window, off in production. Read once at startup; the node logs when it is enabled. |
| `blob_hedge_delay_ms` | int | — (off) | **Hedged blob-read delay.** When a serve's object GET has not returned within this many ms, the host races a SECOND GET and takes whichever lands first — cutting the serve-path fetch tail on an external store (idempotent reads trade spare CPU for a tighter p99; measured on Tigris, `blob_range` p99 491 ms → 92 ms at concurrency 96). Absent/`0` ⇒ disabled (one GET per read). Set a little above the warm fetch p90 (≈60–100 ms) so only the genuinely-slow tail hedges. |
| `blob_hedge_max_inflight` | int | `16` | **Concurrent-hedge cap** — the max in-flight hedge (second) reads at once, so a uniformly-slow store can't turn hedging into a request-amplifying storm (over the cap, a slow read just waits on its single request). Only meaningful when `blob_hedge_delay_ms` is set. |
| `blob_read_cache_bytes` | int | `134217728` (128 MiB) | **Blob read-through cache size**, in bytes. The serve path fronts each blob backend with a bounded, byte-LRU read-through cache of whole-object bodies (`get` / whole-object `get_range`) plus a small positive-only cache of `head` metas, so a WARM blob/image serve — a content-addressed, immutable `/img` derivative already served on this node — is answered from memory and skips the backend GET (and its cold-connect tail) entirely. A genuinely-partial range on a miss streams through uncached (never stored as if it were the whole object), and writes/deletes evict the key. `0` disables it (every read hits the backend). ONE cache per backend (the global default + each per-project backend), keyed by the fully-resolved, tenant-confined storage key — tenant confinement (`container_access`) is decided before any read reaches it, so it never crosses tenants. Image derivatives are ~10–25 KB, so the default holds thousands of them; size it for the node's working set + RAM. Read once at startup; the node logs the effective size. |
| `async_max_fuel` | int | — | Optional CPU **fuel** ceiling for an async-lane invocation. A large async timeout bounds only wall-clock; pair it with a fuel bound to keep a CPU-bound guest from spinning the whole window. Omit ⇒ unmetered. |
| `async_max_memory_mb` | int | `64` | **Linear-memory ceiling for a durable async invocation**, in MiB. The async lane is where heavy, retryable, no-client-connected work belongs (image decode/resize, PDF/thumbnail, document processing), so this is the knob to raise for memory-hungry workers. Raise it only as high as the heaviest async component needs — see the memory-ceiling note below. |
| `sync_max_memory_mb` | int | `64` | Linear-memory ceiling for a **connection-bearing** invocation, in MiB. Kept tight by default (a client + proxy + the shared request pool block while it runs); raise it only if a synchronous handler genuinely needs more. |
| `streaming_max_memory_mb` | int | `64` | Linear-memory ceiling for a **long-lived streaming** invocation (SSE / chunked / token streaming), in MiB. |
| `messaging_max_unflushed_msgs` | int | `0` | **Relaxed messaging-publish durability** (opt-in). `0` (default) = **strong**: `publish()` returns only after the message is crash-durable — *stronger* than NATS JetStream's default sync publish. `N > 0` fast-acks publishes from the in-memory buffer (≈tens of µs vs ≈one flush interval), forcing a durable checkpoint every `N` messages, so **at most `N` acknowledged-but-unflushed messages are lost on a process crash / OOM / SIGKILL / power loss**. Affects ONLY the bus publish path (control-plane, auth, and consumer ack/redelivery durability are unaffected); single-node only. The loss window is bounded by **both** `N` **and** the store's `flush_interval` (the background WAL-flush timer, ~5 ms) — so the effective steady-state bound is `min(N messages, one flush_interval)`, and on a low `flush_interval` a large `N` rarely binds. A node with `N > 0` logs a startup warning. See [Publish durability](../how-to/background-work.md#publish-durability-strong-by-default). |
| `messaging_ephemeral_max_payload_bytes` | int | `65536` | **Ephemeral publish payload cap**, bytes. A larger [ephemeral](../how-to/handler-binding-messaging.md#ephemeral-publish-fan-out-live-store-nothing) (fan-out only, never stored) publish is refused on every surface: the guest gets `other`, the compute messaging shim answers `413`, and a WebSocket stream with `publish_ephemeral` closes the connection with `1009`. 1–1048576 (1 MiB); `0` is refused at load (it would refuse every ephemeral publish, and an uncapped fan-out is not offered). Env: `BOATRAMP_HANDLERS_MESSAGING_EPHEMERAL_MAX_PAYLOAD_BYTES`. |
| `messaging_ephemeral_topic_rate_per_sec` | int | `100` | **Default per-topic ephemeral rate**, messages per second, for a topic whose operator policy sets no `max_rate_per_sec` (a set one applies instead, shared with durable publishes). A token bucket with a one-second burst; a breach is refused (shim `429`). `0` = no default per-topic rate; at most 1000000. Env: `BOATRAMP_HANDLERS_MESSAGING_EPHEMERAL_TOPIC_RATE_PER_SEC`. |
| `messaging_ephemeral_project_rate_per_sec` | int | `1000` | **Per-project ephemeral rate**, messages per second across all of one project's topics, so one tenant spreading over many topics cannot take the whole node budget. Checked after the topic's rate and before the node's. `0` = none; at most 1000000. Env: `BOATRAMP_HANDLERS_MESSAGING_EPHEMERAL_PROJECT_RATE_PER_SEC`. |
| `messaging_ephemeral_node_rate_per_sec` | int | `5000` | **Node-wide ephemeral rate**, messages per second across every topic, so many topics cannot add up to a flood. Checked after the topic's own rate. `0` = none; at most 1000000. Env: `BOATRAMP_HANDLERS_MESSAGING_EPHEMERAL_NODE_RATE_PER_SEC`. |
| `outbound_timeout_ms` | int | — | Optional ceiling on a guest's **outbound** `wasi:http` call (connect + first-byte), independent of the invocation timeout, so a hung upstream is bounded on its own terms. The streaming (between-bytes) timeout is left at the default so a slow token stream isn't cut. Omit ⇒ wasmtime default. |
| `dns_resolve_budget` | int | `256` | Per-invocation cap on `dns-resolve` lookups (cap-req 20): how many MX/A/AAAA resolutions one guest invocation may issue before `rate-limited`. For a **session** listener the budget is seeded once per connection and shared across every re-entry, so a session guest can't reset it by sending another inbound frame. Takes effect only when the node posture `allow_guest_tcp_egress` is on and the component imports `dns-resolve`. |
| `dns_resolve_override` | table | — (off) | **DEV/TEST override** of the consumer-lane DNS resolver (`dns-resolve` / `resolve-mx`). Inject a **static** host→records map (consulted first, answered with **no network** — the hook for a hermetic / fully-offline direct-MX relay test) and/or point the resolver at a custom `upstream` nameserver instead of `/etc/resolv.conf`. **Off by default** (absent ⇒ the system resolver, unchanged). Operator/serve-only and node-global — a guest/project can never set it, and its answers still pass the unchanged grant + posture + SSRF floor. See [DEV/TEST resolver override](#devtest-resolver-override). |
| `max_promoted_splices` | int | `4096` | **Node-global** ceiling on concurrently-live **promoted** persistent splices (cap-req 22 — the session→connection escalation / imap-proxy bridge; see [`serve.listeners`](#servelisteners)). A promoted connection leaves the hibernating re-entry model for a long-held duplex splice (two live sockets + two copy tasks), materially more expensive than a parked session, so it carries its **own** node-global budget — separate from the session re-entry pool and the shared async request lane — and a promote past it is refused `capacity` (retryable). Each session listener also has a per-listener `max_promoted_splices` sub-cap so one listener can't monopolize this budget. Floored at 1. |
| `bindings.sql` | table | — | The `sql` host binding. Omit for single-node (a per-site embedded libsql file); set `url` for a shared `sqld`. |

`bindings.sql` fields: `dir`, `url`, `admin_url`, `replica_url`, `token_env`,
`admin_token_env`, `preview_mode` (`empty` \| `branch` \| `shared`),
`preview_init`, `databases`. See
[Use handler bindings](../how-to/handler-bindings.md). Four more top-level
`bindings.sql` fields govern the **declarative managed-database** stack rather
than the bring-your-own `databases:` map:

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `migrate_trusted_extensions` | list of strings | `[]` (none) | The **trusted-extension allowlist** — the only Postgres extensions the owner-gated schema-migration `Extension` step (and a managed-DB [project import](../how-to/clone-project.md)'s shadow-restore) may enable; a name not on it is refused fail-closed. A raw `sql` migration step may never `CREATE EXTENSION` at all. Env: `BOATRAMP_HANDLERS_SQL_MIGRATE_TRUSTED_EXTENSIONS` (comma-separated). See [Enable an extension](../how-to/in-app-migrations.md#enable-an-extension). |
| `deprovision_grace_secs` | integer | `604800` (7 days) | Soft-delete grace window for a per-tenant managed database: when a project/site is deleted, a **Shared + Postgres** tenant is soft-deleted (renamed aside, role disabled) and stays recoverable for this long before a reaper hard-drops it. It is recoverable only by the same project incarnation (`boatramp db leftovers recover`), and the project's name cannot be re-created until it is reaped. `0` disables the soft path (immediate hard drop). MySQL and all `Single` tenants always hard-drop immediately. Env: `BOATRAMP_HANDLERS_SQL_DEPROVISION_GRACE_SECS`. |
| `max_declared_databases` | integer | `16` | Per-project ceiling on the number of `databases:` entries a project may declare (a disk-exhaustion guard — each declared DB eagerly provisions a 10–200 GiB volume); a declare past it is refused (422-class). `0` disables declaring any managed database on this node. Env: `BOATRAMP_HANDLERS_SQL_MAX_DECLARED_DATABASES`. |
| `max_declared_volume_mib` | integer | `524288` (512 GiB) | Per-project ceiling on the aggregate declared-volume size (MiB) across all a project's declared databases; a declare that would exceed it is refused. `0` disables managed declarations on this node. Env: `BOATRAMP_HANDLERS_SQL_MAX_DECLARED_VOLUME_MIB`. |

See [Declare a managed database](../how-to/managed-databases.md#limits) for the
`max_declared_*` pair in context.

### DEV/TEST resolver override

The consumer-lane `dns-resolve` / `resolve-mx` host capability (how a granted guest
finds the MX / addresses to dial for a **direct-MX mail relay**, mailroom cap-req
20) normally resolves through the host's system resolver (`/etc/resolv.conf`). That
makes a **fully-offline, hermetic test** of a direct-MX relay impossible — there is
no way to inject a known answer or point at a throwaway resolver.

`handlers.dns_resolve_override` is the dev/test knob that closes that gap. It is
**off by default** (absent ⇒ the system resolver, byte-for-byte unchanged — production
is unaffected) and has two parts, both optional:

- **`records`** — a static `name → records` map, **consulted first**. A hit returns
  the configured answer **without touching the network**, so a test can seed exactly
  the MX / address answers a relay needs and run with no DNS or network dependency at
  all. Each entry is `( name, addrs, mx )`: `addrs` are the A/AAAA answers for the
  `resolve-addr` lookup (an IPv4 is an A record, an IPv6 an AAAA), `mx` are the
  `resolve-mx` answers (`( preference, exchange )`, served ascending by preference).
  Only address + MX records are supported — the consumer-lane capability does exactly
  `resolve-addr` + `resolve-mx` (there is no `resolve-txt`), so no other record type is
  accepted.
- **`upstream`** — a custom resolver `host:port` used, instead of the system resolver,
  for any name the static map does not answer. Absent ⇒ the system resolver.

```ron
// DEV/TEST only — leave this unset in production.
handlers: (
    dns_resolve_override: (
        records: [
            // A direct-MX relay resolving `example.com` gets this MX, then dials `mx1.example.com`:
            ( name: "example.com", mx: [( preference: 10, exchange: "mx1.example.com" )] ),
            ( name: "mx1.example.com", addrs: ["93.184.216.34", "2606:2800:220:1::1"] ),
        ],
        // Optional: send every OTHER name to a throwaway resolver instead of /etc/resolv.conf.
        upstream: "127.0.0.1:5353",
    ),
)
```

**It is not a tenancy bypass.** The override is operator/serve config — a node-global
`boatramp.cfg` field — so a guest or project can never set its own resolver. And it
only chooses *which answers* the shared resolver returns; those answers still pass,
unchanged, through the per-invocation grant, the `allow_guest_tcp_egress` posture, and
the SSRF floor. In particular a static **private/loopback** address (handy for pointing
a test MX at a local sink) is still dropped by the SSRF floor unless the operator also
turns on `allow_guest_private_egress` (dev/single-tenant) — so the override can be
neither a cross-tenant escalation nor a private-IP oracle. Takes effect only on a build
with the `tcp-egress` resolver compiled in.

### `serve.dns_publish`

The WRITE counterpart to `dns-resolve`: the host-held DNS provider that performs a
granted guest's `dns-publish` mutations (cap-req #24/#25). The guest never holds a
zone-write token — it only NAMES records; the host writes them through this
operator-configured, host-held credential. **Absent (the default) ⇒ no provider is
wired ⇒ every guest `dns-publish` call is `access-denied`** (fail-closed; compiling the
capability in grants no one by itself). This is the config-file form of the
`--dns-publish-provider` / `--dns-publish-zone-root` flags (and `BOATRAMP_DNS_PUBLISH_PROVIDER`
/ `BOATRAMP_DNS_PUBLISH_ZONE_ROOT`); **flag/env win** over the block.

- **`provider`** — which provider adapter writes guest DNS: the same grammar as
  `--acme-dns-provider` (`manual` | `cloudflare` | `route53` | `oci` | `digitalocean` |
  `hetzner` | `ns1` | `dnsimple` | `gcp-dns` | `azure-dns` | `akamai` | `gandi` | `rfc2136`).
  `manual` installs
  the credential-free Manual provider (records/echoes the intended writes — an offline
  proof). Absent ⇒ fail-closed.
- **`zone_root`** — the authoritative zone apex the credential writes (e.g.
  `example.com`), passed to the central `validate_writable` guardrail so an apex `NS` is
  refused. Required once `provider` is set.

**Credentials are never in config** — they come from the environment, via the SAME
per-provider env vars `--acme-dns-provider` reads (see `boatramp dns --help`), the
established "no secrets in config" posture. Two further gates still bound every write:
the node posture `allow_guest_dns_publish` (off in every built-in profile) and the
per-handler `dns_publish_zones` writable-zone allowlist (empty ⇒ deny-all). This block
is a DISTINCT authority from `--acme-dns-provider`, which configures the DNS credential
for ACME **certificate issuance** only. Takes effect on a build with both the
`dns-publish` and `acme-dns` features compiled in.

```ron
// Operator opt-in. Credentials come from the environment, never here.
serve: (
    dns_publish: (
        provider: "cloudflare",        // or "manual" for an offline proof
        zone_root: "example.com",      // the apex the credential is authoritative over
    ),
)
```

### `serve.dns_providers`

A **list** of per-zone managed-DNS providers (cap-req #27). Generalizes the single
env-seeded provider (one `CLOUDFLARE_ZONE_ID`/`CLOUDFLARE_API_TOKEN` per process ⇒ one
zone) into N per-zone providers, each with its OWN `type:value` pointer-sourced identity +
credential. **Both** the ACME DNS-01 cert issuer (`--tls acme-dns`) **and** the guest
`dns-publish` capability route to the provider whose `zone_root` is the **longest
label-boundary suffix** of the record's / certificate's owner name — so a single-tenant
serve authoritative for several domains in **different** zones can manage DNS / issue
per-SNI TLS for all of them. **Empty (the default) ⇒ the single env-seeded provider path is
used unchanged** (`--acme-dns-provider` / `--dns-publish-provider` + the single
`zone_root`) — full backward-compat; a single provider is a list of one.

Each entry:

- **`name`** — an operator label (diagnostics / boot log; not a credential).
- **`kind`** — a quoted string, the SAME grammar + aliases as `--acme-dns-provider`
  (`"manual"` | `"cloudflare"` | `"route53"` | `"oci"` | `"digitalocean"`/`"do"` |
  `"hetzner"` | `"ns1"` | `"dnsimple"` | `"gcp-dns"`/`"gcp"` | `"azure-dns"`/`"azure"` |
  `"akamai"` | `"gandi"` | `"rfc2136"`). It is a string (not a bare enum) so a hyphenated
  kind is expressible.
- **`zone_root`** — the authoritative zone apex (e.g. `mailroom.pro`): the routing key AND
  the apex passed to the `validate_writable` guardrail (so an apex `NS` is refused).
- **per-kind fields** — each a `type:value` pointer (literal, `env:VAR`, `boatramp:NAME`),
  resolved independently at startup against the control-plane KV + `[secrets]` envelope. A
  **secret** field (`token`/`api_key`/`access_token`/`client_token`/`client_secret`/`tsig_secret`)
  MUST be a `env:`/`boatramp:` ref — a plaintext literal is refused (no secrets in config). A
  `boatramp:` ref with no `[secrets]` envelope is a fail-closed startup error. The full
  per-kind field table is in [DNS providers & credentials](dns-providers.md#per-kind-config-fields).

Routing is per-record: no configured zone authoritative for a name ⇒ fail-closed (ACME
skips that name; `dns-publish` returns access-denied). A duplicate `zone_root` is refused at
startup. Only usable on a build with the `acme-dns` feature (a non-empty list without it is
a logged no-op). For guest `dns-publish` over the registry, set `--dns-publish-provider
list` (or `[serve.dns_publish].provider = "list"`); the posture `allow_guest_dns_publish` +
the per-handler `dns_publish_zones` allowlist still gate every write.

```ron
// Two Cloudflare zones from one serve. Tokens sealed in [secrets]; zone ids are literals.
serve: (
    dns_providers: [
        ( name: "mailroom-pro", kind: "cloudflare", zone_root: "mailroom.pro",
          zone_id: "741f56…", token: "boatramp:CF_TOKEN_MAILROOM_PRO" ),
        ( name: "cariello", kind: "cloudflare", zone_root: "cariello.name",
          zone_id: "a1b2c3…", token: "boatramp:CF_TOKEN_CARIELLO" ),
    ],
    // Opt guest dns-publish into the same registry (still posture + allowlist gated):
    dns_publish: ( provider: "list" ),
)
```

### Memory ceilings per lane

Every lane defaults to a **64 MiB** per-component linear-memory ceiling. The
`*_max_memory_mb` knobs raise that ceiling for a lane; the ceiling is the maximum
any component on the lane may use, not a per-component allocation. A component
right-sizes itself **down** from the ceiling with its own `limits.memory_mb`
(per-function) or the site's `max_memory_mb`; a component with neither inherits
the lane ceiling. So the model is: set the lane ceiling high enough for the
heaviest component, and let each component cap itself lower where it should. A
per-component value above the lane ceiling is clamped to it — a component can
**never** raise its own memory above the operator-set lane ceiling (fail-closed,
operator-gated). Leaving every knob unset keeps the historical 64 MiB everywhere.

Cost: without `pooling` there is **no** up-front reservation — each invocation
sizes its store to its effective ceiling on demand. With `pooling = true` the
allocator reserves roughly `max-lane-memory × total-slots` of **virtual** address
space up front (slots = the sum of the three lanes' concurrency), so a raised
ceiling enlarges that reservation; the node logs the estimate at startup and
fails loudly if the reservation can't be made, rather than OOM-ing on the first
invocation. Prefer raising only `async_max_memory_mb` (the durable lane) for heavy
jobs, so the tighter sync/streaming lanes don't inflate the reservation.

A component that exceeds its effective ceiling at runtime no longer dead-letters
as an opaque `trap`: the terminal outcome and the `/metrics`
`boatramp_handler_invocations_total{outcome="out-of-memory"}` counter read
**`out-of-memory`**, so memory exhaustion is distinguishable from a logic crash.

### External SQL databases

`bindings.sql.databases` is a map of `name → external database`, each a
Postgres/MySQL a guest opens by that name (`sql.open("<name>")`) instead of a
per-site libsql one. Needs the `sql-postgres` / `sql-mysql` build feature.
Isolation is the operator's — such a database is shared across every guest
granted the `sql` binding — so it bypasses the per-site libsql boundary; libsql
stays the managed default. A name here shadows the same name on the libsql
default.

Each database has **one of two sources**, mutually exclusive:

- **Bring-your-own (`url_env`)** — you run the database anywhere; boatramp reads
  its connection URL from an env var.
- **Compute-backed (`compute`)** — the database is a compute workload *boatramp
  runs* (see [`compute`](#compute)). boatramp resolves the workload's live
  endpoint on demand and builds the connection, so there is no URL to hand-map
  and it follows the workload across restarts. With `password_env` set you bring
  the credential; **omit it and boatramp fully manages the credential** — it
  generates a strong password once, seals it with the [`secrets`](#secrets)
  envelope, injects it into the DB workload's server-init env at launch, and
  connects the handler with it, so you set no DB secret at all. A managed
  database therefore **requires a `[secrets]` envelope** (it refuses to store a
  credential it cannot seal) and a **persistent volume** on the DB workload (so
  the password the server was initialized with survives a restart).

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `kind` | string | — | Engine: `postgres` (aliases `postgresql`/`pg`) or `mysql` (alias `mariadb`). Required. |
| `url_env` | string | — | **Bring-your-own source.** Env var holding the connection URL, e.g. `postgres://user:pw@host/db`. A secret — never the URL in-file. Required unless `compute` is set. |
| `read_url_env` | string | — | Env var holding a read-replica URL. When set, `open-read-only` routes there; writes stay on `url_env`. |
| `compute` | string | — | **Compute-backed source.** Name of a `compute` workload (a Postgres/MySQL boatramp runs) to source this database from. Mutually exclusive with `url_env`. |
| `database` | string | — | Compute-backed: the database name inside the server (non-secret). Required with `compute`. |
| `user` | string | — | Compute-backed: the connecting user (non-secret). Required with `compute`. |
| `password_env` | string | — | Compute-backed: env var holding the password for `user`. **Omit to let boatramp generate + manage the credential** (needs `[secrets]`); set it to bring your own. |
| `pool_max` | int | `8` | Maximum pooled connections. |
| `read_only` | bool | `false` | Open every transaction `READ ONLY` (the engine rejects writes). |
| `allow_preview` | bool | `false` | Permit preview deployments to reach it. Default refuses them, so a preview can't touch live external data. |
| `connect_timeout_secs` | int | `10` | Connection/acquire timeout, in seconds. |

## `cluster`

Self-hosted Raft cluster. Parsed always, consumed only with the `cluster`
feature. The peer mesh runs over RFC 7250 raw-public-key mutual TLS. A cluster is
defined by its **root of trust** — there is no peer map; nodes self-identify and
**join** by redeeming a ticket.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | socket address | — | Bind for the Raft peer mesh (distinct from `serve.addr`). |
| `root_pubkeys` | list of strings | `serve.auth_root_public_key` | The cluster **root anchor set** (`es256:`/`ed25519:` hex). Every join/trust decision verifies against it. A *set* enables make-before-break root rotation. |
| `seeds` | list of strings | — | Control-plane addresses of existing members. Present ⇒ this node **joins**; absent + `--cluster-init` ⇒ it **founds**. |
| `join_token` | string | — | The single-use bearer join token used when `seeds` are set. Keep the secret out of the file: `env:VAR`, `path:/file`, or an inline literal. |
| `store_dir` | path | `<data-dir>/raft` | This node's durable Raft store. Never shared between nodes. |
| `mesh` | table | — | Mesh identity + TLS: `key_file`, `key_rotation`, `join_token_ttl`, `gate_client_writes`, `transport`. |

The `[cluster.mesh]` table also selects the peer-mesh **transport**:

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `transport` | string | `"http"` | How the Raft peer mesh RPC travels: `"http"` (reqwest/axum over the mutual-TLS mesh) or `"overlay"` (boatramp's own overlay-QUIC fabric, reusing the mesh identity + live trust set verbatim). Both bind the same `cluster.listen` — HTTP over TCP, overlay over UDP/QUIC. Same RFC 7250 raw-public-key mutual auth either way; an untrusted peer is rejected at the handshake. |

The node id is **derived** from the node's mesh key — there is no `node_id`
field. Founding and joining are driven from the command line: `serve
--cluster-init` founds a new cluster, `serve --cluster-join <ticket>` joins one
(from `cluster add`). The old static-genesis fields (`node_id`, `peers`,
`voters`, `bootstrap`) have been **removed**.

> **Warning:** a non-loopback `listen` refuses to start with an empty trust set
> (found with `--cluster-init` or join with `--cluster-join <ticket>`). Never
> point two nodes at one `store_dir`.

See [Deploy a self-hosted cluster](../how-to/deploy-cluster.md) and
[Mesh identity & the single root anchor](../explanation/SECURITY-mesh-identity.md).

## `overlay`

The forward-flow **serve roles** this node runs — the server side of
[`boatramp forward`](cli.md). A node can be a **relay/ingress** (accepts external client dials and
forwards them, relay-blind, into the cluster), an **egress/terminator** (fronts local backend
services), or both. Every dial is capability-gated against a trust root; the egress additionally
re-authorizes the sealed capability end-to-end against the cryptographically-proven client identity
(zero-trust), so a misrouting or compromised relay cannot reach a backend.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `identity` | string | `<data-dir>/overlay/identity.key` | This node's overlay identity: an `ed25519:<hex>` seed inline, or a key-file path (load-or-generate). Required when a role is set; it is the identity a relay's clients and an egress's relay pin. |
| `trust_root` | string | `serve.auth_root_public_key` | The dial-capability trust root (`ed25519:`/`es256:` tagged hex) every dial verifies against. |
| `encryption_required` | bool | `true` | Refuse a non-E2EE dial (fail-closed). |
| `max_dial_ttl_secs` | integer | `86400` (24h) | Server cap on a self-serve–minted dial capability's lifetime. A `POST /api/overlay/dial` request's `ttl_secs` is clamped to this. Overlay-dial caps are offline-verified (no revocation), so this bounds how long a minted cap outlives its grant. |
| `relay_listen` | socket address | — | Bind a relay/ingress here (UDP/QUIC). Unset ⇒ no relay. |
| `client_auth` | string | — (required for a relay unless `allowed_clients` is non-empty) | Relay transport-auth posture: `"capability-only"` (accept any client key at TLS; rest authorization on the capability gate + the egress's E2EE re-authz — this is what lets an operator self-serve without pre-enrollment) or `"mutual-pin"` (keep the `allowed_clients` RPK pin as a strictly-more-restrictive pre-filter). A relay with a non-empty `allowed_clients` and no `client_auth` defaults to `"mutual-pin"`; a relay with **neither** is a hard error — an empty allowlist is never silently treated as accept-any. |
| `allowed_clients` | list of strings | `[]` | Client overlay identities (`ed25519:` tagged hex) the relay mutual-authenticates under `client_auth = "mutual-pin"`. (A capability is still required and is the authority; this is only the transport-layer pre-filter. Ignored under `"capability-only"`.) |
| `routes` | list of `{ service, egress, egress_id }` | `[]` | Relay routing: a requested service → the egress overlay address + identity to forward it to. These also form the **self-serve discovery directory** the control plane resolves `boatramp forward svc/<name>` against. |
| `accept_exposed` | bool | `false` | Reverse ingress (`boatramp expose`): accept exposer **registrations** on this relay, so a local service published into the cluster is reachable by a cluster-side `boatramp forward svc/<name>`. Opt-in — `false`/unset keeps the relay forward-only. Requires `relay_listen`. A registration is holder-bound to an `overlay-publish` capability verified against `trust_root`; first-live-claim-wins on the name. This is also the flag that lets the relay host the **pairing rendezvous** (`overlay pair-code` / `overlay pair --accept`) — without it, both `POST /api/overlay/pair-code` and `GET /api/overlay/pair-relay` return `404`. |
| `pairing_park` | string | `"open"` | Per-relay operator choice for the pairing **PARK** service (overlay pairing, see [`boatramp overlay`](cli.md#boatramp-overlay)): `"open"` (the default) keeps an unauthenticated park, bounded only by the park budget + a per-IP cap, with the human-compared SAS as the trust anchor; `"authenticated"` additionally requires the parking accepter to present a holder-bound `overlay-pairing-park` capability (minted via `overlay pair-code --accepter-pubkey`) and prove possession of it. **Redeem stays unauthenticated in both modes** — the unpaired dialer is, by design, not membership-gated; the SAS backstops it. Any other value is a hard startup error (never silently falls back to open). Read only when this relay also runs the pairing rendezvous (i.e. `accept_exposed` is set). |
| `pair_short_code_digits` | integer | `8` | Digit count for the human-typeable pairing **short code** a relay can mint alongside a `bropair1…` code (`overlay pair-code --short`): `K = 10^<n>` possible codes (default `10^8 ≈ 2^26.6`). Clamped to `7..=10`. Independent of `accept_exposed` — read only when a relay actually mints/redeems a short code. |
| `egress_listen` | socket address | — | Bind an egress/terminator here (UDP/QUIC). Unset ⇒ no egress. |
| `services` | list of `{ name, backend }` | `[]` | Egress service map: a service name → the local backend it fronts. A service not listed is refused — the egress authorizes only what it fronts. |

**Relay posture vs. the mesh (a deliberate asymmetry).** A relay's transport auth may relax to
`capability-only` precisely because a **stronger** authority sits behind it: the egress re-authorizes
every sealed capability end-to-end against the cryptographically-proven client identity, so relaxing
the relay's TLS pin loses only a best-effort DoS pre-filter, never the real authorization boundary.
The Raft peer **mesh** (`cluster.transport = "overlay"`) has no such second authority behind a mesh
RPC, so it correctly stays mutual-auth against the pre-known live trust set — there is no
`capability-only` mesh, and the overlay-mesh transport keeps RFC 7250 mutual auth verbatim.

```ron
// Relay/ingress, self-serve (capability-only): any operator whose boatramp token holds
// `Overlay·Write` may `boatramp forward svc/db` with no pre-enrollment; the egress is the authority.
overlay: (
    identity: "/var/lib/boatramp/overlay/identity.key",   // load-or-generate
    relay_listen: "0.0.0.0:9100",                          // this node is the ingress
    client_auth: "capability-only",
    routes: [( service: "svc/db", egress: "10.0.0.5:9101", egress_id: "ed25519:<egress-key>" )],
)
```

```ron
// Relay/ingress, mutual-pin: additionally pin a fixed set of enrolled client keys at the TLS layer.
overlay: (
    identity: "/var/lib/boatramp/overlay/identity.key",
    relay_listen: "0.0.0.0:9100",
    client_auth: "mutual-pin",
    allowed_clients: ["ed25519:<operator-laptop-key>"],
    routes: [( service: "svc/db", egress: "10.0.0.5:9101", egress_id: "ed25519:<egress-key>" )],
)
```

```ron
overlay: (
    identity: "/var/lib/boatramp/overlay/identity.key",
    egress_listen: "0.0.0.0:9101",                         // this node fronts svc/db
    services: [( name: "svc/db", backend: "127.0.0.1:5432" )],
)
```

A remote operator then reaches the service with just `boatramp forward 127.0.0.1:5432 svc/db` — the
control plane resolves the relay/egress topology from the relay's `routes` and mints the dial
capability, authorized by the operator's own boatramp token (`Overlay·Write`). For an airgapped or
pre-provisioned deployment with no reachable control plane, the fully explicit form still works:
`boatramp forward 127.0.0.1:5432 svc/db --relay <ingress>:9100 --relay-id <relay-key> --egress-id
<egress-key> --token <cap> --identity <client-key>`, or a one-flag `--ticket` from
[`boatramp overlay grant`](cli.md#boatramp-overlay).

## `compute`

Container / microVM execution backends. Present ⇒ this node advertises compute
capacity to the scheduler; backends are capability-detected: the native
`container` backend on Linux; the KVM microVM (`vmm-embedded`) where `/dev/kvm`
exists; the **macOS-native microVM (`vmm-vz`)** on Apple silicon + macOS 15+,
which boots each replica as a Linux VM via Virtualization.framework (strong
per-VM isolation, the same user surface as the KVM backend — no config change);
and remote `docker` wherever a Docker daemon is reachable. macOS 26 is
recommended for the `vmm-vz` backend: macOS 15's vmnet cannot do
container-to-container networking, so multi-replica cross-VM comms needs 26
(single-node serve works on 15). Nothing in the spec, CLI, or the fields below
differs by backend — the environment difference lives behind the backend.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `bridge` | string | `br-boatramp` | Bridge the guest veths / VM taps attach to. |
| `subnet` | string | `10.0.0.0/24` | Guest IP subnet. |
| `vcpus` | integer | detect | vCPUs this node advertises as schedulable (`0` = detect). |
| `mem_mib` | integer | detect | Memory (MiB) advertised as schedulable. `0` (default) = **auto-detect** the host/cgroup total (smaller of `/proc/meminfo` and the cgroup limit) minus `mem_reserve_mib`; a non-zero value pins it verbatim. |
| `mem_reserve_mib` | integer | `0` | OS + boatramp memory headroom (MiB) held back when `mem_mib` auto-detects. `0` = the built-in policy (larger of 1 GiB or 6.25% of total); non-zero reserves exactly that. |
| `unresolved_reservation_vcpus` | integer | `1` | Operator override for the bin-packing **unresolved-reservation floor** (vCPU dimension) — the conservative amount the cumulative scheduler pre-pass charges a still-RUNNING replica whose own launched spec AND its workload's active spec are both unresolvable (a genuinely orphaned replica). Counting it as zero would overstate the node's free capacity and re-open over-subscription, so this non-trivial floor is charged instead. Unset ⇒ the built-in **1 vCPU**. Raise it when your genuinely-orphaned replicas legitimately run larger; a `0` is honored but defeats the floor. Operator-only (System·Admin), never tenant-settable. |
| `unresolved_reservation_mib` | integer | `1024` | Memory (MiB) counterpart of `unresolved_reservation_vcpus` — the memory dimension of the unresolved-reservation floor. Unset ⇒ the built-in **1024 MiB (1 GiB)**. Each dimension overrides independently (an unset one keeps its built-in default). Operator-only, never tenant-settable. |
| `sql_shim_url` | url | — | Guest-reachable base URL of the compute **sql-shim** — set ⇒ a workload's `--bind sql` reaches the managed database through a listener bound on the **host:port this URL names** (the bridge gateway / loopback, never all interfaces unless you name `0.0.0.0`). Use the address the *guest* reaches the host at: the compute bridge gateway for the native container backend (`http://10.0.0.1:8081`), or the docker host-gateway IP for rootful docker (`http://172.17.0.1:8081`). For the **docker** backend you may also bind on `0.0.0.0`/loopback and boatramp rewrites the guest URL to `http://host.docker.internal:<port>` automatically (see [Shim reachability from a docker workload](../how-to/compute.md#shim-reachability-from-a-docker-workload)); the node firewall still scopes it off-node. `None` ⇒ compute sql bindings off. |
| `blob_shim_url` | url | — | Guest-reachable base URL of the compute **blob-shim** — set ⇒ a workload's `--bind blob` reaches its PRIVATE `hblob/{project}/_compute/{workload}/…` namespace (or, with `--bind blob@<site>`, the SAME per-site `hblob/{project}/{site}/…` blob tape a `wasi:blobstore` handler sees), through a listener bound on the host:port this URL names (the bridge gateway / loopback, not all interfaces). Same address convention as `sql_shim_url` (e.g. `http://10.0.0.1:8082`). `None` ⇒ compute blob bindings off. |
| `messaging_shim_url` | url | — | Guest-reachable base URL of the compute **messaging-shim** — set ⇒ a workload's `--bind messaging` reaches BOTH halves of the SAME `{project}/bus/<topic>` project bus a `wasi:messaging` handler sees: `POST /publish/{topic}` to publish (`POST /publish-ephemeral/{topic}` to fan out to live stream subscribers without storing), and `POST /claim/{topic}` + `POST /ack` + `POST /nack` to consume (lease a batch, delete on success, redeliver — immediately or after a `delay_ms` backoff — on failure), through a listener bound on the host:port this URL names (the bridge gateway / loopback, not all interfaces). Same address convention as `sql_shim_url` (e.g. `http://10.0.0.1:8083`). `None` ⇒ compute messaging bindings off. |
| `kv_shim_url` | url | — | Guest-reachable base URL of the compute **kv-shim** — set ⇒ a workload's `--bind kv` reaches the SAME per-site `hkv/{site}/…` key/value namespace a `wasi:keyvalue` handler sees: `GET`/`PUT`/`DELETE` on `/{key}` (the default bucket) or `/b/{bucket}/{key}` (a named one), through a listener bound on the host:port this URL names (the bridge gateway / loopback, not all interfaces). Same address convention as `sql_shim_url` (e.g. `http://10.0.0.1:8084`). `None` ⇒ compute kv bindings off. |
| `blob_shim_max_object_bytes` | integer | — | Per-object `PUT` ceiling (bytes) for the compute blob-shim — a compromised/buggy workload gets `413` on an oversize `PUT` instead of exhausting node/bucket storage. `None` (default) ⇒ the shim's built-in default (5 GiB, S3's single-PUT limit); `0` ⇒ unlimited. |
| `kv_shim_max_value_bytes` | integer | — | Per-value `PUT` ceiling (bytes) for the compute kv-shim — the direct analogue of `blob_shim_max_object_bytes`, sized for small KV values. `None` (default) ⇒ the shim's built-in default (1 MiB); `0` ⇒ unlimited. |
| `docker_endpoint` | `published` \| `bridge` | `published` | How the remote-Docker backend reports a workload's reachable endpoint. `published` publishes the container port on `127.0.0.1:<ephemeral>` and routes there, so a host-native `serve` reaches it on any daemon — including Docker Desktop / macOS, where the container bridge IP is not host-routable. `bridge` routes to the container bridge IP directly; only reachable when `serve` shares the daemon's network (e.g. `serve` itself runs in a container on the same Docker bridge). |
| `docker_volume_mode` | `named` \| `bind` | `named` | How the remote-Docker backend backs a workload's persistent volumes. `named` attaches a daemon-managed `docker volume` by name (portable — works with a remote daemon and Docker Desktop / macOS). `bind` bind-mounts a host directory under `<data_dir>/compute/volumes/<name>` (matches the native-container layout, local daemon only). Docker volumes are node-local and outside the blob-snapshot durability story (consistent with the docker backend's no scale-to-zero); named volumes survive restarts but not cross-node migration. |
| `docker_network_guard` | `auto` \| `remote-acknowledged` | `auto` | How the remote-Docker backend treats a daemon whose network bridges it cannot see on this host (a remote daemon, rootless Docker, Docker Desktop), where it cannot install its inter-network guard (`inet boatramp_dkr_guard`, which keeps projects' networks apart even after a firewall flush). `auto`: under `multi-tenant` a launch is refused there. `remote-acknowledged`: you vouch that host's firewall cannot flush Docker's rules, and launches proceed without the guard (the `remote-acknowledged` state of `boatramp_docker_network_guard_active`). A local daemon where the guard fails to install is refused under `multi-tenant` either way. |
| `reap_unclaimed_legacy` | bool | `false` | Let the backstop sweep **remove** a docker container that looks like a replica but that no replica record or declared workload claims, when it is not provably this node's own: one 0.79 or earlier launched without labels (identified by an exact parse of `boatramp-<instance id>` on its project's network), or one 0.80 labelled without an owner. `false`: such a container is reported (the `unclaimed_instances` alert) and left alone. **Caution:** the match is by name and labels alone, so a container *you* created with a boatramp-style name (`boatramp-<project>-<workload>-<n>`) on a boatramp project network, or another installation's pre-0.81 replica on a shared docker daemon, is removed too — turn it on for a cleanup, then off; the node logs a warning at start while it is on. A container this node labelled as its own (`boatramp.owner`, a random id persisted in `<data_dir>/compute/docker-owner-id`), a native container with this node's owner marker and a microVM this process runs are removed either way, once unclaimed for 5 minutes by both the instance's creation time and this node's own first sight of it. |
| `docker_ephemeral_timeout_secs` | integer | `0` | Wall-clock backstop, in seconds, for one project export/import client run (a `pg_dump` / `pg_restore` / `mysqldump` one-shot container). `0` keeps the built-in default (6 h). Raise it for a very large migration so the backstop never kills legitimate work; an unreachable database is bounded far tighter by the client's own connect timeout. |
| `db_relay` | bool | `true` | Run the host-side **database relay** (`boatramp __db-relay`): compute containers in **every** project reach a `tenant: shared` managed database through it, at `<server>.shared.<dns_domain>:<relay port>`, each connection checked for the container's identity, its project's tenancy and its login. Active only when this node runs a backend whose guests can reach a relay on this host (the native `container`, `vmm-embedded`, or a local `docker` daemon) and a `[secrets]` envelope is configured (as for every managed DSN). `false` ⇒ a shared server is reachable from `default`-project containers only. See [the database relay](../how-to/compute.md#the-database-relay-shared-managed-databases). |
| `db_relay_ports` | string | `15432-15531` | The range the relay's ports come from, `"<first>-<last>"` (inclusive, `0 < first <= last`; anything else is refused at load). Each shared server gets one port, persisted and never reassigned. The relay holds the whole range from its start; a server whose port it cannot hold gets its consumers **no DSN** and raises the `port_unavailable` alert. A range below 1024 (the relay has `CAP_NET_BIND_SERVICE`) also keeps unprivileged local processes off it. Allow it from the compute bridges in the host firewall. |
| `db_relay_max_sessions_per_tenant` | integer | `256` | The most concurrent relay sessions one project may hold to one shared server (`0` = unlimited); refusals count under `reason="session-cap"`. |
| `db_relay_socket` | string | — | The control socket of an **externally supervised** relay (an init-system unit; the NixOS module sets `/run/boatramp-db-relay/control.sock`). Set ⇒ the node only pushes the relay its policy and never starts, adopts or replaces a relay itself. Unset ⇒ the node runs the relay as a detached child (as a dedicated uid when the node runs as root). |
| `region` | string | — | This node's region tag (FA-8). Advertised on the node so a gateway routing to a `compute:`-backed workload with `--lb nearest` sends each request to the nearest replica by its node's region — no manual `--region` map. See [Route to the nearest region](../how-to/gateway.md#route-to-the-nearest-region). |
| `kernel_signing_pubkeys` | list | boatramp's built-in key | **Static** trust anchors (`"<alg>:<hex>"`) for the strict-posture kernel bar; a signed default kernel must verify against one. |
| `kernel_allowed_hashes` | list | the released `boatramp-vmlinux` hash | **Static** allow-list of kernel content hashes a dynamic default may select under `multi-tenant`. Ships pre-seeded with the first-party signed release so it verifies out of the box; replace it to allow only your own kernels. |
| `internal_dns` | bool | `true` | Run the per-project **internal DNS** resolver on the bridge gateway so a container resolves a sibling workload — or its managed DB — by name within its project. Every container's `/etc/resolv.conf` is pointed at the gateway; resolution is source-IP-scoped (a tenant sees only its own project's names). Linux + container backend only. See [Reach a sibling workload by name](../how-to/compute.md#reach-a-sibling-workload-by-name-internal-dns). |
| `redact_guest_log_secrets` | bool | `true` | **Guest-log secret redaction**: redact the exact VALUES of a workload's secret-sourced env (the resolved `{{sql.*}}` managed-DB DSN/password, an unsealed `{{secret.<NAME>}}` / `boatramp:<name>` ref, an external-vault value, a managed-service generated key) out of the forwarded guest-log stream — both the per-container file `<data_dir>/compute/logs/<id>.log` and the `boatramp::guest` tracing target — so a guest that prints its own environment doesn't leak an injected credential into observability. Scoped by provenance, not name: a hardcoded/literal env value is never redacted. Exact-value, best-effort (encoded/split/transformed/substring leaks are out of scope, as with any CI masker — including a guest that prints the bare password split out of a DSN it was handed whole). Only values **≥ 8 characters** are redacted, so a short `{{secret.<NAME>}}` value (a PIN, a 6-char key) is not masked, matching GitLab's 8-char floor. This is the node-global **System·Admin opt-out** — never tenant-reachable; `false` forwards guest logs unredacted. See [Guest-log secret redaction](../how-to/compute.md#guest-log-secret-redaction). |
| `allow_per_project_redaction_override` | bool | `false` | **Admission gate** for a per-project guest-log redaction opt-out (tier 2 of the two-tier opt-out). Default off: a project's stored opt-out (`PUT /api/compute/log-redaction/<project>`, System·Admin) is **ignored** unless this is on — so an operator can't opt a project out of redaction unless the node globally permits per-project overrides first. When on (and `redact_guest_log_secrets` is on), a project that opted out has its guest logs forwarded unredacted — **that project only**, never another tenant's. A per-project opt-out can only ever DISABLE redaction, never re-enable it past a node-global `redact_guest_log_secrets = false`. System·Admin node config, never tenant-reachable. See [Guest-log secret redaction](../how-to/compute.md#guest-log-secret-redaction). |
| `dns_upstream` | string | `1.1.1.1:53` | Upstream resolver (`host:port`) the internal DNS forwards external names (and anything outside a project's namespace) to. |
| `dns_domain` | string | `boatramp.internal` | The internal DNS suffix names live under: a workload `web` in project `acme` answers to both bare `web` and `web.acme.boatramp.internal`. |
| `registry_auth` | map\<string, OperatorRegistryAuth\> | `{}` | **Operator node-wide registry pull credentials**: `registry-host → credential binding`. When a workload's `image(…)` registry host matches a key here (and the workload names no project `pull_secret` of its own), the referenced credential authenticates the pull. Each value is EITHER a bare string `"<secret-ref>"` (host-wide) OR a struct `( secret: "<ref>", repos: ["<prefix>", …] )` — see below. The ref names a sealed `{username,password}` secret set with System·Admin authority via `boatramp compute registry-auth set <ref> --operator` — this map holds only the **non-secret ref**, never a credential. The host key matches the registry host boatramp parses from the image (`"ghcr.io"`, `"registry.internal:5000"`, or `"docker.io"` for Hub). A configured+applicable host whose secret is unset fails the pull **closed** (never anonymous). Empty ⇒ operator scope off; project-scoped `pull_secret` still works regardless. Hot-swappable like the rest of `[compute]`. See [Private registry pull credentials](project-cfg.md#private-registry-pull-credentials). |
| `allow_private_registries` | struct `( hosts: [string], cidrs: [string] )` | `( hosts: [], cidrs: [] )` | **Allow-list exempting NAMED private/internal registries from the image-pull SSRF screen.** By default every non-globally-routable registry address (loopback / RFC-1918 / link-local / CGNAT / ULA) is refused. `hosts` exempts exact registry hostnames (precise — that name only); `cidrs` exempts any pull-target address inside the range (coarse — any name resolving into it becomes reachable, so prefer `hosts` or the narrowest CIDR). Operator config only (System·Admin, node-side — never influenced by a tenant's image reference). The screen stays **block-by-default** (empty ⇒ every non-global address refused, as before) and cloud instance-metadata endpoints (`169.254.169.254` + the whole link-local range, Alibaba `100.100.100.200`, AWS IMDSv6 `fd00:ec2::254`) stay **always blocked** even if a broad CIDR would contain them. A malformed CIDR fails config load closed. See [Pull from a private registry](../how-to/compute.md#pull-from-a-private-registry). |
| `registry_pull_timeouts` | struct `( connect_secs: int, read_secs: int, response_secs: int, overall_pull_secs: int )` | `( connect_secs: 10, read_secs: 30, response_secs: 120, overall_pull_secs: 600 )` | **Timeouts bounding the OCI image pull** so a registry that accepts the connection and then never answers fails the pull in bounded time instead of hanging every launch behind it. `connect_secs` bounds the TCP+TLS handshake; `read_secs` is the idle/read timeout — the max no-bytes-flowing gap on a response (catches "accepts then never answers" and, resetting per chunk, bounds a stall **without** capping a legitimately large blob); `response_secs` is an overall cap for the small token + manifest requests only (never the blob stream); `overall_pull_secs` is an overall **wall-clock deadline** for the whole image pull (manifest + config + every layer) — it bounds a registry that drip-feeds bytes just under the idle gap forever, which the per-chunk `read_secs` cannot catch and which would otherwise freeze the node's serial reconcile loop (a cross-tenant DoS); it is generous so a legitimately large/slow pull still completes. Any field `0` disables that one bound. Operator config only (System·Admin, node-side — never guest-influenced). Hot-swappable like the rest of `[compute]`. |
| `registry_pull_limits` | struct `( max_layer_bytes: int, max_image_bytes: int, max_manifest_bytes: int, max_decompressed_layer_bytes: int, max_rootfs_bytes: int, max_tar_entries: int )` | `( max_layer_bytes: 10737418240, max_image_bytes: 21474836480, max_manifest_bytes: 33554432, max_decompressed_layer_bytes: 34359738368, max_rootfs_bytes: 68719476736, max_tar_entries: 500000 )` | **Byte ceilings bounding the OCI image pull's download size** so a malicious registry cannot exhaust node memory/disk by streaming an oversize body. Each layer blob is streamed to disk as it downloads and **aborted the moment** its running byte count exceeds `min(its manifest-declared size, max_layer_bytes)` — the cap, not the after-the-fact digest check, is what bounds the allocation. `max_image_bytes` caps the running total across all layers (the whole image). `max_manifest_bytes` is a much tighter ceiling for the **manifest + config** reads (KB-scale JSON documents held in memory, not streamed to disk): a manifest declares no size of its own, so without it the manifest read would be bounded only by the generous 10 GiB `max_layer_bytes`. The three ceilings above bound the **compressed download**; `max_decompressed_layer_bytes` + `max_rootfs_bytes` bound how large a layer **inflates** to as it is overlaid onto the rootfs: gzip is unbounded-ratio, so a layer under the compressed caps can still expand to terabytes (a zip-bomb) and fill the node disk. The overlay tracks the running **decompressed** byte count and aborts mid-inflation (over-cap bytes are never written to disk), per layer (`max_decompressed_layer_bytes`) and across the whole rootfs (`max_rootfs_bytes`, running total over all layers) — so the bomb is never fully expanded; the partial rootfs is cleaned up on abort. The same decompressed budget also charges the **hard-link `fs::copy` fallback** (which reads its target from disk, invisible to the gunzip stream — a copy-amplification disk-fill past ext4's per-inode link ceiling). `max_tar_entries` caps the **number of tar entries** across all layers, bounding an **inode-exhaustion** bomb (millions of tiny entries that sit under every byte cap yet exhaust the staging filesystem's inodes). Any field `0` disables that ceiling. **Caveat:** with `max_manifest_bytes = 0` the config's own declared size still caps it, but a size-undeclared manifest/config read is then **uncapped in memory** (time-bounded only — by `read_secs`/`overall_pull_secs`). Defaults (10 GiB per blob / 20 GiB per image / 32 MiB per manifest-or-config / 32 GiB decompressed per layer / 64 GiB decompressed per rootfs / 500 000 tar entries per image) are generous enough that no real image is refused. Operator config only (System·Admin, node-side — never guest-influenced). Hot-swappable like the rest of `[compute]`. |

The `registry_auth` value — host-wide shorthand or a repository-scoped binding:

| Form | Example | Applies to |
| --- | --- | --- |
| host-wide (string) | `"ghcr.io": "fleet-ghcr"` | every image at that host |
| repo-scoped (struct) | `"ghcr.io": ( secret: "fleet-ghcr", repos: ["myorg/base-", "myorg/runtime-"] )` | only images whose repository path starts with one of the `repos` prefixes |

The `repos` prefixes match the image's **repository path** (after the host, before the tag/digest), as a byte prefix (not a regex), **case-sensitive**. A host-match whose repo path matches **no** prefix does **not** attach the credential — it falls through exactly as a host-no-match does (a named project `pull_secret` still resolves per its own rules; otherwise anonymous). A malformed/traversal repo path (any `..` or empty path segment, e.g. `myorg/base-/../../secret`) matches **no** prefix — the scope gate rejects it structurally, so a traversal ref can never byte-match a prefix to borrow the credential. An empty or omitted `repos` is host-wide. **Isolation rationale:** `repos` lets an operator hand a node-wide credential to specific fleet images without letting a tenant borrow it to pull **unrelated** private repos at the same host.

The kernel-signing keys and hash allow-list are static (host-access-gated) trust
anchors — the fleet **default kernel** itself is a
[dynamic setting](./daemon-config.md) (`compute.default_kernel`), changeable
without a restart but verified against these anchors at boot. See
[Run a container or microVM](../how-to/compute.md#the-kernel-and-its-trust).

Note: `vcpus`, `mem_mib`, and the default kernel are also settable at runtime via
[`boatramp config`](./daemon-config.md) — the `boatramp.cfg` values are the
baseline a dynamic override layers over.
