# Issue certificates on-demand

**For: operators**

Serve HTTPS on a custom domain the moment it is attached and verified — the
certificate is issued at the **first TLS handshake** for that hostname, with no
`serve` restart and no need to list the domain in `--acme-domain` ahead of time.
This is how you front many customer-owned domains without enumerating them.

> **Two different things called "challenge".** This page is **Concept 2**: how the
> on-demand engine issues certs for **other** (tenant) domains. It is separate from
> how the node obtains its **own** `--acme-domain` control-plane cert — **Concept 1**,
> driven by `--tls` / `--acme-domain` and the per-domain
> [`serve.control_plane_tls`](../reference/boatramp-cfg.md#servecontrol_plane_tls)
> override. `[serve.on_demand_tls].challenge` here never affects the node's own cert,
> and a listener serving the node cert (`use_node_cert`) does not run this engine.

## When to use this

You have (or expect) **many attached custom domains** — one per tenant,
customer vanity domains CNAMEd to your edge — and you don't want to restart the
server or edit a flag every time one is added. With on-demand issuance you
**attach and verify** a domain once (see [Attach a custom
domain](./custom-domain.md)) and it simply starts serving over HTTPS on its next
visit.

Compare the three ways to get certificates:

- **On-demand per-SNI (this page).** Best for a large or changing set of
  attached, verified domains you don't want to enumerate. Each verified domain
  gets its own certificate, issued the first time someone connects to it.
- **Static `--acme-domain` list** ([Get an automatic
  certificate](./acme-cert.md)). Best for a small, fixed set of names known at
  startup — your apex, your control-plane host. You pass each one on the command
  line. (Optional under `--tls acme-dns` when on-demand is enabled: a node can
  serve purely on-demand, with no static name; see below.)
- **A `*.base` wildcard via DNS-01** ([Wildcard certs with
  DNS-01](./wildcard-dns01.md)). Best when every site is a **subdomain of one
  zone you control** (`<tenant>.apps.example.com`): a single certificate covers
  the whole subtree. A wildcard can't cover a customer's *own* domain in a zone
  you don't control — that's exactly the gap on-demand fills.

On-demand composes with the other two: the static set and any wildcard keep
serving unchanged, and on-demand covers every other verified domain on top.

> **New in v0.53.0: on-demand issuance now works on a single node**, not only in
> a cluster. Earlier releases wired the per-SNI engine only on the cluster serve
> path; a single-node server silently had no on-demand engine. A single node now
> gets the same engine, over its local control-plane store.

## How it works

With the engine enabled, boatramp installs a per-SNI certificate resolver at the
TLS edge:

1. A client opens a TLS connection for `app.customer.com` (SNI).
2. If a certificate is already issued and cached, it is served immediately.
3. On a miss, the edge **checks the authorization gate** (below) and, for an
   authorized name, holds the handshake briefly while it loads the name's stored
   certificate or, for a brand-new name, issues one. The handshake then completes
   with that certificate.
4. If the certificate isn't ready within `handshake_wait_secs` (default 10, at
   most 60 — a larger value is refused at config load; `0` never holds), the handshake fails and the
   client retries; by then the certificate is warm. At most 64 handshakes wait at
   once; past that a miss fails at once. The whole TLS handshake, wait included,
   has a 75-second deadline.

So the very first connection to a brand-new domain takes as long as the issuance
(a few seconds with TLS-ALPN-01); every connection after that is instant.

**Certificates are stored, renewed, and survive restarts:**

- Each issued certificate is persisted in the control-plane store with its real
  expiry, and loaded back into memory when `serve` starts, before the edge
  accepts connections — a restart never fails a first handshake for a domain that
  already has a certificate.
- A renewal sweep (every `renew_check_interval_secs`, default an hour) renews a
  certificate once it is within 30 days of expiry, or within a third of its
  lifetime for a short-lived one. Renewals go through the same in-flight limit as
  first issuance and an hourly rate limit of the same size, kept separately — a
  burst of new domains can never starve the renewal of existing certificates.
- The same sweep re-checks authorization: a domain that is no longer attached and
  verified stops being served at once, and its certificate is removed from the
  store once it has stayed that way for `unauthorized_grace_secs` (default a day;
  `0` removes it at once). A brief misconfiguration therefore costs no
  re-issuance, and a failed lookup (the store not answering) never counts as
  unauthorized: the certificate keeps being served and kept. Only a certificate
  the engine issued itself — and only while it is still the stored one — is ever
  deleted; one it found already stored (say, issued before this release) is
  renewed while authorized, but only disowned when it is not.
- The engine never touches a name your static set (`--acme-domain`, with its
  preview wildcard) or a `[serve.cert_sources]` entry serves: it neither issues,
  loads, renews nor deletes a certificate for it, even before that source has
  its first certificate. On a cluster, keep `--acme-domain` and
  `[serve.cert_sources]` identical on every node: every node logs a warning when
  it finds an on-demand claim on a name it serves statically (only the leader
  drops the claim).

## The authorization gate (read this)

On-demand issuance only ever obtains a certificate for a domain that is
**attached to a site *and* ownership-verified** — the same verification you
complete with `domain add` / `domain verify` (or a DNS-verified ancestor zone /
wildcard covering the name). Resolution or mere attachment is **not** enough.

Any other SNI — a name you've never attached, or one attached but not yet
verified — is **refused** (no certificate, no CA call) and briefly
negatively-cached. This is the whole point: a stranger pointing arbitrary
hostnames at your edge, or a tenant cycling bogus names, **cannot** make you open
ACME orders and burn your certificate-authority rate budget. The engine fails
closed, bounds concurrent issuances, and caps orders per hour (see
`rate_limit_per_hour` below).

**One tenant can't take the budget from the others.** A DNS-verified zone covers
its whole subtree, so a tenant with one verified zone could otherwise ask for
certificates for any number of names under it. Three bounds keep that fair:

- **Per-project shares.** One project may use at most a quarter of
  `rate_limit_per_hour` for first issuance, and separately a quarter for
  renewals. A tenth stays reserved for every project even once the node-wide
  budget is spent; those reserved orders share their own hourly ceiling of
  `rate_limit_per_hour`, so with many projects the node places at most twice
  `rate_limit_per_hour` first-issuance orders an hour, and at most as many
  renewals. A name refused only because the budget
  is spent is not negatively cached: it rests for 45 seconds (a waiting first
  handshake for it returns at once), then the next handshake, sweep or
  cross-node request retries it.
- **A per-zone name cap.** At most `max_names_per_zone` distinct names (default
  100) under one DNS-verified ancestor zone get certificates; a name verified on
  its own doesn't count. Reaching the cap logs a WARN once per zone, counts on
  `boatramp_ondemand_refusals_total{reason="zone_cap"}`, and shows in
  `boatramp domain ls` ("AT CAP"). To lift it, raise `max_names_per_zone`, or
  serve the zone from a DNS-01 wildcard certificate (one certificate for every
  name, no per-name orders) instead of on-demand.
- **Unserved names expire.** A name the edge hasn't served a handshake for in
  `unserved_expiry_secs` (default 30 days) is disowned and no longer renewed; its
  certificate serves until it expires, and returning traffic adopts it again.
  The renewal sweep also renews the certificates closest to expiry first.

## Set it up

### 1. Enable the engine

Add a `[serve.on_demand_tls]` block to `boatramp.cfg`:

```ron
serve: (
    on_demand_tls: (
        enabled: true,
        contact_email: "ops@example.com",   // optional: ACME expiry-warning contact
        rate_limit_per_hour: 50,            // CA orders per rolling hour; default 50, 0 ⇒ unlimited
    ),
),
```

The full key list — `challenge`, `directory_url`, `contact_email`,
`max_inflight`, `negative_ttl_secs`, `rate_limit_per_hour`, `max_names_per_zone`,
`unserved_expiry_secs`,
`renew_check_interval_secs`, `handshake_wait_secs`, `unauthorized_grace_secs`, and the two DNS-01
propagation knobs — is in the [config reference](../reference/boatramp-cfg.md#serveon_demand_tls).
The default challenge is **TLS-ALPN-01**, which validates on the `443` edge with
no extra port and no per-domain DNS write — ideal for customer-owned domains that
are simply CNAMEd to you. The edge advertises the `acme-tls/1` protocol for it and
answers a validation handshake — one offering `acme-tls/1` as its only protocol —
only with the challenge certificate for an authorization in flight, never with a
serving certificate. A handshake offering `acme-tls/1` alongside other protocols
is refused. To validate over DNS-01 instead (when you control the
zone, e.g. for a wildcard), set `challenge: "dns-01"` — a quoted string in RON or
JSON, or the env var `BOATRAMP_ON_DEMAND_TLS_CHALLENGE=dns-01` (every
`[serve.on_demand_tls]` scalar has a `BOATRAMP_ON_DEMAND_TLS_*` env parity, so the
block can be configured with no config file). That path uses the node's
configured ACME DNS provider and the `propagation_wait_secs` /
`propagation_poll_interval_secs` knobs (the same readiness poll described in
[Wildcard certs with DNS-01](./wildcard-dns01.md)).

### 2. Start `serve` in `acme-dns` mode

On-demand issuance runs alongside the `--tls acme-dns` certificate path, and only
there: under any other `--tls` mode the engine is not built, even with
`enabled: true`, and `serve` logs a `WARN` saying so at startup. Start the server as you would for DNS-01, pointing it at your DNS
provider:

```sh
boatramp serve --tls acme-dns \
  --acme-domain example.com \
  --acme-dns-provider cloudflare
```

```text
on-demand per-SNI TLS issuance ENABLED (allowlist = verified custom domains)
serving https://0.0.0.0:8080
```

`--acme-domain` names your **static** set (your apex or control-plane host),
issued up front just as in [Get an automatic certificate](./acme-cert.md). It is
**optional** when on-demand is enabled: leave it out and the node serves purely
on-demand. The on-demand engine handles every *other* verified domain on top,
without any of them appearing on the command line. `serve` refuses to start only
when it would have nothing to serve: no `--acme-domain`, on-demand off, and no
`[serve.cert_sources]`. For the provider names and their credential variables see [DNS providers &
credentials](../reference/dns-providers.md).

> **Customer domains in different zones?** On-demand per-SNI issuance uses the node's ACME
> DNS provider, which `--acme-dns-provider` pins to **one** zone. To front domains in
> **multiple** zones from one serve, configure a `[serve.dns_providers]` **list** (one
> per-zone provider each, sealed-ref credentials); every DNS-01 challenge routes to the
> provider whose `zone_root` is the longest suffix of the certificate's name. See
> [`serve.dns_providers`](../reference/boatramp-cfg.md#servedns_providers).

### 3. Attach and verify a domain

For each customer domain, attach and verify it once — and point its DNS at your
edge so both the visitor's handshake and the ACME TLS-ALPN-01 validation reach
you:

```sh
boatramp domain add app.customer.com --provider cloudflare
```

```text
verified app.customer.com and attached it to my-site
```

See [Attach a custom domain](./custom-domain.md) for the manual HTTP/DNS methods,
and [Automate DNS with a provider](./auto-dns.md) to close the verification loop
through your provider. Once the domain is verified and pointed here, the next
HTTPS request to it issues and serves its certificate automatically — no restart.

## Encrypt the issued keys at rest

Without a `[secrets]` key envelope, the issued certificate private keys **and**
the persisted ACME account credentials are stored **unencrypted** in the
control-plane store (boatramp warns loudly at startup when this is the case).
Configure `[secrets]` so they are wrapped at rest — see [Encrypt secrets at
rest](./secrets-at-rest.md).

## Single node vs. cluster

The configuration and behavior are **identical** on a single node and in a
cluster; only the issuer plumbing differs, and it is handled for you:

- **Single node.** That one node is always the issuer and serves every verified
  domain. Certificates persist in its local control-plane store.
- **Cluster.** The leader places the CA order; followers serve the replicated
  certificate. A brand-new domain whose first handshake lands on a *follower* is
  relayed to the leader to issue, then replicated — the operator does nothing
  differently. The leader also runs the renewals; every node's sweep refreshes its
  in-memory copy from the replicated store. See [Manage certificates in a
  cluster](./cluster-certs.md).
- **A cluster must use DNS-01.** `serve` refuses TLS-ALPN-01 for on-demand in a
  cluster or behind an Anycast address: the CA's validation connection can land on
  a different node from the one holding the short-lived challenge certificate
  (it is never replicated), so validation would fail. Set `challenge: "dns-01"`.

A host-owned inbound-TCP listener can also opt into the shared engine with
`on_demand = true` in its `tls` block, issuing per-SNI for its own project's
verified domains; see the [config
reference](../reference/boatramp-cfg.md#serveon_demand_tls).

## Reference

- Config keys: [`serve.on_demand_tls`](../reference/boatramp-cfg.md#serveon_demand_tls).
- All `serve` TLS flags: [CLI reference](../reference/cli.md).
- Related: [Get an automatic certificate](./acme-cert.md) ·
  [Wildcard certs with DNS-01](./wildcard-dns01.md) ·
  [Attach a custom domain](./custom-domain.md) ·
  [Automate DNS with a provider](./auto-dns.md).
