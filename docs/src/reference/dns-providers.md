# DNS providers & credentials

The managed-DNS providers boatramp drives directly, and the `manual` fallback.
Twelve providers are built in. Each entry lists the value passed to `--provider`,
any accepted alias, and the exact credential environment variables the provider
reads.

Credentials are read from the environment only — never from a config file. The
same `--provider` names apply in every DNS command surface:
`boatramp dns --provider <name>`, `boatramp serve --acme-dns-provider <name>`,
and `boatramp domain add --provider <name>`.

## Providers

| `--provider` | Alias | Provider | Credential env vars |
|--------------|-------|----------|---------------------|
| `manual` | — | none (prints records) | — |
| `cloudflare` | — | Cloudflare | `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_API_TOKEN` |
| `route53` | — | AWS Route 53 | `ROUTE53_HOSTED_ZONE_ID` + the standard AWS chain |
| `oci` | — | Oracle Cloud DNS | `OCI_REGION`, `OCI_ZONE`, `OCI_KEY_ID`, `OCI_PRIVATE_KEY_FILE` |
| `digitalocean` | `do` | DigitalOcean | `DIGITALOCEAN_DOMAIN`, `DIGITALOCEAN_TOKEN` |
| `hetzner` | — | Hetzner Cloud DNS | `HETZNER_ZONE`, `HETZNER_DNS_TOKEN` |
| `ns1` | — | NS1 (IBM) | `NS1_ZONE`, `NS1_API_KEY` |
| `dnsimple` | — | DNSimple | `DNSIMPLE_ACCOUNT_ID`, `DNSIMPLE_ZONE`, `DNSIMPLE_TOKEN` |
| `gcp-dns` | `gcp` | Google Cloud DNS | `GCP_DNS_ZONE`, `GCP_SERVICE_ACCOUNT_JSON` |
| `azure-dns` | `azure` | Azure DNS | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP`, `AZURE_DNS_ZONE` |
| `akamai` | — | Akamai Edge DNS | `AKAMAI_HOST`, `AKAMAI_CLIENT_TOKEN`, `AKAMAI_CLIENT_SECRET`, `AKAMAI_ACCESS_TOKEN`, `AKAMAI_ZONE` |
| `gandi` | — | Gandi LiveDNS | `GANDI_ZONE`, `GANDI_PAT` |
| `rfc2136` | — | RFC 2136 + TSIG (self-hosted BIND / PowerDNS / Knot) | `RFC2136_SERVER`, `RFC2136_ZONE`, `RFC2136_TSIG_KEY_NAME`, `RFC2136_TSIG_ALGORITHM` *(optional, default `hmac-sha256`)*, `RFC2136_TSIG_SECRET` |

## Notes

- `manual` prints the records to apply by hand and reads no credentials. It is the
  universal credential-free fallback; for a self-hosted authoritative server that
  accepts dynamic updates, prefer `rfc2136` (below) for the same hands-off `--auto`
  experience as the hosted providers.
- `rfc2136` drives a **self-hosted** authoritative server (BIND, PowerDNS, Knot,
  NSD) over the DNS-wire **dynamic UPDATE** protocol (RFC 2136), authenticating
  every message with a **TSIG** key (RFC 8945). `RFC2136_SERVER` is the server to
  send updates to (`host[:port]`, default port 53), `RFC2136_ZONE` the zone apex,
  and the key is `RFC2136_TSIG_KEY_NAME` + `RFC2136_TSIG_ALGORITHM` (`hmac-sha256`
  | `hmac-sha384` | `hmac-sha512`) + the base64 `RFC2136_TSIG_SECRET`. Generate a
  key with `tsig-keygen` and grant it update rights on the zone (BIND:
  `allow-update { key <name>; };`). The secret, like every provider credential, is
  read only from the environment (or a sealed ref in `[serve.dns_providers]`) —
  never a plaintext literal in a config file. Supports A, AAAA, CNAME, and TXT.
- `gcp-dns` and `azure-dns` take a **long-lived** credential and exchange it for a short-lived token
  **host-side** (cap-req #31 — no short-lived token is accepted anywhere): GCP a service-account JSON key
  (`GCP_SERVICE_ACCOUNT_JSON`, the whole key file; the project is read from its `project_id`), Azure a
  service principal (`AZURE_TENANT_ID`/`AZURE_CLIENT_ID`/`AZURE_CLIENT_SECRET`). The minted token is
  cached until near expiry and never persisted.
- `route53` reads `ROUTE53_HOSTED_ZONE_ID` for the zone and resolves credentials
  through the standard AWS provider chain (environment, shared config, instance
  role).
- `hetzner` targets the **Hetzner Cloud** DNS API (`api.hetzner.cloud`). The zone
  is addressed by its name, so no numeric zone id is needed (the former
  `HETZNER_ZONE_ID` is no longer read). **Breaking change:** `HETZNER_DNS_TOKEN`
  must now be a Hetzner **Cloud** API token (Bearer auth); the old classic DNS
  API token (`dns.hetzner.com`, `Auth-API-Token`) is decommissioned and no longer
  works. Mint a Cloud API token in the Hetzner Cloud Console
  (project → Security → API tokens). Supported record types include A, AAAA,
  CNAME, TXT, MX, SRV, CAA, NS, PTR, TLSA, and HTTPS/SVCB.

## Multi-zone: a per-zone provider list (`[serve.dns_providers]`)

The `--provider` / `--acme-dns-provider` / `--dns-publish-provider` flags seed **one**
provider from process-global env vars (`CLOUDFLARE_ZONE_ID` + `CLOUDFLARE_API_TOKEN`,
…) — so one `boatramp serve` manages exactly **one** zone. A single-tenant serve that is
authoritative for several domains in **different** zones instead declares a **list** of
per-zone providers in `[serve.dns_providers]`. **Both** consumers — the ACME DNS-01 cert
issuer (`--tls acme-dns`) and the guest `dns-publish` capability — route to the provider
whose `zone_root` is the **longest label-boundary suffix** of the record's / certificate's
owner name (`uranion.link` matches `a.uranion.link` and `uranion.link`, but **not**
`evil-uranion.link`; a nested `b.example.com` wins over `example.com`). No match ⇒
fail-closed. **Empty/absent `dns_providers` ⇒ the single env-seeded path above, unchanged.**

Every identity/credential field is a standard boatramp **`type:value` config pointer**:

- a **bare literal** (`zone_id: "741f56…"`),
- `env:VAR` — the operator's environment (only when the posture's `allow_env_secret_refs`
  is set), or
- `boatramp:NAME` — the sealed `[secrets]` store (resolved under the default project at
  startup; a `boatramp:` ref with no `[secrets]` envelope is a fail-closed **startup error**).

**No secrets in config:** a SECRET field (`token`, `api_key`, `access_token`,
`client_token`, `client_secret`) **must** be a `env:`/`boatramp:` ref — a plaintext literal
is refused at startup (exactly as `[serve.s3_credential].secret_access_key` is). Non-secret
identifiers may be a literal but accept the pointer grammar uniformly. Duplicate `zone_root`s
are refused at startup (longest-suffix can't disambiguate an exact duplicate).

```ron
// Cloudflare, two zones, one serve. Tokens sealed in [secrets]; zone ids are literals.
serve: (
    dns_providers: [
        ( name: "mailroom-pro", kind: "cloudflare", zone_root: "mailroom.pro",
          zone_id: "741f56…",                         // literal (or env:… / boatramp:…)
          token:   "boatramp:CF_TOKEN_MAILROOM_PRO" ), // sealed-store ref (a zone-scoped token)
        ( name: "cariello", kind: "cloudflare", zone_root: "cariello.name",
          zone_id: "a1b2c3…", token: "boatramp:CF_TOKEN_CARIELLO" ),
        // …one entry per served domain/zone
    ],
)
```

`kind` is a **quoted string** using the same grammar + aliases as `--provider` (so a
hyphenated kind like `"gcp-dns"` is expressible — RON enum variants can't contain a hyphen).

### Per-kind config fields

Mirror each provider's env vars, lowercased/namespaced. **Bold** = secret (must be a ref).

| `kind` | config fields (→ mirrors the env vars above) |
|--------|-----------------------------------------------|
| `manual` | *(none)* |
| `cloudflare` | `zone_id`, **`token`**, `proxied` (bool, optional — orange-cloud) |
| `route53` | `hosted_zone_id` (credentials via the AWS provider chain — no token field) |
| `oci` | `region`, `zone`, `key_id`, `private_key_file` (a path; the PEM stays on disk) |
| `digitalocean` | `domain`, **`token`** |
| `hetzner` | `zone`, **`token`** |
| `ns1` | `zone`, **`api_key`** |
| `dnsimple` | `account_id`, `zone`, **`token`** |
| `gcp-dns` | `zone` (managed-zone name), **`service_account_json`** (project read from it) |
| `azure-dns` | `tenant_id`, `client_id`, **`client_secret`**, `subscription_id`, `resource_group`, `zone` |
| `akamai` | `host`, **`client_token`**, **`client_secret`**, **`access_token`**, `zone` |
| `gandi` | `zone`, **`token`** |
| `rfc2136` | `server`, `zone`, `tsig_key_name`, `tsig_algorithm` (optional, default `hmac-sha256`), **`tsig_secret`** |

For **guest `dns-publish`** over the multi-zone registry, set
`--dns-publish-provider list` (or `[serve.dns_publish].provider = "list"`); the posture
`allow_guest_dns_publish` + the per-handler `dns_publish_zones` allowlist still gate every
write. See [`serve.dns_providers`](boatramp-cfg.md#servedns_providers).

> **Operator caution (multi-zone blast radius).** The registry is **node-global**: a single
> `dns-publish` provider source now serves *every* configured zone, routed by the record's own
> name. So a **wide** per-handler `dns_publish_zones` allowlist (e.g. `**`) exposes **all**
> configured zones to that guest, not just one — a broader reach than the pre-registry single-zone
> model. Keep each grant's `dns_publish_zones` scoped to the exact owner names it needs (the default
> is deny-all); the allowlist, not the registry, is the per-guest least-privilege bound.

## Runtime per-tenant zone credentials (cap-req #31)

The provider source above is **operator-configured** — the operator holds the provider credential and
routes guest writes by owner name. A **multi-tenant** app, though, often needs each tenant to connect
its **own** DNS zone with its **own** provider credentials (e.g. a mailroom tenant publishing
MX/SPF/DKIM/DMARC/ownership records into *its* Cloudflare account). The **runtime per-tenant
credential** path handles exactly that: a granted guest registers the tenant's credential bundle
**once**, the host validates it, **seals** the whole bundle (the `[secrets]` key envelope — a
`[secrets]` section is **required**, otherwise the path is fail-closed) keyed to the resolved `(project,
tenant)` + `zone-root`, and subsequent writes whose owner name falls under a registered zone-root route
to the registered credential. **No credential value is ever returned to the guest, logged, or echoed** —
the guest holds no persistent zone-write secret.

The credential is supplied as a **field map** (`list<credential-field>`), covering the **full** operator
serve-static adapter set. Two WIT verbs on the `boatramp:handlers/dns-publish` interface drive it (they
ride the existing `dns-publish` grant — no new grant kind); with the handler SDK they are
`dns::publish::register_zone_credential` / `dns.publish.registerZoneCredential` and the matching
`unregister_…` ([Resolve and publish DNS](../how-to/author-with-the-sdk.md#resolve-and-publish-dns)):

```wit
record credential-field { name: string, value: string }
enum provider-kind { cloudflare, route53, oci, akamai, dnsimple, gcp, azure, digitalocean, hetzner, ns1 }
register-zone-credential:   func(zone-root: string, provider: provider-kind, credential: list<credential-field>) -> result<_, publish-error>;
unregister-zone-credential: func(zone-root: string) -> result<_, publish-error>;
```

### Per-provider field contract

The host validates the bundle against the provider's schema **before sealing**: every **required** field
must be present, **no unknown** field names are accepted, and each value is length- and
**shape**-checked (defense-in-depth so no value can escape its URL-path segment or inject an auth
header). The **zone** is always the registered `zone-root` — it is *not* a field — except where a
provider addresses its zone by an opaque id (`zone_id` / `hosted_zone_id`), which **is** a field.
Mailroom's connect-UI should collect exactly these `name` keys:

| provider | required field names | optional | notes |
|---|---|---|---|
| `cloudflare` | `zone_id`, `token` | — | `zone_id` is the opaque Cloudflare zone id |
| `route53` | `access_key_id`, `secret_access_key`, `region`, `hosted_zone_id` | `session_token` | IAM static creds (+ optional STS token) |
| `oci` | `region`, `key_id`, `private_key_pem` | — | `private_key_pem` is the multi-line PEM **content** (not a path) |
| `akamai` | `host`, `client_token`, `client_secret`, `access_token` | — | EdgeGrid; `host` is **pinned** to a `*.akamaiapis.net` subdomain (IP literals + non-Akamai hosts refused — it is the only tenant-set request authority) |
| `dnsimple` | `account_id`, `token` | — | |
| `gcp` | `service_account_json`, `managed_zone` | — | the whole **long-lived** service-account JSON (project read from its `project_id`) + the Cloud DNS managed-zone **resource name**; the host signs a JWT + exchanges it for a cached token |
| `azure` | `tenant_id`, `client_id`, `client_secret`, `subscription_id`, `resource_group` | — | a **long-lived** service principal (GUID `tenant_id`/`client_id`); the host runs client-credentials + caches the token (the zone is the registered zone-root) |
| `digitalocean` | `token` | — | |
| `hetzner` | `token` | — | |
| `ns1` | `api_key` | — | |

Value bounds: a secret/header field ≤ 8 KiB, a PEM ≤ 16 KiB, an id/region/hostname ≤ 128–253 bytes; at
most 16 fields per bundle. A missing/unknown/oversized/malformed field is `invalid-record` before
anything is sealed.

> **SSRF note.** Only one field in the whole set becomes a request **authority**: the Akamai `host`
> (every other provider uses a fixed API host, with tenant ids going into the URL *path* and
> shape-checked to reject `/`). That `host` is therefore **pinned** to a `*.akamaiapis.net` subdomain —
> IP literals and any non-Akamai host are refused at register — so a tenant can never aim the dial at an
> internal/metadata address. (A broader dial-time SSRF floor over every adapter's HTTP client is a
> noted defense-in-depth follow-up; the pin closes the actual tenant-controlled-authority surface.)

> **GCP / Azure token exchange (cap-req #31).** The `gcp` and `azure` adapters take a **long-lived**
> credential — a GCP service-account JSON key, an Azure service principal — and exchange it **host-side**
> for a short-lived bearer token, which is cached (per tenancy) until near expiry and **never sealed,
> returned, or logged**. The token endpoints are FIXED well-known hosts (`oauth2.googleapis.com` /
> `login.microsoftonline.com`), pinned (not read from the credential), with the Azure `tenant_id` a
> GUID-validated path segment — so the exchange has no SSRF surface. No short-lived token is accepted as
> a stored credential on either the runtime or the operator path.

Fail-closed at every layer, all independent of the operator path:

- **Posture** `allow_guest_dynamic_dns_publish` — **off under `multi-tenant`**, on under
  `single-tenant`/`dev` (set via `[security.overrides]` /
  `BOATRAMP_SECURITY_ALLOW_GUEST_DYNAMIC_DNS_PUBLISH`). Off ⇒ every `register`/`unregister` is
  `access-denied` and no record routes to a runtime credential. Distinct from `allow_guest_dns_publish`.

> **Posture asymmetry (read this).** `allow_guest_dynamic_dns_publish` is **on** under
> `single-tenant`/`dev`, whereas `allow_guest_dns_publish` (the *operator*-credential path) is **off in
> *every* built-in profile**. The difference is deliberate: the operator path lets a guest write through
> the **operator's own** host-held provider credential — a credential whose blast radius is every zone
> that credential can reach — so it stays opt-in everywhere. The runtime path writes only the **tenant's
> own** zone with the **tenant's own** token, and the per-component **deny-all** `dynamic_dns_zones`
> allowlist (not the posture) is the real gate — so under `single-tenant`/`dev` (where the one tenant is
> effectively the operator) it is on by default, exactly like `allow_guest_dynamic_egress`. On a
> `multi-tenant` node it is **off** until the operator opts in. An operator can set either knob
> independently.
- **Per-component `dynamic_dns_zones` allowlist** — the zone-root globs a guest may register a
  credential for (same globbing as `dns_publish_zones`; `acme.com`, `**.acme.com`). **Empty ⇒ deny-all.**
  Distinct from `dns_publish_zones` (which fences *operator*-credential writes by the record's own name).
- **Resolved tenant** — the registry is keyed to THIS invocation's host-resolved own tenant (never guest
  input). A guest in project A / tenant T can never register, read, route through, or unregister another
  tenant's credential; no resolved tenant ⇒ the path is inert.
- **Sealing** — the WHOLE credential bundle is sealed at rest with the same AEAD as the per-tenant
  secret store; with no `[secrets]` envelope the path is fail-closed.

A zone with **no** registered runtime credential falls through to the operator serve-static path above,
unchanged. See [`HandlerConfig::dynamic_dns_zones`](boatramp-cfg.md) and
[`allow_guest_dynamic_dns_publish`](boatramp-cfg.md#security).

## See also

- [Automate DNS with a provider](../how-to/auto-dns.md)
- [Wildcard certs with DNS-01](../how-to/wildcard-dns01.md)
