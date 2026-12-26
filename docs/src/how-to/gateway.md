# Load-balance & proxy upstreams

**For: operators**

The gateway reverse-proxies routes to backends you declare — a compute workload,
a pool of servers, or a private service — with load balancing, health checks,
and retries. You declare **upstreams** (backends) and **routes** (path →
upstream) per site. To proxy to a container or microVM boatramp runs, first
[run a container or microVM](./compute.md), then point an upstream at it.

## Proxy a route to one backend

```sh
boatramp gateway upstream add api http://10.0.0.5:8080 --site my-site
boatramp gateway route add /api api --site my-site
```

```text
upstream api set
route added
```

Requests to `/api/*` now forward to the backend. List what's declared:

```sh
boatramp gateway ls --site my-site
```

A site doesn't need a deployment to use the gateway. A site with gateway routes
and nothing deployed serves through the gateway as if it had an empty
deployment: `/**` routed to an upstream forwards every path, `/` included. A
site with neither a deployment nor gateway routes answers `404`. Since such a
site serves without a deployment, rolling back or removing deployments doesn't
take it down: delete the site, or remove its gateway routes.

## Proxy a route to a compute workload

Point an upstream at a workload boatramp runs with `--compute <workload>`: the gateway
routes to that workload's live, healthy replicas (on the workload's `port`), follows them
as the reconcile loop replaces them, and wakes a scaled-to-zero workload on the first
request:

```sh
boatramp gateway upstream add cad --compute cad \
  --health-max-fails 3 --health-timeout-ms 10000 --max-retries 1 --site my-site
boatramp gateway route add '/**' cad --site my-site
```

```text
upstream cad set
route added
```

`gateway ls` lists the upstream as `cad → compute:cad`, followed by its options.

A project can declare the same thing itself in its `routing.gateway` (an upstream there
may target only the project's own workloads). For the whole path — the workload, the
upstream, sealing its secrets, and attaching the domain — see
[Expose a container's HTTP port on a domain](./compute.md#expose-a-containers-http-port-on-a-domain).

## Load-balance across a pool

Give several `--backend` URLs and a policy. `round-robin` (default) or `random`:

```sh
boatramp gateway upstream add api \
  --backend http://10.0.0.5:8080 \
  --backend http://10.0.0.6:8080 \
  --lb round-robin --max-retries 1 --site my-site
```

`--max-retries` tries another backend on a connect failure (body-less requests only).
Independently of it, a body-less `GET`/`HEAD`/`PUT`/`DELETE`/`OPTIONS` whose fresh connection
fails before the backend sent a single byte (refused, or closed or reset unanswered) is retried
once on the same backend after 100 ms, so a backend's momentary hiccup (an app that just came up,
or one briefly starved of CPU) is not a `502`. A response that started (a partial or malformed
head) is a `502`, never a replay; a request with a body is never replayed; and passive health
counts one outcome per client request, so a hiccup the retry absorbs is not a failure.

### Route to the nearest region

With `--lb nearest`, the gateway sends each request to the **nearest healthy**
backend by region: tag each backend with `--region URL=REGION`, and name the
request header your CDN/edge sets with the client's region via
`--client-region-header` (e.g. `fly-region`, `cf-ipcountry`):

```sh
boatramp gateway upstream add api \
  --backend http://us.internal:8080 --region http://us.internal:8080=us-east \
  --backend http://eu.internal:8080 --region http://eu.internal:8080=eu-west \
  --lb nearest --client-region-header fly-region --max-retries 1 --site my-site
```

Selection is **health-first, then by distance**: an unhealthy nearest backend is
skipped for a healthy farther one (kept only as a last-resort fallback), and if the
client region is unknown the pool falls back to health-first order — never a hard
failure. By default nearness is binary (same region wins); to rank *how* far apart
regions are, set a distance table (`region_map`) in the site config directly.

**Compute-backed pools tag themselves.** When the upstream resolves its pool from a
compute workload (`compute: <name>`, replicas managed by the reconcile loop) rather
than static `--backend`s, you don't write a `--region` map: each replica is
**auto-tagged** with the region of the node it runs on — that node's
[`[compute].region`](../reference/boatramp-cfg.md#compute). Just set `--lb nearest`
+ `--client-region-header` on the upstream and give each node a `[compute].region`,
and every request goes to the nearest healthy replica.

To resolve the pool from DNS instead of listing backends, discover an A/AAAA
record set:

```sh
boatramp gateway upstream add api \
  --discover-host api.internal --discover-port 8080 --discover-refresh-secs 30 \
  --site my-site
```

## Add health checks

**Passive** ejection removes a backend after consecutive failures and returns it
after a cooldown:

```sh
boatramp gateway upstream add api \
  --backend http://10.0.0.5:8080 --backend http://10.0.0.6:8080 \
  --health-max-fails 3 --health-timeout-ms 5000 --site my-site
```

**Active** probing checks a path on an interval and requires a healthy status:

```sh
boatramp gateway upstream add api \
  --backend http://10.0.0.5:8080 \
  --probe-path /healthz --probe-interval-ms 10000 \
  --probe-healthy-threshold 2 --probe-unhealthy-threshold 3 --probe-expected-status 200 \
  --site my-site
```

The probe path must be a request path starting with a single `/`, and a probe never
follows a redirect (a `3xx` counts as a failed probe unless it is the expected status).

Both checks work the same on a **compute** upstream (`compute: <workload>`, `--compute`): each
active pass probes the workload's current replicas (refreshed as requests route through it), so
a replica that stops answering leaves rotation before client traffic finds it. On top of that,
the workload itself decides which replicas are in the pool at all: a replica gets traffic only
once it is ready (its port accepts, and its `readiness` probe passes when one is declared), and
requests arriving while it starts are held rather than failed. Configure that on the workload —
see [Expose an HTTP port](./compute.md#expose-an-http-port-readiness).

## Rewrite the forwarded request

On an upstream, control the `Host` header sent to the backend, strip a path prefix,
and set timeouts:

```sh
boatramp gateway upstream add api http://10.0.0.5:8080 \
  --host-header app.internal --strip-prefix /app \
  --connect-timeout-ms 2000 --request-timeout-ms 30000 --site my-site
```

### Choosing the forwarded `Host`

The `Host` header the backend receives is independent of which site the request
matched — routing is always decided on the client's own (verified-domain) `Host`,
never on anything you set here. You have three choices:

| Mode | How | Backend receives |
|------|-----|------------------|
| **Upstream authority** (default) | neither flag | the upstream's own host, e.g. `10.0.0.5:8080` |
| **Fixed override** | `--host-header app.internal` | exactly `app.internal` on every request |
| **Preserve client Host** | `--preserve-host` | the client's original `Host`, e.g. `api-dev.example.com` |

`--host-header` and `--preserve-host` are mutually exclusive.

Use **`--preserve-host`** when one backend fronts many domains and routes strictly
by the request `Host` (a virtual-host origin). Without it, the default rewrite sends
the backend the upstream's address (`10.0.0.5:8080`), which such a backend does not
recognise — so it returns its own `404`/`421` for the unknown vhost. Preserving the
client `Host` lets the backend route by the real published domain:

```sh
# api-dev.example.com and app-dev.example.com both front one vhost-routing origin.
boatramp gateway upstream add rev http://127.0.0.1:9099 --preserve-host --site api-dev
boatramp gateway route add /** rev --site api-dev
```

> **Security:** `--preserve-host` forwards a client-controllable `Host` to your
> backend — it is an explicit, per-upstream opt-in. It only sets the forwarded
> header value; it never changes which upstream is dialed (the connection is always
> pinned to the upstream's configured `target`), so it cannot be turned into SSRF or
> cross-upstream confusion. Enable it only when your backend is prepared to receive
> the real request `Host`.

## Tune upstream memory vs throughput

Each upstream connection keeps a read buffer, and a busy reverse proxy holds one per
concurrent request — so at high fan-out that buffer is the dominant memory cost. It
defaults to **32 KiB**, a good balance for typical API/CDN responses. Raise it for
large responses at low concurrency (fewer, larger reads = a bit more throughput), or
lower it to trim memory on a high-fan-out, memory-tight node:

```sh
boatramp gateway upstream add api http://10.0.0.5:8080 \
  --read-buffer-bytes 131072 --site my-site
```

## Front a container registry (buffer length-unknown uploads)

Most backends accept a streamed upload with no `Content-Length` — boatramp forwards
such a body (an HTTP/2 upload, or an inbound `Transfer-Encoding: chunked` body) to the
upstream `chunked`, which is correct and uses no extra memory. A few backends reject
it: a **Docker/OCI container registry** (Gitea, Harbor, Distribution) answers `400
missing content-length header` on a blob `PUT`. Over the edge's HTTP/2 a `docker push`
arrives with no `Content-Length`, so without help the forward leg frames it chunked and
the push fails.

`--buffer-requests` fixes exactly this upstream: the forward leg reads the whole
length-unknown body to a bounded temp file, establishes its length, and forwards it with
a `Content-Length`. A body that already declares its length is never buffered (it
forwards fixed-length as before).

```sh
boatramp gateway upstream add registry http://127.0.0.1:3000 \
  --buffer-requests --max-buffer-bytes 2147483648 --site registry.example.com
boatramp gateway route add /v2/** registry --site registry.example.com
```

- **Off by default.** Every existing upstream is unchanged — enable this only on an
  upstream whose backend needs it.
- **Bounded (DoS-safe).** The buffered body is spilled to a **per-request unnamed temp
  file** (no on-disk path, cleaned up on every exit path) and capped by
  `--max-buffer-bytes` (default **1 GiB**). A body over the cap is rejected `413 Payload
  Too Large` — buffering never grows memory without bound or fills the disk. Size the
  cap to your largest layer **and** the spill store's free space times the expected
  number of concurrent uploads (each in-flight buffered upload holds up to the cap).
  The spill store is the service's temp directory; under the packaged systemd unit that
  is the private `PrivateTmp`. If that temp directory is a RAM-backed `tmpfs`, buffering
  uses RAM (still hard-capped) rather than disk, so size the cap accordingly.
- **Time-bounded (slow-loris-safe), without penalising a slow-but-real upload.** The inbound
  body read during buffering is bounded so a stalled or drip-feed client cannot pin a
  connection slot + its temp file — but the guard is **throughput-aware**, not a flat
  wall-clock cap, so a large upload that is simply slow (a 1 GiB layer trickling at a
  legitimate 5 MB/s takes ~200 s) completes instead of being wrongly cut. Three guards, any
  of which aborts the upload with `408 Request Timeout` (a 4xx, so a healthy backend is never
  faulted for a client-side stall):
  - a **read-idle** timeout, `--buffer-read-timeout-ms` (default **30000** = 30 s) — the
    longest a single inbound read may stall; catches a fully-stalled client.
  - a **minimum-throughput floor**, `--buffer-min-rate-bytes-per-sec` (default **1024** =
    1 KiB/s) averaged over `--buffer-min-rate-window-ms` (default **30000** = 30 s) — if the
    body's sustained rate over the trailing window falls below the floor, it is aborted.
    This is the backstop against a slow-loris that trickles just often enough to keep
    resetting the read-idle timer (so it never idles) but makes negligible progress. Because
    it bounds the **rate**, a steadily-progressing upload of **any total size** finishes as
    long as it clears the floor — the default 1 KiB/s is ~7× below a dial-up link yet far
    above a byte-trickle. Set `--buffer-min-rate-bytes-per-sec 0` to disable the floor
    (rely on the read-idle timeout alone) — permitted **only** alongside an explicit positive
    `--buffer-total-timeout-ms` (disabling both the floor and the ceiling is refused at declare).
  - an **absolute ceiling**, `--buffer-total-timeout-ms` (default **3600000 = 1 hour, ON**) — a
    hard per-connection cap on total buffering time regardless of throughput. This restores a time
    bound the throughput floor alone cannot: a client dripping just over the floor clears the rate
    check and never idles, so with no ceiling it could hold a connection slot + up to
    `--max-buffer-bytes` of spill for `max-buffer-bytes ÷ min-rate` (≈ 12 days at the 1 GiB +
    1 KiB/s defaults). The 1 h default is anchored to a realistic minimum rate (~291 KiB/s to fill
    1 GiB in an hour), so it does not cut a legitimate upload — set it **high enough never to cut a
    legitimate upload** (keep any explicit ceiling above `max-buffer-bytes ÷ min-rate`). Set
    `--buffer-total-timeout-ms 0` to **disable** it for a rare genuinely-huge or slow-link upstream;
    disabling it re-exposes the drip-holds-a-slot window, so it is allowed only while the throughput
    floor stays on.

  These bound the body read, which the per-upstream `--request-timeout-ms` does not (that
  applies only to the upstream write and response). A normal upload streams continuously and
  clears the floor with room to spare.
- **Node-wide concurrency cap (aggregate-spill bound).** Gateway buffering is *not* gated by
  `--max-concurrent-uploads` (that caps the blob/storage path). A separate node knob,
  `--max-concurrent-buffering` (`BOATRAMP_MAX_CONCURRENT_BUFFERING` / `[serve]
  max_concurrent_buffering`, default **128**), caps how many request bodies may be buffering at once
  across every listener and upstream. Beyond the cap, further buffering is refused immediately with
  `503 Service Unavailable` (a local refusal — no backend is contacted, so it never counts against a
  backend's health). This is the structural total-exposure bound: worst-case node temp spill is
  `max-concurrent-buffering × max-buffer-bytes`, so size the two together against the spill store's
  free space. It is a node resource bound resolved at startup (not a live-reloadable override) and is
  always on — a configured value is clamped to at least 1.

> **Security:** `--buffer-requests` buffers an untrusted upload body. It is an explicit,
> per-upstream opt-in, hard-bounded by `--max-buffer-bytes` (size) and the
> `--buffer-read-timeout-ms` read-idle timeout + `--buffer-min-rate-bytes-per-sec` throughput
> floor (time); leave it off for every upstream that does not specifically need it.

## Private and Unix-socket upstreams

Targeting a private IP or a `unix:` socket is gated by the operator
[security posture](./security-posture.md): under the strict `multi-tenant`
default, a site cannot declare private-IP or Unix-socket upstreams, which blocks
a site from reaching internal services (an SSRF class). An operator enables them
per deployment with `allow_site_private_upstreams` / `allow_site_unix_upstreams`.

> **Warning:** enable private or Unix-socket upstreams only for sites you trust.
> They let a route reach anything the server can reach on the host or private
> network.
