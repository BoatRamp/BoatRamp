# Run consumers, crons, and streams

**For: app developers**

Background work runs as WebAssembly handlers that boatramp invokes for you
instead of per HTTP request: **consumers** process messages off a topic, and
**crons** invoke a route on a schedule. You declare each one in the `routing`
section of `project.cfg`, pointing it at a handler, and boatramp runs it for the
live deployment. Write a consumer with the handler SDK's `#[consumer]` / `consumer(...)`
([Publish and consume messages](./author-with-the-sdk.md#publish-and-consume-messages)); for the
component build and site policy, see [Deploy a handler](./deploy-handler.md).

## Declare a consumer

A consumer is invoked once per message on its `topic`. Give it a retry budget: a
message that fails is retried up to `max_attempts` times, then dead-lettered.

```ron
routing: (
    consumers: [
        ( topic: "emails", component: "mailer.wasm",
          imports: ["sql", "wasi:messaging"],
          max_attempts: 5 ),
    ],
),
```

### Test a direct-MX mailer offline

A consumer that relays mail itself — resolving a recipient domain's MX and dialing
it directly, rather than handing off to a fixed SMTP relay — imports the consumer-lane
`dns-resolve` capability (plus the host-mediated `tcp-egress`) so it can look up
`resolve-mx` / `resolve-addr` host-side. That resolver normally uses the node's system
DNS, which makes a **fully-offline / hermetic test** awkward: there is no recipient
domain to point at.

For dev/test, the operator can seed a **static resolver override** in `boatramp.cfg`
so the mailer resolves known answers with **no network**:

```ron
// boatramp.cfg (operator/serve config — DEV/TEST only, leave unset in production)
handlers: (
    dns_resolve_override: (
        records: [
            ( name: "example.com", mx: [( preference: 10, exchange: "mx1.example.com" )] ),
            ( name: "mx1.example.com", addrs: ["93.184.216.34"] ),
        ],
    ),
)
```

Now the mailer's `resolve-mx("example.com")` returns `mx1.example.com` and
`resolve-addr("mx1.example.com")` returns the seeded address, all offline. This is an
operator knob only — a guest/project can never set it — and the answers still pass the
normal grant + `allow_guest_tcp_egress` posture + SSRF floor, so pointing a test MX at a
private/loopback sink additionally needs `allow_guest_private_egress`. See
[DEV/TEST resolver override](../reference/boatramp-cfg.md#devtest-resolver-override) for
the full schema and security model.

### Cap a consumer's concurrency

All consumers share one **async-lane** concurrency budget (`async_max_concurrency`).
A burst in one consumer (say a thumbnail backfill of thousands of images) can
occupy the whole lane and starve the others. Give a consumer its own
`max_concurrency` to cap how many of its messages run at once, independent of the
rest of the lane:

```ron
routing: (
    consumers: [
        // At most 2 thumbnail decodes in flight; other consumers keep their headroom.
        ( topic: "bus:thumbnail.requested", component: "thumb.wasm",
          imports: ["wasi:blobstore", "wasi:messaging"],
          max_concurrency: 2 ),
    ],
),
```

The value is clamped to the lane ceiling (`min(max_concurrency, async_max_concurrency)`
— it can only narrow a consumer, never raise it above the operator budget). Unset
⇒ the consumer shares the lane as before (no change). This is pure admission
control: ordering, at-least-once delivery, and retry/dead-letter semantics are
unchanged. Pair it with `async_max_memory_mb` for a memory-heavy worker — cap the
concurrency so N concurrent runs fit the memory budget.

## Share a topic across components: the project bus

A plain consumer `topic` is site-private — only that site's own handlers publish to
it. To let **different components** talk over one topic — a handler in one site, a
function, or an [external webhook](#ingest-external-events) — publish to and
subscribe from the shared **project bus** with a `bus:` prefix:

```ron
routing: (
    consumers: [
        // Subscribe to the project-wide `orders.created` bus topic.
        ( topic: "bus:orders.created", component: "fulfil.wasm",
          imports: ["wasi:messaging"] ),
    ],
),
```

Anything in the project publishes to the same topic — a guest via `wasi:messaging`
(`publish("bus:orders.created", …)`), a function's queue trigger, or a webhook
ingress. The bus is scoped to the **project** (a workspace): every member shares
it, and it is isolated from other projects. Producer and consumer are decoupled —
add or remove consumers without touching the producer.

## Fan out to independent workers: consumer groups

By default the consumers on a topic form a **work-queue**: each message goes to
exactly one of them (competing consumers — add more to scale throughput). Give a
consumer a **`group`** and it becomes a durable **fan-out subscriber** instead — it
receives *every* message on the topic, on its own cursor, with its own retries and
dead-letters. Consumers in different groups each process every message:

```ron
routing: (
    consumers: [
        ( topic: "bus:orders.created", component: "billing.wasm",
          group: "billing", imports: ["sql"] ),
        ( topic: "bus:orders.created", component: "audit.wasm",
          group: "audit", imports: ["wasi:blobstore"] ),
    ],
),
```

`billing` and `audit` each receive every order event; a slow or failing group never
blocks the other. A new group starts at `start: latest` (only events published after
it subscribes — the default) or `start: earliest` (replay the retained backlog):

```ron
( topic: "bus:orders.created", component: "reindex.wasm",
  group: "reindex", start: earliest ),
```

Omitting `group` keeps the work-queue behaviour — unchanged.

## Ingest external events

To bring an **external** event (a Stripe or GitHub webhook, a partner callback)
onto the bus without writing a consumer, deploy a function whose webhook
*publishes* to a bus topic. A signature-verified request drops its body onto the
bus and returns `202` — no code runs — and consumer groups process it like any
other event:

```console
$ boatramp secrets set stripe-secret --stdin < stripe-secret.txt   # sealed in the project
$ boatramp function deploy stripe-events \
    --component ./noop.wasm \
    --webhook-secret-env boatramp:stripe-secret \
    --webhook-timestamp-tolerance-secs 300 \
    --webhook-publish payments.event
```

The secret is a **reference** to a project secret (`boatramp:<name>`), never the value,
and it is resolved on the server; a host environment variable would read the operator's
environment and is refused on a multi-tenant node. Callers `POST /_webhooks/stripe-events`
with the signature and timestamp headers, and a verified event lands on
`bus:payments.event`. It stays **deny-by-default**: a missing or wrong signature, a
timestamp outside the 300-second window, or a secret that is unset or not permitted all
answer the same `401`, and an oversize body answers `413`, so a spoofed or replayed post
never reaches the bus. (The `--component` is still required today but is never run for
a publishing webhook.) For the signature scheme and replay protection, see
[signed webhooks](./functions.md#signed-webhooks).

## Declare a cron

A cron invokes an existing route on a schedule, using a standard five-field cron
expression. The route runs as if a request arrived for it. It must be a canonical
path: `sync` refuses a cron `route` with a `.` or `..` segment (including `%2e`) or a
backslash, and the scheduler never fires one:

```ron
routing: (
    crons: [
        ( schedule: "0 * * * *", route: "/api/rollup" ),
    ],
),
```

Sync to activate the new routing. Each component is validated at `sync`:

```sh
boatramp sync ./dist --site my-site
```

```text
validated mailer.wasm — consumer topic "emails"
activated my-site -> a1b2c3d4
```

In a cluster a cron fires on the one node that **owns** it (a stable hash over the live
membership), so cron work spreads across the fleet — it fires **once per minute**, cluster-wide,
not once per node. During a rare membership change (a node joining or leaving) a single tick may be
missed; crons are best-effort periodic, so a skipped minute during a reshuffle is expected, not a
failure. On a single node this is unchanged — every scheduled minute fires.

## Push events to browsers over SSE (streams)

A **stream** is a host-level endpoint that fans a set of messaging topics out to connected clients
as [Server-Sent Events][SSE] — the server→client push primitive for live dashboards, notifications,
progress, and **presence / assignment** feeds. No guest runs per connection: anything in the project
`publish`es to a topic (a handler, a consumer, a function, a webhook) and the host broadcasts each
message to every client subscribed to that stream's route. A browser consumes it with a one-liner:

```js
const es = new EventSource("/live/inbox");
es.onmessage = (e) => applyPresenceEvent(JSON.parse(e.data));
```

Declare a `stream` in `routing`, listing the topics it broadcasts:

```ron
routing: (
    streams: [
        // Browsers GET /live/inbox as an EventSource; every message published to either
        // bus topic is delivered to all connected subscribers.
        ( route: "/live/inbox",
          topics: ["bus:inbox.presence", "bus:inbox.assignment"] ),
    ],
),
```

Publish from anywhere in the project — e.g. a handler that assigns a conversation emits the event on
the bus, and every connected browser sees it without the handler knowing who is listening.
For data that only matters to whoever is watching right now (presence, typing indicators), use an
[ephemeral publish](./handler-binding-messaging.md#ephemeral-publish-fan-out-live-store-nothing)
instead: it reaches the connected subscribers and is never stored, so a feed nobody is watching
does not pile up a backlog.

```rust
// inside a normal request handler, consumer, or function
messaging::publish("bus:inbox.assignment",
    serde_json::to_vec(&AssignmentEvent { conversation, agent })?.as_slice())?;
```

The producer needs `imports: ["wasi:messaging"]`; the stream route itself grants no guest capability
(it is pure host fan-out). Because the topics are `bus:`-prefixed they are
[project-scoped](#share-a-topic-across-components-the-project-bus), so a producer in one site and the
stream endpoint in another meet on the same topic.

**What the host handles for you:** each client gets an SSE connection with a periodic heartbeat
(so an idle feed stays open through proxies); every event carries a monotonic `id:`, and a browser
`EventSource` that drops and reconnects sends the last id as `Last-Event-ID`, so the host replays
only what the client missed. A connection with no traffic for the idle window is torn down (the
client reconnects if it still wants the feed), an absolute max-duration bounds it, and per-scope +
per-IP connection caps (shared with the [session](./sessions.md) budget) bound a client that opens
many. Put the route behind the usual [visitor-access](./visitor-access.md) controls to require a
verified subscriber.

**Add a client→server backchannel:** set `websocket: true` to serve the same route as a WebSocket
instead of SSE (full-duplex), and give it a `publish_topic` so messages the client sends are
published onto that topic for a consumer to process:

```ron
( route: "/live/chat", topics: ["bus:chat.out"],
  websocket: true, publish_topic: "bus:chat.in" ),
```

**Browser presence over the WebSocket:** for frames that only matter to whoever is connected right
now — "Ada is typing", cursor positions — add `publish_ephemeral: true`. Each frame the client sends
is then handed to the topic's live subscribers and never stored, instead of being queued for a
consumer. Point `publish_topic` at a topic the stream also fans out, and every connected browser
sees every other browser's presence:

```ron
( route: "/live/doc/:doc", topics: ["bus:doc/{doc}/presence"],
  websocket: true, publish_topic: "bus:doc/{doc}/presence", publish_ephemeral: true,
  authz: scoped( ... ) ),  // gate `{doc}`: a templated publish_topic needs a membership check
```

```js
const ws = new WebSocket(`wss://${location.host}/live/doc/${doc}`);
ws.onmessage = async (e) => showPresence(JSON.parse(await e.data.text()));
editor.oninput = () => ws.send(JSON.stringify({ user, typing: true }));
```

The same authorization, rate limit and frame-size limit apply as for a durable `publish_topic`,
plus the node's [ephemeral limits](./handler-binding-messaging.md#ephemeral-publish-fan-out-live-store-nothing):
a frame over the ephemeral payload cap (64 KiB by default) closes the connection with `1009`
(message too big), and a frame past the ephemeral rate is dropped. `publish_ephemeral` needs
`websocket: true` and a `publish_topic`; on any other stream the config is refused.

WebSocket frames carry only the payload: a client cannot tell a frame that came from an ephemeral
publish from one that came from a durable publish. If it matters, mark it in the payload (for
example a `"type": "presence"` field), or fan presence out on its own topic and stream.

**Allow a cross-origin browser app:** a native (host-served) stream has no guest to
emit `Access-Control-*`, so a cross-origin `EventSource` / `fetch` to the route is
blocked by default (same-origin only). List the calling origins in
`cors_allowed_origins` to let a browser app on another origin read the stream:

```ron
( route: "/live/inbox", topics: ["bus:inbox.presence"],
  cors_allowed_origins: ["https://app.example.com"] ),
```

Each entry is an exact `scheme://host[:port]` origin. The host answers the preflight
`OPTIONS` itself and echoes `Access-Control-Allow-Origin` for a **matched** origin
only (a non-allowlisted origin gets nothing), always with `Vary: Origin` so a cache
never serves one origin's response to another. A single `"*"` entry permits any
origin but is still echoed back specifically — never literal `*`. By default
`Access-Control-Allow-Credentials` is not set (bearer-token auth, not cookies); for
a cookie-auth (`credentials: "include"`) browser client, also set
`cors_allow_credentials: true`:

```ron
( route: "/live/inbox", topics: ["bus:inbox.presence"],
  cors_allowed_origins: ["https://app.example.com"],
  cors_allow_credentials: true ),
```

— emitted only alongside the specific echoed origin, never with `*`. It's opt-in
(default `false`) because a credentialed cross-origin grant is materially bigger than
a bearer-only allowlist. The allowlist is config, never request-derived. Empty (the
default) ⇒ no CORS headers at all, so an existing deploy is byte-for-byte unchanged.

### Per-subscriber scoped streams (`authz`)

By default a `stream` broadcasts its fixed `topics` to **every** connection. For a multi-scope feed —
shared inboxes, per-room chat, per-user notifications — where a subscriber must receive events only
for the scopes it belongs to, add an `authz` block. The connection is then **authorized before it
attaches** and subscribes **only** the topics it is authorized for: a non-member is refused `403`, an
anonymous connection `401`, and a cross-scope event (published to a topic the connection never
subscribes) is structurally undeliverable. It is the streaming analog of the platform's per-request
tenancy scoping. Absent `authz` ⇒ the broadcast behavior above, unchanged.

Capture the per-connection scope in the `route` with the matcher's `:name` syntax, and reference it
in `topics` with the `{name}` template:

```ron
// A shared-inbox feed scoped per mailbox the subscriber belongs to.
( route: "/events/shared/:mailbox",
  topics: ["shared/{mailbox}/presence", "shared/{mailbox}/assignment"],
  authz: scoped(
      // Verify the subscriber's bearer (the same app-IdP token verification handlers + the data
      // connector use); its claims feed the membership checks.
      token_claims: ( issuer: "https://idp.example", jwks_env: "IDP_JWKS" ),
      // Deny-by-default: EVERY check must pass. Use either method, or both.
      membership: [
          // (A-i) the verified token enumerates the mailboxes the subscriber may join
          claim( param: "mailbox", claim: "mailboxes" ),
          // (A-ii) OR a parameterized predicate against the site's managed DB (member iff ≥1 row);
          // `$name` binds the route param or a verified claim — never string-interpolated.
          sql( query: "SELECT 1 FROM mailbox_members WHERE mailbox = $mailbox AND subject = $sub" ),
      ],
  ) ),
```

- **Claim membership** suits scopes small enough to enumerate in the token; **SQL membership** suits a
  membership table in the site's managed database. The resolved topic is *exactly* the subscriber's
  scope (`shared/<mailbox>/presence`), so a publisher to another mailbox's topic can never reach this
  connection — the isolation is the topic subscription itself, not a post-hoc filter.

When membership can't reduce to a claim or a SQL predicate, hand the decision to a guest:

```ron
( route: "/events/shared/:mailbox", topics: ["shared/{mailbox}/events"],
  authz: guest_mediated( handler: "stream-authorizer" ) ),
```

`handler` is the **bare name of a deployed top-level function** — the per-subscribe invoke target the
host calls. It is **not** a route path and **not** `<site>/<name>`: it is resolved through the invoke
runtime (the same name space as [`boatramp function deploy <name> <component.wasm>`](./functions.md)
or a top-level `functions:` block in [`boatramp apply`](./apply.md)), never a site
`routing.handlers` route (a routed handler has no invocable function record). **Deploy the authorizer
function before activating the stream** — activation refuses a stream whose `handler` resolves to no
function, so a misconfigured name fails loudly at deploy, not silently per subscribe.

The host invokes the `stream-authorizer` function with the connection's request (and, when
`token_claims` is set, the host-verified principal as the `x-boatramp-stream-principal` header). The
host is the **sole writer** of that header: a copy sent by a client or another guest — on a site
route, `POST /api/functions/<name>/invoke`, or an in-process `invoke` — is stripped before any guest
sees it, so the authorizer can trust it whenever it is present (the same holds for every
host-authority header: `x-boatramp-verified-claims`, `x-boatramp-verified-issuer-trust`,
`x-boatramp-trigger` and `x-boatramp-egress-depth`). The
function returns the topic set to grant (`["shared/abc/events"]` or `{"topics": […]}`) or a non-2xx to
refuse. The returned topics are **confined to the declared `topics` templates** — a guest chooses
*which* declared scopes, never a new topic namespace.

Add an opt-in `max_topics_per_connection: <n>` to the `guest_mediated` block to cap how many
(confined) topics one connection may be granted: a return exceeding the cap **refuses the connection**
(a loud `502`, never a silent truncation), bounding how far a buggy or compromised authorizer can fan
one connection out. Omit it for **unlimited** (the default — existing deploys are unchanged); a cap of
`0` is rejected at validate.

> The guest-mediated confinement matches a template segment **whole-segment only**: a `{name}`
> placeholder must be an entire path segment (`shared/{mailbox}/events`). A *partial*-segment
> template like `shared/mbx-{mailbox}/events` is treated as a **literal** (it does not
> parameterize), so a guest can match it only by returning that exact literal string — write the
> parameterized segment on its own (`shared/{mailbox}/events`), not embedded in a longer segment.

> Scoped-stream bearer verification needs the `oidc` feature (like the data connector's token
> claims); without it a scoped stream fails closed.

### Which push primitive?

| Use | Primitive | Guest code per connection? |
| --- | --- | --- |
| Fan a topic out to many subscribers (presence, notifications, dashboards) | **`stream`** (this section) | No — host-only pub/sub |
| One request, one long response body the handler writes incrementally (token streaming, a progress feed from a single call) | a **streaming handler** (`streaming: true` + an SDK `#[handler(route = "…", authorize = "…", stream)]` body — see [Stream a response](./author-with-the-sdk.md#stream-a-response)) | Yes — one `handle` call holds the body open |
| A resumable, bidirectional channel that runs *your* code per inbound frame (agent UIs, chat with tool calls) | **`session`** (see [Build a duplex agent session](./sessions.md)) | Yes — re-entered per frame |

[SSE]: https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events

## Consume the bus from outside the sandbox (non-wasm clients)

A [wasm consumer](#declare-a-consumer) is the in-sandbox way to process a topic. To
drain a project-bus topic from an **off-node, authenticated client** — a worker in
another language, a serverless function, a partner system — boatramp exposes the bus
over the **control-plane API**, on three consumer-selectable transports that all ride
the **same** durable claim/lease/ack/nack/redelivery/DLQ core a wasm consumer uses.
There is no new durability model and no new credential type: a client authenticates
with an ordinary boatramp token, fenced by the dedicated [`Messaging`
right](../reference/rbac.md#resources) — `Messaging·Read` on `<project>/<topic>` to
consume, `Messaging·Admin` on `<project>` to register a webhook sink.

> **Grant a consumer `Messaging·Read` on `<project>/*`.** A functioning consumer
> must `ack`/`nack`, and those carry the topic in the opaque handle (not the path),
> so they authorize against the project **wildcard** `<project>/*`, not a single
> topic. A per-topic `Messaging·Read` on `<project>/<topic>` alone lets a client
> `claim`/`subscribe` but **not settle** — grant `<project>/*`. By default only the
> global `admin` role carries `Messaging` at all; an operator grants a consumer its
> right through the [RBAC policy](../reference/rbac.md#the-policy-document). (A
> dedicated `messaging_consumer` default role is under consideration and **may** ship
> in a later release; today, author the grant in policy.)

The topic rides the URL **path** (a slashed topic like `orders/created` works as a
path tail), and every transport is confined to the project in the path — a token
scoped to project P reaches only P's bus. All three endpoints share one `ack` / `nack`
side-channel and one opaque **handle**: `claim` and each stream frame hand you a
handle, and you present it back to settle the message.

### (a) Long-poll claim

`POST /api/projects/{project}/bus/claim/{*topic}` leases a batch of messages,
**parking** for up to `wait_ms` on a publish wake (no busy-poll) and returning the
first non-empty batch, or an empty batch at the deadline:

```sh
curl -sS -X POST -H "Authorization: Bearer $TOKEN" \
  "$NODE/api/projects/acme/bus/claim/orders/created?wait_ms=25000&max=16&group=fulfil"
```

| Query param | Meaning |
| --- | --- |
| `wait_ms` | Long-poll timeout (ms); hang up to this long for a message, else return `[]`. Absent/`0` ⇒ return immediately. Clamped to 5 min. |
| `lease_ms` | Visibility lease per claimed message (server default if absent). |
| `max` | Max messages to lease this claim (default lease-one; clamped to the batch ceiling). |
| `max_attempts` | Dead-letter threshold. |
| `group` | Consumer group (empty ⇒ the competing-consumer work-queue). |
| `start` | `latest` \| `earliest` — where a **new** group starts. |

The response is a batch; each message carries its id, the bare topic, the delivery
`attempts` (from 1), the **base64** payload, and the opaque `handle`:

```json
{ "messages": [
  { "id": "1700000000123-a1b2", "topic": "orders/created", "attempts": 1,
    "payload_b64": "eyJvcmRlciI6N30=", "handle": "<opaque>" }
] }
```

Settle each message with the shared side-channel (both are `Messaging·Read` on
`<project>/*`):

```sh
# Done with it — delete for good:
curl -sS -X POST -H "Authorization: Bearer $TOKEN" \
  -d '{"handle":"<opaque>"}' "$NODE/api/projects/acme/bus/ack"
# Failed — redeliver now, or after a backoff:
curl -sS -X POST -H "Authorization: Bearer $TOKEN" \
  -d '{"handle":"<opaque>","delay_ms":5000}' "$NODE/api/projects/acme/bus/nack"
```

`nack` preserves the attempt count, so a message still dead-letters after
`max_attempts`. An un-settled (still-leased) message redelivers on lease expiry — so a
crashed client loses nothing.

### (b) Durable streaming subscription

`GET /api/projects/{project}/bus/subscribe/{*topic}` holds a **long-lived**
subscription on a durable consumer `group`, pushing each message as it arrives. It is
**SSE** by default, or a **WebSocket** when the request carries an `Upgrade` header:

```js
const es = new EventSource(
  `${NODE}/api/projects/acme/bus/subscribe/orders/created?group=fulfil&max_ack_pending=32`);
es.addEventListener("message", (e) => {
  const m = JSON.parse(e.data);          // { id, topic, attempts, payload_b64, handle }
  process(m);
  fetch(`${NODE}/api/projects/acme/bus/ack`, {            // settle out-of-band (SSE)
    method: "POST", headers: { Authorization: `Bearer ${TOKEN}` },
    body: JSON.stringify({ handle: m.handle }) });
});
```

| Query param | Meaning |
| --- | --- |
| `group` | Durable fan-out lane (own cursor / lease / retry / DLQ). Empty ⇒ the work-queue shared with `claim`. |
| `start` | `latest` \| `earliest` for a new group (ignored once the group exists — its cursor wins). |
| `lease_ms` | Visibility lease each delivered-but-unacked message holds before redelivery. |
| `max_ack_pending` | Back-pressure: the most leased-but-unacked messages this connection may hold at once (absent ⇒ bounded only by the per-claim batch). At the cap the server stops claiming until an `ack` frees a slot. |
| `max_attempts` | Dead-letter threshold. |
| `max` | Max messages leased per underlying claim (the per-tick batch). |

The delivery frame is the same JSON shape as a claim message (base64 payload + opaque
handle). **Acking differs by transport:**

- **SSE** — ack/nack out-of-band via the shared `POST …/bus/ack` / `…/bus/nack`
  side-channel (as above). Each SSE frame's `id:` is the durable message id, so an
  `EventSource` that drops and reconnects resumes naturally — a still-leased message
  redelivers on lease expiry regardless, so resume loses nothing.
- **WebSocket** — ack/nack **inline** on the same socket with a text frame
  `{"ack":"<handle>"}` or `{"nack":"<handle>","delay_ms":5000}`. An inline ack is
  confined to the connection's own subscribe topic (a handle naming any other topic is
  dropped), so a WS connection needs only `Messaging·Read` on its exact
  `<project>/<topic>`.

Redelivery-on-lease-expiry and dead-lettering at `max_attempts` are the durable core's
behavior, unchanged. Because delivery rides the leader-serialized grouped claim, the
stream is **cluster-correct with no extra fan-out machinery**.

### (d) Webhook sink (host-run signed delivery)

A **webhook sink** turns a bus topic into an outbound **signed POST** to your
endpoint — a host-run pseudo-consumer you register once, with no long-poll loop or
open socket of your own to keep alive. It needs `Messaging·Admin` on the project.
Because the destination URL and HMAC key are **sealed project secrets**, seal them
first (the register call `400`s if either is not already a sealed `boatramp:<name>`
reference), then register the sink:

```sh
# 1. Seal the destination URL and the HMAC signing key as project secrets.
printf '%s' "https://hooks.example.com/orders" | boatramp secrets set orders-url --stdin
printf '%s' "$HMAC_KEY"                         | boatramp secrets set orders-sign --stdin

# 2. Register the sink (Messaging·Admin). {name} comes from the path.
curl -sS -X PUT -H "Authorization: Bearer $TOKEN" "$NODE/api/projects/acme/bus/sinks/orders" \
  -d '{ "topic": "orders/created", "group": "webhook",
        "url_secret": "boatramp:orders-url", "sign_secret": "boatramp:orders-sign",
        "egress_allow": ["hooks.example.com:443"], "max_attempts": 8 }'

# Remove it later:
curl -sS -X DELETE -H "Authorization: Bearer $TOKEN" "$NODE/api/projects/acme/bus/sinks/orders"
```

boatramp drains the topic and delivers each message as a POST whose **raw body is the
message payload**. An HTTP **2xx** acks the message; any non-2xx, timeout, or
SSRF-floor refusal nacks it with a backoff (`backoff_ms × attempts`, floored so a
failing endpoint can't be hot-looped), and it dead-letters at `max_attempts`.

Every POST is **HMAC-SHA256 signed** with the sink's `sign_secret`. The signature
covers a versioned preimage — the scheme tag, then the message id, attempt, timestamp,
topic, and body, newline-separated:

```text
boatramp-webhook-v1\n{id}\n{attempt}\n{timestamp}\n{topic}\n{raw-body}
```

and rides these request headers (so a receiver verifies the body **and** these fields,
and has a replay window via the timestamp):

| Header | Value |
| --- | --- |
| `X-Boatramp-Signature` | lowercase-hex HMAC-SHA256 over the preimage above |
| `X-Boatramp-Timestamp` | unix seconds (authenticated) |
| `X-Boatramp-Message-Id` | the message id |
| `X-Boatramp-Message-Attempt` | the delivery attempt (from 1) |
| `X-Boatramp-Topic` | the sink's topic |

**The destination can never be an internal address.** It is held to an SSRF floor —
**https-only**, every resolved address must be globally routable (`is_global_ip`: a
loopback / RFC-1918 / link-local / cloud-metadata address is refused), and the name is
resolved once and pinned against DNS-rebinding — enforced **both** at register time (a
bad destination is refused before the sink is stored) **and** on every delivery. There
is deliberately no `allow_private` escape hatch on a sink (relaxing the floor is an
operator-only posture, never consumer-settable). On top of the floor, the per-sink
`egress_allow` is a `host-glob:port` allowlist the resolved destination must match;
it is **HTTPS-only**, names only (an IP literal never matches), and **empty ⇒
deny-all** — so a sink must name at least one destination explicitly.

For the full `WebhookSink` record and every field, see
[`webhook_sinks`](../reference/routing.md#webhook_sinks).

#### Declare a sink in config instead

A sink can also be declared in `project.cfg` routing, folded into the deployment
manifest atomically with your content, instead of (or alongside) the runtime API:

```ron
routing: (
    webhook_sinks: [
        ( name: "orders", topic: "orders/created", group: "webhook",
          url_secret: "boatramp:orders-url", sign_secret: "boatramp:orders-sign",
          egress_allow: ["hooks.example.com:443"], max_attempts: 8 ),
    ],
),
```

Two behaviors to know when you mix the two surfaces:

- **SSRF floor at apply vs. delivery (N1).** A config sink's *static* validation
  (name / topic / group / secret-ref / egress-glob syntax) always runs at
  `apply`/`validate`. The *destination* floor (resolve the sealed URL → `is_global_ip`
  + the allowlist — the same check the runtime `PUT` runs) needs the node secret
  store, so it runs at **activation** when a secret store is wired (a bad-destination
  config sink is then refused loudly there); on a node with **no** secret store at the
  apply phase it falls back to flooring on **every delivery** instead. So a
  bad-destination config sink is caught at activation where the store exists, else at
  first delivery — never silently.
- **A runtime sink is an overlay (N4).** A config-declared and a runtime-registered
  sink of the **same name** merge, with the runtime record winning. `DELETE
  …/bus/sinks/{name}` removes only the **runtime overlay** — if a same-named sink is
  also declared in config, it becomes the active sink again on the next reconcile. To
  retire a config-declared sink for good, remove it from `routing.webhook_sinks` and
  redeploy.

## Operate the dead-letter queue

When a message exhausts `max_attempts`, boatramp dead-letters it and retains the
payload until you clear it. Once you have fixed the cause, requeue the
dead-lettered messages onto the live topic:

```sh
boatramp dlq redrive emails --site my-site
```

```text
redrive: 12 dead-lettered message(s) on topic "emails"
```

If the messages are unrecoverable, drop them and reclaim the space instead:

```sh
boatramp dlq purge emails --site my-site
```

```text
purge: 12 dead-lettered message(s) on topic "emails"
```

To scope either command to a background alias rather than the live site, add
`--alias {site}/{alias}`.

### Operate the shared project bus

The commands above manage a **single site's** queues. To inspect or manage the
shared **project bus** — the `bus:<topic>` keyspace every site in a project
publishes to and consumes from — add `--bus` instead of `--site`:

```sh
boatramp dlq ls orders.created --bus
boatramp dlq redrive orders.created --bus
boatramp queue peek orders.created --bus
boatramp queue pause orders.created --bus
```

The project comes from your config's `[publish].project` (or `--project`). Because
the bus is shared across the whole project, its **destructive** operations
(`dlq redrive`/`discard`/`purge`, `queue group-reset`/`group-delete`/`pause`) require
a **project-admin** token — stronger than the per-site write a site's own DLQ needs;
inspection (`dlq ls`/`show`, `queue peek`/`replay`/`groups`) requires project-read. A
token scoped to one project can only ever reach that project's bus. `--bus` and
`--alias` are mutually exclusive (the bus is not per-deployment).

## Watch lag and dead-letters

Check consumer backlog and dead-letter counts with `boatramp stats`:

```sh
boatramp stats --site my-site
```

```text
site my-site
  queue/emails   invocations 512   errors 1   lag 0   dead-letters 0
```

A growing `lag` means consumers are falling behind the incoming rate; a nonzero
dead-letter count is messages waiting for you to redrive or purge. For tailing
guest output and the full metric surface, see
[Observe a running server](./observe.md).

## Publish durability: strong by default

`publish()` returns only after the message is **crash-durable** — written and
flushed to the durable store (its WAL persisted to object storage), so an
acknowledged publish survives a process crash *and* a power loss. This is a
**stronger** guarantee than NATS JetStream's default synchronous publish, which
acknowledges once the message is in the server's memory with the fsync deferred.
That safety costs latency: a single sequential publisher pays roughly one flush
interval per message. Concurrent publishers amortize it — the per-node
group-commit coalesces everything landing in one flush window into a single
durable write — and `publish_batch` commits a whole batch in one flush, so the
throughput you care about for a fan-out fabric stays high while every ack means
*persisted*. **Reach for a weaker mode only if single-publisher latency is your
bottleneck after batching.**

### Opt into fast-ack (`messaging_max_unflushed_msgs`)

If a workload needs JetStream-like publish latency and can tolerate a bounded
loss window, an operator can set, in the node's `[handlers]` config:

```toml
[handlers]
messaging_max_unflushed_msgs = 256   # 0 (default) = strong durability
```

With `N > 0`, `publish()` acknowledges on the in-memory buffer insert (≈tens of
µs) and a durable checkpoint is forced every `N` messages. The trade is explicit:

- **What you gain:** single-publisher publish drops from ≈one flush interval to
  ≈tens of µs; aggregate throughput rises accordingly.
- **What you give up:** acknowledged-but-unflushed messages are **lost on a
  process crash, OOM, `SIGKILL`, or power loss** before the next flush. The loss
  window is bounded by **both count and time** — at most `N` messages **and** at
  most one store `flush_interval` (the background WAL-flush timer persists every
  buffered write within one interval regardless of publish activity, ~5 ms in a
  boatramp deploy vs JetStream's 2 s fsync interval), whichever comes first. So a
  slow trickle can't leave a message un-durable longer than `flush_interval`, and a
  burst can't leave more than `N` un-durable. Pick `N` against your tolerance.
- **Honest positioning:** this is *weaker* than the strong default, and — because
  boatramp's buffer is in process memory — also **weaker than JetStream's
  default** (whose page-cache ack survives a *process* crash; boatramp's does
  not). It is faster than both. It is **not** "JetStream parity."

Scope and safety:

- **Bus publish only.** Consumer at-least-once is unchanged: a message that *was*
  flushed still redelivers on lease expiry, and ack/claim/dead-letter transitions
  are always fully durable. The only new failure is a just-published,
  not-yet-flushed message vanishing on a crash.
- **Control plane is never affected.** Deploy/config/domain/auth state and guest
  `wasi:keyvalue` writes stay fully durable regardless of this knob, even though
  they share the same store.
- **Operator-only, single-node.** It lives in daemon config (a site can't set
  it); a node with `N > 0` logs a warning at startup. In a cluster, publish
  durability is replication and this knob has no effect.
