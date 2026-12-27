# Use the messaging binding

**For: app developers**

The `wasi:messaging` binding gives a handler **publish/subscribe and queues**. A
handler publishes to a topic; a **consumer** declared in `routing.consumers`
subscribes to that topic and processes each message off the request path. Grant
`wasi:messaging` to both the publishing handler and the consuming component, and
match the topic name on each side. See
[Run consumers, crons, and streams](./background-work.md).

This is one of the four data bindings an operator wires up — see
[Use handler bindings](./handler-bindings.md) for the shared mechanics (granting a
binding, calling a sibling function, cookie auth).

## Grant it

Name `wasi:messaging` in the `imports` list of each component's
`routing.handlers` / `routing.consumers` entry, capped by the site's
allowed-imports policy. See [Grant a binding](./handler-bindings.md#grant-a-binding).

```ron
routing: (
    handlers: [
        ( route: "/api/**", component: "api.wasm",
          methods: ["POST"],
          imports: ["wasi:messaging"] ),
    ],
),
```

The messaging binding takes **no per-binding backend block** — it follows the
server's backends set under `serve`.

## Publish and consume with the SDK

The [handler SDK](./author-with-the-sdk.md#publish-and-consume-messages) wraps the whole surface.
Publish from any handler:

```rust
use boatramp_sdk::messaging::{self, Message};
use std::time::Duration;

messaging::publish("orders.created", b"42")?;
Message::json("orders.reminder", &order)?.delay(Duration::from_secs(3600)).send()?;
```

```ts
import * as messaging from "@boatramp/sdk/messaging";

messaging.publish("orders.created", "42");
messaging.Message.json("orders.reminder", order).delay(3_600_000).send();
```

A **consumer** is a function the host calls once per delivered message: returning `Ok` (or
returning normally in TypeScript) acks; an error — or a trap — redelivers, and after
`max_attempts` dead-letters. Declare it with `#[consumer]` / `consumer(...)`; it registers itself,
and the component then exposes the `boatramp:handlers/messaging-handler` entry point (a component
that declares no consumer does not):

```rust
use boatramp_sdk::{consumer, kv, messaging::Delivered, Result};

#[consumer]
fn handle(msg: Delivered) -> Result<()> {
    kv::open_default()?.increment(&format!("delivered/{}", msg.topic()), 1)?;
    Ok(())
}
```

```ts
import { consumer } from "@boatramp/sdk";
import * as kv from "@boatramp/sdk/kv";

consumer((msg) => {
  kv.increment(kv.open(), `delivered/${msg.topic}`);
});
```

Which topics reach the component is the `routing.consumers` entry's `topic`. Inside the component,
several consumers can split the deliveries with `topic` patterns (`#[consumer(topic = "orders.*")]`
/ `consumer({ topic: "orders.*" }, fn)`, the [route glob](../reference/routing.md) rules); the most
specific pattern wins and a consumer without a `topic` takes the rest. A delivery that no consumer
claims, or that two equally specific patterns both claim, is an error — redelivered, never silently
acked. A TypeScript consumer is synchronous (the host acks when the call returns). The full examples
are `examples/handlers/event-consumer` and `examples/handlers/event-consumer-js`.

## Topic namespaces: component-private vs the project bus

A topic name resolves into one of two **host-namespaced** namespaces (the guest never writes the
`{site}`/`{project}` prefix itself, so it can neither read another component's private topic nor
forge the project prefix):

- A **plain** topic (e.g. `orders.created`) is **component-private**, host-namespaced under
  `{site}/{alias}/<topic>` (site-scoped). A handler's publish and its OWN consumer's subscribe to the
  same plain name meet here; nothing outside the component reaches it.
- A **`bus:` topic** (e.g. `bus:orders.created`) addresses the **shared project bus**,
  `{project}/bus/<topic>`. This is the only namespace that crosses components: a handler's
  `bus:deliver` publish and a native [compute worker](./native-compute-worker.md) bound with
  `--bind messaging:deliver` (which claims from `{project}/bus/deliver`) are the SAME queue. Use it to
  hand work from a request-path handler to an off-path worker or consumer in the same project.

So a handler that must reach a `bind-messaging` worker publishes `bus:<topic>`, not a plain topic.

## Delivery modes: batch, delay, TTL, and priority

Beyond the plain `publish`, `messaging-producer` has four more verbs for batching and per-message
delivery control (in the SDK: `messaging::batch` / `messaging.batch`, and a `Message` with ONE of
`.delay` / `.ttl` / `.priority` — setting two is refused, since no host verb carries both). They ride the SAME `wasi:messaging` grant as `publish` — no extra capability,
feature, or posture to turn on.

```wit
publish-batch: func(messages: list<outgoing>) -> result<_, error>
```

Publish many `{ topic, data }` messages in ONE host call, committed atomically — the whole batch
is durably enqueued, or on failure NONE are. Entries may target different topics (each
host-namespaced independently as above). Bounded: at most 1,024 messages or 64 MiB of combined
payload per call, rejected whole if exceeded. Reach for this over a loop of `publish` when
emitting a burst — it is how a guest reaches high publish throughput.

```wit
publish-delayed: func(topic: string, data: list<u8>, delay-ms: u64) -> result<_, error>
```

Publish with a visibility **delay**: durably enqueued now, but not claimable by a consumer until
`delay-ms` elapses. Use it for scheduled/delayed work or delayed retries. `delay-ms == 0` is
identical to `publish`.

```wit
publish-with-ttl: func(topic: string, data: list<u8>, ttl-ms: u64) -> result<_, error>
```

Publish with a per-message **TTL**: a message not consumed within `ttl-ms` is dead-lettered
(reason `ttl-expired`) instead of delivered, rather than sitting around to be delivered stale.
Ideal for live-tail / recency-only topics that must self-expire. `ttl-ms == 0` means no expiry.

```wit
publish-with-priority: func(topic: string, data: list<u8>, priority: u8) -> result<_, error>
```

Publish at a delivery **priority**: a higher-`priority` message is claimed before lower ones,
FIFO within the same priority. Work-queue topics only. `priority == 0` is normal (identical to
`publish`).

## Ephemeral publish: fan out live, store nothing

Presence ("Ada is viewing"), live typing and cursor positions are worthless a second later, and
nobody has to receive them. A normal `publish` is the wrong tool for them: it durably enqueues every
message, so with no consumer the topic fills with records that are kept, reported as
[orphaned](./background-work.md#watch-lag-and-dead-letters) and eventually swept. **`publish-ephemeral`**
sends a message only to the [stream](./background-work.md#push-events-to-browsers-over-sse-streams)
subscribers attached right now, and stores nothing:

```wit
// interface boatramp:handlers/messaging-ephemeral
publish-ephemeral: func(topic: string, data: list<u8>) -> result<u32, error>
```

It is its own interface, `messaging-ephemeral`, on the same `wasi:messaging` grant. A component
that never calls it does not import it, so it keeps running on hosts older than 0.81.

A browser watches the document's presence feed through a `stream` route:

```ron
routing: (
    streams: [
        ( route: "/live/doc/{doc}", topics: ["bus:doc/{doc}/presence"],
          authz: ( ... ) ),  // scope it per document: see "Per-subscriber scoped streams"
    ],
),
```

and the handler that receives a keystroke fans it out:

```rust
use boatramp_sdk::messaging;

// Typing indicator: lost if nobody is watching, and that is fine.
let watching = messaging::publish_ephemeral_json(
    &format!("bus:doc/{doc}/presence"),
    &serde_json::json!({ "user": user, "typing": true }),
)?;
```

```ts
import * as messaging from "@boatramp/sdk/messaging";

const watching = messaging.publishEphemeralJson(`bus:doc/${doc}/presence`, { user, typing: true });
```

What it does and does not do:

- **Nothing is stored.** No queue record, payload object, ready marker, TTL, dead-letter, retained
  group log or scheduler work. A `#[consumer]` never receives it, and nothing is left to claim,
  sweep or report as orphaned.
- **Only live subscribers get it.** With nobody attached it is dropped. The return value is how
  many live subscribers **on this node** it was handed to (`0` = nobody here was listening). It is
  best effort and at most once: a subscriber whose 64-message buffer is full skips it.
- **In a cluster** it is also relayed to the other nodes' subscribers over the same best-effort
  stream bus a normal publish's live copy uses. Those copies are **not** in the count, so `0` on a
  cluster means "nobody on this node", not "nobody anywhere". The relay to each peer goes through
  bounded queues, batched; ephemeral events have their own queue, so a flood of them never pushes
  out a durable publish's live copy. When a peer cannot keep up, ephemeral events for it are
  dropped (counted in `boatramp_stream_relay_dropped_total{kind="ephemeral"}`). Cross-node delivery needs cluster
  [protocol 2](./deploy-cluster.md#protocol-2-081-ephemeral-publishes-across-nodes): while any node
  still runs 0.80, ephemeral publishes reach only the publishing node's subscribers.
- **Bounded.** Nothing paces an ephemeral publish the way a durable commit paces a publish, so the
  node limits it: a payload over `messaging_ephemeral_max_payload_bytes` (default 64 KiB) is refused,
  as is a topic past `messaging_ephemeral_topic_rate_per_sec` (default 100 per second, unless the
  topic's operator policy sets `max_rate_per_sec`), a project past
  `messaging_ephemeral_project_rate_per_sec` (default 1000 per second across its topics, so one
  tenant can't take the whole node's share) or the node past
  `messaging_ephemeral_node_rate_per_sec` (default 5000 per second across all topics). See the
  [`handlers` config](../reference/boatramp-cfg.md). Refusals are counted in
  `boatramp_ephemeral_refused_total{reason}`.
- **No resume.** The event carries no SSE `id:` and never enters the `Last-Event-ID` resume ring, so
  a reconnecting client is never replayed it. Because the `id:` field is omitted (not sent empty),
  the client's `Last-Event-ID` stays on the last *durable* event, so durable events on the same
  stream still resume correctly. Send the current state again when a client reconnects; do not rely
  on catching up on past ephemeral events.
- **Subscribers can't tell it apart.** An SSE event from an ephemeral publish has no `id:` (but in
  the browser `EventSource` keeps the previous `lastEventId`), and a WebSocket frame carries only
  the payload — there is no per-frame metadata. If a client must tell presence from durable events
  on one stream, say so in the payload (a `"type"` field) or use separate topics.
- **Same rules as `publish`.** The same `wasi:messaging` grant (an ungranted component gets
  `access-denied`), the same namespacing (plain topics are component-private, `bus:` topics are
  project-wide) and the topic's operator **rate limit** (`max_rate_per_sec`; a breach, like any
  limit above, is `other`).
  The depth cap (`max_depth`) does not apply, since nothing joins the backlog. Like a normal
  publish's live copy it carries no signed tenant context.

A component that calls it imports `messaging-ephemeral` and requires the host's
`messaging-ephemeral` feature (`boatramp function build` derives both), so a deploy to a host older
than 0.81 is refused rather than failing to link. A native compute worker reaches it as
`POST /publish-ephemeral/{topic}` on the
[messaging shim](./native-compute-worker.md#messaging-shim--the-project-bus). A browser can send its
own presence over a WebSocket stream with
[`publish_ephemeral: true`](./background-work.md#push-events-to-browsers-over-sse-streams).

## Read bus stats (`messaging-stats`)

A component that needs to *show* how a flow is doing — "is this customer's sync backed up or
dead-lettering?" — grants the read-only **`messaging-stats`** capability and reads the gauges
boatramp already computes for a topic: `get(topic)` returns `{ dead_letter_count, backlog,
in_flight }`, and `groups(topic)` returns per-consumer-group `{ group, in_flight, lag }`. It is
**read-only** — there is no claim/redrive/purge here. (Since v0.4.26. With the SDK:
`messaging::stats::get(topic)` / `messaging.stats.get(topic)` and `groups`, with every refusal a
typed `StatsError`; from a raw `wit-bindgen` guest: `messaging_stats::get(topic)` / `groups(topic)`.)
`boatramp function build` derives the `messaging-stats` requirement from the call.

It is tenant-scoped **host-side**, because per-topic depth/DLQ counts are otherwise a cross-tenant
oracle:

- A **plain** topic reads the component's own private namespace (host-prefixed), exactly like a
  publish — a component only ever sees its own.
- A **`bus:` topic** must be one the component **declared** in its `stats_topics`, and a per-tenant
  topic is declared as a **template** with a `{tenant}` placeholder (e.g. `bus:sync/{tenant}/import`).
  The guest names that template verbatim; the **host** substitutes *this invocation's* resolved
  tenant into `{tenant}` before reading — the guest never supplies the tenant, so it cannot name
  another tenant's topic. A `bus:` topic that isn't a declared template, or a `{tenant}` template
  with no resolved tenant, is refused (`not-declared`, fail-closed); an ungranted component gets
  `access-denied`.

```ron
// A subgraph that shows per-flow depth/DLQ declares the template it will read:
( name: "subgraph-sync",
  imports: ["messaging-stats", "graphql"],
  stats_topics: ["bus:sync/{tenant}/import"] )
```

Tail guest output with `boatramp logs` if a binding call traps — see
[Observe a running server](./observe.md).
