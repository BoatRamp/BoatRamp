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
