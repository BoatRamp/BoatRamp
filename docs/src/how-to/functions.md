# Deploy & invoke a function

**For: app developers**

A **top-level function** is a WASI component you deploy and call by name, with its
own version line — independent of any site deployment. Use it when you want a unit
of compute that is invoked directly (sync or async), versioned and rolled back on
its own, and reused across sites. For the concept, see
[Functions: the compute primitive](../explanation/functions.md); to run one behind
a route instead, see [Deploy a handler](./deploy-handler.md).

A function is owned by a **project**, just like a site. Every `boatramp function …`
command respects the global `--project` flag (env `BOATRAMP_PROJECT`, falling back
to `[publish].project`, then the reserved `default` project), and a function name is
unique only *within* its project — so `acme/resize` and `beta/resize` are distinct
functions.

All of the commands below take `--server <url>` (or read it from `project.cfg`) and
require a token with `system·admin` for writes / invoke, `system·read` for reads —
or a project role scoped to the function's project (`project_admin:<proj>` for
writes / invoke, `project_viewer:<proj>` for reads).

## Scaffold a new function

Start from a template — a project on the [handler SDK](./author-with-the-sdk.md):

```console
$ boatramp function init greeter
scaffolded greeter in ./greeter
  next: cd ./greeter && boatramp function build

$ cd greeter && boatramp function build
built target/wasm32-wasip2/release/greeter.wasm
  handlers: 2 registered (all declared handlers present)
  requires: (none)
  imports: (none to grant)
  deploy: boatramp function deploy <name> --component target/wasm32-wasip2/release/greeter.wasm
```

The template has two routes — `/` (a greeting) and `GET /hello/:name` (a JSON greeting); the Rust
template also has an off-host test of them. `function build` detects the language from the project files, compiles
the component, checks that every declared handler made it into the build, and prints what the
component needs:

- **`--lang rust`** (default) — a `boatramp-sdk` crate (`#[handler]` functions in `src/lib.rs`,
  `cargo test` runs the routes off-host), built with `cargo build --release --target
  wasm32-wasip2`. Needs the `wasm32-wasip2` target (`rustup target add wasm32-wasip2`, or the
  project's `nix develop` shell).
- **`--lang js`** — an `@boatramp/sdk` TypeScript project (`handler(...)` calls in
  `src/index.ts`). Run `npm install` first — it writes `package-lock.json`; commit it, and install
  with `npm ci` in CI so every build resolves the same toolchain (the template does not ship a
  lockfile: it would have to pin an `@boatramp/sdk` release before it exists). `function build` runs the SDK package's own build
  pipeline (bundle, handler check, the component's world derived from what it imports, `jco
  componentize` with the jco and ComponentizeJS versions the SDK package pins). Needs Node
  (`nix develop` provides it). On NixOS, npm's prebuilt `wizer` (which jco runs) cannot start;
  the Linux `nix develop` shell sets `BOATRAMP_JCO_WIZER_BIN` to a patched copy of the same pinned
  binary, and the build passes it to jco as `--wizer-bin`.
- **`--lang python`** — a raw `wasi:http` Python component built with
  [`componentize-py`](https://github.com/bytecodealliance/componentize-py) (run
  version-pinned via `uvx`, so only `uv` is required; `nix develop` provides it). There is no
  Python SDK.

The Rust and JS templates depend on the SDK at the same version as your `boatramp` CLI (the SDK is
released in lockstep). To build against the SDK of a boatramp checkout instead — a development
build, or a fix not yet released — pass `--sdk-path <checkout>`: the template then uses a path
(Rust) or `file:` (npm) dependency on that checkout's SDK.

After compiling, `function build` stamps the component's `requires` — the capability features it
needs, derived from what it actually imports and uses — so a server that lacks one refuses the
deploy with a clear message instead of failing later (see the
[function manifest](../reference/function-manifest.md)). The `imports:` line lists the deploy
`imports` grants the component needs. `boatramp function routes` lists the handlers of any built
component.

The produced `.wasm` is a portable WASI component in every case — deploy it with
`function deploy`, and it runs on the same engine. The JS and Python components bundle their
language runtime (~12–18 MB) and so are larger than a Rust component; pick the language that fits
your code. A JavaScript project you write without the SDK (a raw `incomingHandler` export) still
builds: `function build` componentizes it with the same pinned jco.

### Run it locally

Before deploying, exercise the component **locally** — no server, no upload. The
harness runs the component in-process through the same engine that serves it in
production:

```console
# One request + assertions (exits non-zero if an assertion fails):
$ boatramp function test --component target/wasm32-wasip2/release/greeter.wasm \
    --path /hello/ada --expect-status 200 --expect-body "hello, ada"
HTTP 200
{"greeting":"hello, ada!"}
ok

# Or serve it on a local port and curl it:
$ boatramp function dev --component target/wasm32-wasip2/release/greeter.wasm --port 8787
serving …/greeter.wasm on http://127.0.0.1:8787  (Ctrl-C to stop)
```

The harness grants no host capabilities (kv/sql/blobstore/messaging), so it suits
components that only use the HTTP request/response. For unit tests of your routes, the SDK's
off-host harness runs them through the real router in a plain `cargo test` / vitest run (see
[Test handlers off-host](./author-with-the-sdk.md#test-handlers-off-host)). `function test`/`dev` are in the build compiled with the
`handlers` feature (the engine).

## Deploy a version

Deploy a component `.wasm` as a named function. The CLI uploads it as a
content-addressed blob first, then registers the version:

```console
$ boatramp function deploy greeter --component ./greeter.wasm
deployed greeter  [wasm]  a1b2c3d4e5f6
```

The printed id is the **version** — the component's content hash. Deploying the
same bytes again is idempotent; deploying new bytes appends a version and makes it
active. Choose a stronger [runtime substrate](../explanation/compute-model.md) with
`--runtime microvm` (or `container`).

## List and inspect

```console
$ boatramp function ls
greeter  [wasm]  a1b2c3d4e5f6  invoke:greeter

$ boatramp function get greeter
greeter
  runtime: wasm
  version: a1b2c3d4e5f6
```

## Invoke it

A **sync** invoke runs the function inline and streams back its response. The
request body is sent to the function; `--data` / `--data-file` supply it:

```console
$ boatramp function invoke greeter --data '{"name":"Ada"}'
Hello, Ada!
```

An **async** invoke durably enqueues the call and returns an id to poll — the run
survives a restart and is retried, then dead-lettered, on failure:

```console
$ boatramp function invoke greeter --async --data '{"name":"Ada"}'
queued 7f3a…  [queued]

$ boatramp function invocation greeter 7f3a…
7f3a…  [succeeded]  attempts=1
  result: HTTP 200
```

### Long-running jobs run async, not sync

A **synchronous** invoke is connection-bearing — a client, a proxy, and the shared
request pool all block while it runs — so it is held to a tight ceiling
(`handlers.sync_max_timeout_ms`, default 10s). A route or function that *declares*
a longer `timeout_ms` on the sync path is clamped back down to it.

Genuinely long work — an LLM generation, a batch transform — belongs on the
**async** path. The drain that runs `--async` invocations (and workflow steps,
cron/queue/blob triggers, messaging consumers) is held to a much larger ceiling
(`handlers.async_max_timeout_ms`, default 15 min) on its own concurrency budget,
so a long background job runs to completion without ever blocking live site
traffic. A function's declared `timeout_ms` takes effect up to that async ceiling.
Raise the ceiling for a deployment that needs longer:

```ron
// boatramp.cfg — allow async jobs up to 30 minutes.
handlers: ( async_max_timeout_ms: 1800000 ),
```

A claimed async run carries a **lease**, so if the node dies mid-run another drain
reclaims and retries it once the lease elapses — the job is never silently lost.
Work that needs to run **longer than one async ceiling** should be a
[workflow](./workflows.md): each step is its own bounded invocation, so no single
run is pinned for the whole duration and each step is independently retried.

### Idempotency

Pass `--idempotency-key <key>` to make an invoke safe to retry: a repeat with the
same key **replays the first call's outcome** instead of running the function
again. This holds for both sync and async.

```console
$ boatramp function invoke greeter --idempotency-key order-42 --data '…'
```

## Versions, aliases, and rollback

A top-level function carries its own version line, so you can promote and roll back
without touching any site:

```console
# Point a label at a version (e.g. a stable "prod" alias).
$ boatramp function alias greeter prod a1b2c3d4e5f6

# Invoke a specific version or alias instead of the active one.
$ boatramp function invoke greeter --version prod

# Roll the active version back to an earlier one.
$ boatramp function rollback greeter --to a1b2c3d4e5f6
```

## Usage & quotas

Every invocation is metered host-side. Read the aggregate:

```console
$ boatramp function usage greeter
greeter
  invocations: 128 (126 ok, 2 failed)
  duration:    5310 ms total
  bytes:       40960 in / 81920 out
```

The same counters are exported as Prometheus series
(`boatramp_function_invocations_total`, `…_failures_total`,
`…_duration_ms_total`) — see [Observe](./observe.md).

A function may declare a **quota** in its config, enforced fail-closed (over the
limit ⇒ `429`):

- `max_invocations` over a `window_secs` window — a fixed-window rate limit.
- `max_concurrent` — the most in-flight invocations at once (per node).

## Scheduled & event triggers

A top-level function can also be reached by a **trigger** the server dispatches on
its own — no caller. A component written on the SDK **declares** the triggers it
expects on the handler that receives them, and the deploy **grants** them (see
[Declared triggers](#declared-triggers-deploy-granted) below). Or add one by hand
with `function trigger add`:

```console
# Run the function on a schedule (a durable async invocation each fire).
$ boatramp function trigger add greeter tick --cron "0 * * * *"

# Invoke the function per message on its queue `fn/greeter/jobs`.
$ boatramp function trigger add greeter jobs --queue jobs

# Invoke the function when an object changes under `fn/greeter/uploads/`.
$ boatramp function trigger add greeter onupload --blob uploads/

$ boatramp function trigger ls greeter
jobs  [queue]
onupload  [blob]
tick  [cron]

$ boatramp function trigger rm greeter tick
```

- A **cron** fire enqueues a durable invocation (retried, then dead-lettered, like
  any [async invoke](#invoke-it)).
- A **queue** trigger claims messages from the function's own `fn/<name>/<topic>`
  topic and invokes the function once per message, acking on success.
- A **blob** trigger fires when an object changes under the watched prefix — and it
  fires for **any** writer, not just boatramp, because it uses the storage
  backend's native change notification (inotify/FSEvents locally, S3→SQS in the
  cloud). The changed key + kind arrive as the invocation's JSON body. It needs a
  **watch-capable** storage backend: on one that can't watch, adding the trigger is
  refused (a `400`, never a silent no-op). In a cluster each trigger fires on the one
  node that **owns** the function (a stable hash over the live membership), not the
  leader, so the watch work spreads across the fleet; a change is enqueued exactly once
  cluster-wide. A change that arrives while the previous run for the same key is still
  in flight **coalesces** into that run (a debounce) rather than queuing a second run;
  a change after the previous run has settled re-fires normally.

### Declared triggers (deploy-granted)

An SDK component declares its triggers on the handler that receives them — the
host delivers every trigger as `POST /`:

```rust
#[boatramp_sdk::handler(route = "POST /", authorize = "trigger", triggers = [
    cron("*/5 * * * *"), queue("jobs"), blob("uploads/"),
    webhook("boatramp:stripe-secret", tolerance_secs = 300),
])]
fn on_event(ctx: Ctx, req: Request) -> Result<Response> { … }
```

```ts
handler({ route: "POST /", authorize: "trigger",
          triggers: [trigger.cron("*/5 * * * *"), trigger.queue("jobs"),
                     trigger.webhook("boatramp:stripe-secret", { toleranceSecs: 300 })] },
        (ctx, req) => …);
```

The component registers nothing itself. `boatramp function build` lists what it
declares and the exact grants, and `function deploy` registers **only** what you
grant — per kind and per target — and refuses the deploy otherwise:

```console
$ boatramp secrets set stripe-secret --stdin < stripe-secret.txt
$ boatramp function deploy events --component ./events.wasm \
    --grant-trigger 'cron:*/5 * * * *' --grant-trigger queue:jobs \
    --grant-trigger 'blob:uploads/*' \
    --webhook-secret-env boatramp:stripe-secret --webhook-timestamp-tolerance-secs 300
```

A cron grant is an **exact** schedule (`*` is cron syntax, so it is never a
wildcard); `--grant-trigger cron` alone grants any schedule. Queue and blob
targets take `*` wildcards.

A declared **webhook** is the function's [signed webhook](#signed-webhooks) — that
section is the reference for the secret reference, the signature and replay
protection; a declaration adds two rules. The function's `--webhook-secret-env` must
name exactly the declared reference (and an SDK component must declare a webhook it
is deployed with). And a declared `tolerance_secs` (TypeScript `toleranceSecs`) is the
replay window the handler **requires**: the deploy must turn replay protection on
with `--webhook-timestamp-tolerance-secs` at most that many seconds — stricter is
fine, looser or off refuses the deploy. Declare the secret as `boatramp:<name>` (set
with `boatramp secrets set`): a host environment variable reads the operator's
environment, so a multi-tenant node refuses it at deploy — for every function, SDK or
not, through the one admission check described there.

The deploy keeps the function's registered triggers equal to the
active version's declarations: a version that drops one unregisters it, a
**rollback** re-applies the target version's set (refused when the current config
does not grant it), and `function rm` unregisters everything. These deploy-managed
triggers carry a `decl-` id, a prefix reserved for them: `function trigger add`/`rm` (and
the `/api/functions/<name>/triggers/<id>` API) refuse any id that starts with `decl-` (`400`).
`boatramp function routes --function events` compares a built component's
declarations with what the deployed function has registered.

`authorize = "trigger"` (or `"trigger(cron)"`, `"trigger(queue)"`, …) admits only
a request the host fired for a trigger: the host marks each delivery with its kind
in a host-only header that no client, `invoke` caller or guest can set, so the
handler cannot be called through `/api/functions/<name>/invoke` or the site. An SDK
handler that declares `triggers` must use one of these `authorize` forms, and a
`trigger(<kind>)` must cover every kind it declares (anything else is a compile or
registration error). It proves the host delivered the event, not
who produced it: a queue trigger's body is whatever a publisher to that queue or bus
topic sent, so validate it like any request body. A site route's component cannot
declare triggers (its triggers are the site config): activating one that does is
refused.

### Cloud blob triggers (auto-provisioning)

The `function trigger add --blob` command is **identical** on every backend — the
environment difference hides behind the storage backend. On the filesystem the
watch is zero-config (inotify/FSEvents). On a cloud object store the native event
pipeline must be created first, so boatramp provisions it for you — "auto-DNS, but
for object-store events." What boatramp creates is recorded in a managed-notification
ledger and **retracted** when you remove the trigger, so no cloud resources leak.

Each cloud backend uses its native pipeline:

- **S3** (`--blobs s3`) — an **SQS queue** + a queue access policy + a bucket
  `QueueConfiguration` (added by **read-merge-write**, so existing notifications are
  preserved and an overlapping foreign entry is refused, never clobbered). Fully
  auto-provisioned.
- **GCS** (`--blobs gcs`) — a **Pub/Sub** topic + subscription + a bucket
  `notificationConfig`. Auto-provisioned except the one-time IAM grant giving the
  GCS service agent `roles/pubsub.publisher` on the topic (the `dry-run` recipe
  prints it).
- **Azure** (`--blobs azure`) — a **Storage Queue** (auto-provisioned) fed by an
  **Event Grid** subscription. The Event Grid subscription is a one-time
  management-plane (Azure AD) step the `dry-run` recipe prints as an `az eventgrid`
  command; boatramp manages + consumes the queue.

You pick the behavior with a **tier** in the server's `boatramp.cfg` (the elevated
cloud credentials live server-side, not in the CLI):

```ron
serve: (
    // dry-run | provision | verify-only | refuse (default)
    blob_notify_tier: provision,
    // S3: the AWS account id (scopes the SQS queue policy).
    // GCS: the GCP project id (for the topic + notificationConfig).
    // Azure: unused (the queue shares the account's shared-key auth).
    blob_notify_account_id: "123456789012",
)
```

- **`dry-run`** — adding the trigger prints the exact pipeline to apply and does
  **not** activate (nothing is mutated, no credentials needed).
- **`provision`** — boatramp creates + reconciles + retracts the pipeline (needs
  credentials allowed to manage SQS + the bucket notification config).
- **`verify-only`** — you pre-wired the pipeline; boatramp checks it exists, then
  consumes it.
- **`refuse`** (default) — no pipeline, no provisioning ⇒ the trigger is refused
  (fail-closed). This is why a cloud blob trigger with no tier configured is a
  `400`: the behavior stays conceptually clear, never a silent no-op.

## Signed webhooks

To let an external system trigger a function over a *public, signature-verified*
endpoint, deploy it with a webhook secret **reference** — a project secret is the safe default:

```console
$ printf '%s' "$HOOK_SECRET" | boatramp secrets set hook-key --stdin   # sealed in the project
$ boatramp function deploy ingest \
    --component ./ingest.wasm --webhook-secret-env boatramp:hook-key
```

The reference takes the same forms as a function's `secrets`:

- **`boatramp:NAME`** — the project's sealed secret store. Works under every security posture.
- **A host env var** (bare `VAR` or `env:VAR`) — the serve process's environment, i.e. the
  OPERATOR's. Honoured only when the posture allows host-env refs (`allow_env_secret_refs`,
  single-tenant / dev); under the multi-tenant posture the deploy is refused (`400`), and a stored
  one is refused at delivery too.

Callers then `POST /_webhooks/ingest` with an `X-Boatramp-Signature` header holding
the `HMAC-SHA256(body, secret)` hex (a leading `sha256=` is accepted). boatramp
verifies the signature **constant-time, before the function runs**. A missing or wrong
signature, AND a secret that is unset or not permitted, all answer the same
`401 invalid webhook signature` — the response never tells a caller whether a secret exists.
A secret that resolves to an empty value counts as unset (an empty HMAC key would make every
signature forgeable): deliveries get the same `401`, and a deploy whose secret already resolves to
empty is refused (`400`). The secret never lands in the stored config.

**Replay protection (opt-in).** Add `--webhook-timestamp-tolerance-secs <N>` (the webhook's
`timestamp_tolerance_secs`). The sender then adds an `X-Boatramp-Timestamp` header (Unix
seconds; rename it with `timestamp_header`) and signs `"<timestamp>.<body>"` — the timestamp, a
literal `.`, then the raw body — instead of the body alone:

```text
X-Boatramp-Timestamp: 1767225600
X-Boatramp-Signature: sha256=<hex HMAC-SHA256("1767225600." + body, secret)>
```

A request whose timestamp is more than `N` seconds from the server's clock, or that carries no
timestamp, is refused (`401`), so a captured request cannot be replayed outside the window.
Without the option, the body-only signature existing senders use keeps working.

The timestamp is Unix seconds in **canonical decimal** — digits only, no sign, no leading zeros —
and the signed string uses exactly that form (`1767225600.` + body); a header such as `+1767225600`
or `01767225600` does not verify. The window bounds replay, it does not prevent it: a delivery
captured in transit can be re-sent until its timestamp leaves the window. Make the receiving
function **idempotent** — for example, key the work on an event id from the body and ignore a
repeat — and keep the tolerance as small as your senders' clock skew allows.

Add `--webhook-publish <topic>` to make the webhook an **ingress** instead: a
verified request publishes its body onto the project bus at that topic (and returns
`202`) rather than running the function — bringing external events into a
message-queue-connected system through one hardened door. See
[Ingest external events](./background-work.md#ingest-external-events).

## Remove it

```console
$ boatramp function rm greeter
removed greeter
```

Removal first unregisters every trigger the function has, retracting any cloud notification
pipeline a blob trigger provisioned. If one cannot be unregistered, nothing is removed and the
command fails (`502`): retry it.

Content-addressed component blobs are shared, so removal leaves them for
[`prune`](./prune-scrub.md).
