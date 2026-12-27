# Function manifest (`boatramp:function-manifest`)

A component can describe itself to the host in a custom section named
`boatramp:function-manifest`. The SDK and `boatramp function build` write it; the
host reads it at deploy and at activation.

## Format

The section holds **NDJSON**: one JSON object per line. A component may carry the
section several times (in the component and in its core module); the host reads
every line of every copy and takes the **union**. A line the host cannot parse is
skipped, and unknown fields are ignored.

| Field | Type | Read by the host for |
| --- | --- | --- |
| `requires` | list\<string\> | Capability features the component needs. At deploy (`PUT /api/functions/{name}`) and at a site route's activation, any token the host does not implement refuses the deployment `422`, naming the tokens. `boatramp capabilities` lists a host's features. |
| `triggers` | list\<object\> | What reaches an entry: `{"on":"http","route":"METHOD /path"}` (or `"/path"`), `{"on":"cron","schedule":…}`, `{"on":"queue","channel":…}` (optionally `"group":…`), `{"on":"invoke","name":…}`, `{"on":"blob","source":…}`, `{"on":"webhook","secret_env":…}` (optionally `"timestamp_tolerance_secs":…`). A handler's `cron` / `queue` / `blob` / `webhook` entries are its [declared triggers](../how-to/functions.md#declared-triggers-deploy-granted): a top-level function deploy registers each only when its config grants it, and a site route whose component declares any is refused at activation. |
| `streaming` | bool | The entry's HTTP routes stream their response. Activation warns when such a route is not configured `streaming = true`. |
| `subgraph` | bool | The component is a GraphQL federation subgraph (auto-registered on first deploy). The SDK writes it for `#[handler(…, subgraph)]` / `handler({ …, subgraph: true })`. |
| `name`, `authorize`, `handler` | — | Descriptive. `handler` is the SDK's record of a `#[handler]` (`fn` = `<crate module path>::<fn>`, source `file` and `line`, `route`, `methods`, `caller` rule; `"http": true` and no route for an `#[http]` single-function handler) used by `boatramp function build` and `boatramp function routes`. |
| `policy` | string | Ignored by the host. `register_policy!` records the registered policy (`module::NAME`); `boatramp function build` fails if a declared policy's registration was not linked, or if more than one policy is registered. |
| `derived` | bool | Marks the line the build tool appended (see below). |

Example, as the SDK writes it for one handler:

```json
{"authorize":"role(staff)","handler":{"caller":"required","file":"src/lib.rs","fn":"boatramp_example_orders::pay","line":148,"methods":["POST"],"route":"/orders/:id/pay"},"name":"boatramp_example_orders::pay","triggers":[{"on":"http","route":"POST /orders/:id/pay"}]}
```

## How `requires` is derived

You do not write `requires` when you use the SDK. After building,
`boatramp function build` inspects the component and maps what it **actually
uses** to tokens:

| Observed in the built component | Token |
| --- | --- |
| Imports `boatramp:handlers/run`, `session`, `tenancy`, `blob-upload`, `blob-list`, `messaging-stats`, `tcp-egress`, `tcp-connection-context`, `dns-resolve`, `dns-publish`, `http-egress`, `egress-register`, `wasi:sockets/tcp` | the interface's token (`run`, `session`, …, `wasi:sockets`) |
| Imports the function `tenancy.current-principal` | `tenancy-persona` |
| Imports the function `tenancy.current-principal-issuer` | `tenancy-persona-issuer` |
| Imports the function `messaging-producer.publish-ephemeral` | `messaging-ephemeral` |
| Exports `session-handler` / `tcp-connection-handler` | `session` / `tcp-listener` |
| SDK usage marker for a correlated roll-up or `IN (subquery)` | `orm-subquery` |
| … for `is_own` / `own_first` | `orm-own-pref` |
| … for `count(DISTINCT …)` | `count-distinct` |
| … for a vector distance or literal | `orm-vector` |
| … for a bound JSON value | `sql-json` |
| … for a streamed route | `streaming` |

Imports a component does not call are not in the built component at all, and a
usage marker survives only when the code that uses the feature is linked — so the
derived list names what the component can actually reach. It can over-approximate
(code that is linked but never runs still counts); it never under-declares.

The result is **appended** as one more section holding a single line
`{"requires":[…],"derived":true}`. Re-running the build replaces that line rather
than adding another. `boatramp function deploy` stamps a component that has no
derived line yet (for example one built with a bare `cargo build`).

A component built without the SDK can still declare `requires` by hand with any
line of its own manifest section (the SDK's `manifest!` macro emits one). Even
without `requires`, a host refuses an import it does not implement when it links
the component.
