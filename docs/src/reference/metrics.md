# Metrics & access-log fields

boatramp exports Prometheus metrics and a structured access log from the same
serving path. This page lists the exported metrics and the access-log fields. For
how to scrape and read them, see [Observe a running server](../how-to/observe.md).

The Prometheus exporter at `/api/metrics` is admin-scoped. The handler and
consumer metrics are present only when the binary is built with the `handlers`
feature.

## Prometheus metrics

Exported at `/api/metrics`.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `boatramp_http_requests_total` | counter | `status_class`, `cache_result` | Requests by status class (`2xx` / `3xx` / …) and cache result. |
| `boatramp_http_response_bytes_total` | counter | — | Total response body bytes streamed. |
| `boatramp_deployments_total` | counter | — | Deployment manifests created. |
| `boatramp_activations_total` | counter | — | Activations (live / alias pointer flips). |
| `boatramp_cert_renewals_total` | counter | `source`, `kind` | Certificates the ACME CA issued. `source`: `static` (the `--acme-domain` set) or `on_demand` (the per-SNI engine); `kind`: `issue` (the name's first certificate) or `renewal` (a certificate had been issued for the name before, valid or expired). Every combination is always exported, so a `0` is a real zero. Before 0.79 the metric had no labels and counted only the static set. |
| `boatramp_ondemand_refusals_total` | counter | `reason`, `scope` | On-demand TLS orders not placed: `reason="budget"` (the project's or node's issuance budget is spent; `scope` = project, or `-` for a name with no known project) or `reason="zone_cap"` (the zone reached `max_names_per_zone`; `scope` = zone). |
| `boatramp_daemon_config_info` | gauge | `generation` | Always `1`; the `generation` label is the active [dynamic-config](./daemon-config.md) content address (`none` on the pure file baseline). Scrape it fleet-wide to confirm every node converged. |
| `boatramp_isolation_apply_failures_total` | counter | — | Failed applies of a compute isolation table (the native per-project table, the docker inter-network guard). |
| `boatramp_isolation_grant_revocations_total` | counter | — | Times every export/import grant was dropped (fail closed: the table failed to apply three times in a row). Alert on any increase. |
| `boatramp_isolation_reapplied_after_wipe_total` | counter | — | Times an isolation table (native or docker guard) was found missing, changed or emptied (a firewall reload, `nft flush ruleset`, `nft flush table`) and re-applied. |
| `boatramp_isolation_bridge_conntrack_missing` | gauge | — | `1` when bridge connection tracking (`nf_conntrack_bridge`) is unavailable, so export/import grants are off; else `0`. |
| `boatramp_docker_network_guard_active` | gauge | `state` | `1` for the docker inter-network guard's current state: `active`, `required-failing` (multi-tenant launches are refused), `single-tenant-warn`, `remote-acknowledged`. Present once a docker backend has reported. |
| `boatramp_compute_foreign_instances` | gauge | `backend` | Instances on this host that ANOTHER boatramp installation labelled as its own and no record here claims (a docker daemon shared by several installations). Informational: never removed by this node and never an alert; listed in `GET /api/node-health` → `foreign_instances`. Present once a backend has listed its instances. |

When this node runs the [database relay](../how-to/compute.md#the-database-relay-shared-managed-databases),
the exporter also renders its per-`(project, server)` counters, as the relay last reported them
(nothing before its first report). `project` is `?` for a connection whose source the relay could
not identify.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `boatramp_db_relay_accepted_total` | counter | `project`, `server` | Sessions the relay admitted. |
| `boatramp_db_relay_refused_total` | counter | `project`, `server`, `reason` | Connections the relay refused. `reason`: `stale-policy`, `isolation-not-in-force`, `unknown-source`, `no-server`, `not-a-tenant`, `session-cap`, `foreign-login`, `cancel-rate`, `protocol` (an unreadable or malformed startup), `upstream-unreachable`. Alert on `foreign-login` and `unknown-source`. |
| `boatramp_db_relay_revoked_total` | counter | `project`, `server` | Open sessions reset because the project lost its tenancy. |
| `boatramp_db_relay_sessions` | gauge | `project`, `server` | Open relay sessions. |
| `boatramp_db_relay_bytes_up_total` | counter | `project`, `server` | Bytes relayed client → server. |
| `boatramp_db_relay_bytes_down_total` | counter | `project`, `server` | Bytes relayed server → client. |
| `boatramp_db_relay_uninspected_total` | counter | `project`, `server` | MySQL sessions over TLS, whose login the relay could not read (source and tenancy were still checked). |

Ephemeral publish and the cross-node live-stream relay:

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `boatramp_ephemeral_refused_total` | counter | `reason` | [Ephemeral publishes](../how-to/handler-binding-messaging.md#ephemeral-publish-fan-out-live-store-nothing) refused. `reason="rate"`: over a topic rate (the default `messaging_ephemeral_topic_rate_per_sec`, or the topic policy's `max_rate_per_sec`), the per-project `messaging_ephemeral_project_rate_per_sec`, or the node-wide `messaging_ephemeral_node_rate_per_sec`; `reason="size"`: a payload over `messaging_ephemeral_max_payload_bytes`. |
| `boatramp_stream_relay_dropped_total` | counter | `kind` | Live-stream events not relayed to a peer node: its relay queue for the kind was full, the peer was paused (ephemeral only), or it left the directory with events still queued. `kind="ephemeral"`: an ephemeral publish (shed first under load). `kind="durable"`: a durable publish's live copy — on its own, larger queue, which ephemeral traffic never fills; any rise means a peer is far behind or unreachable. |
| `boatramp_stream_relay_timeouts_total` | counter | — | Relay requests to a peer node abandoned after 2 s (a slow or stuck peer); its queue moves on to the next batch. After 3 in a row the peer is paused (see `boatramp_stream_relay_peer_paused_total`). |
| `boatramp_stream_relay_peer_paused_total` | counter | — | Times a peer node's relay was paused after 3 consecutive timeouts. During the pause (1 s, doubling to at most 30 s while it keeps failing) its ephemeral events are dropped (counted in `boatramp_stream_relay_dropped_total{kind="ephemeral"}`), while durable live copies stay queued; the next batch after it is the probe. |
| `boatramp_stream_relay_queue_depth` | gauge | `peer`, `kind` | Live-stream events queued for a peer node and not yet sent, by `kind` (`durable`, `ephemeral`). A persistently full `ephemeral` queue means ephemeral events to that peer are being shed. |
| `boatramp_stream_relay_oversize_total` | counter | — | Durable live copies not relayed to peers because the encoded event is over the largest relay request a node accepts: 8 MiB over the HTTP mesh, 4 MiB over the overlay mesh (their durable record is unaffected; only remote live subscribers miss them). |
| `boatramp_ephemeral_relay_local_only_total` | counter | — | Ephemeral publishes delivered only on the publishing node because the cluster protocol is below 2 (a rolling upgrade from 0.80 is in progress). |

With the `handlers` feature the exporter also renders per-`(site, trigger,
route)` handler-invocation counters and per-consumer queue-depth and dead-letter
gauges, and the orphaned-topic gauges:

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `boatramp_orphaned_ready_topic` | gauge | `topic` | Claimable messages on a topic no active consumer covers. |
| `boatramp_orphaned_topics` | gauge | `project`, `kind` | How many such topics. `kind="unmatched"`: no declared consumer or stream matches the topic — a real producer/consumer mismatch; alert on this. `kind="stream"`: the backing topic of a declared `streams:` endpoint, queueing while no client is attached — normal. |
| `boatramp_orphaned_backlog` | gauge | `project`, `kind` | Their claimable messages, by the same split. |

The log follows the same split. An unmatched topic is a WARN when it first
appears, again at most every 15 minutes while it lasts (with its current
backlog), and an INFO when it clears. A stream-backed topic is logged only at
DEBUG.

The orphan gauges, the log and the orphan retention sweep are refreshed once a
minute, so a new orphan shows up within about a minute.

## Access-log fields

Every request is logged on the `boatramp::access` tracing target. Set
`BOATRAMP_LOG_FORMAT=json` for a machine-readable sink; verbosity follows
`RUST_LOG` (default `boatramp=info`).

| Field | Meaning |
| --- | --- |
| `method` | HTTP request method. |
| `path` | Request path. |
| `host` | Request host. |
| `client_ip` | Client IP address. |
| `status` | Response status code. |
| `bytes` | Response body bytes. |
| `encoding` | Content encoding applied to the response. |
| `cache_result` | Cache outcome for the request (see below). |
| `duration_ms` | Time taken to serve the request, in milliseconds. |

### `cache_result` values

| Value | Meaning |
| --- | --- |
| `full` | Served fully from cache. |
| `partial` | Partial-content (`Range`) response. |
| `not-modified` | Conditional request answered `304`. |
| `redirect` | Answered with a redirect. |
| `error` | Answered with an error. |
