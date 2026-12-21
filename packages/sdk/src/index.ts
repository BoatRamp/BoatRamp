// @boatramp/sdk — the boatramp handler-authoring SDK for JavaScript/TypeScript.
//
//   import { handler, json } from "@boatramp/sdk";
//   import * as sql from "@boatramp/sdk/sql";
//
//   handler({ route: "GET /count", authorize: "public" }, () => {
//     const db = sql.open();
//     return json({ n: db.queryOne("SELECT count(*) AS n FROM hits").int("n") });
//   });
//
// Handlers register when their module is imported; `boatramp function build` bundles the entry,
// checks every declared handler registered, derives the component's imports and `requires` from
// what the bundle actually uses, componentizes it and stamps the route table into its manifest.
//
// Capability modules are subpath exports, so a handler bundles (and its component imports) only
// what it uses: `@boatramp/sdk/sql`, `/orm`, `/migrate`, `/kv`, `/blob`, `/messaging`, `/http`,
// `/email`, `/invoke`, `/graphql`, `/run`, `/session`, `/tcp`, `/io`, `/dns`, `/secrets`,
// `/sealed-state`, `/capability`, `/blob-upload`, `/admin`, `/egress`, `/tenancy`,
// `/target-context`, `/secret`, `/env`, `/id`, `/log`, `/lanes`.
//
// Entry points follow use too: the component exports `wasi:http/incoming-handler` only when a
// `handler(...)`/`http(...)` registered, `boatramp:handlers/messaging-handler` only for a
// `consumer(...)`, `session-handler` only for a `session(...)`, and `tcp-connection-handler` only
// for a `tcpConnection(...)`.
// The package also ships the exact host WIT of its boatramp release under `wit/` and generated
// low-level typings for the `boatramp:handlers/*` module specifiers under `types/`.

export {
  Ctx,
  type DeclaredTrigger,
  dispatch,
  type EventSink,
  eventStream,
  handler,
  type HandlerDef,
  type HandlerFn,
  type HandlerOptions,
  type HandlerResult,
  http,
  json,
  registered,
  type RoutedRequest,
  serve,
  setPolicy,
  text,
  toResponse,
  trigger,
} from "./app.js";
export {
  type Authenticator,
  Caller,
  type Claims,
  type Criterion,
  type Decision,
  DefaultPolicy,
  decide,
  hostTrigger,
  isHostRequest,
  type IssuerTrust,
  type Lane,
  parseCriterion,
  type Policy,
  STREAM_PRINCIPAL_HEADER,
  streamPrincipal,
  TRIGGER_HEADER,
  VERIFIED_CLAIMS_HEADER,
  VERIFIED_ISSUER_TRUST_HEADER,
} from "./caller.js";
export {
  type ConsumerDef,
  type ConsumerFn,
  type ConsumerOptions,
  consumer,
  Delivered,
  deliver,
  messagingHandler,
  registeredConsumers,
} from "./consumer.js";
export {
  reenter,
  registeredSessions,
  type SessionFn,
  type SessionInput,
  session,
  sessionHandler,
} from "./session-entry.js";
export {
  registeredTcpConnections,
  type TcpConnection,
  type TcpConnectionFn,
  tcpConnection,
  tcpConnectionHandler,
} from "./tcp-entry.js";
export { CapabilityError, HttpError, OffHostError, SqlError, type SqlErrorKind } from "./error.js";
export { Secret } from "./secret.js";
export { Tenant } from "./tenant.js";
export { Row, Rows } from "./rows.js";
export { MAX_PATH_BYTES, methodMatches, Pattern, pathIsCanonical } from "./router.js";
export {
  blob,
  bool,
  DecodeError,
  float,
  fromValue,
  int,
  json as jsonValue,
  jsonText,
  NULL,
  text as textValue,
  toValue,
  type Value,
  type ValueLike,
} from "./value.js";
export * as manifest from "./manifest.js";
export { SECTION, toLine, payload } from "./manifest.js";
export type { HandlerInfo, ManifestLine, Trigger } from "./manifest.js";
