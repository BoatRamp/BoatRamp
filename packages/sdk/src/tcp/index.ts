// `@boatramp/sdk/tcp` — raw TCP: the connection entry point (`tcpConnection(fn)`, also re-exported
// from the package root), the connection's wire security (`context`), and outbound dials through
// the host (`connectTls`, `connectPlaintext` → `Plaintext.startTls`): the host resolves, gates
// (posture, the handler's egress allowlist, the SSRF floor) and terminates TLS — the guest does no
// crypto. Re-export-only, so a component that never dials does not import `tcp-egress`.

export { type TcpConnection, type TcpConnectionFn, tcpConnection } from "../tcp-entry.js";
export { InputStream, OutputStream } from "../io.js";
export * as context from "./context.js";
export {
  type Connection,
  connectPlaintext,
  connectTls,
  EgressError,
  type EgressErrorKind,
  Plaintext,
  Tls,
  type Verify,
} from "./dial.js";
