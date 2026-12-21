// `tcp.context` — the current listener connection's wire security
// (`boatramp:handlers/tcp-connection-context`), for a protocol that must know whether STARTTLS
// completed before it accepts credentials.

import { security as hostSecurity, tlsActive as hostTlsActive } from "boatramp:handlers/tcp-connection-context";

/** The connection's wire security. */
export type Security = "plaintext" | "tls" | "starttls-pending";

/** The current connection's wire security. */
export function security(): Security {
  return hostSecurity();
}

/** Whether TLS is active on the current connection. */
export function tlsActive(): boolean {
  return hostTlsActive();
}
