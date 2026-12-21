// Compiled ONLY by tsconfig.conformance.json, against the jco-generated typings of the canonical
// WIT (types/, `npm run guest-types`) instead of the hand-written src/host-modules.d.ts: the
// capability modules listed there must type-check against the real bindings, and the SDK's entry
// exports must have exactly the shapes the host calls.

import type { sessionHandler } from "../src/session-entry.js";
import type { tcpConnectionHandler } from "../src/tcp-entry.js";

type SessionHandle = typeof import("boatramp:handlers/session-handler").handle;
type TcpHandle = typeof import("boatramp:handlers/tcp-connection-handler").handle;

export const session: SessionHandle = null as unknown as (typeof sessionHandler)["handle"];
export const tcp: TcpHandle = null as unknown as (typeof tcpConnectionHandler)["handle"];
