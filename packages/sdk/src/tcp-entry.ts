// `tcpConnection(fn)` — the component's TCP connection handler (the
// `boatramp:handlers/tcp-connection-handler` entry point): the host calls it once per connection
// accepted on an operator-declared listener. Registered at module load; `boatramp function build`
// exports the entry point (and only then). SYNCHRONOUS — the streams block.

import { type EntryDef, EntryRegistry, refusePromise, withPayload } from "./entry.js";
import { type HostInput, type HostOutput, InputStream, OutputStream } from "./io.js";

/** One accepted connection. */
export interface TcpConnection {
  /** The client's `ip:port`. */
  readonly peer: string;
  /** Bytes from the client. */
  readonly input: InputStream;
  /** Bytes to the client. */
  readonly output: OutputStream;
}

/** A connection handler body. */
export type TcpConnectionFn = (conn: TcpConnection) => void;

const registry = new EntryRegistry<TcpConnectionFn>("tcpConnection");

/** Declare the component's TCP connection handler (at most one per component). */
export function tcpConnection(fn: TcpConnectionFn, opts: { name?: string } = {}): EntryDef<TcpConnectionFn> {
  return registry.register(fn, opts.name, tcpConnection);
}

/** Every registered connection handler (what the build probe reads). */
export function registeredTcpConnections(): readonly EntryDef<TcpConnectionFn>[] {
  return registry.registered();
}

/** @internal Forget the registration (tests). */
export function resetTcpConnections(): void {
  registry.reset();
}

/**
 * The component's `boatramp:handlers/tcp-connection-handler` export. `boatramp function build`
 * exports it from the entry it generates when a connection handler is registered.
 */
export const tcpConnectionHandler = {
  handle(peer: string, input: HostInput, output: HostOutput): void {
    try {
      refusePromise(
        "tcpConnection",
        registry.one()({ peer, input: new InputStream(input), output: new OutputStream(output) }) as unknown,
      );
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      try {
        console.error(`boatramp-sdk: connection handler failed: ${message}`);
      } catch {
        // logging is best-effort
      }
      throw withPayload(message, { message });
    }
  },
};
