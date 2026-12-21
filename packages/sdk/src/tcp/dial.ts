// Outbound dials (`boatramp:handlers/tcp-egress`).

import { connectPlaintext as hostPlain, connectTls as hostTls } from "boatramp:handlers/tcp-egress";
import type { Connection as HostConnection } from "boatramp:handlers/tcp-egress";
import { CapabilityError, rethrowHost } from "../error.js";
import { InputStream, OutputStream } from "../io.js";

/**
 * Why a dial or an upgrade failed — the host's `egress-error`, every case kept: `refused-by-gate`
 * (undifferentiated), `dns-failure`, `connect-timeout`, `connect-failed`, `tls-failure`,
 * `unsupported-verify-mode`, `other`.
 */
export type EgressErrorKind =
  | "refused-by-gate"
  | "dns-failure"
  | "connect-timeout"
  | "connect-failed"
  | "tls-failure"
  | "unsupported-verify-mode"
  | "other";

/** A failed dial or upgrade. */
export class EgressError extends CapabilityError<EgressErrorKind> {
  constructor(kind: EgressErrorKind, detail = "", context?: string) {
    super("tcp", kind, detail, context);
    this.name = "EgressError";
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new EgressError(kind as EgressErrorKind, detail, context), "other");
}

/** How the host verifies the upstream certificate on a STARTTLS upgrade. */
export type Verify = "strict" | "opportunistic";

/** An outbound connection: its two streams, and a half-close. */
export interface Connection {
  readonly input: InputStream;
  readonly output: OutputStream;
  /** No more bytes to the upstream (it sees EOF); reading continues. */
  shutdownOutput(): void;
}

function streams(c: HostConnection, context: string): { input: InputStream; output: OutputStream } {
  const i = c.takeInput();
  const o = c.takeOutput();
  if (!i || !o) throw new EgressError("other", "the connection's streams were already taken", context);
  return { input: new InputStream(i), output: new OutputStream(o) };
}

/** A connection with TLS terminated by the host. */
export class Tls implements Connection {
  readonly input: InputStream;
  readonly output: OutputStream;
  readonly #c: HostConnection;

  /** @internal */
  constructor(c: HostConnection, context: string) {
    this.#c = c;
    ({ input: this.input, output: this.output } = streams(c, context));
  }

  shutdownOutput(): void {
    this.#c.shutdownOutput();
  }
}

/** A plaintext connection, upgradable once with `startTls`. */
export class Plaintext implements Connection {
  readonly input: InputStream;
  readonly output: OutputStream;
  readonly #c: HostConnection;
  #upgraded = false;

  /** @internal */
  constructor(c: HostConnection, context: string) {
    this.#c = c;
    ({ input: this.input, output: this.output } = streams(c, context));
  }

  shutdownOutput(): void {
    if (this.#upgraded) throw new EgressError("other", "this plaintext connection was handed to start-tls");
    this.#c.shutdownOutput();
  }

  /**
   * Upgrade in place to TLS terminated by the host (STARTTLS), verifying `sni` per `verify`. Call
   * it after the protocol's own upgrade exchange. NEVER read past the peer's affirmative reply
   * before upgrading (read line by line): bytes you read in the plaintext phase are plaintext — the
   * host itself never reads ahead, so pipelined bytes reach the TLS handshake and fail it instead
   * (the STARTTLS command-injection class, RFC 3207 §4). This connection's streams are unusable
   * afterwards — whether the upgrade succeeded or failed (they throw).
   */
  startTls(sni: string, verify: Verify = "strict"): Tls {
    if (this.#upgraded) throw new EgressError("other", "start-tls was already called on this connection");
    this.#upgraded = true;
    // The plaintext phase is over whatever the outcome: its streams must not be used again (after a
    // failed upgrade, falling back to them would carry on in plaintext on a connection the peer
    // expects to be TLS — or send plaintext a peer reads as handshake bytes).
    const reason = "this plaintext connection was handed to start-tls: use the returned TLS connection";
    this.input.detach(reason);
    this.output.detach(reason);
    try {
      this.#c.startTls(sni, verify);
    } catch (e) {
      fail(e, `start-tls ${sni}`);
    }
    return new Tls(this.#c, `start-tls ${sni}`);
  }
}

/** Dial `host:port` with TLS terminated by the host from the start, verified strictly. */
export function connectTls(host: string, port: number, sni: string = host): Tls {
  const ctx = `connect-tls ${host}:${port}`;
  try {
    return new Tls(hostTls(host, port, sni, "strict"), ctx);
  } catch (e) {
    if (e instanceof EgressError) throw e;
    fail(e, ctx);
  }
}

/** Dial `host:port` in plaintext (upgradable once with `startTls`). */
export function connectPlaintext(host: string, port: number): Plaintext {
  const ctx = `connect ${host}:${port}`;
  try {
    return new Plaintext(hostPlain(host, port), ctx);
  } catch (e) {
    if (e instanceof EgressError) throw e;
    fail(e, ctx);
  }
}
