// `tcp-egress` + `tcp-connection-context`, and in-memory wasi:io-shaped streams.
import { host } from "./host.js";
export class MemInput {
  constructor(public chunks: Uint8Array[]) {}
  blockingRead(_len: bigint): Uint8Array {
    const c = this.chunks.shift();
    if (c === undefined) throw Object.assign(new Error("closed"), { payload: { tag: "closed" } });
    return c;
  }
}
export class MemOutput {
  written: Uint8Array[] = [];
  blockingWriteAndFlush(c: Uint8Array): void {
    this.written.push(c.slice());
  }
}
export class Connection {
  phase = 0;
  taken = new Set<string>();
  constructor(readonly host: string) {}
  takeInput(): MemInput | undefined {
    const k = `in${this.phase}`;
    if (this.taken.has(k)) return undefined;
    this.taken.add(k);
    return new MemInput([new TextEncoder().encode(`hello-${this.phase}`)]);
  }
  takeOutput(): MemOutput | undefined {
    const k = `out${this.phase}`;
    if (this.taken.has(k)) return undefined;
    this.taken.add(k);
    return new MemOutput();
  }
  shutdownOutput(): void {}
  startTls(sni: string, verify: string): void {
    host.call("tcp", "start-tls", [sni, verify]);
    this.phase += 1;
  }
}
export const connectTls = (h: string, p: number, sni: string, v: string): Connection => {
  host.call("tcp", "connect-tls", [h, p, sni, v]);
  return new Connection(h);
};
export const connectPlaintext = (h: string, p: number): Connection => {
  host.call("tcp", "connect-plaintext", [h, p]);
  return new Connection(h);
};
export const security = (): string => host.call("tcp", "security", [], "tls");
export const tlsActive = (): boolean => host.call("tcp", "tls-active", [], true);
