// One stub module for every `wasi:blobstore/*` interface and `blob-list` (in-memory objects).
import { host } from "./host.js";

const objects = new Map<string, Uint8Array>();
export const resetObjects = (): void => objects.clear();

export class IncomingValue {
  constructor(readonly bytes: Uint8Array) {}
  static incomingValueConsumeSync(v: IncomingValue): Uint8Array {
    return v.bytes;
  }
  size(): bigint {
    return BigInt(this.bytes.length);
  }
}
class Stream {
  chunks: Uint8Array[] = [];
  disposed = false;
  blockingWriteAndFlush(c: Uint8Array): void {
    this.chunks.push(c.slice());
  }
  [Symbol.dispose](): void {
    this.disposed = true;
  }
}
export class OutgoingValue {
  stream = new Stream();
  static newOutgoingValue(): OutgoingValue {
    return new OutgoingValue();
  }
  outgoingValueWriteBody(): Stream {
    return this.stream;
  }
  static finish(v: OutgoingValue): void {
    if (!v.stream.disposed) throw new Error("finish before the body stream was dropped");
  }
}
export class Container {
  constructor(readonly n: string) {}
  name(): string {
    return this.n;
  }
  info() {
    return { name: this.n, createdAt: 1n };
  }
  getData(name: string, start: bigint, end: bigint): IncomingValue {
    host.record("blob", "get-data", [this.n, name, start, end]);
    const b = objects.get(`${this.n}/${name}`);
    if (!b) throw Object.assign(new Error("e"), { payload: `no such object: ${name}` });
    return new IncomingValue(b.slice(Number(start), end >= BigInt(b.length) ? b.length : Number(end) + 1));
  }
  writeData(name: string, v: OutgoingValue): void {
    const total = v.stream.chunks.reduce((n, c) => n + c.length, 0);
    const out = new Uint8Array(total);
    let at = 0;
    for (const c of v.stream.chunks) {
      out.set(c, at);
      at += c.length;
    }
    objects.set(`${this.n}/${name}`, out);
  }
  listObjects() {
    const names = [...objects.keys()].filter((k) => k.startsWith(`${this.n}/`)).map((k) => k.slice(this.n.length + 1));
    return { readStreamObjectNames: (_: bigint): [string[], boolean] => [names.splice(0), true] };
  }
  deleteObject(name: string): void {
    objects.delete(`${this.n}/${name}`);
  }
  deleteObjects(names: string[]): void {
    for (const n of names) objects.delete(`${this.n}/${n}`);
  }
  hasObject(name: string): boolean {
    return objects.has(`${this.n}/${name}`);
  }
  objectInfo(name: string) {
    const b = objects.get(`${this.n}/${name}`);
    return { name, container: this.n, createdAt: 1n, size: BigInt(b?.length ?? 0) };
  }
  clear(): void {
    for (const k of [...objects.keys()]) if (k.startsWith(`${this.n}/`)) objects.delete(k);
  }
}
export const getContainer = (name: string): Container => {
  host.call("blob", "get-container", [name]);
  return new Container(name);
};
export const createContainer = (name: string): Container => new Container(name);
export const deleteContainer = (_name: string): void => {};
export const containerExists = (name: string): boolean => host.call("blob", "container-exists", [name], true);
export const copyObject = (s: { container: string; object: string }, d: { container: string; object: string }): void => {
  const b = objects.get(`${s.container}/${s.object}`);
  if (b) objects.set(`${d.container}/${d.object}`, b);
};
export const moveObject = (s: { container: string; object: string }, d: { container: string; object: string }): void => {
  copyObject(s, d);
  objects.delete(`${s.container}/${s.object}`);
};
export const listPage = (container: string, prefix: string | undefined, after: string | undefined, limit: number) =>
  host.call("blob-list", "list-page", [container, prefix, after, limit], { names: [] as string[] });
