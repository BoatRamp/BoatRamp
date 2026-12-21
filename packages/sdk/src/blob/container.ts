// The container and object operations of `@boatramp/sdk/blob` (`wasi:blobstore`).

import {
  containerExists as hostContainerExists,
  copyObject as hostCopyObject,
  createContainer as hostCreateContainer,
  deleteContainer as hostDeleteContainer,
  getContainer as hostGetContainer,
  moveObject as hostMoveObject,
} from "wasi:blobstore/blobstore@0.2.0-draft";
import type { Container as HostContainer } from "wasi:blobstore/container@0.2.0-draft";
import { IncomingValue, OutgoingValue } from "wasi:blobstore/types@0.2.0-draft";

import { BlobError, fail } from "./common.js";

const enc = /* @__PURE__ */ new TextEncoder();
const dec = /* @__PURE__ */ new TextDecoder("utf-8", { fatal: true });
const U64_MAX = 18446744073709551615n;

/** The default read cap of `Container.get` (64 MiB). */
export const DEFAULT_READ_LIMIT = 64 * 1024 * 1024;

/** A container's metadata. */
export interface ContainerInfo {
  name: string;
  /** Creation time, seconds since the Unix epoch (as the host reports it). */
  createdAt: bigint;
}

/** An object's metadata. */
export interface ObjectInfo {
  name: string;
  container: string;
  /** Creation time, seconds since the Unix epoch (as the host reports it). */
  createdAt: bigint;
  /** Size in bytes. */
  size: bigint;
}

/** An open container. */
export class Container {
  readonly #c: HostContainer;
  /** The container name. */
  readonly name: string;

  /** @internal */
  constructor(c: HostContainer, name: string) {
    this.#c = c;
    this.name = name;
  }

  /** The container's metadata. */
  info(): ContainerInfo {
    try {
      const m = this.#c.info();
      return { name: m.name, createdAt: m.createdAt };
    } catch (e) {
      fail(e, "info");
    }
  }

  /**
   * The whole object `name`, refused (before it is read) when larger than `limit` bytes (default
   * `DEFAULT_READ_LIMIT`, 64 MiB) — read a larger one in ranges with `getRange`.
   */
  get(name: string, opts: { limit?: number | bigint } = {}): Uint8Array {
    return this.#read(name, 0n, U64_MAX, BigInt(opts.limit ?? DEFAULT_READ_LIMIT));
  }

  /** Bytes `start..=end` of the object (inclusive offsets, clamped by the host). */
  getRange(name: string, start: bigint | number, end: bigint | number): Uint8Array {
    return this.#read(name, BigInt(start), BigInt(end), U64_MAX);
  }

  #read(name: string, start: bigint, end: bigint, limit: bigint): Uint8Array {
    try {
      const v = this.#c.getData(name, start, end);
      const size = v.size();
      if (size > limit) {
        throw new BlobError(`object ${JSON.stringify(name)} is ${size} bytes, over the ${limit}-byte read limit (use getRange)`);
      }
      return IncomingValue.incomingValueConsumeSync(v);
    } catch (e) {
      if (e instanceof BlobError) throw e;
      fail(e, `get ${JSON.stringify(name)}`);
    }
  }

  /** The object as UTF-8 text. */
  getText(name: string): string {
    return dec.decode(this.get(name));
  }

  /** The object parsed as JSON. */
  getJson<T = unknown>(name: string): T {
    return JSON.parse(this.getText(name)) as T;
  }

  /** Create or replace the object `name` (a string is stored as UTF-8). */
  put(name: string, data: Uint8Array | string): void {
    const bytes = typeof data === "string" ? enc.encode(data) : data;
    try {
      const value = OutgoingValue.newOutgoingValue();
      const stream = value.outgoingValueWriteBody();
      for (let at = 0; at < bytes.length; at += 4096) {
        stream.blockingWriteAndFlush(bytes.subarray(at, Math.min(at + 4096, bytes.length)));
      }
      // The stream is a child resource: drop it before the value is written and finished.
      stream[Symbol.dispose]?.();
      this.#c.writeData(name, value);
      OutgoingValue.finish(value);
    } catch (e) {
      fail(e, `put ${JSON.stringify(name)}`);
    }
  }

  /** Create or replace the object `name` with `value` serialized as JSON. */
  putJson(name: string, value: unknown): void {
    this.put(name, JSON.stringify(value));
  }

  /** Delete the object (absent is not an error). */
  delete(name: string): void {
    try {
      this.#c.deleteObject(name);
    } catch (e) {
      fail(e, `delete ${JSON.stringify(name)}`);
    }
  }

  /** Delete several objects. */
  deleteMany(names: readonly string[]): void {
    try {
      this.#c.deleteObjects([...names]);
    } catch (e) {
      fail(e, "delete-many");
    }
  }

  /** Whether the object exists. */
  has(name: string): boolean {
    try {
      return this.#c.hasObject(name);
    } catch (e) {
      fail(e, `has ${JSON.stringify(name)}`);
    }
  }

  /** The object's metadata. */
  objectInfo(name: string): ObjectInfo {
    try {
      const m = this.#c.objectInfo(name);
      return { name: m.name, container: m.container, createdAt: m.createdAt, size: m.size };
    } catch (e) {
      fail(e, `object-info ${JSON.stringify(name)}`);
    }
  }

  /** Remove every object, keeping the container. */
  clear(): void {
    try {
      this.#c.clear();
    } catch (e) {
      fail(e, "clear");
    }
  }

  /**
   * Every top-level object name (order undefined). For nested keys, a prefix, or bounded per-call
   * work, use `listPage`.
   */
  list(): string[] {
    try {
      const names = this.#c.listObjects();
      const out: string[] = [];
      for (;;) {
        const [batch, done] = names.readStreamObjectNames(256n);
        out.push(...batch);
        if (done || batch.length === 0) return out;
      }
    } catch (e) {
      fail(e, "list");
    }
  }
}

/** Open the existing container `name`. */
export function container(name: string): Container {
  try {
    return new Container(hostGetContainer(name), name);
  } catch (e) {
    fail(e, `container ${JSON.stringify(name)}`);
  }
}

/** Create the container `name` (an error if it exists). */
export function createContainer(name: string): Container {
  try {
    return new Container(hostCreateContainer(name), name);
  } catch (e) {
    fail(e, `create-container ${JSON.stringify(name)}`);
  }
}

/** Open `name`, creating it when it does not exist yet. */
export function containerOrCreate(name: string): Container {
  return containerExists(name) ? container(name) : createContainer(name);
}

/** Delete the container `name` and every object in it. */
export function deleteContainer(name: string): void {
  try {
    hostDeleteContainer(name);
  } catch (e) {
    fail(e, `delete-container ${JSON.stringify(name)}`);
  }
}

/** Whether the container `name` exists. */
export function containerExists(name: string): boolean {
  try {
    return hostContainerExists(name);
  } catch (e) {
    fail(e, `container-exists ${JSON.stringify(name)}`);
  }
}

/** An object's address. */
export interface ObjectId {
  container: string;
  object: string;
}

/** Copy an object, overwriting the destination. */
export function copy(from: ObjectId, to: ObjectId): void {
  try {
    hostCopyObject(from, to);
  } catch (e) {
    fail(e, "copy");
  }
}

/** Move (rename) an object, overwriting the destination. */
export function rename(from: ObjectId, to: ObjectId): void {
  try {
    hostMoveObject(from, to);
  } catch (e) {
    fail(e, "rename");
  }
}

