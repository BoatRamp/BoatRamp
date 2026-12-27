// Publishing for `@boatramp/sdk/messaging` (`boatramp:handlers/messaging-producer`).

import {
  publish as hostPublish,
  publishBatch as hostPublishBatch,
  publishDelayed as hostPublishDelayed,
  publishWithPriority as hostPublishWithPriority,
  publishWithTtl as hostPublishWithTtl,
} from "boatramp:handlers/messaging-producer";
import { bytes, fail, MessagingError, type MessagingErrorKind } from "./error.js";

export { MessagingError, type MessagingErrorKind };

/** When a published message becomes deliverable, and for how long it stays so. */
export type Delivery =
  | { kind: "now" }
  | { kind: "delayed"; ms: number }
  | { kind: "ttl"; ms: number }
  | { kind: "priority"; priority: number };

/** One outgoing message: a topic, its payload, and at most one delivery option. */
export class Message {
  readonly topic: string;
  readonly data: Uint8Array;
  #delivery: Delivery = { kind: "now" };
  #conflict: string | undefined;

  constructor(topic: string, data: Uint8Array | string) {
    this.topic = topic;
    this.data = bytes(data);
  }

  /** A message whose payload is `value` serialized as JSON. */
  static json(topic: string, value: unknown): Message {
    return new Message(topic, JSON.stringify(value));
  }

  /** The delivery option. */
  get delivery(): Delivery {
    return this.#delivery;
  }

  #set(d: Delivery, what: string): this {
    if (this.#delivery.kind !== "now" && this.#conflict === undefined) this.#conflict = what;
    this.#delivery = d;
    return this;
  }

  /** Deliverable only after `ms` milliseconds. One delivery option per message. */
  delay(ms: number): this {
    return this.#set({ kind: "delayed", ms }, "delay");
  }

  /** Dead-lettered if not consumed within `ms` milliseconds. One delivery option per message. */
  ttl(ms: number): this {
    return this.#set({ kind: "ttl", ms }, "ttl");
  }

  /** Delivered before lower priorities (0–255; 0 is normal). One delivery option per message. */
  priority(priority: number): this {
    if (!Number.isInteger(priority) || priority < 0 || priority > 255) {
      throw new RangeError(`a priority is 0–255, not ${priority}`);
    }
    return this.#set({ kind: "priority", priority }, "priority");
  }

  /** @internal */
  check(): void {
    if (this.#conflict !== undefined) {
      throw new MessagingError(
        "invalid",
        `a message carries ONE delivery option (delay, ttl or priority); \`${this.#conflict}\` was set on top of another`,
      );
    }
  }

  /** Publish it; returns once it is durably enqueued. */
  send(): void {
    this.check();
    const ms = (n: number): bigint => BigInt(Math.max(0, Math.trunc(n)));
    const d = this.#delivery;
    try {
      if (d.kind === "now") hostPublish(this.topic, this.data);
      else if (d.kind === "delayed") hostPublishDelayed(this.topic, this.data, ms(d.ms));
      else if (d.kind === "ttl") hostPublishWithTtl(this.topic, this.data, ms(d.ms));
      else hostPublishWithPriority(this.topic, this.data, d.priority);
    } catch (e) {
      fail(e, `publish ${JSON.stringify(this.topic)}`);
    }
  }
}

/** Publish `data` (a string is sent as UTF-8) to `topic`; returns once durably enqueued. */
export function publish(topic: string, data: Uint8Array | string): void {
  new Message(topic, data).send();
}

/** Publish `value` serialized as JSON to `topic`. */
export function publishJson(topic: string, value: unknown): void {
  Message.json(topic, value).send();
}

/**
 * Publish many messages in ONE durable write: all are enqueued, or none is. Each may target a
 * different topic; a batch over the host's limit is refused whole. Batched messages are plain (a
 * delivery option is refused — publish those one by one).
 */
export function batch(messages: Iterable<Message>): void {
  const out: { topic: string; data: Uint8Array }[] = [];
  for (const m of messages) {
    m.check();
    if (m.delivery.kind !== "now") {
      throw new MessagingError("invalid", `a batch carries plain messages; \`${m.topic}\` has a delivery option — publish it alone`);
    }
    out.push({ topic: m.topic, data: m.data });
  }
  try {
    hostPublishBatch(out);
  } catch (e) {
    fail(e, "publish-batch");
  }
}
