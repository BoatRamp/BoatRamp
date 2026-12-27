// The P2 capability modules against the in-memory host stubs: every host case is kept as a typed
// error, the wire shapes match the WIT, and the SDK's own refusals happen before the host.
import { beforeEach, expect, test } from "vitest";
import * as blob from "../src/blob/index.js";
import { consumer, Delivered, deliver, messagingHandler, resetConsumers } from "../src/consumer.js";
import * as email from "../src/email.js";
import * as graphql from "../src/graphql.js";
import * as http from "../src/http/index.js";
import * as invoke from "../src/invoke.js";
import * as kv from "../src/kv/index.js";
import * as log from "../src/log.js";
import * as messaging from "../src/messaging/index.js";
import * as migrate from "../src/migrate.js";
import { resetObjects } from "./stubs/blobstore.js";
import { host, HostError } from "./stubs/host.js";

const enc = new TextEncoder();

beforeEach(() => {
  host.reset();
  resetObjects();
  resetConsumers();
});

test("migrate: exec, the {columns, rows} query shape, and every refusal kept", () => {
  migrate.exec("ALTER TABLE t ADD COLUMN x INT");
  migrate.execBatch(["A", "B"]);
  host.answer("migrate-ddl.query", '{"columns":["n","name","ok","score","meta","gone"],"rows":[[1,"ada",true,2.5,{"a":1},null]]}');
  const row = migrate.query("SELECT ...").first();
  expect(row?.int("n")).toBe(1);
  expect(row?.text("name")).toBe("ada");
  expect(row?.object()).toMatchObject({ n: 1, name: "ada", ok: true, score: 2.5 });
  expect(host.calls.map((c) => c.fn)).toEqual(["exec", "exec-batch", "query"]);
  for (const [payload, kind, detail] of [
    [{ tag: "not-a-migration" }, "not-a-migration", ""],
    [{ tag: "ledger-protected" }, "ledger-protected", ""],
    [{ tag: "txn-control" }, "txn-control", ""],
    [{ tag: "sql", val: "syntax error" }, "sql", "syntax error"],
  ] as const) {
    host.answer("migrate-ddl.exec", new HostError(payload));
    try {
      migrate.exec("X");
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(migrate.MigrateError);
      expect((e as migrate.MigrateError).kind).toBe(kind);
      expect((e as migrate.MigrateError).detail).toBe(detail);
    }
  }
  expect(() => migrate.parseRows("[[1]]")).toThrow(migrate.MigrateError);
  // 64-bit integers survive exactly (a plain JSON.parse would round them) and documents keep
  // their exact source text.
  const big = migrate.parseRows('{"columns":["a","b","c","d"],"rows":[[9007199254740993,1234567890123456789,-9223372036854775808,{"x":9007199254740993}]]}');
  const r0 = big.first();
  expect(["a", "b", "c", "d"].map((c) => (r0?.value(c) as { val: unknown }).val)).toEqual([
    9007199254740993n,
    1234567890123456789n,
    -9223372036854775808n,
    '{"x":9007199254740993}',
  ]);
  expect(() => migrate.parseRows('{"columns":["a"],"rows":[[9223372036854775808]]}')).toThrow("outside the 64-bit range");
  expect(() => migrate.parseRows('{"columns":["a"],"rows":[[1]]} x')).toThrow(migrate.MigrateError);
  expect(() => migrate.parseRows('{"columns":["a"],"rows":[[1,2]]}')).toThrow("2 cells for 1 columns");
});

test("kv: bytes / text / JSON, atomic increments, batches, typed errors", () => {
  const b = kv.open();
  b.set("k", "v");
  b.setJson("j", { a: 1 });
  expect(host.calls.find((c) => c.fn === "set")?.args).toEqual(["", "k", enc.encode("v")]);
  host.answer("kv.get", enc.encode('{"a":1}'));
  expect(b.getJson("j")).toEqual({ a: 1 });
  host.answer("kv.get", undefined);
  expect(b.getText("absent")).toBeUndefined();
  host.answer("kv.increment", 5n);
  expect(kv.increment(b, "hits")).toBe(5n);
  expect(host.calls.find((c) => c.fn === "increment")?.args).toEqual(["", "hits", 1n]);
  host.answer("kv.list-keys", { keys: ["a"], cursor: 1n });
  host.answer("kv.list-keys", { keys: ["b"] });
  expect(b.keys()).toEqual(["a", "b"]);
  kv.setMany(b, [["x", "1"]]);
  expect(kv.getMany(b, ["x", "y"])).toEqual([undefined, undefined]);
  host.answer("kv.get", new HostError({ tag: "access-denied" }));
  expect(() => b.get("k")).toThrow(kv.KvError);
  host.answer("kv.get", new HostError({ tag: "other", val: "boom" }));
  try {
    b.get("k");
  } catch (e) {
    expect((e as kv.KvError).kind).toBe("other");
    expect((e as kv.KvError).detail).toBe("boom");
  }
});

test("blob: put streams the body and drops it before finish; reads, lists, pages", () => {
  const c = blob.container("photos");
  c.put("cat.txt", "x".repeat(10_000));
  expect(c.getText("cat.txt").length).toBe(10_000);
  expect(() => c.get("cat.txt", { limit: 100 })).toThrow("over the 100-byte read limit");
  expect(c.getRange("cat.txt", 0, 2)).toEqual(enc.encode("xxx"));
  expect(host.calls.find((x) => x.fn === "get-data")?.args).toEqual(["photos", "cat.txt", 0n, 2n ** 64n - 1n]);
  c.putJson("j", { a: 1 });
  expect(c.getJson("j")).toEqual({ a: 1 });
  expect(c.list().sort()).toEqual(["cat.txt", "j"]);
  expect(c.has("j")).toBe(true);
  c.delete("j");
  expect(c.has("j")).toBe(false);
  expect(() => c.get("nope")).toThrow("blob get \"nope\": failed: no such object: nope");
  host.answer("blob-list.list-page", { names: ["der/a/0.jpg"], cursor: "c1" });
  expect(blob.listPage("photos", { prefix: "der/", limit: 10 })).toEqual({ names: ["der/a/0.jpg"], cursor: "c1" });
  expect(host.calls.at(-1)?.args).toEqual(["photos", "der/", undefined, 10]);
});

test("messaging: one delivery option per message, plain batches, stats", () => {
  messaging.publish("t", "hi");
  messaging.Message.json("t", { a: 1 }).delay(1500).send();
  new messaging.Message("t", "p").ttl(60_000).send();
  new messaging.Message("t", "p").priority(9).send();
  expect(host.calls.map((c) => [c.fn, c.args[2]])).toEqual([
    ["publish", undefined],
    ["publish-delayed", 1500n],
    ["publish-with-ttl", 60_000n],
    ["publish-with-priority", 9],
  ]);
  const both = new messaging.Message("t", "p").delay(1).ttl(2);
  expect(() => both.send()).toThrow(messaging.MessagingError);
  expect(() => messaging.batch([new messaging.Message("t", "p").priority(1)])).toThrow("publish it alone");
  messaging.batch([new messaging.Message("a", "1"), new messaging.Message("b", "2")]);
  expect(host.calls.at(-1)?.fn).toBe("publish-batch");
  host.answer("messaging.publish", new HostError({ tag: "access-denied" }));
  try {
    messaging.publish("t", "x");
  } catch (e) {
    expect((e as messaging.MessagingError).kind).toBe("access-denied");
  }
  // Ephemeral: fan-out only, returns the host's local count; a host error maps like publish's.
  host.answer("messaging.publish-ephemeral", 3);
  expect(messaging.publishEphemeral("bus:doc/1/presence", "typing")).toBe(3);
  expect(messaging.publishEphemeralJson("bus:doc/1/presence", { typing: false })).toBe(0);
  expect(host.calls.at(-2)?.fn).toBe("publish-ephemeral");
  expect(new TextDecoder().decode(host.calls.at(-1)?.args[1] as Uint8Array)).toBe('{"typing":false}');
  host.answer("messaging.publish-ephemeral", new HostError({ tag: "access-denied" }));
  expect(() => messaging.publishEphemeral("t", "x")).toThrow(messaging.MessagingError);
  host.answer("messaging-stats.get", { deadLetterCount: 2n, backlog: 3n, inFlight: 1n });
  expect(messaging.stats.get("t")).toEqual({ deadLetterCount: 2n, backlog: 3n, inFlight: 1n });
  host.answer("messaging-stats.groups", new HostError({ tag: "not-declared" }));
  expect(() => messaging.stats.groups("bus:x")).toThrow("not-declared");
});

test("consumers route by topic (most specific wins), and the export maps failures to `err`", () => {
  const seen: string[] = [];
  consumer({ topic: "orders/*" }, (m) => {
    seen.push(`orders:${m.topic}`);
  });
  consumer({ topic: "orders/created" }, (m) => {
    seen.push(`created:${m.text()}`);
  });
  consumer((m) => {
    if (m.text() === "fail") throw new Error("intentional consumer failure");
    seen.push(`any:${m.topic}`);
  });
  deliver(new Delivered("orders/created", "1"));
  deliver(new Delivered("orders/paid", "2"));
  messagingHandler.handle({ topic: "invoices/1", data: enc.encode("x") });
  expect(seen).toEqual(["created:1", "orders:orders/paid", "any:invoices/1"]);
  try {
    messagingHandler.handle({ topic: "x", data: enc.encode("fail") });
    expect.unreachable();
  } catch (e) {
    expect((e as { payload: unknown }).payload).toEqual({ tag: "other", val: "intentional consumer failure" });
  }
  // An async consumer is refused at registration; a (non-async) one returning a Promise is
  // refused at delivery (the host acks when the call returns).
  resetConsumers();
  expect(() => consumer(async () => {})).toThrow("a consumer is synchronous");
  consumer((() => Promise.resolve()) as unknown as (m: Delivered) => void);
  expect(() => deliver(new Delivered("t", "x"))).toThrow("a consumer is synchronous");
  // No consumer claims the topic: an error (redelivered), never a silent ack.
  resetConsumers();
  consumer({ topic: "a/*" }, () => {});
  expect(() => deliver(new Delivered("b/1", "x"))).toThrow("no consumer(...) matches topic `b/1`");
  // ...and the registry is sealed once the component consumes.
  expect(() => consumer(() => {})).toThrow("declare every consumer at module top level");
  // Equally specific patterns that both match: an error.
  resetConsumers();
  consumer({ topic: "a/*" }, () => {});
  consumer({ topic: "a/:id" }, () => {});
  expect(() => deliver(new Delivered("a/1", "x"))).toThrow("equally");
});

test("http.dynamic: request shape, redirects surfaced, every refusal kept", () => {
  host.answer("http-egress.emit-http-dynamic", { status: 302, headers: [{ name: "Location", value: "https://n/" }], body: new Uint8Array() });
  const r = http.dynamic.request("hooks.example.com", { method: "POST", path: "/h", json: { a: 1 } });
  expect(r.redirect()).toBe("https://n/");
  expect(r.ok).toBe(false);
  expect(host.calls.at(-1)?.args).toEqual([
    "hooks.example.com",
    443,
    {
      method: "POST",
      path: "/h",
      headers: [{ name: "content-type", value: "application/json" }],
      body: enc.encode('{"a":1}'),
    },
  ]);
  host.answer("http-egress.emit-http-dynamic", new HostError({ tag: "refused-by-gate" }));
  try {
    http.dynamic.request("x");
  } catch (e) {
    expect((e as http.dynamic.EgressError).kind).toBe("refused-by-gate");
  }
});

test("http.fetch refuses a relative / credential-bearing URL, never echoing the secret", async () => {
  await expect(http.fetch("/relative")).rejects.toThrow(http.FetchError);
  const e = await http.fetch("https://user:secret@h.example/p?key=abc").catch((x: unknown) => x);
  expect(e).toBeInstanceOf(http.FetchError);
  expect(String((e as Error).message)).toBe("http: invalid-url: https://h.example/p");
  expect(() => http.dynamic.request("h", { path: "http://other/" })).toThrow("origin-form");
  for (const bad of ["https:/user:s3cret@host", "admin:hunter2@host/x", "ftp://u:s3cret@h/", "https://a:s3cret@b@host/x"]) {
    expect(http.redact(bad)).not.toMatch(/s3cret|hunter2/);
  }
  expect(http.redact("admin:hunter2@host/x")).toBe("<invalid url>");
  expect(http.redact("https://a:s3cret@b@host/x?k=1")).toBe("https://host/x");
});

test("email, invoke and graphql map their requests and keep every refusal", () => {
  email.send({ to: ["a@x"], subject: "s", text: "t" });
  expect(host.calls.at(-1)?.args[0]).toMatchObject({ to: ["a@x"], cc: [], bcc: [], subject: "s", text: "t" });
  host.answer("email.send", new HostError({ tag: "unknown-profile", val: "mkt" }));
  expect(() => email.send({ to: ["a@x"], subject: "s", profile: "mkt" })).toThrow("unknown-profile: mkt");

  host.answer("invoke.invoke", { status: 201, headers: [{ name: "X-A", value: enc.encode("1") }], body: enc.encode('{"ok":true}') });
  const r = invoke.invoke("orders", { method: "POST", path: "/o", json: { id: 1 }, headers: { "x-b": "2" } });
  expect(r.ok && r.header("x-a")).toBe("1");
  expect(r.json()).toEqual({ ok: true });
  expect(host.calls.at(-1)?.args).toEqual([
    "orders",
    {
      method: "POST",
      path: "/o",
      headers: [
        { name: "x-b", value: enc.encode("2") },
        { name: "content-type", value: enc.encode("application/json") },
      ],
      body: enc.encode('{"id":1}'),
    },
  ]);
  host.answer("invoke.invoke", new HostError({ tag: "target-not-allowed", val: "orders" }));
  expect(() => invoke.get("orders")).toThrow(invoke.InvokeError);

  host.answer("graphql.run", enc.encode('{"data":{"me":{"name":"Ada"}}}'));
  expect(graphql.run("{ me { name } }", { variables: { id: 1 }, authorization: "Bearer t" }).data()).toEqual({ me: { name: "Ada" } });
  expect(host.calls.at(-1)?.args[0]).toEqual({ query: "{ me { name } }", variables: '{"id":1}', operationName: undefined, authorization: "Bearer t" });
  host.answer("graphql.run", enc.encode('{"data":null,"errors":[{"message":"nope"}]}'));
  expect(() => graphql.run("q").data()).toThrow("nope");
  host.answer("graphql.run-persisted", new HostError({ tag: "not-safelisted" }));
  expect(() => graphql.runPersisted("abc")).toThrow("not-safelisted");
});

test("log goes through wasi:logging with the level kept", () => {
  log.warn("careful");
  log.log("info", "hello", "orders");
  expect(host.calls.map((c) => c.args)).toEqual([
    ["warn", "app", "careful"],
    ["info", "orders", "hello"],
  ]);
});

test("http.fetch: redirects are manual by default, credentials never follow, the body is capped", async () => {
  const seen: RequestInit[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (_u: unknown, init?: RequestInit) => {
    seen.push(init ?? {});
    return new Response("x".repeat(100));
  }) as typeof fetch;
  try {
    await http.fetch("https://api.example/a");
    expect(seen[0]?.redirect).toBe("manual");
    await http.fetch("https://api.example/a", { redirect: "follow" });
    expect(seen[1]?.redirect).toBe("follow");
    await expect(
      http.fetch("https://api.example/a", { redirect: "follow", headers: { authorization: "Bearer t" } }),
    ).rejects.toThrow("follow the redirect yourself");
    for (const h of ["x-api-key", "x-auth-token", "stripe-signature", "x-client-secret"]) {
      await expect(
        http.fetch("https://api.example/a", { redirect: "follow", headers: { [h]: "v" } }),
      ).rejects.toThrow("follow the redirect yourself");
    }
    expect(seen.length).toBe(2);
    const small = await http.fetch("https://api.example/a", { limit: 10 });
    await expect(small.text()).rejects.toThrow(/exceeds 10 bytes/);
    expect((await (await http.fetch("https://api.example/a")).text()).length).toBe(100);
  } finally {
    globalThis.fetch = real;
  }
});

test("one credential-header rule for both SDKs (shared vectors)", async () => {
  const { readFileSync } = await import("node:fs");
  const { isSensitiveHeader } = await import("../src/redact.js");
  const v = JSON.parse(readFileSync(new URL("./fixtures/sensitive-headers.json", import.meta.url), "utf8")) as {
    sensitive: string[];
    not_sensitive: string[];
  };
  for (const n of v.sensitive) expect(isSensitiveHeader(n), n).toBe(true);
  for (const n of v.not_sensitive) expect(isSensitiveHeader(n), n).toBe(false);
});

test("migrate: the lossless JSON parser refuses deep nesting as malformed (no stack exhaustion)", () => {
  const deep = `${"[".repeat(100000)}${"]".repeat(100000)}`;
  expect(() => migrate.parseLossless(deep)).toThrow(/malformed|nesting deeper/);
  try {
    migrate.parseLossless(deep);
  } catch (e) {
    expect((e as migrate.MigrateError).kind).toBe("malformed");
  }
  expect(migrate.parseLossless(`${"[".repeat(100)}1${"]".repeat(100)}`).t).toBe("arr");
});
