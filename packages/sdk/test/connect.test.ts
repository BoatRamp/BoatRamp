// `@boatramp/sdk/connect` against the protobuf-es descriptors of proto/ (copied from the
// generated examples/handlers/connect-js/src/gen): every wire, typed errors, server streams.
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { afterEach, expect, test } from "vitest";
import { dispatch, resetRegistry } from "../src/app.js";
import * as connect from "../src/connect/index.js";
import * as frame from "../src/connect/frame.js";
import { HttpError } from "../src/error.js";
import { Greeter, SayHelloRequestSchema, SayHelloResponseSchema } from "./fixtures/connect/greeter_pb.js";
import { SubscribeRequestSchema, Ticker, TickSchema } from "./fixtures/connect/ticker_pb.js";

afterEach(() => resetRegistry());

const greeter = () =>
  connect.service(Greeter, {
    sayHello(_ctx, req) {
      if (req.name === "deny") throw connect.Status.permissionDenied("no");
      if (req.name === "boom") throw new Error("db password=hunter2");
      if (req.name === "http") throw new HttpError(404, "gone");
      return { greeting: `hello, ${req.name || "world"}!` };
    },
  }, { authorize: "public" });

const post = (path: string, ct: string, body: Uint8Array | string, headers: Record<string, string> = {}) =>
  dispatch(new Request(`http://x${path}`, { method: "POST", headers: { "content-type": ct, ...headers }, body: body as BodyInit }));

const hello = (name: string) => toBinary(SayHelloRequestSchema, create(SayHelloRequestSchema, { name }));
const PATH = "/connect.greeter.v1.Greeter/SayHello";

test("unary: every wire and codec", async () => {
  greeter();
  let r = await post(PATH, "application/proto", hello("ada"));
  expect(r.headers.get("content-type")).toBe("application/proto");
  expect(fromBinary(SayHelloResponseSchema, new Uint8Array(await r.arrayBuffer())).greeting).toBe("hello, ada!");

  r = await post(PATH, "application/json", '{"name":"js"}');
  expect(await r.json()).toEqual({ greeting: "hello, js!" });

  r = await post(PATH, "application/grpc-web+proto", frame.encodeEnvelope(0, hello("gw")));
  const frames = frame.decodeFrames(new Uint8Array(await r.arrayBuffer()));
  expect(frames.length).toBe(2);
  expect(fromBinary(SayHelloResponseSchema, frames[0]?.payload as Uint8Array).greeting).toBe("hello, gw!");
  expect(new TextDecoder().decode(frames[1]?.payload)).toContain("grpc-status: 0");
});

test("unary: statuses reach the client; internal details never do", async () => {
  greeter();
  let r = await post(PATH, "application/proto", hello("deny"));
  expect(r.status).toBe(403);
  expect(await r.json()).toEqual({ code: "permission_denied", message: "no" });
  r = await post(PATH, "application/proto", hello("boom"));
  expect(r.status).toBe(500);
  expect(await r.text()).not.toContain("hunter2");
  r = await post(PATH, "application/proto", hello("http"));
  expect(await r.json()).toEqual({ code: "not_found", message: "gone" });
  r = await post(PATH, "application/grpc-web+proto", frame.encodeEnvelope(0, hello("deny")));
  const end = frame.decodeFrames(new Uint8Array(await r.arrayBuffer()))[0];
  expect(new TextDecoder().decode(end?.payload)).toContain("grpc-status: 7");
  expect((await post(PATH, "text/plain", "x")).status).toBe(415);
  expect((await post(PATH, "application/proto", hello("a"), { "content-encoding": "gzip" })).status).toBe(501);
  expect((await post(PATH, "application/proto", new Uint8Array([0xff, 0x01]))).status).toBe(400);
});

test("server stream: messages then the status frame; streaming is always enveloped", async () => {
  connect.service(Ticker, {
    async subscribe(_ctx, req, out) {
      for (let i = 1; i <= req.count; i += 1) {
        if (i === 3) throw new connect.Status("resource_exhausted", "slow down");
        await out.send({ seq: BigInt(i), note: `t${i}` });
      }
    },
  }, { authorize: "public" });
  const sub = (n: number) => frame.encodeEnvelope(0, toBinary(SubscribeRequestSchema, create(SubscribeRequestSchema, { count: n })));
  let r = await post("/connect.ticker.v1.Ticker/Subscribe", "application/connect+proto", sub(2));
  let frames = frame.decodeFrames(new Uint8Array(await r.arrayBuffer()));
  expect(frames.map((f) => f.flags)).toEqual([0, 0, frame.FLAG_CONNECT_END_STREAM]);
  expect(fromBinary(TickSchema, frames[1]?.payload as Uint8Array).seq).toBe(2n);
  expect(new TextDecoder().decode(frames[2]?.payload)).toBe("{}");
  r = await post("/connect.ticker.v1.Ticker/Subscribe", "application/grpc-web+proto", sub(5));
  frames = frame.decodeFrames(new Uint8Array(await r.arrayBuffer()));
  expect(frames.length).toBe(3);
  expect(new TextDecoder().decode(frames[2]?.payload)).toContain("grpc-message: slow down");
  expect((await post("/connect.ticker.v1.Ticker/Subscribe", "application/proto", sub(1))).status).toBe(415);
});

test("a service missing a method is refused at declaration", () => {
  expect(() => connect.service(Greeter, {} as never, { authorize: "public" })).toThrow("no implementation of sayHello");
  // A service is never public by omission.
  expect(() => connect.service(Greeter, { sayHello: () => ({}) }, undefined as never)).toThrow("`authorize` is required");
  expect(() => connect.service(Greeter, { sayHello: () => ({}) }, {} as never)).toThrow("`authorize` is required");
});

test("the descriptor copies these tests use are the generated ones (rerun `just codegen` + recopy)", async () => {
  const { readFileSync } = await import("node:fs");
  for (const [copy, gen] of [
    ["greeter_pb.ts", "greeter/v1/greeter_pb.ts"],
    ["ticker_pb.ts", "ticker/v1/ticker_pb.ts"],
  ]) {
    const a = readFileSync(new URL(`./fixtures/connect/${copy}`, import.meta.url), "utf8");
    const b = readFileSync(new URL(`../../../examples/handlers/connect-js/src/gen/connect/${gen}`, import.meta.url), "utf8");
    expect(a).toBe(b);
  }
});

test("an unknown status code is `unknown`, never an encoder failure; two request messages are refused", async () => {
  expect(new connect.Status("bogus" as never, "x").code).toBe("unknown");
  greeter();
  const two = new Uint8Array([...frame.encodeEnvelope(0, hello("a")), ...frame.encodeEnvelope(0, hello("b"))]);
  const r = await post(PATH, "application/grpc-web+proto", two);
  const end = frame.decodeFrames(new Uint8Array(await r.arrayBuffer())).at(-1);
  expect(new TextDecoder().decode(end?.payload)).toContain("grpc-status: 3");
});

test("server stream: a client that cancels stops the sender", async () => {
  let thrown: unknown;
  connect.service(Ticker, {
    async subscribe(_ctx, _req, out) {
      try {
        for (let i = 1; i <= 1000; i += 1) await out.send({ seq: BigInt(i), note: "x".repeat(1000) });
      } catch (e) {
        thrown = e;
      }
    },
  }, { authorize: "public" });
  const sub = frame.encodeEnvelope(0, toBinary(SubscribeRequestSchema, create(SubscribeRequestSchema, { count: 1 })));
  const r = await post("/connect.ticker.v1.Ticker/Subscribe", "application/connect+proto", sub);
  const reader = (r.body as ReadableStream<Uint8Array>).getReader();
  await reader.read();
  await reader.cancel();
  await new Promise((res) => setTimeout(res, 20));
  expect((thrown as connect.Status | undefined)?.code).toBe("canceled");
});
