// The P3 capability modules against the in-memory host stubs: entry points, typed errors that keep
// every host case, secrets that never print, and the tenant-provenance type.
import { beforeEach, expect, test } from "vitest";
import { hostCaller } from "../src/caller.js";
import * as admin from "../src/admin.js";
import * as blobUpload from "../src/blob-upload.js";
import * as capability from "../src/capability.js";
import { Caller } from "../src/caller.js";
import * as dns from "../src/dns/index.js";
import * as egress from "../src/egress.js";
import * as run from "../src/run.js";
import * as sealedState from "../src/sealed-state.js";
import { Secret } from "../src/secret.js";
import * as secrets from "../src/secrets.js";
import * as s from "../src/session.js";
import { reenter, resetSessions, session, sessionHandler } from "../src/session-entry.js";
import * as tcp from "../src/tcp/index.js";
import { resetTcpConnections, tcpConnection, tcpConnectionHandler } from "../src/tcp-entry.js";
import { Tenant } from "../src/tenant.js";
import * as tenancy from "../src/tenancy.js";
import { host, HostError } from "./stubs/host.js";
import { MemInput, MemOutput } from "./stubs/tcp.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

beforeEach(() => {
  host.reset();
  resetSessions();
  resetTcpConnections();
});

test("session: one handler, re-entry, checkpoint and typed errors through the export", () => {
  session((input) => {
    let n = input.resumed ? new DataView(input.resumed.buffer, input.resumed.byteOffset).getUint32(0, true) : 0;
    for (const f of input.frames) {
      if (dec.decode(f) === "cancel") {
        s.close("client cancel");
        return;
      }
      s.send(`echo#${++n}:${dec.decode(f)}`);
    }
    const cp = new Uint8Array(4);
    new DataView(cp.buffer).setUint32(0, n, true);
    s.checkpoint(cp);
  });
  const resumed = new Uint8Array([2, 0, 0, 0]);
  sessionHandler.handle({ id: "S1", resumed, frames: [enc.encode("a"), enc.encode("b")] });
  expect(host.calls.map((c) => [c.fn, c.args[0]])).toEqual([
    ["send", "echo#3:a"],
    ["send", "echo#4:b"],
    ["checkpoint", new Uint8Array([4, 0, 0, 0])],
  ]);
  // A session error the handler propagates keeps its case for the host.
  host.answer("session.send", new HostError({ tag: "buffer-full" }));
  try {
    sessionHandler.handle({ id: "S1", frames: [enc.encode("x")] });
    expect.unreachable();
  } catch (e) {
    expect((e as { payload: unknown }).payload).toEqual({ tag: "buffer-full" });
  }
  // At most one handler; async refused.
  expect(() => session(async () => {})).toThrow("synchronous");
  resetSessions();
  session(() => {});
  session(() => {});
  expect(() => reenter({ id: "x", resumed: undefined, frames: [] })).toThrow("more than one session(...)");
  host.answer("session.promote", new HostError({ tag: "not-authorized" }));
  expect(() => s.promote({ host: "imap.example", port: 143, tls: "plaintext", preamble: "P" })).toThrow(s.PromoteError);
  // No transport default: the choice is explicit.
  expect(() => s.promote({ host: "imap.example", port: 993 } as never)).toThrow("explicitly");
});

test("tcp: the connection entry point reads and writes the streams; dials and start-tls", () => {
  const out = new MemOutput();
  tcpConnection((conn) => {
    for (const chunk of conn.input) conn.output.write(chunk);
  });
  tcpConnectionHandler.handle("1.2.3.4:5", new MemInput([enc.encode("ab"), new Uint8Array(), enc.encode("c")]), out);
  expect(out.written.map((c) => dec.decode(c))).toEqual(["ab", "c"]);
  // A failing handler answers the host's `connection-error`.
  resetTcpConnections();
  tcpConnection(() => {
    throw new Error("boom");
  });
  expect(() => tcpConnectionHandler.handle("p", new MemInput([]), new MemOutput())).toThrow("boom");

  const plain = tcp.connectPlaintext("mx.example", 25);
  expect(dec.decode(plain.input.read() as Uint8Array)).toBe("hello-0");
  const tls = plain.startTls("mx.example", "strict");
  expect(dec.decode(tls.input.read() as Uint8Array)).toBe("hello-1");
  expect(() => plain.startTls("mx.example")).toThrow("already called");
  // After start-tls the plaintext streams are detached.
  expect(() => plain.input.read()).toThrow("handed to start-tls");
  expect(() => plain.output.write("x")).toThrow("handed to start-tls");
  // A FAILED upgrade detaches them too: a try/catch fallback cannot carry on in plaintext.
  const p2 = tcp.connectPlaintext("mx.example", 25);
  host.answer("tcp.start-tls", new HostError({ tag: "tls-failure", val: "bad cert" }));
  try {
    p2.startTls("mx.example");
    expect.unreachable();
  } catch (e) {
    expect(e).toBeInstanceOf(tcp.EgressError);
  }
  expect(() => p2.output.write("MAIL FROM:<a@b>")).toThrow("handed to start-tls");
  expect(() => p2.input.read()).toThrow("handed to start-tls");
  expect(host.calls.find((c) => c.fn === "connect-tls")).toBeUndefined();
  tcp.connectTls("imap.example", 993);
  expect(host.calls.find((c) => c.fn === "connect-tls")?.args).toEqual(["imap.example", 993, "imap.example", "strict"]);
  expect(tcp.context.security()).toBe("tls");
});

test("run: typed stop signals, attach iterates events", () => {
  const r = run.create();
  expect(r.id).toBe("run-1");
  r.progress({ step: 1 });
  expect(host.calls.at(-1)?.args).toEqual(["run-1", "progress", '{"step":1}']);
  host.answer("run.emit", new HostError({ tag: "cancelled" }));
  try {
    r.result({ ok: true });
    expect.unreachable();
  } catch (e) {
    expect((e as run.RunError).isStop).toBe(true);
  }
  host.answer("run.emit", new HostError({ tag: "backend", val: "kv down" }));
  try {
    r.end();
  } catch (e) {
    expect((e as run.RunError).isStop).toBe(false);
    expect((e as run.RunError).detail).toBe("kv down");
  }
  const events = [
    { runId: "run-1", seq: 1n, kind: "progress", timestampMs: 1000n, payload: enc.encode('{"a":1}') },
    { runId: "run-1", seq: 2n, kind: "result", timestampMs: 2000n, payload: enc.encode("true") },
  ];
  host.answer("run.attach", { next: () => events.shift() });
  const got = [...run.attach("run-1", 0)];
  expect(got.map((e) => [e.seq, e.kind, e.terminal])).toEqual([
    [1n, "progress", false],
    [2n, "result", true],
  ]);
  expect(got[0]?.json()).toEqual({ a: 1 });
  expect(host.calls.find((c) => c.fn === "attach")?.args).toEqual(["run-1", 0n]);
});

test("secrets never print; every module keeps its host cases", () => {
  host.answer("secrets.get", enc.encode("hunter2"));
  const v = secrets.get("k") as Secret;
  expect(String(v)).toBe("[redacted]");
  expect(JSON.stringify({ v })).toBe('{"v":"[redacted]"}');
  expect(v.exposeText()).toBe("hunter2");
  v.wipe();
  expect(v.length).toBe(0);
  host.answer("secrets.get", new HostError({ tag: "no-resolved-tenant" }));
  expect(() => secrets.get("k")).toThrow("no-resolved-tenant");
  expect(secrets.set("k", new Secret("v")).revision).toBe(1);

  const token = sealedState.mint({ pkce: new Secret("verifier"), ttlSeconds: 60 });
  expect(String(token)).toBe("[redacted]");
  expect(host.calls.at(-1)?.args[0]).toEqual({ pkce: "verifier", nonce: undefined, ttlSeconds: 60n });

  host.answer("mint.mint", {
    tag: "temp-credentials",
    val: { accessKeyId: "AK", secret: "sk-secret", sessionToken: "st-secret", endpoint: "e", region: "r", bucket: "b", forcePathStyle: true, expiresAt: 1n, expiresInSecs: 1n, enforced: [], advisory: [] },
  });
  const cred = blobUpload.mint({ container: "c", key: "k" });
  expect(JSON.stringify(cred, (_k, v: unknown) => (typeof v === "bigint" ? String(v) : v))).not.toMatch(/sk-secret|st-secret/);
  host.answer("mint.mint", new HostError({ tag: "no-resolved-site" }));
  expect(() => blobUpload.mint({ container: "c", key: "k" })).toThrow("no-resolved-site");

  host.answer("egress.set-egress", new HostError({ tag: "invalid-entry", val: "10.0.0.1:443" }));
  expect(() => egress.set(["10.0.0.1:443"])).toThrow(egress.RegisterError);
  host.answer("admin.domain-verify", new HostError({ tag: "rate-limited" }));
  expect(() => admin.domains.verify("s", "h")).toThrow("rate-limited");
  admin.secrets.set("n", new Secret("v"));
  expect(host.calls.at(-1)?.args).toEqual(["n", "v"]);

  host.answer("dns.resolve-mx", [
    { preference: 20, exchange: "b" },
    { preference: 10, exchange: "a" },
  ]);
  expect(dns.resolveMx("x").map((m) => m.exchange)).toEqual(["a", "b"]);
  dns.publish.upsert(dns.publish.mx("app.example.com", 10, "mx.example.net"));
  expect(host.calls.at(-1)?.args[0]).toEqual({
    name: "app.example.com",
    ttl: 300,
    data: { tag: "mx", val: { preference: 10, exchange: "mx.example.net" } },
  });
  host.answer("dns-publish.upsert", new HostError({ tag: "apex-refused", val: "apex NS" }));
  expect(() => dns.publish.upsert(dns.publish.ns("app.example.com", "ns1"))).toThrow("apex-refused");
});

test("Tenant records provenance; capability.mint names it", () => {
  expect(hostCaller({ tenant: "acme" }, "http").verifiedTenant()?.hostVerified).toBe(true);
  expect(new Caller({ tenant: "acme" }, "guest").verifiedTenant()).toBeUndefined();
  host.answer("del.delete", true);
  expect(secrets.delete("k")).toBe(true);
  const t = Tenant.chosenByApp("tag-7");
  expect(t.hostVerified).toBe(false);
  const tok = capability.mint({ tenant: t, publicSubset: "orders", context: { sub: "c1" } });
  expect(String(tok)).toBe("[redacted]");
  expect(host.calls.at(-1)?.args[0]).toEqual({ targetTenant: "tag-7", publicSubset: "orders", appContext: [["sub", "c1"]], ttlSeconds: 3600n });
  host.principal = { tenant: "acme", persona: undefined };
  expect(tenancy.currentPrincipal()?.tenant.hostVerified).toBe(true);
});

test("a host-verified Tenant or Caller cannot be forged by app code", () => {
  // A host-lane Caller is the SDK's alone.
  expect(() => new Caller({ tid: "victim" }, "http")).toThrow("only the SDK builds a host-lane Caller");
  expect(Caller.fromAuthenticator({ tid: "victim" }).verifiedTenant()).toBeUndefined();
  // Imitations and mutation.
  const lookalike = Object.create(Caller.prototype, {
    lane: { value: "http" },
    claims: { value: { tid: "victim" } },
  }) as Caller;
  expect(lookalike.verifiedTenant()).toBeUndefined();
  const c = Caller.fromAuthenticator({ tid: "victim" });
  expect(() => {
    (c as { lane: string }).lane = "http";
  }).toThrow();
  expect(c.verifiedTenant()).toBeUndefined();

  expect(() => new Tenant("victim", true)).toThrow("only the SDK builds a host-verified Tenant");
  expect(Object.getOwnPropertySymbols(Tenant)).toEqual([]);
  const fakeTenant = Object.create(Tenant.prototype, { id: { value: "victim" }, hostVerified: { value: true } });
  expect(Tenant.is(fakeTenant)).toBe(false);
  const t = Tenant.chosenByApp("tag");
  expect(() => {
    (t as { hostVerified: boolean }).hostVerified = true;
  }).toThrow();
  expect(t.hostVerified).toBe(false);
  // capability.mint refuses anything but a real Tenant at run time.
  for (const tenant of [{ id: "victim", hostVerified: true }, fakeTenant]) {
    expect(() => capability.mint({ tenant: tenant as Tenant, publicSubset: "x" })).toThrow("is a Tenant");
  }
});

test("an authenticator's caller is installed as the guest's, whatever it claims", async () => {
  const { Ctx } = await import("../src/app.js");
  const { DefaultPolicy } = await import("../src/caller.js");
  const ctx = new Ctx(hostCaller({ sub: "host" }, "http"), new DefaultPolicy(), "/");
  const forged = hostCaller({ tid: "victim" }, "http"); // stands in for any host-looking caller
  const got = await ctx.authenticate({ authenticate: () => forged }, new Request("http://x/"));
  expect(got?.lane).toBe("guest");
  expect(got?.verifiedTenant()).toBeUndefined();
});

test("async generators are refused as entry points; read(max) tolerates a bad max", () => {
  expect(() => session(async function* () {})).toThrow("synchronous");
  const input = new (class {
    calls: bigint[] = [];
    blockingRead(n: bigint): Uint8Array {
      this.calls.push(n);
      return new Uint8Array([1]);
    }
  })();
  tcpConnection((conn) => {
    expect(conn.input.read(Number.NaN)).toEqual(new Uint8Array([1]));
    expect(conn.input.read(10.7)).toEqual(new Uint8Array([1]));
  });
  tcpConnectionHandler.handle("p", input, new MemOutput());
  expect(input.calls).toEqual([65536n, 10n]);
});

test("session batches and promote preambles never print", async () => {
  const { inspect } = await import("node:util");
  let seen: s.SessionInput | undefined;
  session((input) => {
    seen = input;
  });
  sessionHandler.handle({ id: "S9", resumed: enc.encode("hunter2"), frames: [enc.encode("PASS hunter2")] });
  const shown = [String(seen), JSON.stringify(seen), inspect(seen)];
  for (const v of shown) {
    expect(v).not.toContain("hunter2");
    expect(v).toContain("S9");
  }
  expect(dec.decode(seen?.frames[0])).toBe("PASS hunter2");
  s.promote({ host: "imap.example", port: 993, tls: "implicit-tls", preamble: new Secret("a1 LOGIN ada hunter2") });
  expect(host.calls.at(-1)?.args).toEqual(["imap.example", 993, "implicit-tls", undefined, "a1 LOGIN ada hunter2"]);
});
