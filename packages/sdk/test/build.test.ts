// The build pipeline (`@boatramp/sdk/build`) on throwaway projects: the probe, the completeness
// check (a declared-but-unregistered handler FAILS the build, saying which and why), the derived
// world and the `requires` stamp. Runs the compiled package (`npm run build` first).
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, test } from "vitest";
import { build, BuildError, CompletenessError, componentizeArgs, WIZER_BIN_ENV } from "../dist/build/index.js";
import { readTopLevelSections } from "../dist/build/section.js";
import { parseLines, SECTION } from "../dist/manifest.js";

const PKG = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const roots: string[] = [];
afterAll(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true });
});

function project(files: Record<string, string>, pkg: Record<string, unknown> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "br-sdk-build-"));
  roots.push(dir);
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: "p", private: true, type: "module", ...pkg }),
  );
  mkdirSync(join(dir, "node_modules/@boatramp"), { recursive: true });
  symlinkSync(PKG, join(dir, "node_modules/@boatramp/sdk"), "dir");
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  return dir;
}

const quiet = { log: () => {} };

describe("the componentize invocation", () => {
  test("always drops stdio; passes --wizer-bin only when BOATRAMP_JCO_WIZER_BIN is set", () => {
    const bare = componentizeArgs("b.js", "wit", "o.wasm", {});
    expect(bare).toContain("-d");
    expect(bare[bare.indexOf("-d") + 1]).toBe("stdio");
    expect(bare).not.toContain("--wizer-bin");
    expect(componentizeArgs("b.js", "wit", "o.wasm", { [WIZER_BIN_ENV]: "" })).not.toContain("--wizer-bin");
    const patched = componentizeArgs("b.js", "wit", "o.wasm", { [WIZER_BIN_ENV]: "/nix/store/x-wizer/bin/wizer" });
    expect(patched.slice(-2)).toEqual(["--wizer-bin", "/nix/store/x-wizer/bin/wizer"]);
    expect(WIZER_BIN_ENV).toBe("BOATRAMP_JCO_WIZER_BIN");
  });
});

describe("the completeness check", () => {
  test("handlers across modules register: the route table names each one", async () => {
    const dir = project({
      "src/index.ts": 'import "./orders.js";\nimport { handler } from "@boatramp/sdk";\nexport const health = handler({ route: "GET /health", authorize: "public" }, () => "ok");\n',
      "src/orders.ts":
        'import { handler } from "@boatramp/sdk";\nexport const create = handler({ route: "POST /orders", caller: "required", authorize: "role(staff)" }, () => "");\nexport const watch = handler({ route: "GET /orders/:id/events", authorize: "public", stream: true }, () => "");\n',
    });
    const r = await build({ projectDir: dir, checkOnly: true, ...quiet });
    expect(r.handlers.map((h) => [h.fn, h.route, h.methods, h.caller, h.authorize, h.stream, h.line])).toEqual([
      ["src/orders::create", "/orders", ["POST"], "required", "role(staff)", false, 2],
      ["src/orders::watch", "/orders/:id/events", ["GET"], "optional", "public", true, 3],
      ["src/index::health", "/health", ["GET"], "optional", "public", false, 3],
    ]);
  });

  test("a module the entry never imports: the build fails, naming it", async () => {
    const dir = project({
      "src/index.ts": 'import { handler } from "@boatramp/sdk";\nhandler({ route: "/a", authorize: "public" }, () => "a");\n',
      "src/admin.ts": 'import { handler } from "@boatramp/sdk";\nexport const purge = handler({ route: "POST /admin/purge", authorize: "public" }, () => "");\n',
    });
    const err = await build({ projectDir: dir, checkOnly: true, ...quiet }).catch((e) => e);
    expect(err).toBeInstanceOf(CompletenessError);
    expect(err.missing.map((m: { reason: string }) => m.reason)).toEqual(["not-imported"]);
    expect(err.message).toContain("1 declared handler is NOT registered");
    expect(err.message).toContain('src/admin.ts:2  purge = handler({ route: "POST /admin/purge" })');
    expect(err.message).toContain("src/admin.ts is never imported by the entry (src/index.ts)");
  });

  test("a route without authorize fails the build (the probe registers it), naming the route", async () => {
    const dir = project({
      "src/index.ts": 'import { handler } from "@boatramp/sdk";\nhandler({ route: "/a" }, () => "a");\n',
    });
    const err = await build({ projectDir: dir, checkOnly: true, ...quiet }).catch((e) => e);
    expect(err).toBeInstanceOf(Error);
    expect(String(err.message)).toContain('handler "/a": `authorize` is required');
  });

  test("a handler(...) that does not run at module load (inside a function): fails", async () => {
    const dir = project({
      "src/index.ts":
        'import { handler } from "@boatramp/sdk";\nhandler({ route: "/a", authorize: "public" }, () => "a");\nexport function registerLater() {\n  handler({ route: "/b", authorize: "public" }, () => "b");\n}\n',
    });
    const err = await build({ projectDir: dir, checkOnly: true, ...quiet }).catch((e) => e);
    expect(err).toBeInstanceOf(CompletenessError);
    expect(err.missing.map((m: { reason: string }) => m.reason)).toEqual(["did-not-run"]);
    expect(err.message).toContain('src/index.ts:4  handler({ route: "/b" })');
    expect(err.message).toContain("did not run when the component's modules were loaded");
  });

  test('a bare import tree-shaken under "sideEffects": false: fails (bundled, never registered)', async () => {
    const dir = project(
      {
        "src/index.ts": 'import "./orders.js";\nimport { handler } from "@boatramp/sdk";\nhandler({ route: "/a", authorize: "public" }, () => "a");\n',
        "src/orders.ts": 'import { handler } from "@boatramp/sdk";\nhandler({ route: "/orders", authorize: "public" }, () => "");\n',
      },
      { sideEffects: false },
    );
    const err = await build({ projectDir: dir, checkOnly: true, ...quiet }).catch((e) => e);
    expect(err).toBeInstanceOf(CompletenessError);
    expect(err.missing.map((m: { decl: { route: string } }) => m.decl.route)).toEqual(["/orders"]);
    expect(err.message).toContain("sideEffects");
  });

  test("a host call at module top level fails the probe with the import's name", async () => {
    const dir = project({
      "src/index.ts":
        'import { handler } from "@boatramp/sdk";\nimport * as sql from "@boatramp/sdk/sql";\nconst db = sql.open();\nhandler({ route: "/a", authorize: "public" }, () => String(db));\n',
    });
    const err = await build({ projectDir: dir, checkOnly: true, ...quiet }).catch((e) => e);
    expect(err).toBeInstanceOf(BuildError);
    expect(err.message).toContain("boatramp:handlers/sql-query.open was called while loading");
  });

  test("declared triggers reach the route table (what the manifest line carries)", async () => {
    const dir = project({
      "src/index.ts":
        'import { handler, trigger } from "@boatramp/sdk";\nexport const on = handler({ route: "POST /", authorize: "trigger", triggers: [trigger.cron("*/5 * * * *"), trigger.queue("jobs")] }, () => "");\n',
    });
    const r = await build({ projectDir: dir, checkOnly: true, ...quiet });
    expect(r.handlers.map((h) => h.triggers)).toEqual([
      [
        { on: "cron", schedule: "*/5 * * * *" },
        { on: "queue", channel: "jobs" },
      ],
    ]);
  });

  test("an entry with no handler and no raw export is refused", async () => {
    const dir = project({ "src/index.ts": "export const x = 1;\n" });
    await expect(build({ projectDir: dir, checkOnly: true, ...quiet })).rejects.toThrow(/registers no handler/);
  });
});

describe("a full build", () => {
  test("derived world, stamped requires + route table + usage markers", async () => {
    const dir = project({
      "src/index.ts": [
        'import { handler, json } from "@boatramp/sdk";',
        'import * as sql from "@boatramp/sdk/sql";',
        'import { col, relatedCount, select, vecLiteral } from "@boatramp/sdk/orm";',
        "void vecLiteral; // imported, never called: tree-shaken with its marker",
        'export const count = handler({ route: "GET /count", authorize: "public" }, () => {',
        "  const db = sql.open();",
        '  const q = select("o").column(relatedCount("l", col("l.o").eq(col("o.id"))));',
        '  return json({ n: db.queryOne("SELECT 1 AS n").int("n"), q: q.lower().exprs.length });',
        "});",
        'export const events = handler({ route: "GET /events", authorize: "public", stream: true }, () => "");',
      ].join("\n"),
    });
    const r = await build({ projectDir: dir, out: "c.wasm", ...quiet });
    expect(r.worldImports).toEqual(["boatramp:handlers/sql-query"]);
    expect(r.componentImports).toContain("boatramp:handlers/sql-query");
    expect(r.componentImports).not.toContain("boatramp:handlers/orm");
    expect(r.componentImports.filter((i) => i.startsWith("wasi:filesystem"))).toEqual([]);
    expect(r.requires).toEqual(["orm-subquery", "streaming"]);
    const bytes = new Uint8Array(readFileSync(join(dir, "c.wasm")));
    const lines = readTopLevelSections(bytes, SECTION).flatMap((s) => parseLines(new TextDecoder().decode(s)));
    expect(lines.filter((l) => l.derived)).toEqual([{ requires: ["orm-subquery", "streaming"], derived: true }]);
    expect(lines.filter((l) => l.handler).map((l) => [l.name, l.triggers, l.streaming])).toEqual([
      ["src/index::count", [{ on: "http", route: "GET /count" }], undefined],
      ["src/index::events", [{ on: "http", route: "GET /events" }], true],
    ]);
    const usage = new TextDecoder().decode(readTopLevelSections(bytes, "boatramp:sdk-usage")[0]);
    expect(usage).toBe(
      "\0BRREQ:orm-subquery\0\0BRREQ:streaming\0\0BRHANDLER:src/index::count\0\0BRHANDLER:src/index::events\0",
    );
  });

  test("tree-shaking decides value-level requires: an unused t.json kind adds no sql-json", async () => {
    const files = (useJson: boolean) => ({
      "src/index.ts": [
        'import { handler } from "@boatramp/sdk";',
        'import * as t from "@boatramp/sdk/columns";',
        'import { defineTable } from "@boatramp/sdk/orm";',
        `const T = defineTable("x", { id: t.int(), ${useJson ? "meta: t.json<{ a: number }>()" : "name: t.text()"} });`,
        'handler({ route: "/x", authorize: "public" }, () => String(T.columns.length));',
      ].join("\n"),
    });
    const without = await build({ projectDir: project(files(false)), out: "c.wasm", ...quiet });
    expect(without.requires).toEqual([]);
    const withJson = await build({ projectDir: project(files(true)), out: "c.wasm", ...quiet });
    expect(withJson.requires).toEqual(["sql-json"]);
  });

  test("entry points follow use: a consumer-only component exports ONLY messaging-handler", async () => {
    const dir = project({
      "src/index.ts": [
        'import { consumer } from "@boatramp/sdk";',
        'import * as kv from "@boatramp/sdk/kv";',
        'export const onOrder = consumer({ topic: "orders/*" }, (m) => { kv.open().set(m.topic, m.data); });',
        "consumer(() => {});",
      ].join("\n"),
    });
    const r = await build({ projectDir: dir, out: "c.wasm", ...quiet });
    expect(r.worldExports).toEqual(["boatramp:handlers/messaging-handler"]);
    // Only `store` is used: the atomics / batch modules (and their imports) are tree-shaken.
    expect(r.worldImports).toEqual(["wasi:keyvalue/store@0.2.0-draft"]);
    expect(r.requires).toEqual([]);
    const bytes = new Uint8Array(readFileSync(join(dir, "c.wasm")));
    const lines = readTopLevelSections(bytes, SECTION).flatMap((s) => parseLines(new TextDecoder().decode(s)));
    expect(lines.filter((l) => l.handler).map((l) => [l.name, l.triggers, l.handler?.consumer])).toEqual([
      ["src/index::onOrder", [{ on: "queue", channel: "orders/*" }], "orders/*"],
      ["src/index::consumer@4", undefined, ""],
    ]);
    // An HTTP-only component exports only the HTTP entry point; both kinds export both.
    const both = await build({
      projectDir: project({
        "src/index.ts":
          'import { consumer, handler } from "@boatramp/sdk";\nconsumer(() => {});\nhandler({ route: "/a", authorize: "public" }, () => "a");\n',
      }),
      out: "c.wasm",
      ...quiet,
    });
    expect(both.worldExports).toEqual(["wasi:http/incoming-handler@0.2.10", "boatramp:handlers/messaging-handler"]);
  });

  test("session and TCP entry points follow use too (and derive their requires)", async () => {
    const sess = await build({
      projectDir: project({
        "src/index.ts": 'import { session } from "@boatramp/sdk";\nimport * as s from "@boatramp/sdk/session";\nsession((i) => { for (const f of i.frames) s.send(f); });\n',
      }),
      out: "c.wasm",
      ...quiet,
    });
    expect(sess.worldExports).toEqual(["boatramp:handlers/session-handler"]);
    expect(sess.requires).toEqual(["session"]);
    const conn = await build({
      projectDir: project({
        "src/index.ts": 'import { tcpConnection } from "@boatramp/sdk";\ntcpConnection((c) => { for (const b of c.input) c.output.write(b); });\n',
      }),
      out: "c.wasm",
      ...quiet,
    });
    expect(conn.worldExports).toEqual(["boatramp:handlers/tcp-connection-handler"]);
    expect(conn.requires).toEqual(["tcp-listener"]);
    await expect(
      build({
        projectDir: project({
          "src/index.ts": 'import { session } from "@boatramp/sdk";\nsession(() => {});\nsession(() => {});\n',
        }),
        out: "c.wasm",
        ...quiet,
      }),
    ).rejects.toThrow("2 session(...) handlers");
  });

  test("a component that bundles the off-host test harness fails the build", async () => {
    await expect(
      build({
        projectDir: project({
          "src/index.ts":
            'import { handler } from "@boatramp/sdk";\nimport { host } from "@boatramp/sdk/testing";\nhandler({ route: "GET /", authorize: "public" }, (_c, r) => String(host(r) !== undefined));\n',
        }),
        out: "c.wasm",
        ...quiet,
      }),
    ).rejects.toThrow("imports @boatramp/sdk/testing");
  });

  test("an async consumer fails the build (the probe evaluates its registration)", async () => {
    const dir = project({
      "src/index.ts": 'import { consumer } from "@boatramp/sdk";\nconsumer(async () => { await 0; });\n',
    });
    await expect(build({ projectDir: dir, out: "c.wasm", ...quiet })).rejects.toThrow(/a consumer is synchronous/);
  });

  test("a separately-gated capability is imported (and required) only when used: blob listPage", async () => {
    const files = (page: boolean) => ({
      "src/index.ts": [
        'import { handler } from "@boatramp/sdk";',
        'import * as blob from "@boatramp/sdk/blob";',
        `handler({ route: "/x", authorize: "public" }, () => ${page ? 'blob.listPage("c").names.join()' : 'blob.container("c").getText("k")'});`,
      ].join("\n"),
    });
    const plain = await build({ projectDir: project(files(false)), out: "c.wasm", ...quiet });
    expect(plain.worldImports).not.toContain("boatramp:handlers/blob-list");
    expect(plain.requires).toEqual([]);
    const paged = await build({ projectDir: project(files(true)), out: "c.wasm", ...quiet });
    expect(paged.worldImports).toEqual(["boatramp:handlers/blob-list"]);
    expect(paged.requires).toEqual(["blob-list"]);
  });

  test("ephemeral publish is its own import: a producer that never calls it stays on messaging-producer", async () => {
    const files = (ephemeral: boolean) => ({
      "src/index.ts": [
        'import { handler } from "@boatramp/sdk";',
        'import * as messaging from "@boatramp/sdk/messaging";',
        `handler({ route: "/x", authorize: "public" }, () => ${
          ephemeral ? 'String(messaging.publishEphemeral("bus:presence", "typing"))' : '(messaging.publish("bus:orders", "1"), "ok")'
        });`,
      ].join("\n"),
    });
    // A plain producer: exactly the pre-0.18 import, no `messaging-ephemeral`, no new requirement —
    // so it keeps deploying on an older host.
    const plain = await build({ projectDir: project(files(false)), out: "c.wasm", ...quiet });
    expect(plain.componentImports).toContain("boatramp:handlers/messaging-producer");
    expect(plain.componentImports).not.toContain("boatramp:handlers/messaging-ephemeral");
    expect(plain.requires).toEqual([]);
    // An ephemeral-only producer imports only the new interface and requires its feature.
    const eph = await build({ projectDir: project(files(true)), out: "c.wasm", ...quiet });
    expect(eph.componentImports).toContain("boatramp:handlers/messaging-ephemeral");
    expect(eph.componentImports).not.toContain("boatramp:handlers/messaging-producer");
    expect(eph.requires).toEqual(["messaging-ephemeral"]);
  });

  test("an import outside the host WIT is refused", async () => {
    const dir = project({
      "src/index.ts":
        'import { handler } from "@boatramp/sdk";\nimport { x } from "boatramp:handlers/nope";\nhandler({ route: "/a", authorize: "public" }, () => String(x));\n',
    });
    await expect(build({ projectDir: dir, ...quiet })).rejects.toThrow(/boatramp:handlers\/nope.*not an interface/);
  });
});
