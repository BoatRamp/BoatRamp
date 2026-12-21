// The build probe (run by `boatramp function build` in a child `node --enable-source-maps`):
// load the probe bundle with the host imports stubbed, and report the handlers and consumers that
// registered (with their call sites, mapped back to the original sources) and the entry's exports.
//   node probe-runner.js <probe.mjs> <names.json>

import { readFileSync } from "node:fs";
import { register } from "node:module";
import { pathToFileURL } from "node:url";

const [bundle, namesFile] = process.argv.slice(2) as [string, string];
const names = JSON.parse(readFileSync(namesFile, "utf8")) as Record<string, string[]>;
register(new URL("./probe-hooks.js", import.meta.url), { data: { names } });
(globalThis as Record<symbol, unknown>)[Symbol.for("boatramp.sdk.probe")] = true;

interface Def {
  route: string;
  methods: readonly string[];
  caller: string;
  authorize: string | undefined;
  stream: boolean;
  name: string | undefined;
  subgraph?: boolean;
  triggers?: readonly Record<string, unknown>[];
  catchAll: boolean;
  site: string | undefined;
}

try {
  const m = (await import(pathToFileURL(bundle).href)) as {
    registered: () => readonly Def[];
    registeredConsumers: () => readonly { topic: string | undefined; name: string | undefined; site: string | undefined }[];
    registeredSessions: () => readonly { name: string | undefined; site: string | undefined }[];
    registeredTcpConnections: () => readonly { name: string | undefined; site: string | undefined }[];
    user: Record<string, unknown>;
  };
  const handlers = m.registered().map((d) => ({
    route: d.route,
    methods: [...d.methods],
    caller: d.caller,
    authorize: d.authorize,
    stream: d.stream,
    name: d.name,
    subgraph: d.subgraph === true,
    triggers: [...(d.triggers ?? [])],
    catchAll: d.catchAll,
    site: d.site,
  }));
  const consumers = m.registeredConsumers().map((c) => ({ topic: c.topic, name: c.name, site: c.site }));
  const entries = (kind: string, defs: readonly { name: string | undefined; site: string | undefined }[]) =>
    defs.map((d) => ({ kind, name: d.name, site: d.site }));
  const singletons = [
    ...entries("session", m.registeredSessions()),
    ...entries("tcp", m.registeredTcpConnections()),
  ];
  process.stdout.write(JSON.stringify({ ok: true, handlers, consumers, singletons, exports: Object.keys(m.user) }));
} catch (e) {
  const err = e as Error;
  process.stdout.write(JSON.stringify({ ok: false, error: err.stack ?? String(err) }));
}
