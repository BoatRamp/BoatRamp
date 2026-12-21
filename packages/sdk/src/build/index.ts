// `@boatramp/sdk/build` — the JavaScript/TypeScript component build `boatramp function build`
// runs for a project that depends on `@boatramp/sdk` (PLAN-first-party-ergonomic-sdk §3.3/§4.2).
//
//   1. PROBE: bundle the entry with esbuild, load it in Node with every `boatramp:*`/`wasi:*`
//      import stubbed, and read back the handlers that registered (with their call sites);
//   2. COMPLETENESS: every `handler(...)`/`http(...)` declared in the project's sources must have
//      registered — else the build FAILS, naming each one and why (never imported / did not run
//      at module load);
//   3. BUNDLE: esbuild, `boatramp:*`/`wasi:*` external, tree-shaken (the SDK is
//      `"sideEffects": false`);
//   4. WORLD: derive the component's world from the host imports that survived tree-shaking;
//   5. COMPONENTIZE: `jco componentize -d stdio` against that world (jco + ComponentizeJS pinned
//      through this package's dependencies; `-d stdio` drops `wasi:filesystem`, which the host
//      refuses for a route handler — SPIKES.md (b));
//   6. REQUIRES: map the component's actual imports + the usage markers left in the bundle through
//      the shared table (`./table.ts` ≡ the Rust SDK's `requires::TABLE`);
//   7. STAMP: append the route table and a derived `{"requires":[…],"derived":true}` line to the
//      component's `boatramp:function-manifest`, plus the surviving markers (NUL-delimited, the
//      same bytes the Rust SDK embeds) in a `boatramp:sdk-usage` section.

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, extname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";
import type { HandlerInfo, ManifestLine, Trigger } from "../manifest.js";
import { type Declaration, isSourceFile, scanFile } from "./scan.js";
import { HANDLER_MARKER_PREFIX, manifestSection, usageSection } from "./section.js";
import { deriveRequires, unversioned } from "./table.js";
import {
  CONSUMER_EXPORT,
  deriveWorld,
  HTTP_EXPORT,
  indexWit,
  SESSION_EXPORT,
  TCP_EXPORT,
  type WitSources,
  WORLD_NAME,
  WORLD_PACKAGE,
  writeWitTree,
} from "./wit.js";

/** The pinned toolchain (this package's exact dependencies). */
export const JCO_VERSION = "1.43.0";
export const COMPONENTIZE_JS_VERSION = "0.23.0";

/** Build options. */
export interface BuildOptions {
  /** The project directory (holds `package.json`). */
  projectDir: string;
  /** The entry module, relative to the project (default: `package.json` `boatramp.entry`/`main`, else a conventional name). */
  entry?: string;
  /** The output component (default: `<project>/<project-dir-name>.wasm`). */
  out?: string;
  /** Progress lines (default: stderr). */
  log?: (line: string) => void;
  /** Stop after the probe + completeness check (no component is produced): `--check`. */
  checkOnly?: boolean;
}

/** One registered handler (or consumer), as the route table records it. */
export interface RouteRow {
  fn: string;
  file: string;
  line: number;
  route: string | undefined;
  /** A consumer's topic pattern (`""` = the topic-less one, which takes what no pattern claims); absent for HTTP. */
  consumer?: string;
  /** A `session(...)` handler. */
  session?: boolean;
  /** A `tcpConnection(...)` handler. */
  tcp?: boolean;
  methods: string[];
  caller: string;
  authorize: string | undefined;
  stream: boolean;
  http: boolean;
  /** A federation subgraph route (`subgraph: true`). */
  subgraph?: boolean;
  /** The triggers the handler declares (granted at deploy). */
  triggers?: Trigger[];
}

/** What a build produced. */
export interface BuildResult {
  component: string;
  size: number;
  /** The host imports the derived world names. */
  worldImports: string[];
  /** The entry points the derived world exports (only those of the registered handler kinds). */
  worldExports: string[];
  /** Every interface the built component imports (unversioned). */
  componentImports: string[];
  requires: string[];
  markers: string[];
  handlers: RouteRow[];
  manifest: ManifestLine[];
}

/** A build failure with a user-facing message. */
export class BuildError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BuildError";
  }
}

/** The completeness check failed: declared handlers that did not register. */
export class CompletenessError extends BuildError {
  readonly missing: { decl: Declaration; reason: "not-imported" | "did-not-run" }[];

  constructor(message: string, missing: CompletenessError["missing"]) {
    super(message);
    this.name = "CompletenessError";
    this.missing = missing;
  }
}

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const require = createRequire(import.meta.url);

/** The WIT the build composes: the package's staged copies, else the in-repo sources. */
export function witSources(pkgDir: string = PKG_DIR): WitSources {
  const pick = (...cands: string[]): string | undefined => cands.find((c) => existsSync(c));
  const handlers = pick(join(pkgDir, "wit"), join(pkgDir, "../../crates/boatramp-handlers/wit"));
  const wasiDeps = pick(
    join(pkgDir, "sdk-wit/deps"),
    join(pkgDir, "../../crates/boatramp-sdk/sdk-wit/deps"),
  );
  if (!handlers || !existsSync(join(handlers, "world.wit")) || !wasiDeps) {
    throw new BuildError(
      `@boatramp/sdk: the packaged WIT is missing under ${pkgDir} (wit/ + sdk-wit/). ` +
        "Reinstall the package (or, in the boatramp repo, run `npm run stage-wit` in packages/sdk).",
    );
  }
  return { handlers, wasiDeps };
}

const ENTRY_CANDIDATES = [
  "src/index.ts",
  "src/index.js",
  "src/handler.ts",
  "src/handler.js",
  "handler.ts",
  "handler.js",
  "index.ts",
  "index.js",
];

function resolveEntry(projectDir: string, entry: string | undefined): string {
  if (entry) {
    const p = resolve(projectDir, entry);
    if (!existsSync(p)) throw new BuildError(`entry ${entry} does not exist`);
    return realpathSync(p);
  }
  const pkgPath = join(projectDir, "package.json");
  if (existsSync(pkgPath)) {
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
      boatramp?: { entry?: string };
      main?: string;
    };
    const named = pkg.boatramp?.entry ?? pkg.main;
    if (named) return resolveEntry(projectDir, named);
  }
  for (const c of ENTRY_CANDIDATES) {
    const p = join(projectDir, c);
    if (existsSync(p)) return realpathSync(p);
  }
  throw new BuildError(
    `no entry module: set "boatramp": { "entry": "…" } (or "main") in package.json, or create one of ${ENTRY_CANDIDATES.join(", ")}`,
  );
}

/** Keep the user's entry module evaluated even under a `"sideEffects": false` package.json. */
function keepEntry(entry: string): esbuild.Plugin {
  return {
    name: "boatramp-keep-entry",
    setup(b) {
      b.onResolve({ filter: /.*/ }, (args) =>
        args.kind === "import-statement" && resolve(args.resolveDir, args.path) === entry
          ? { path: entry, sideEffects: true }
          : undefined,
      );
    },
  };
}

const EXTERNAL = ["boatramp:*", "wasi:*"];

async function bundle(
  projectDir: string,
  entryFile: string,
  outfile: string,
  userEntry: string,
  probe: boolean,
): Promise<esbuild.Metafile> {
  try {
    const r = await esbuild.build({
      absWorkingDir: projectDir,
      entryPoints: [entryFile],
      outfile,
      bundle: true,
      format: "esm",
      platform: probe ? "node" : "neutral",
      mainFields: ["module", "main"],
      target: "es2022",
      external: EXTERNAL,
      treeShaking: true,
      minifySyntax: !probe,
      sourcemap: probe ? "inline" : false,
      metafile: true,
      logLevel: "silent",
      plugins: [keepEntry(userEntry)],
    });
    return r.metafile;
  } catch (e) {
    const errs = (e as { errors?: esbuild.Message[] }).errors;
    if (errs?.length) {
      const text = (await esbuild.formatMessages(errs, { kind: "error" })).join("\n");
      throw new BuildError(`bundling ${relative(projectDir, userEntry)} failed:\n${text}`);
    }
    throw e;
  }
}

/** Named imports per external specifier in an esbuild ESM output. */
export function externalImports(code: string): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  const re = /\bimport\s*(?:([\w$]+)\s*,?\s*)?(?:\{([^}]*)\}|\*\s*as\s+[\w$]+)?\s*from\s*["']((?:boatramp|wasi):[^"']+)["']|\bimport\s*["']((?:boatramp|wasi):[^"']+)["']/g;
  for (let m = re.exec(code); m; m = re.exec(code)) {
    const spec = (m[3] ?? m[4]) as string;
    const set = out.get(spec) ?? new Set<string>();
    if (m[1]) set.add("default");
    for (const part of (m[2] ?? "").split(",")) {
      const name = part.trim().split(/\s+as\s+/)[0]?.trim();
      if (name) set.add(name.replace(/^["']|["']$/g, ""));
    }
    out.set(spec, set);
  }
  return out;
}

/** The usage-marker tokens present in bundle text (escaped by esbuild, or raw NULs). */
export function bundleMarkers(code: string): string[] {
  const nul = String.raw`(?:\\0|\\x00|\\u0000|\u0000)`;
  const re = new RegExp(`${nul}BRREQ:([a-z0-9:-]+)${nul}`, "g");
  const out = new Set<string>();
  for (let m = re.exec(code); m; m = re.exec(code)) out.add(m[1] as string);
  return [...out].sort();
}

interface ProbeHandler {
  route: string;
  methods: string[];
  caller: string;
  authorize: string | undefined;
  stream: boolean;
  subgraph?: boolean;
  triggers?: Trigger[];
  name: string | undefined;
  catchAll: boolean;
  site: string | undefined;
}

/** `at x (file:///a/b.ts:12:3)` / `at file:///a/b.ts:12:3` → [absolute path, line]. */
export function parseSite(site: string | undefined): [string, number] | undefined {
  if (!site) return undefined;
  const m = /\(?((?:file:\/\/)?[^()\s]+):(\d+):(\d+)\)?\s*$/.exec(site);
  if (!m) return undefined;
  let p = m[1] as string;
  if (p.startsWith("file://")) p = fileURLToPath(p);
  return [p, Number(m[2])];
}

interface ProbeSingleton {
  kind: "session" | "tcp";
  name: string | undefined;
  site: string | undefined;
}

interface ProbeConsumer {
  topic: string | undefined;
  name: string | undefined;
  site: string | undefined;
}

function runProbe(
  projectDir: string,
  probeOut: string,
  namesFile: string,
): ProbeHandler[] & { exports?: string[]; consumers?: ProbeConsumer[]; singletons?: ProbeSingleton[] } {
  const runner = join(dirname(fileURLToPath(import.meta.url)), "probe-runner.js");
  const r = spawnSync(process.execPath, ["--enable-source-maps", runner, probeOut, namesFile], {
    cwd: projectDir,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  let parsed: {
    ok: boolean;
    handlers?: ProbeHandler[];
    consumers?: ProbeConsumer[];
    singletons?: ProbeSingleton[];
    exports?: string[];
    error?: string;
  };
  try {
    parsed = JSON.parse(r.stdout);
  } catch {
    throw new BuildError(
      `loading the component's modules (build probe) failed:\n${r.stderr || r.stdout || `exit ${r.status}`}`,
    );
  }
  if (!parsed.ok) {
    throw new BuildError(`loading the component's modules (build probe) failed:\n${parsed.error}`);
  }
  const hs = (parsed.handlers ?? []) as ProbeHandler[] & {
    exports?: string[];
    consumers?: ProbeConsumer[];
    singletons?: ProbeSingleton[];
  };
  hs.exports = parsed.exports ?? [];
  hs.consumers = parsed.consumers ?? [];
  hs.singletons = parsed.singletons ?? [];
  return hs;
}

const SKIP_DIRS = new Set(["node_modules", "dist", "build", "out", "coverage", "target", "test", "tests", "__tests__"]);

function projectSources(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir).sort()) {
    if (name.startsWith(".")) continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) {
      if (!SKIP_DIRS.has(name)) projectSources(p, out);
    } else if (isSourceFile(name) && !/\.(?:test|spec|config)\.[cm]?[jt]sx?$/.test(name)) {
      out.push(realpathSync(p));
    }
  }
  return out;
}

function describe(d: Declaration, projectDir: string): string {
  const where = `${relative(projectDir, d.file)}:${d.line}`;
  const what =
    d.kind === "http"
      ? "http(...)"
      : d.kind === "consumer"
        ? `consumer(${d.topic === undefined ? "" : `{ topic: ${JSON.stringify(d.topic)} }, `}…)`
        : d.kind === "session" || d.kind === "tcpConnection"
          ? `${d.kind}(…)`
        : d.kind === "service"
          ? "connect.service(…)"
        : `handler({ route: ${d.route === undefined ? "…" : JSON.stringify(d.route)} })`;
  return `${where}  ${d.binding ? `${d.binding} = ` : ""}${what}`;
}

/** The completeness check (exported for tests). */
export function checkCompleteness(
  projectDir: string,
  entry: string,
  declared: Declaration[],
  bundled: ReadonlySet<string>,
  sites: [string, number][],
): void {
  const pool = new Map<string, number>();
  for (const [f, l] of sites) pool.set(`${f}:${l}`, (pool.get(`${f}:${l}`) ?? 0) + 1);
  const missing: CompletenessError["missing"] = [];
  for (const d of declared) {
    const key = `${d.file}:${d.line}`;
    const n = pool.get(key) ?? 0;
    if (n > 0) pool.set(key, n - 1);
    else missing.push({ decl: d, reason: bundled.has(d.file) ? "did-not-run" : "not-imported" });
  }
  if (missing.length === 0) return;
  const entryRel = relative(projectDir, entry);
  const lines = [
    `handler registration check failed: ${missing.length} declared handler${missing.length === 1 ? " is" : "s are"} NOT registered — the router would never dispatch to ${missing.length === 1 ? "it" : "them"}:`,
  ];
  for (const { decl, reason } of missing) {
    lines.push(`  - ${describe(decl, projectDir)}`);
    const file = relative(projectDir, decl.file);
    if (reason === "not-imported") {
      lines.push(
        `      ${file} is never imported by the entry (${entryRel}): import it (e.g. \`import "./${basename(file, extname(file))}.js";\`) so its handlers register`,
      );
    } else {
      lines.push(
        "      the call did not run when the component's modules were loaded. A handler registers when its module is",
        "      evaluated, so declare it at module top level — not inside a function or behind a condition — and make",
        "      sure its module is not tree-shaken (a `\"sideEffects\": false` package.json drops a bare `import \"./x.js\"`).",
      );
    }
  }
  throw new CompletenessError(lines.join("\n"), missing);
}

/**
 * The env var naming a `wizer` pre-initializer for jco to run inside ComponentizeJS
 * (`jco componentize --wizer-bin`) — the same one `boatramp function build` honours for a raw JS
 * project. Unset ⇒ npm's own prebuilt. NixOS cannot exec that prebuilt (a generic-Linux
 * dynamically-linked ELF), so the repo's Linux `nix develop` shell points it at a patched copy of
 * the SAME pinned wizer (`jcoWizer` in flake.nix).
 */
export const WIZER_BIN_ENV = "BOATRAMP_JCO_WIZER_BIN";

/** The `jco componentize` arguments: `-d stdio`, plus `--wizer-bin` when [`WIZER_BIN_ENV`] is set. */
export function componentizeArgs(
  bundle: string,
  witDir: string,
  out: string,
  env: NodeJS.ProcessEnv = process.env,
): string[] {
  const args = ["componentize", bundle, "--wit", witDir, "-n", `${WORLD_PACKAGE}/${WORLD_NAME}`, "-d", "stdio", "-o", out];
  const wizer = env[WIZER_BIN_ENV];
  if (wizer) args.push("--wizer-bin", wizer);
  return args;
}

/** The pinned jco's CLI (resolved from this package, like any of its dependencies). */
function jcoBin(): string {
  for (const dir of require.resolve.paths("@bytecodealliance/jco") ?? []) {
    const pkg = join(dir, "@bytecodealliance/jco/package.json");
    if (!existsSync(pkg)) continue;
    const meta = JSON.parse(readFileSync(pkg, "utf8")) as {
      version: string;
      bin: Record<string, string>;
    };
    if (meta.version !== JCO_VERSION) {
      throw new BuildError(
        `@bytecodealliance/jco ${meta.version} resolved, but @boatramp/sdk pins ${JCO_VERSION}: reinstall (npm ci)`,
      );
    }
    return join(dirname(pkg), meta.bin.jco as string);
  }
  throw new BuildError("@bytecodealliance/jco is not installed: run npm install");
}

function runJco(args: string[], cwd: string): string {
  const r = spawnSync(process.execPath, [jcoBin(), ...args], {
    cwd,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  const out = `${r.stdout ?? ""}${r.stderr ?? ""}`;
  if (r.status !== 0) throw new BuildError(`jco ${args[0]} failed (exit ${r.status}):\n${out}`);
  return out;
}

/** The `import`/`export` interface names of a component's world, as `jco wit` prints them. */
export function componentWorld(witText: string): { imports: string[]; exports: string[] } {
  const imports = new Set<string>();
  const exports = new Set<string>();
  const re = /^\s*(import|export)\s+([a-z0-9-]+:[a-z0-9-]+\/[a-z0-9-]+(?:@[0-9A-Za-z.+-]+)?)\s*;/gm;
  for (let m = re.exec(witText); m; m = re.exec(witText)) {
    (m[1] === "import" ? imports : exports).add(m[2] as string);
  }
  return { imports: [...imports].sort(), exports: [...exports].sort() };
}

function fnName(rel: string, name: string): string {
  return `${rel.replace(/\.[^./]+$/, "").split(sep).join("/")}::${name}`;
}

/** Build a JS/TS project to a stamped component. */
export async function build(opts: BuildOptions): Promise<BuildResult> {
  const projectDir = realpathSync(resolve(opts.projectDir));
  const log = opts.log ?? ((l: string) => process.stderr.write(`${l}\n`));
  const entry = resolveEntry(projectDir, opts.entry);
  const buildDir = join(projectDir, ".boatramp", "build");
  mkdirSync(buildDir, { recursive: true });
  const rel = (p: string) => relative(projectDir, p);

  // ---- 1. probe --------------------------------------------------------------------------------
  const probeEntry = join(buildDir, "probe-entry.mjs");
  writeFileSync(
    probeEntry,
    `export * as user from ${JSON.stringify(entry)};\nexport { registered, registeredConsumers, registeredSessions, registeredTcpConnections } from "@boatramp/sdk";\n`,
  );
  const probeOut = join(buildDir, "probe.mjs");
  const probeMeta = await bundle(projectDir, probeEntry, probeOut, entry, true);
  const names = externalImports(readFileSync(probeOut, "utf8"));
  const namesFile = join(buildDir, "probe-imports.json");
  writeFileSync(
    namesFile,
    JSON.stringify(Object.fromEntries([...names].map(([k, v]) => [k, [...v]]))),
  );
  const probed = runProbe(projectDir, probeOut, namesFile);
  const userExports = probed.exports ?? [];
  const consumers = probed.consumers ?? [];
  const singletons = probed.singletons ?? [];
  for (const kind of ["session", "tcp"] as const) {
    const n = singletons.filter((x) => x.kind === kind).length;
    if (n > 1) {
      throw new BuildError(`${n} ${kind === "tcp" ? "tcpConnection" : "session"}(...) handlers: a component has at most one`);
    }
  }

  // The off-host test simulation (`@boatramp/sdk/testing`) marks requests as host-delivered: it must
  // never reach a component.
  if (Object.keys(probeMeta.inputs).some((p) => /@boatramp[\\/]sdk[\\/](?:dist|src)[\\/]testing\.[jt]s$/.test(p) || /packages[\\/]sdk[\\/](?:dist|src)[\\/]testing\.[jt]s$/.test(p))) {
    throw new BuildError(
      "the component imports @boatramp/sdk/testing (the off-host test harness): import it only from tests, never from handler code",
    );
  }

  // ---- 2. completeness -------------------------------------------------------------------------
  const bundled = new Set(
    Object.keys(probeMeta.inputs)
      .map((p) => resolve(projectDir, p))
      .filter((p) => existsSync(p))
      .map((p) => realpathSync(p))
      .filter((p) => p.startsWith(projectDir + sep) && !p.includes(`${sep}node_modules${sep}`) && !p.startsWith(buildDir) && isSourceFile(p)),
  );
  const files = new Set([...bundled, ...projectSources(projectDir)]);
  const declared = [...files].flatMap((f) => scanFile(f));
  const sites = [...probed.map((h) => h.site), ...consumers.map((c) => c.site), ...singletons.map((x) => x.site)]
    .map((s) => parseSite(s))
    .filter((s): s is [string, number] => s !== undefined);
  checkCompleteness(projectDir, entry, declared, bundled, sites);

  const catchAll = probed.filter((h) => h.catchAll);
  if (catchAll.length > 1) {
    throw new BuildError(`${catchAll.length} http(...) handlers: a single-function component has exactly one`);
  }
  if (catchAll.length === 1 && probed.length > 1) {
    throw new BuildError(
      "http(...) (receives every request) is mixed with handler(...) routes: use only handler({ route }) in a routed component",
    );
  }
  const topicless = consumers.filter((c) => c.topic === undefined).length;
  if (topicless > 1) {
    throw new BuildError(
      `${topicless} consumer(...) calls without a topic: at most one receives what no topic pattern claims`,
    );
  }
  const raw = probed.length === 0 && consumers.length === 0 && singletons.length === 0;
  if (raw && !userExports.includes("incomingHandler")) {
    throw new BuildError(
      `${rel(entry)} registers no handler: declare one with handler({ route }, fn), consumer(fn), session(fn) or tcpConnection(fn) from "@boatramp/sdk" (or export a raw \`incomingHandler\`)`,
    );
  }
  if (!raw && userExports.includes("incomingHandler")) {
    throw new BuildError(
      `${rel(entry)} both exports a raw \`incomingHandler\` and registers SDK handlers: use one or the other`,
    );
  }
  if (consumers.length > 0 && userExports.includes("messagingHandler")) {
    throw new BuildError(
      `${rel(entry)} both exports a raw \`messagingHandler\` and registers consumer(...)s: use one or the other`,
    );
  }

  // The route table: one row per registered handler, named from its declaration.
  const declBySite = new Map(declared.map((d) => [`${d.file}:${d.line}`, d]));
  const used = new Set<string>();
  const handlers: RouteRow[] = probed.map((h, i) => {
    const site = parseSite(h.site);
    const decl = site ? declBySite.get(`${site[0]}:${site[1]}`) : undefined;
    const file = site ? rel(site[0]) : rel(entry);
    const line = site?.[1] ?? 0;
    let fn = fnName(file, h.name ?? decl?.binding ?? `${h.catchAll ? "http" : "handler"}@${line || i}`);
    if (used.has(fn)) fn = `${fn}@${line || i}`;
    used.add(fn);
    return {
      fn,
      file,
      line,
      route: h.catchAll ? undefined : h.route,
      methods: h.methods,
      caller: h.caller,
      authorize: h.authorize,
      stream: h.stream,
      http: h.catchAll,
      ...(h.subgraph ? { subgraph: true } : {}),
      ...(h.triggers && h.triggers.length > 0 ? { triggers: h.triggers } : {}),
    };
  });
  consumers.forEach((c, i) => {
    const site = parseSite(c.site);
    const decl = site ? declBySite.get(`${site[0]}:${site[1]}`) : undefined;
    const file = site ? rel(site[0]) : rel(entry);
    const line = site?.[1] ?? 0;
    let fn = fnName(file, c.name ?? decl?.binding ?? `consumer@${line || i}`);
    if (used.has(fn)) fn = `${fn}@${line || i}`;
    used.add(fn);
    handlers.push({
      fn,
      file,
      line,
      route: undefined,
      consumer: c.topic ?? "",
      methods: [],
      caller: "optional",
      authorize: undefined,
      stream: false,
      http: false,
    });
  });
  singletons.forEach((x, i) => {
    const site = parseSite(x.site);
    const decl = site ? declBySite.get(`${site[0]}:${site[1]}`) : undefined;
    const file = site ? rel(site[0]) : rel(entry);
    const line = site?.[1] ?? 0;
    let fn = fnName(file, x.name ?? decl?.binding ?? `${x.kind}@${line || i}`);
    if (used.has(fn)) fn = `${fn}@${line || i}`;
    used.add(fn);
    handlers.push({
      fn,
      file,
      line,
      route: undefined,
      ...(x.kind === "session" ? { session: true } : { tcp: true }),
      methods: [],
      caller: "optional",
      authorize: undefined,
      stream: false,
      http: false,
    });
  });
  log(
    raw
      ? `${rel(entry)}: a raw incomingHandler (no SDK handlers)`
      : `handlers: ${handlers.length} registered — every declared handler is present`,
  );
  for (const h of handlers) {
    if (h.session || h.tcp) {
      log(`  ${(h.session ? "session" : "tcp").padEnd(8)} ${"(entry point)".padEnd(24)} ${h.fn}  ${h.file}:${h.line}`);
      continue;
    }
    if (h.consumer !== undefined) {
      log(`  ${"consume".padEnd(8)} ${(h.consumer === "" ? "(any topic)" : h.consumer).padEnd(24)} ${h.fn}  ${h.file}:${h.line}`);
      continue;
    }
    log(
      `  ${(h.methods.length ? h.methods.join(",") : "*").padEnd(8)} ${(h.route ?? "(every request)").padEnd(24)} ${h.fn}  ${h.file}:${h.line}${h.caller === "required" ? "  caller=required" : ""}${h.authorize ? `  authorize=${h.authorize}` : ""}${h.stream ? "  stream" : ""}`,
    );
  }
  if (opts.checkOnly) {
    return {
      component: "",
      size: 0,
      worldImports: [],
      worldExports: [],
      componentImports: [],
      requires: [],
      markers: [],
      handlers,
      manifest: [],
    };
  }

  // ---- 3. bundle -------------------------------------------------------------------------------
  const mainEntry = join(buildDir, "entry.mjs");
  // The entry exposes exactly the registered kinds' entry points: `serve()` wires the HTTP export
  // (the runtime's fetch event) only when an HTTP handler registered, `messagingHandler` only when
  // a consumer did.
  const httpKinds = probed.length > 0;
  const consumerKinds = consumers.length > 0;
  const sessionKinds = singletons.some((x) => x.kind === "session");
  const tcpKinds = singletons.some((x) => x.kind === "tcp");
  writeFileSync(
    mainEntry,
    raw
      ? `export * from ${JSON.stringify(entry)};\n`
      : [
          `import ${JSON.stringify(entry)};`,
          ...(httpKinds ? ['import { serve } from "@boatramp/sdk";', "serve();"] : []),
          ...(consumerKinds ? ['export { messagingHandler } from "@boatramp/sdk";'] : []),
          ...(sessionKinds ? ['export { sessionHandler } from "@boatramp/sdk";'] : []),
          ...(tcpKinds ? ['export { tcpConnectionHandler } from "@boatramp/sdk";'] : []),
          "",
        ].join("\n"),
  );
  const bundleOut = join(buildDir, "bundle.js");
  await bundle(projectDir, mainEntry, bundleOut, entry, false);
  const code = readFileSync(bundleOut, "utf8");

  // ---- 4. world --------------------------------------------------------------------------------
  const sources = witSources();
  const index = indexWit([sources.handlers, sources.wasiDeps]);
  const specifiers = [...externalImports(code).keys()].sort();
  const unknown = specifiers.filter((s) => !index.interfaces.has(s));
  if (unknown.length > 0) {
    throw new BuildError(
      `the bundle imports ${unknown.map((u) => JSON.stringify(u)).join(", ")}, which ${unknown.length === 1 ? "is not an interface" : "are not interfaces"} of the host WIT this SDK ships (boatramp:handlers/<interface>, or a versioned wasi:<pkg>/<interface>@0.2.10)`,
    );
  }
  const exports = raw || httpKinds ? [HTTP_EXPORT] : [];
  if (consumerKinds) exports.push(CONSUMER_EXPORT);
  if (sessionKinds) exports.push(SESSION_EXPORT);
  if (tcpKinds) exports.push(TCP_EXPORT);
  const world = deriveWorld(specifiers, exports);
  const witDir = join(buildDir, "wit");
  writeWitTree(witDir, sources, world);
  log(
    `world: ${specifiers.length ? specifiers.join(", ") : "(no host capabilities)"} + export ${exports.map((e) => e.replace(/@.*$/, "")).join(", ")}`,
  );

  // ---- 5. componentize -------------------------------------------------------------------------
  const out = resolve(projectDir, opts.out ?? `${basename(projectDir)}.wasm`);
  const unstamped = join(buildDir, "component.wasm");
  const jcoOut = runJco(componentizeArgs(bundleOut, witDir, unstamped), projectDir);
  if (jcoOut.includes("Falling back to componentize-js")) {
    throw new BuildError(
      `jco fell back to an older componentize-js — the WIT's WASI version regressed below 0.2.10:\n${jcoOut}`,
    );
  }

  // ---- 6. requires -----------------------------------------------------------------------------
  const cw = componentWorld(runJco(["wit", unstamped], projectDir));
  const imports = new Set(cw.imports.map(unversioned));
  const functions = new Set<string>();
  for (const id of cw.imports) {
    const fns = index.interfaces.get(id) ?? index.interfaces.get(unversioned(id)) ?? [];
    for (const f of fns) functions.add(`${unversioned(id)}#${f}`);
  }
  const markers = new Set(bundleMarkers(code));
  if (handlers.some((h) => h.stream)) markers.add("streaming");
  const requires = deriveRequires({
    imports,
    functions,
    exports: new Set(cw.exports.map(unversioned)),
    markers,
  });

  // ---- 7. stamp --------------------------------------------------------------------------------
  const lines: ManifestLine[] = handlers.map((h) => {
    if (h.session || h.tcp) {
      return {
        name: h.fn,
        handler: { fn: h.fn, file: h.file, line: h.line, ...(h.session ? { session: true } : { tcp: true }) },
      };
    }
    if (h.consumer !== undefined) {
      return {
        name: h.fn,
        ...(h.consumer === "" ? {} : { triggers: [{ on: "queue", channel: h.consumer } as Trigger] }),
        handler: { fn: h.fn, file: h.file, line: h.line, consumer: h.consumer },
      };
    }
    const triggers: Trigger[] | undefined = h.http
      ? undefined
      : h.methods.length === 0
        ? [{ on: "http", route: h.route as string }]
        : h.methods.map((m) => ({ on: "http", route: `${m} ${h.route}` }) as Trigger);
    const info: HandlerInfo = {
      fn: h.fn,
      file: h.file,
      line: h.line,
      ...(h.http ? { http: true } : { route: h.route, methods: h.methods }),
      caller: h.caller,
    };
    // The declared triggers ride on the same line (a function deploy registers each only when
    // its config grants it).
    const all = [...(triggers ?? []), ...(h.triggers ?? [])];
    return {
      name: h.fn,
      ...(all.length > 0 ? { triggers: all } : {}),
      ...(h.stream ? { streaming: true } : {}),
      ...(h.subgraph ? { subgraph: true } : {}),
      ...(h.authorize ? { authorize: h.authorize } : {}),
      handler: info,
    };
  });
  const derived: ManifestLine = { requires, derived: true };
  const usage = [
    ...[...markers].sort().map((t) => `\0BRREQ:${t}\0`),
    ...handlers.map((h) => `${HANDLER_MARKER_PREFIX}${h.fn}\0`),
  ];
  const base = readFileSync(unstamped);
  const parts = [
    base,
    ...(lines.length ? [manifestSection(lines)] : []),
    manifestSection([derived]),
    ...(usage.length ? [usageSection(usage)] : []),
  ];
  const total = parts.reduce((n, p) => n + p.length, 0);
  const stamped = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    stamped.set(p, at);
    at += p.length;
  }
  writeFileSync(out, stamped);
  // The stamped output must still be a valid component.
  runJco(["wit", out], projectDir);
  log(`requires: ${requires.length ? requires.join(", ") : "(none)"}`);
  log(`built ${rel(out)} (${(stamped.length / 1024 / 1024).toFixed(1)} MiB)`);

  return {
    component: out,
    size: stamped.length,
    worldImports: specifiers,
    worldExports: exports,
    componentImports: [...imports].sort(),
    requires,
    markers: [...markers].sort(),
    handlers,
    manifest: [...lines, derived],
  };
}
