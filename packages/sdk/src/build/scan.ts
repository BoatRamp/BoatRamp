// The static half of the build-time completeness check: every `handler(...)` / `http(...)` /
// `consumer(...)` call
// (imported from `@boatramp/sdk`) DECLARED in the project's sources, with its file + line.
//
// TypeScript/JSX is transformed with esbuild first (with a source map, so a declaration is reported
// at the line the author wrote), then parsed with acorn.

import { readFileSync } from "node:fs";
import { extname } from "node:path";
import * as acorn from "acorn";
import * as walk from "acorn-walk";
import { transformSync } from "esbuild";
import { SourceMap } from "./sourcemap.js";

/** A `handler(...)`/`http(...)`/`consumer(...)` call found in a source file. */
export interface Declaration {
  /** Absolute path. */
  file: string;
  /** 1-based line of the call. */
  line: number;
  /** `handler`, `http`, `consumer`, `session`, `tcpConnection` or `service` (`connect.service`). */
  kind: Kind;
  /** The route literal, when the first argument is `{ route: "<literal>" }`. */
  route: string | undefined;
  /** A consumer's topic literal, when the first argument is `{ topic: "<literal>" }`. */
  topic?: string | undefined;
  /** The binding the call's result is assigned to (`const createOrder = handler(...)`), if any. */
  binding: string | undefined;
}

const SDK = "@boatramp/sdk";
/** `connect.service(svc, impl)` declares one handler per RPC of the service. */
const SDK_CONNECT = "@boatramp/sdk/connect";
type Kind = "handler" | "http" | "consumer" | "session" | "tcpConnection" | "service";
const KINDS = new Set<string>(["handler", "http", "consumer", "session", "tcpConnection"]);
const CONNECT_KINDS = new Set<string>(["service"]);

/** Whether a path is a source file the scan reads. */
export function isSourceFile(path: string): boolean {
  return /\.(?:[cm]?[jt]s|[jt]sx)$/.test(path) && !path.endsWith(".d.ts");
}

function loaderFor(path: string): "ts" | "tsx" | "jsx" | undefined {
  const ext = extname(path);
  if (ext === ".ts" || ext === ".mts" || ext === ".cts") return "ts";
  if (ext === ".tsx") return "tsx";
  if (ext === ".jsx") return "jsx";
  return undefined;
}

type Node = acorn.Node & Record<string, unknown>;

/** Scan one file's text. */
export function scanSource(file: string, source: string): Declaration[] {
  if (!source.includes(SDK)) return [];
  let code = source;
  let map: SourceMap | undefined;
  const loader = loaderFor(file);
  if (loader) {
    const r = transformSync(source, {
      loader,
      format: "esm",
      sourcemap: "external",
      sourcefile: file,
      target: "es2022",
      jsx: "preserve",
    });
    code = r.code;
    map = new SourceMap(JSON.parse(r.map));
  }
  let ast: acorn.Node;
  try {
    ast = acorn.parse(code, {
      ecmaVersion: "latest",
      sourceType: "module",
      locations: true,
      allowHashBang: true,
    });
  } catch (e) {
    throw new Error(`${file}: cannot parse for the handler scan: ${(e as Error).message}`);
  }

  // Local names bound to the SDK's `handler`/`http`, and namespace imports of the SDK.
  const locals = new Map<string, Kind>();
  // Namespace imports, each with the kinds its module declares.
  const namespaces = new Map<string, ReadonlySet<string>>();
  for (const stmt of (ast as unknown as { body: Node[] }).body) {
    if (stmt.type !== "ImportDeclaration") continue;
    const src = (stmt.source as { value: string }).value;
    const kinds = src === SDK ? KINDS : src === SDK_CONNECT ? CONNECT_KINDS : undefined;
    if (!kinds) continue;
    for (const spec of stmt.specifiers as Node[]) {
      if (spec.type === "ImportSpecifier") {
        const imported = spec.imported as { name?: string; value?: string };
        const name = imported.name ?? imported.value;
        if (name && kinds.has(name)) {
          locals.set((spec.local as { name: string }).name, name as Kind);
        }
      } else if (spec.type === "ImportNamespaceSpecifier") {
        namespaces.set((spec.local as { name: string }).name, kinds);
      }
    }
  }
  if (locals.size === 0 && namespaces.size === 0) return [];

  const out: Declaration[] = [];
  walk.ancestor(ast, {
    CallExpression(node: acorn.Node, _state: unknown, ancestors: acorn.Node[]) {
      const call = node as Node;
      const callee = call.callee as Node;
      let kind: Kind | undefined;
      if (callee.type === "Identifier") {
        kind = locals.get(callee.name as string);
      } else if (
        callee.type === "MemberExpression" &&
        !callee.computed &&
        (callee.object as Node).type === "Identifier" &&
        namespaces.has((callee.object as Node).name as string)
      ) {
        const prop = (callee.property as Node).name as string;
        if (namespaces.get((callee.object as Node).name as string)?.has(prop)) kind = prop as Kind;
      }
      if (!kind) return;
      const loc = (call as acorn.Node).loc as acorn.SourceLocation;
      const line = map ? (map.originalLine(loc.start.line, loc.start.column) ?? loc.start.line) : loc.start.line;
      let route: string | undefined;
      let topic: string | undefined;
      const first = (call.arguments as Node[])[0];
      if ((kind === "handler" || kind === "consumer") && first?.type === "ObjectExpression") {
        const want = kind === "handler" ? "route" : "topic";
        for (const p of first.properties as Node[]) {
          const key = p.key as Node | undefined;
          const value = p.value as Node | undefined;
          if (
            p.type === "Property" &&
            key &&
            (key.name === want || key.value === want) &&
            value?.type === "Literal" &&
            typeof value.value === "string"
          ) {
            if (kind === "handler") route = value.value;
            else topic = value.value;
          }
        }
      }
      let binding: string | undefined;
      const parent = ancestors[ancestors.length - 2] as Node | undefined;
      if (parent?.type === "VariableDeclarator" && (parent.id as Node).type === "Identifier") {
        binding = (parent.id as Node).name as string;
      }
      out.push({ file, line, kind, route, ...(kind === "consumer" ? { topic } : {}), binding });
    },
  });
  return out;
}

/** Scan one file from disk. */
export function scanFile(file: string): Declaration[] {
  return scanSource(file, readFileSync(file, "utf8"));
}
