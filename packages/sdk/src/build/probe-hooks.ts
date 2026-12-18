// Node module-customization hooks for the build probe: every `boatramp:*` / `wasi:*` specifier
// resolves to a generated stub module whose exports THROW when called. Loading a handler's
// modules must not call the host (handlers register at top level; host calls belong inside them),
// so a stub that is called fails the build with the offending name.

interface Data {
  /** Named imports per specifier, from the probe bundle's import statements. */
  names: Record<string, string[]>;
}

let names: Record<string, string[]> = {};

export function initialize(data: Data): void {
  names = data.names;
}

const SCHEME = "boatramp-stub:";

export async function resolve(
  specifier: string,
  context: unknown,
  next: (s: string, c: unknown) => Promise<unknown>,
): Promise<unknown> {
  if (/^(?:boatramp|wasi):/.test(specifier)) {
    return { url: SCHEME + encodeURIComponent(specifier), shortCircuit: true };
  }
  return next(specifier, context);
}

export async function load(
  url: string,
  context: unknown,
  next: (u: string, c: unknown) => Promise<unknown>,
): Promise<unknown> {
  if (!url.startsWith(SCHEME)) return next(url, context);
  const spec = decodeURIComponent(url.slice(SCHEME.length));
  const list = names[spec] ?? [];
  const body = [
    `const stub = (n) => { const f = function () { throw new Error(${JSON.stringify(
      `the host import ${spec}`,
    )} + "." + n + " was called while loading the component's modules at build time: call host capabilities inside a handler, not at module top level"); }; return new Proxy(f, { construct() { f(); } }); };`,
    ...list
      .filter((n) => n !== "default")
      .map((n, i) => `const s${i} = stub(${JSON.stringify(n)}); export { s${i} as ${JSON.stringify(n)} };`),
    `export default stub("default");`,
  ].join("\n");
  return { format: "module", source: body, shortCircuit: true };
}
