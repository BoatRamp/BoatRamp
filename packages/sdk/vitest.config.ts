import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const stub = (name: string) => fileURLToPath(new URL(`./test/stubs/${name}.ts`, import.meta.url));

// Unit tests run the TypeScript sources under Node with every host import (`boatramp:*`,
// `wasi:*`) resolved to an in-memory stub (test/stubs/), so a test drives the SDK exactly as a
// component would — minus the host.
export default defineConfig({
  resolve: {
    alias: [
      { find: /^boatramp:handlers\/sql-query$/, replacement: stub("sql-query") },
      { find: /^boatramp:handlers\/orm$/, replacement: stub("orm") },
      { find: /^boatramp:handlers\/tenancy$/, replacement: stub("tenancy") },
      { find: /^boatramp:handlers\/target-context$/, replacement: stub("target-context") },
      { find: /^wasi:cli\/environment@0\.2\.10$/, replacement: stub("environment") },
    ],
  },
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 300_000,
    hookTimeout: 300_000,
  },
});
