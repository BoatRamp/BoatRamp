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
      { find: /^wasi:logging\/logging$/, replacement: stub("logging") },
      { find: /^boatramp:handlers\/run$/, replacement: stub("run") },
      { find: /^boatramp:handlers\/session$/, replacement: stub("session") },
      { find: /^boatramp:handlers\/(?:tcp-egress|tcp-connection-context)$/, replacement: stub("tcp") },
      {
        find: /^boatramp:handlers\/(?:dns-resolve|dns-publish|tenant-secrets|sealed-state|capability-minter|blob-upload|egress-register|admin)$/,
        replacement: stub("misc"),
      },
      { find: /^boatramp:handlers\/migrate-ddl$/, replacement: stub("migrate-ddl") },
      { find: /^boatramp:handlers\/messaging-producer$/, replacement: stub("messaging-producer") },
      { find: /^boatramp:handlers\/messaging-ephemeral$/, replacement: stub("messaging-ephemeral") },
      { find: /^boatramp:handlers\/messaging-stats$/, replacement: stub("messaging-stats") },
      { find: /^boatramp:handlers\/http-egress$/, replacement: stub("http-egress") },
      { find: /^boatramp:handlers\/email-sender$/, replacement: stub("email-sender") },
      { find: /^boatramp:handlers\/invoke$/, replacement: stub("invoke") },
      { find: /^boatramp:handlers\/graphql$/, replacement: stub("graphql") },
      { find: /^boatramp:handlers\/blob-list$/, replacement: stub("blobstore") },
      { find: /^wasi:keyvalue\/store@0\.2\.0-draft$/, replacement: stub("keyvalue-store") },
      { find: /^wasi:keyvalue\/atomics@0\.2\.0-draft$/, replacement: stub("keyvalue-atomics") },
      { find: /^wasi:keyvalue\/batch@0\.2\.0-draft$/, replacement: stub("keyvalue-batch") },
      { find: /^wasi:blobstore\/(?:blobstore|container|types)@0\.2\.0-draft$/, replacement: stub("blobstore") },
    ],
  },
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 300_000,
    hookTimeout: 300_000,
  },
});
