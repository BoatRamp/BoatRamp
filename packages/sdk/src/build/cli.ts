#!/usr/bin/env node
// `boatramp-sdk-build` — the JS/TS component build (what `boatramp function build` runs for a
// project that depends on `@boatramp/sdk`). Progress goes to stderr; with `--json`, the result —
// or the failure, `{"error": "...", "kind": "..."}` — is printed to stdout as one JSON object (the
// caller reports the error, so it is not also printed to stderr).
//
//   boatramp-sdk-build [--project <dir>] [--entry <file>] [--out <file.wasm>] [--check] [--json]
//
// `--check` stops after the probe and the handler-registration completeness check.

import { build, BuildError } from "./index.js";

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

const json = process.argv.includes("--json");
try {
  const r = await build({
    projectDir: arg("--project") ?? process.cwd(),
    entry: arg("--entry"),
    out: arg("--out"),
    checkOnly: process.argv.includes("--check"),
  });
  if (json) process.stdout.write(`${JSON.stringify(r)}\n`);
} catch (e) {
  if (e instanceof BuildError) {
    if (json) process.stdout.write(`${JSON.stringify({ error: e.message, kind: e.name })}\n`);
    else process.stderr.write(`error: ${e.message}\n`);
    process.exit(1);
  }
  throw e;
}
