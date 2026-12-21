# boatramp-sdk — P0 spike outcomes

Crate-local design notes for PLAN-first-party-ergonomic-sdk §6 P0. They record what was run,
what happened, and what follows for the `requires` derivation (D3, plan §3.3) and the P1 design.
Environment: rustc 1.99.1, wit-bindgen 0.46.0, wasm-tools 1.261.0, jco 1.25.2 (which falls back to
componentize-js 0.19.3 for WASI packages older than 0.2.10), esbuild 0.28.2, Node 24.21.0, and a
debug `boatramp` node built from this branch. The throwaway spike projects lived in a scratch
directory; the commands are reproduced below.

## Summary

| # | Question | Outcome | Consequence |
|---|---|---|---|
| a | Does the Rust component drop imported-but-unused interfaces and functions? | **Yes**, at interface **and** function level, in every profile. | Plan §3.3 primary mechanism (read the final component's imports) works for Rust. Fallback A is not needed. |
| b | Does ComponentizeJS drop them? | **No.** Every world import is kept, and StarlingMonkey adds its own (`wasi:filesystem`, terminals, stdin/stdout). | JS **needs** Fallback B: esbuild bundle, then derive the world, then `jco componentize -d stdio`. |
| c | Do usage markers survive only in reachable code? | **Yes**, in Rust (release LTO + `opt-level="s"`, release without LTO, dev) and in a minified esbuild bundle. | Value-level tokens can be derived from markers in both languages. |
| d | Does wit-bindgen 0.46 accept several `path`s? | **Yes**, but **order matters**: `["wit", "sdk-wit"]`. | No merged `OUT_DIR` tree is needed. |
| e | Is Cargo `include` of a gitignored dir clean under `cargo publish --dry-run`? | Packaged: **yes**. Clean: **no**. cargo treats the included, uncommitted files as dirty. | `just publish` passes a guarded `--allow-dirty` for `boatramp-sdk` only. The published `.cargo_vcs_info.json` says `"dirty": true`. |
| f | StarlingMonkey: sync or async handlers? `jco guest-types`? | **Async works.** Both an `async handle()` export and the fetch-event API resolve. `guest-types` works. | The P1 JS API may return a `Promise`. Typings are generated at pack time. |
| g | Handler auto-collection on wasm32-wasip2? | `inventory` 0.3.27 **works**. `linkme` 0.3.40 **does not compile** for the target. | Auto-collection through `inventory`. The owner amended D4: handlers auto-collect (no `export_handlers!` list), guarded by a build-time completeness check (P1). |
| h | Can a component expose ONLY the entry points its code uses (P2, owner decision)? | **Yes, in both languages.** Rust: the export a component exposes is decided by the `component-type` worlds in its core module, and `wit-component` ignores any core export no world declares — so each handler macro embeds its own entry-point world. JS: the derived world names only the exports of the registered handler kinds. | Implemented. No "always all entry points" fallback. |

## (a) Rust: import pruning

We built a guest `cdylib` on `boatramp_sdk::raw`. Those bindings use the SDK's **maximal** world:
all 24 `boatramp:handlers` imports, `wasi:keyvalue`, `wasi:blobstore`, `wasi:logging` and
`wasi:cli/environment`. The handler calls only `sql_query::open`.

`wasm-tools component wit` of the resulting component shows these `boatramp:*` imports:

```
import boatramp:handlers/sql-types;
import boatramp:handlers/sql-query;      // interface sql-query { open: func(...) }  <- only `open`
```

`orm`, `run`, `tenancy`, kv, blob and the rest are gone. Inside `sql-query`, only the function that
is called (`open`) is in the import type, not `open-read-only`. The result is the same for
`--release` (LTO, `opt-level = "s"`), a release profile without LTO, and `dev`.

- **Function-level detection works.** A `tenancy.current-principal` → `tenancy-persona` row can be
  read off the import type.
- Rust std adds its own baseline WASI imports at **0.2.12**: `wasi:cli/{environment,exit,stdio,terminal-*}`
  and `wasi:clocks`. wit-component unifies our 0.2.3 `wasi:http/types` up to `@0.2.12` for the
  imports, while the export stays `incoming-handler@0.2.3`. The host serves it (harness: HTTP 200).
  All of these packages are in `BASELINE_PKGS`.
- The `manifest!` custom section survives `strip = true`.

## (b) JS: import pruning and the derived world

We componentized one handler, which calls only `boatramp:handlers/sql-query.open`, against two
worlds:

- **Maximal world** (proxy + sql-query + orm + run + keyvalue). The component imports **all** of
  them: orm, run, run-types and keyvalue store/atomics/batch, even though they are unused.
- **Derived world** (proxy + sql-query). The component imports only sql-query plus the runtime's
  own set.

Whatever the world, StarlingMonkey adds `wasi:filesystem/{types,preopens}`,
`wasi:cli/{stdin,stdout,stderr,terminal-*}` and `wasi:http/outgoing-handler`. The `-d` (disable)
flag changes that:

| flag | imports beyond what the handler uses | runs on the host? |
|---|---|---|
| none | filesystem, terminals, stdin/stdout/stderr, outgoing-handler, clocks, random, io | yes |
| `-d stdio` | stderr, outgoing-handler, clocks, random, io (**no filesystem**) | **yes** (HTTP 200) |
| `-d all` | nothing: the component imports only `wasi:http/types` + what the handler names | **no**: it traps in `[constructor]fields` |

**esbuild tree-shake.** We bundled with `--bundle --format=esm --minify --external:'boatramp:*'
--external:'wasi:*'`. A handler that imports `sqlOpen` + `runCreate` + `relatedCount` + `distance`
from an SDK-shaped package, but calls only `sqlOpen` and `relatedCount`, keeps exactly the
`boatramp:handlers/sql-query` specifier and the `orm-subquery` marker. **This only holds if the SDK
package declares `"sideEffects": false`.** Without it, esbuild keeps a bare
`import "boatramp:handlers/run"`, which would pull `run` into the derived world. `@boatramp/sdk`
declares it.

**Host finding: the shipped JS template is refused as a site route handler.** Built as it is today
(no `-d`), the template component:

- deploys and serves as a top-level **function** (`function deploy` + invoke; this is the P0 gate);
- is refused by `boatramp sync` as a **route handler**: `component imports disallowed interface
  wasi:filesystem/types`. `check_interface_policy` refuses `wasi:filesystem`, and the function
  path does not run it.

The same handler built with `-d stdio` passes sync. After `boatramp handlers enable`, it activates
and serves the route (`GET /hello` → 200). This is a **build-pipeline** fix for P1 (the template
and `function build` add `-d stdio`), not a host change.

## (c) Usage markers

- **Rust.** An SDK-shaped dependency crate defines two builders. Each calls
  `std::hint::black_box(&MARKER_STATIC)`, where the static holds `"\0BRREQ:<token>\0"`. The guest
  calls one of them. In all three profiles the final component contains the called builder's
  marker (`orm-subquery`) and **not** the other one (`orm-vector`): wasm-ld's `--gc-sections` drops
  the unreferenced static.
- **JS.** Covered in (b): the minified bundle keeps only the reachable marker.
- **Limit.** Code that is linked but never executes (a branch that is never taken) keeps its
  marker. The derived `requires` is therefore a conservative superset. It never under-declares.

## (d) wit-bindgen with several paths

`generate!({ world: "boatramp:sdk/handler", path: ["wit", "sdk-wit"], generate_all, ... })`
compiles. That is the shipped `boatramp_sdk::raw`.

The reverse order, `["sdk-wit", "wit"]`, fails with `failed to resolve directory while parsing
WIT for path [.../sdk-wit]`. The reason: sdk-wit's `wasi:http@0.2.3` closure needs `wasi:io@0.2.3`,
which only the canonical tree provides. sdk-wit deliberately does not duplicate `io`. Its copy
would be byte-identical, as verified with `diff -r`.

`pub_export_macro` + `default_bindings_module: "boatramp_sdk::raw"` let a guest call
`boatramp_sdk::raw::export!(Component)` from its own crate. The spike guest does exactly that.

## (e) Cargo `include` of the gitignored `wit/`

- `cargo package -p boatramp-sdk --list` lists `wit/world.wit` and all 14 `wit/deps/**` files,
  alongside `sdk-wit/**`, `src/**`, `build.rs` and `README.md`.
- **Without `--allow-dirty`**, both `cargo package --list` and `cargo publish --dry-run` refuse:
  `error: 15 files in the working directory contain changes that were not yet committed into git`.
  The 15 files listed are exactly the staged `wit/` files.
- **Consequence.** `just publish` and `publish-dry` pass `--allow-dirty` for `boatramp-sdk` only, via
  `just sdk-publish-flags`. First they **prove** two things: nothing under `crates/boatramp-sdk`
  differs from HEAD (`git status --porcelain`), and the staged `wit/` equals
  `crates/boatramp-handlers/wit` (`diff -r`). The published `.cargo_vcs_info.json` then records
  `"dirty": true`.
- `cargo publish -p boatramp-sdk-macros -p boatramp-sdk --dry-run --allow-dirty` packages and
  **verifies** both crates: the build runs from the packaged sources, with `build.rs` in its
  packaged-tree no-op branch.
- `cargo publish -p boatramp-sdk --dry-run` on its own stops at `no matching package named
  boatramp-sdk-macros` (not on crates.io yet). `publish-dry` reports this as `DEFERRED`.
- The extracted `.crate`, built **outside the repo** (no neighbour) for `wasm32-wasip2`, compiles.
- With its `wit/` removed, the build fails loudly with the staging instructions.

## (f) StarlingMonkey: async handlers and `jco guest-types`

- `export const incomingHandler = { async handle(req, out) { await …; await setTimeout…; respond() } }`
  returns HTTP 200 with the body written after the awaits. The runtime drains the event loop after
  the export call.
- The fetch-event API also works: `addEventListener("fetch", e => e.respondWith((async () => new
  Response(...))()))` returns 200 with the async body.
- **Consequence.** The P1 JS handler API may be `Promise`-returning.
- `jco guest-types <dir> -n <world> -o <out>` (flagged experimental at 1.25.2) generates
  `declare module 'boatramp:handlers/sql-query' { export function open(name: string): Database; … }`
  for every interface in the world. For the maximal `boatramp:sdk/handler` world that is 60
  interface files. It is wired into the npm `prepack` (`scripts/guest-types.mjs`).
- Note: our 0.2.3 WASI WIT makes jco fall back to componentize-js 0.19.3 (`warning Falling back to
  componentize-js 0.19.3 because this component requests Preview 2 WASI packages older than
  0.2.10`). Moving the WASI packages to ≥ 0.2.10 would also mean bumping the canonical
  `deps/io@0.2.3`, which is a host-WIT change. P0 works fine on the fallback.
- **Resolved (owner decision: bump WASI now).** The guest-facing WASI WIT is now **0.2.10**: the
  canonical `deps/io`, the `sdk-wit/deps/*` packages and the JS template's `wit/` (verbatim from
  WebAssembly/WASI `v0.2.10`). Why 0.2.10 and not higher: every current ComponentizeJS (0.23.0, the
  one jco 1.43.0 resolves, and 0.25.0) bakes StarlingMonkey's imports at exactly `@0.2.10`; with a
  0.2.12 WIT the build succeeds but `-d stdio` no longer strips `wasi:cli/{stdin,stdout}` (the
  feature-disable is keyed on the baked version). wasmtime 50's `wasmtime-wasi`/`-wasi-http` serve
  **0.2.12**, and its component `Linker` resolves any `0.2.x` import semver-compatibly
  (`wasmtime-environ` `alternate_lookup_key`: `@0.2.N` → `@0.2`), so guests built against 0.2.0/0.2.3
  keep linking. `function build` pins jco 1.43.0 + componentize-js 0.23.0 and passes `-d stdio`; the
  JS live gate fails if jco prints the fallback warning.

## (g) Handler auto-collection on wasm32-wasip2

- **`inventory` 0.3.27.** We registered two `inventory::submit!` routes in the guest crate. The
  harness response listed both (`routes=["GET /a", "GET /b"]`). It works because wit-bindgen's
  export entry points run the module's constructors before user code.
- **`linkme` 0.3.40.** It does not compile: `error: distributed_slice is not implemented for this
  platform`.
- **Consequence.** Auto-collection is technically viable through `inventory`. A caveat: a
  submission that sits in a dependency crate the linker never pulls in is dropped. Handlers
  defined in the guest `cdylib` crate itself are always collected.
- **Owner decision (D4 amended, P1).** Handlers auto-collect through `inventory`; there is no
  mandatory `export_handlers!` list. Each `#[handler]` also emits its manifest line (a `#[used]`
  link-section static, always kept) and a registration marker referenced only from its dispatch
  entry (kept only when the registration is linked); `boatramp function build` fails when a
  declared handler's marker is missing, and `boatramp function routes` shows the comparison.

## (h) Entry points follow use (P2)

**The question.** Unused *imports* fall away by themselves (spike a). *Exports* do not:
`wit-component` requires a core export for every export of the world it is given, and the SDK
implements the exports itself. P1 bound the SDK to a world that exports `wasi:http/incoming-handler`,
so every SDK component exposed HTTP. The owner decided that a component exposes only the entry
points its code uses: HTTP, messaging consumer, and (P3) session and TCP listener.

**What decides a component's exports (read in `wit-component` 0.239 `validation.rs`).** The linker
(`wasm-component-ld`) builds the component's world as the union of every `component-type:*`
custom section in the core module. A core export that matches an export of that world is lifted.
A core export that matches no world export is **ignored**: `classify_component_export` returns
`Ok(None)` and logs "unknown export". Two consequences follow:

1. The SDK can define the core functions of **every** entry point unconditionally. A core export
   that no world names is ignored.
2. A component exposes exactly the entry points whose worlds are present in its sections.

**Why not emit the export functions from the macros.** HTTP is the hard case. A component has
many `#[handler]`s but exactly one `wasi:http/incoming-handler#handle`. A proc macro cannot emit
an item exactly once per crate without shared mutable state between invocations. That state is
unsupported (rust-analyzer reuses the proc-macro server) and breaks when handlers live in two
crates, which would produce a duplicate symbol. `#[linkage = "weak"]` is unstable, and `linkme` does not
compile for the target (spike g). An `#[export_name]` function defined in a dependency rlib is
always exported from the cdylib, because rustc passes `--export` for every C-level symbol.
Gating it in the SDK would need feature flags (ruled out by D3) or a cfg that a plain
`cargo build` cannot set.

**Mechanism (Rust).**

- `sdk-wit/world.wit` defines `all` (every import plus every entry point) and one slim world per
  entry point: `http-entry`, `consumer-entry`, `session-entry` and `tcp-listener-entry`.
- `boatramp_sdk::raw` is generated from `all` with `pub_export_macro: true`. wit-bindgen then embeds
  `all` **with its exports removed** (only imports, which are pruned to what is called). It does
  not invoke the world `export!`. Instead `export.rs` invokes the per-interface `*_cabi` export
  macros for HTTP, the consumer, the session handler and the TCP-connection handler (P3), which
  define the core functions and add no section.
- `build.rs` encodes each `*-entry` world as `component-type` metadata into `OUT_DIR`, using
  `wit_component::metadata::encode`, the same format wit-bindgen embeds.
- `#[handler]` / `#[http]` embed the `http-entry` bytes, `#[consumer]` the `consumer-entry`
  bytes, `#[session]` the `session-entry` bytes and `#[tcp_connection]` the `tcp-listener-entry`
  bytes (P3), as a `#[used] #[link_section = "component-type:boatramp-sdk:<kind>-entry:<hash>"]` static
  in the guest crate. `wasm-ld` concatenates same-named custom sections, so each declaration gets
  its own section name (a hash of file:line:column:fn). `wit-component` merges identical worlds.
  `wit-component` strips the sections, so they cost nothing in the final component.

**Results** (wasm-tools 1.261, rustc 1.99.1 / wasm-component-ld 0.5.27, release LTO and dev):

| component | declares | exports |
|---|---|---|
| `sql-counter` | one `#[http]` | `wasi:http/incoming-handler@0.2.10` only |
| `orders` | seven `#[handler]`s (seven identical entry sections, merged) | `wasi:http/incoming-handler@0.2.10` only |
| `event-consumer` | one `#[consumer]` | `boatramp:handlers/messaging-handler` only |
| two `#[consumer]`s (one with `topic`) | | `boatramp:handlers/messaging-handler` only |
| `session-echo-sdk` (P3) | one `#[session]` | `boatramp:handlers/session-handler` only |
| `tcp-echo-sdk` (P3) | one `#[tcp_connection]` | `boatramp:handlers/tcp-connection-handler` only |
| `run-emitter` (P3) | five `#[handler]`s | `wasi:http/incoming-handler@0.2.10` only |

The CLI test `components_expose_only_the_entry_points_they_declare` (crates/boatramp,
function/inspect.rs) pins these rows.

The engine test `compile_failures_are_classified_by_error_type` confirms this independently: the
SDK-built `event-consumer` is **not** a `wasi:http` proxy on the request lane.

**One residue, by design.** A component without an HTTP handler still links the SDK's HTTP
dispatch code. Its core export is ignored, and its baseline imports (`wasi:http/types`, `wasi:io`)
stay, because the core module references them. `wasi:http` is a `BASELINE_PKGS` package that
every host links and the deploy policy never gates, so the component asks for nothing it is not
granted. Dropping that dead code would need the once-per-crate emission ruled out above.

**Mechanism (JS).** The derived world already names exactly the imports that survive
tree-shaking. The build now also derives the exports. It writes `export
wasi:http/incoming-handler` only when `handler(...)`/`http(...)` registered, and `export
boatramp:handlers/messaging-handler` only when `consumer(...)` registered (and, P3,
`boatramp:handlers/session-handler` for `session(...)`, `boatramp:handlers/tcp-connection-handler`
for `tcpConnection(...)`). The generated entry module exports `messagingHandler` /
`sessionHandler` / `tcpConnectionHandler` / calls `serve()` to match. `session-echo-js` builds to a
component whose world exports only `boatramp:handlers/session-handler`. A spike: a bundle exporting only
`messagingHandler`, built against a world `{ import wasi:keyvalue/*; export
boatramp:handlers/messaging-handler; }` with `jco componentize -d stdio` (jco 1.43.0 /
componentize-js 0.23.0), builds a 12 MB component whose only export is
`boatramp:handlers/messaging-handler`. StarlingMonkey still adds `wasi:http/outgoing-handler`
(its `fetch`), plus `-d stdio`'s stderr, clocks and random. All of these are baseline.

## JS execution gate (not a spike, recorded for completeness)

`crates/boatramp/tests/js_template_serve_live.rs` (since P5:
`crates/boatramp/tests/function_roundtrip_live.rs`, on the SDK templates) runs these steps against
the real `boatramp` binary: `function init --lang js`, `function build` (jco 1.25.2), `serve`,
`function deploy`, then `POST /api/functions/jsgate/invoke`.

Result: **200** with `hello from your boatramp function (js)`. The component is 12,320,498 bytes.
On a debug host build, the cold compile took ≈40 s (`compile_ms=39701`), instantiation 4 ms, and a
warm invocation 2–6 ms.

No size, fuel, memory or compile limit refused it. CI runs it as `live gate (js-component-serve)`.
