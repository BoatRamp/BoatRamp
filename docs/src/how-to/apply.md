# Declare a project with `apply`

**For: operators & app developers**

`boatramp apply` reads one RON manifest that declares a whole **project** — its
member sites, top-level functions, and compute workloads — and reconciles it to that
desired state in a single pass. It is the declarative counterpart to `sync` (one
site) and the imperative `function` / `compute` commands.

`apply` is **pure upsert and never prunes**: it touches only the resources the
manifest names, so declarative and imperative (CLI / API) management coexist — a site
you `sync`'d or a function you deployed by hand that is absent from the manifest is
left untouched. There is deliberately no `--prune`.

## Before you start

- A boatramp server and a token that can publish. See
  [Bootstrap authentication & mint tokens](./auth-bootstrap.md).
- Optional: an existing project — `apply` creates a named project if it is missing.

## 1. Write `apply.cfg`

```ron
(
    // Target project. Omit to use --project / BOATRAMP_PROJECT / default.
    project: "acme",

    sites: [
        // A prebuilt folder.
        ( name: "www", path: "www/dist", routing: ( clean_urls: true ) ),

        // A site with its own build step and a custom domain in its config.
        (
            name: "docs",
            build:  ( command: "npm run docs", output: "site" ),
            config: ( domains: ( primary: "docs.acme.com" ) ),
        ),
    ],

    functions: [
        (
            name: "resize", component: "resize.wasm", runtime: "wasm",
            imports: ["sql", "invoke"],           // requested host capabilities
            env: { "IDP_JWKS": "https://idp/.well-known/jwks.json" },
            invoke_targets: ["thumbnail", "img-*"],  // deny-by-default invoke allowlist
        ),
    ],

    compute: [
        // v0.6.0: the compute spec is the typed `ComputeSpec` (`root` is the
        // snake_case newtype variant `image(…)`), with sibling `replicas`/`placement`.
        ( name: "api", spec: ( root: image("ghcr.io/acme/api:1"), vcpus: 1, mem_mib: 512, port: 8080 ), replicas: 2 ),
    ],
)
```

> **Upgrading a pre-v0.6.0 manifest.** In v0.6.0 `compute[].spec` became the typed
> `ComputeSpec` (it was a raw JSON blob before). A version-less manifest that still
> uses the old shape fails to parse with a message pointing here. To upgrade: add
> `version: 1` at the top of the old manifest and run `boatramp config migrate <file>`
> (add `--write` to rewrite it in place). The upgraded manifest omits `version:`
> (absent = current); declare `version: <the schema you wrote>` only if you want
> migration support for a future upgrade.

Each `sites[]` entry is a slug plus:

- `path` — the content directory to publish, relative to the manifest file's directory (or
  absolute). Only apply manifests you trust: a content path may point anywhere your account
  can read, and `apply` publishes it. `apply` warns when a path resolves outside the
  manifest's directory. Defaults to the site build's `output` (same resolution). There is no implicit
  `.`: a site with neither publishes **no deployment** — `apply` only applies its `config`.
  That's what a gateway-only site wants (it serves through its gateway without a deployment).
  Such a site keeps serving with no deployment at all, so to take it down, delete the site or
  clear its gateway.
  A site that declares `routing`, or a `build` without `output`, but no `path` is refused,
  since both ship with a deployment.
- `build` — an optional per-site build command run before publishing, in the manifest file's
  directory. (`--build` without a site build runs the project's configured command in the
  working directory, as before.)
- `routing` — deploy-scoped routing (redirects / rewrites / headers / handlers /
  crons …), folded into the deployment so it is atomic with the content and rolls
  back with it. Same schema as `project.cfg`'s `routing`.
- `config` — the mutable [`SiteConfig`](../reference/siteconfig.md) (domains, access,
  handlers enablement …), PUT after the deployment activates. The `gateway`, `gateway_caps`
  and `domains` it doesn't write are kept as stored (for example a gateway set with
  `boatramp gateway apply`); `apply` warns when it keeps stored domains this way. A field it
  does write replaces what's stored, even when empty:
  - `domains: ()` detaches every domain;
  - `gateway: None` removes the gateway (`"gateway": null` in JSON);
  - `gateway_caps: ()` lifts the caps.

  The merge is per field: a `config` that writes anything under `domains` (even only
  `canonical_redirect`) replaces the whole `domains` block, so repeat `primary` there.
  `apply` reads the stored config first, so its token needs read as well as write on the
  site. The write is conditional on what it read (`If-Match`): a `boatramp gateway` change
  landing in between makes `apply` re-read and re-merge (up to five times) instead of
  overwriting it. `boatramp gateway` changes are made the same way.

`functions[]` mirror `boatramp function deploy`: a `component` path plus an optional
`runtime`, `webhook_secret_env`, and — parity with a site handler — `imports`
(requested capabilities like `sql` / `invoke`), `env` (static, non-secret vars),
`invoke_targets` (the deny-by-default function-to-function allowlist), and `limits`.
A function that opens a `sql`/`orm` database in a **multi-tenant** project also carries a
`tenancy` block (its in-site tenant column + host source + per-axis access modes) and, when
its tenant comes from an app bearer token, a `token_claims` block (the JWKS/issuer that
verifies it) — see [Isolate tenants within a project](./tenant-isolation.md).
`compute[]` carry a raw `spec` PUT straight to the compute endpoint, the same body
`boatramp compute set` builds.

## 2. Preview the plan

```bash
boatramp apply -f apply.cfg --dry-run
```

`--dry-run` prints what *would* be built, deployed, activated, and PUT — and mutates
nothing (no build, no upload, no writes).

## 3. Apply

```bash
boatramp apply -f apply.cfg
```

`apply` resolves the target project (the manifest's `project:`, else
`--project` / `BOATRAMP_PROJECT` / `default`), ensures a named project exists, then
reconciles each site, function, and compute workload in turn:

- **Sites** reuse the content-addressed `sync` flow — hash the tree, upload only the
  blobs the server is missing, then atomically activate. Re-applying an unchanged site
  uploads nothing.
- **Functions** and **compute** are create-or-replace PUTs to their project-scoped
  endpoints.

Because it is a create-or-replace upsert, running `apply` repeatedly is safe and
converges: the only writes are for resources whose content actually changed.

## Mixing declarative and imperative

You can manage part of a project with `apply.cfg` and the rest by hand. Declare the
three sites you want version-controlled; keep the others on `sync`. `apply` never
enumerates or deletes resources it does not name, so a domain you attached with
`boatramp domain add`, an alias, or a token created out of band all survive an
`apply`. Management is cooperative (last-writer-wins per named resource), not
authoritative.

## See also

- [Organize sites into a project](./projects.md)
- [Publish, roll back, and alias a site](./publish.md)
- [project.cfg schema](../reference/project-cfg.md)
