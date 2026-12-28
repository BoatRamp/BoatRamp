# Releasing: registry publishing (Trusted Publishing)

The release workflow (`.github/workflows/release.yml`) publishes the workspace crates to crates.io
(`crates-io` job, via `just publish`) and `@boatramp/sdk` to npm (`npm` job). Neither job holds a
stored registry token. Both authenticate with **Trusted Publishing**: the registry trusts a GitHub
Actions OIDC token issued to exactly this repository (`BoatRamp/BoatRamp`), this workflow
(`release.yml`) and the job's environment (`crates-io` or `npm`). Each environment still requires
the owner's approval before its job runs.

| Registry  | How the job authenticates | Credential lifetime |
|-----------|---------------------------|---------------------|
| crates.io | `rust-lang/crates-io-auth-action` (pinned by SHA) exchanges the OIDC token for a publish token, which goes to `just publish` as `CARGO_REGISTRY_TOKEN`. The action's post step revokes the token when the job ends. | 30 minutes per token |
| npm       | The npm CLI bundled with the job's exactly pinned Node (24.24.0 → npm 11.21.3; Trusted Publishing needs 11.5.1 or newer, asserted before publishing, nothing installed) exchanges the OIDC token itself during `npm publish`. A trusted publish gets provenance automatically, and `--provenance` stays in the command. | that one publish |

Sources:
- crates.io: <https://crates.io/docs/trusted-publishing>
- npm: <https://docs.npmjs.com/trusted-publishers> and <https://docs.npmjs.com/staged-publishing>

## The 30-minute crates.io token and 31 crates

A crates.io Trusted Publishing token lives 30 minutes. Publishing all of `crate_order` can take
longer, because each `cargo publish` waits for the index and crates.io rate-limits new versions.

The `crates-io` job therefore publishes in up to four **token windows**. Each window does three
things:

1. It mints a fresh token.
2. It runs `scripts/publish-crates-window.sh`, which runs `just publish` with
   `PUBLISH_TOKEN_DEADLINE` set to 25 minutes after the mint.
3. `just publish` never *starts* an upload past the deadline. Instead it exits 75, and the window
   reports `done=false`.

The next window mints a new token and runs `just publish` again. The run is resumable: the
registry guard skips every version that is already published, is identical and is ours. So each
window continues exactly where the previous one stopped.

The first window that finishes reports `done=true`, and the remaining windows are skipped. If all
four windows run out, the job fails. Re-running the job resumes the same way.

## One-time migration (owner)

Do this once, before the first release that carries this workflow. Every crate and the npm package
already exist on their registries, which Trusted Publishing requires.

### 0. Protect the publish environments (checked by every release)

`just registry-preflight` (the release's `registry-preflight` job) runs
`release-registry-guard.mjs preflight-environments BoatRamp/BoatRamp crates-io npm` and **fails
the release** unless each environment:

- has **required reviewers** (at least one), and
- deploys **only from `v*` tags**: Settings → Environments → *env* → Deployment branches and tags →
  **Selected branches and tags**, with exactly one rule, of type **Tag**, pattern `v*` (no branch
  rules, no broader tag rule).

The trusted publishers name the environment, so this rule is what keeps a branch push, or a
workflow run on any other ref, from reaching a registry credential.

The check also prints a non-fatal note, *admins can bypass the reviewer on <env>*, while an
environment's "Allow administrators to bypass configured protection rules" is on (GitHub's
default). That is accepted: the repository's sole admin is the owner, who is also the required
reviewer, and the `v*` tag rule applies regardless. Turn it off if another admin is ever added.
Self-review is deliberately allowed too ("Prevent self-review" off), because the owner both pushes
the release tag and approves it.

**Recommended — a `v*` tag ruleset.** The environment rule trusts any tag named `v*`, so control
who can create one: Settings → Rules → Rulesets → New ruleset → **New tag ruleset**:

- Name `release tags`, Enforcement **Active**;
- Target tags: **Include by pattern** `v*`;
- Rules: **Restrict creations**, **Restrict updates**, **Restrict deletions**, **Block force
  pushes**;
- Bypass list: **Repository admin** only, so only the owner can cut a release tag, and no
  published tag can be moved or deleted.

The release guard does not read the ruleset; check it once by hand after saving.

### 1. crates.io: add the trusted publisher to every crate

1. Make sure your crates.io account has a verified email address and a linked GitHub account.
2. Go to crates.io → Account Settings → API Tokens → New Token, and create a token with:
   - endpoint scope **`trusted-publishing`** only;
   - crate scope `boatramp` and `boatramp-*` (or no crate scope);
   - a short expiry (for example, 1 day).
3. From a checkout of this branch, run the dry run first:

   ```sh
   read -rs CRATES_IO_TOKEN && export CRATES_IO_TOKEN   # paste the token; it is not echoed
   node scripts/configure-trusted-publishing.mjs --dry-run
   ```

   It should report `would add` for all 31 crates.
4. Apply it, then clear the token from your shell:

   ```sh
   node scripts/configure-trusted-publishing.mjs
   unset CRATES_IO_TOKEN
   ```

   The script adds, for each crate in `crate_order`: repository `BoatRamp/BoatRamp`, workflow
   `release.yml`, environment `crates-io`. It is idempotent, so re-running it reports `already
   configured`. It also lists every OTHER trusted publisher already on a crate (another repository
   or workflow, another environment, or one valid in any environment) and fails that crate unless
   `--allow-extra`. An empty `TRUSTPUB_ENVIRONMENT` is refused unless `--any-environment`. The
   token is read from the environment only, and is never stored or printed.
5. Revoke the setup token on crates.io.

Each crate's Settings → Trusted Publishing page should now list the GitHub configuration.

### 2. npm: add the trusted publisher to `@boatramp/sdk`

Sign in to npmjs.com as the `boatramp` account and open `@boatramp/sdk` → **Settings** →
**Trusted Publisher** → **GitHub Actions**. Enter the fields below. They are case-sensitive and
must be exact.

| Field | Value |
|-------|-------|
| Organization or user | `BoatRamp` |
| Repository | `BoatRamp` |
| Workflow filename | `release.yml` (the filename only, not the path) |
| Environment name | `npm` |
| Allowed actions | enable direct **`npm publish`** (`npm stage publish` is always allowed; dist-tag management is not needed) |

Save the form, and confirm with 2FA when prompted.

An existing configuration can't be edited. To change one, delete it and add it again.

### 3. Release once on Trusted Publishing, then revoke the old tokens

Do not revoke the old tokens until a release has published to both registries through this
workflow. Once one has:

- **crates.io**
  1. Delete the `CRATES_IO_TOKEN` secret: repo Settings → Environments → `crates-io` →
     Environment secrets. Delete any repository-level copy too.
  2. Revoke that token at crates.io → Account Settings → API Tokens.
- **npm**
  1. Delete the `NPM_TOKEN` secret from the `npm` environment, and any repository-level copy.
  2. Revoke the token at npmjs.com → Access Tokens.
  3. On `@boatramp/sdk` → Settings → Publishing access, select **Require two-factor
     authentication and disallow tokens**. This setting does not affect Trusted Publishing.

### 4. Turn on "Trusted Publishing only" for every crate

After the first trusted release published every crate, refuse token uploads for good: crates.io's
per-crate **Trusted Publishing only** switch (`trustpub_only`). Use the same kind of token as in
step 1 (scope `trusted-publishing`):

```sh
read -rs CRATES_IO_TOKEN && export CRATES_IO_TOKEN
node scripts/configure-trusted-publishing.mjs --trustpub-only --dry-run   # expect "would set" ×31
node scripts/configure-trusted-publishing.mjs --trustpub-only
unset CRATES_IO_TOKEN                                                      # then revoke the token
```

The helper sets the switch on a crate **only** when this repository's trusted publisher is
configured on it **and** the crate's newest version was itself published by Trusted Publishing
from `BoatRamp/BoatRamp` — so it cannot lock a crate that no trusted release has reached yet (it
fails that crate instead). The lock also requires this repository's config to be the crate's
**only** trusted publisher: crates.io records which repository made a trusted upload, but not
which workflow or environment, so with any other config present "published from this repository"
would not prove "published by the release job". `--trustpub-only` therefore refuses a crate with
other configs and cannot be combined with `--allow-extra`. Re-running reports `already Trusted
Publishing only`.

After this, the crates.io break-glass below needs the switch turned off first.

## Recovery: when an OIDC publish fails

Neither publish job is ever partly applied in a way that a re-run can't continue. Fix the cause,
then **re-run the failed job**. Re-running uses the same tag and the same workflow file. Trusted
publisher settings are checked when the token is exchanged, so a configuration fixed on the
registry takes effect on the re-run.

| Symptom | Cause | Fix |
|---------|-------|-----|
| crates.io auth step: *no Trusted Publishing config found* / 400 | A crate's configuration is missing, or its repo, workflow or environment doesn't match | Run `node scripts/configure-trusted-publishing.mjs --dry-run` to see which crate, apply it, then re-run |
| `just publish` fails: *not on crates.io yet — Trusted Publishing cannot create a crate* | A new crate was added to `crate_order` | See [Adding a new crate](#adding-a-new-crate) |
| A crates.io upload fails with 403 partway through | The token expired mid-upload, or crates.io refused the token | Re-run the job. Already-published crates are skipped |
| npm `ENEEDAUTH` / "Unable to authenticate" | The npm trusted publisher fields don't match (they are case-sensitive and need the `.yml` extension and environment `npm`), or direct `npm publish` isn't allowed | Fix the configuration on npmjs.com, then re-run |
| npm refuses the publish after authenticating (403) | The configuration allows only `npm stage publish` (the default for configurations created after 2026-09-03) | Allow direct `npm publish`, then re-run |
| A registry's OIDC exchange is down | The registry has an outage | Wait, then re-run. GitHub allows re-runs for 30 days |
| `registry-preflight` fails: *environment '…' does not restrict deployments…* / *has no required reviewers* | An environment's protection was changed | Restore it ([step 0](#0-protect-the-publish-environments-checked-by-every-release)), then re-run |
| `registry-preflight` fails: *dist-tag(s) […] point to the staged-publishing placeholder* | A staged publish left `latest` (or another tag) on the `0.0.0-stage` stub, so `npm install` would get the stub | `npm dist-tag add @boatramp/sdk@<real version> <tag>` (2FA), then re-run |
| The helper fails a crate: *other trusted publisher(s) can also publish it* | The crate has another, or a broader (any-environment), trusted-publisher config | Delete it on crates.io unless it is intended; `--allow-extra` only reports it |

**Break-glass, crates.io only.** If the crates.io token exchange stays broken, the owner can finish
the publish from the tag with their own token. With "Trusted Publishing only" on (step 4), first
switch it off on each crate still to publish (crate → Settings → Trusted Publishing), and turn it
back on afterwards: after the NEXT trusted release, re-run
`configure-trusted-publishing.mjs --trustpub-only` (its gate refuses a crate whose newest version
was the token upload until a trusted release supersedes it).

```sh
git checkout vX.Y.Z
cargo login
just publish
```

This is resumable and skips what CI already published. The registry guard accepts versions that
the owner published by token and versions that this repository published by Trusted Publishing, so
later releases are unaffected.

**npm has no local break-glass.** A local `npm publish` carries no provenance, and the release
guard requires this repository's release provenance on *every* `@boatramp/*` version. Every later
release's preflight would then refuse the package. Fix the trusted publisher configuration, or wait
out the outage, and re-run the `npm` job.

## Adding a new crate

Trusted Publishing cannot create a crate: crates.io requires a token for a crate's first version.
`just registry-preflight` and `just publish` (`preflight-crates --require-existing`) refuse a crate
that is not on crates.io yet, before any upload, naming this step. To add one:

1. Publish its first version once, locally, with an owner token. A `0.0.0` placeholder from a
   commit on `main` works, or the real version from the release tag.
2. Run `node scripts/configure-trusted-publishing.mjs` again. It adds the new crate only. After its
   first trusted release, run it with `--trustpub-only` to lock it like the rest.
3. Add the crate to `crate_order` (`just check-crate-order`), then release as usual.

A new npm package is the same: publish its first version, add its trusted publisher, and add it to
`registry-preflight`'s `preflight-npm` list. A first `npm stage publish` of a new package puts a
public `0.0.0-stage` placeholder on the registry. The guard recognises npm's placeholder narrowly
and treats it as harmless: the exact version, `stub: true`, npm's placeholder description, and a
`package.json`-plus-README tarball with no code, published by a release identity or a GitHub
trusted publisher. Anything else under that version still fails, and so does any dist-tag that
points at the placeholder.

## What the registry guard accepts

`scripts/release-registry-guard.mjs` (unit-tested in the merge gate) skips an existing version
only when it is provably ours:

- **crates.io:**
  - every owner of the crate is a release identity;
  - the bytes are identical;
  - and either the owner published it (`published_by`), or a GitHub Trusted Publishing upload from
    `BoatRamp/BoatRamp` published it (`trustpub_data`).
- **npm:**
  - every maintainer is a release identity;
  - the bytes are identical;
  - a trusted publisher recorded on the version must be GitHub;
  - and the version carries a Sigstore-verified SLSA provenance from
    `https://github.com/BoatRamp/BoatRamp/.github/workflows/release.yml@refs/tags/v<version>`.
    This is the same identity whether the publish used a token or Trusted Publishing.

Anything else fails the release.
