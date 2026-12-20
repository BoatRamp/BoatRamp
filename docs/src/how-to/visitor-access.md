# Restrict visitor access

**For: operators**

Control who can reach a site's public content: password-protect a staging site,
allow or deny by IP, and cap request rate. These controls are per-site and apply
before any content is read, so a blocked request never stalls a response in
flight.

Requests pass the controls in order — **WAF → IP rules → rate limit → basic
auth** — and the first to reject wins. A handler route can also require a
**verified caller** ([below](#verify-the-caller-of-a-handler-verify_caller)). This
page covers public-facing access only. To publish a private upstream or tune the SSRF guard, see
[Load-balance & proxy upstreams](./gateway.md); to manage control-plane operators
and tokens, see [Bootstrap authentication](./auth-bootstrap.md).

All commands take `--site` (or read it from `project.cfg`). Show the current
policy:

```sh
boatramp access show --site my-site
```

```text
site my-site
  basic-auth   0 users (disabled)
  ip           no rules
  rate-limit   disabled
```

## Password-protect a site

Add a basic-auth user. The password is read from `--password` or, if omitted,
from stdin; it is stored argon2id-hashed, never in plaintext. Visitors without
valid credentials get a `401` challenge:

```sh
boatramp access basic-auth add preview --realm "Staging" --site staging
```

```text
basic-auth: added user 'preview' — site 'staging' now requires authentication
```

Remove a user, or disable basic auth entirely:

```sh
boatramp access basic-auth rm preview --site staging
boatramp access basic-auth disable --site staging
```

## Allow or deny by IP

IP rules take a CIDR or a bare address. Adding an allow rule denies every
unlisted client; deny wins over allow:

```sh
boatramp access ip allow 203.0.113.0/24 --site my-site
```

```text
ip: allow 203.0.113.0/24 — unlisted clients denied
```

```sh
boatramp access ip deny 198.51.100.7 --site my-site
```

Clear all IP rules with `boatramp access ip clear`. Behind a reverse proxy, the
client address is read from `X-Forwarded-For` only when the direct peer is a
trusted proxy — register yours:

```sh
boatramp access trusted-proxy add 10.0.0.0/8 --site my-site
```

## Apply a rate limit

Set a per-client sustained rate and an optional burst. Over-limit requests get
`429`:

```sh
boatramp access rate-limit set 20 --burst 40 --site my-site
```

```text
rate-limit: 20 rps, burst 40 (per client IP)
```

In a multi-process deployment, serve `--cluster-rate-limit` so the count is
shared through the control-plane KV instead of counted per node. Disable the
limit with `boatramp access rate-limit disable`.

## The WAF

The web-application firewall is the outermost filter in the ordering above. Its
signals are part of the site's access policy; a request the WAF rejects is
answered `403` before any other check runs.

## Verify the caller of a handler (`verify_caller`)

**For: app developers and operators**

Use this when a handler needs to know **who is calling**, such as the signed-in user
of your app, and you want boatramp, not your guest code, to check the token. The
host verifies the bearer before your handler runs and passes the result to it.
Your handler never parses or verifies a JWT, and never sees a request from an
unverified caller.

Declare it on the handler's route in `project.cfg`. Name your identity provider's
issuer and its public keys (JWKS). In this example the JWKS comes from a host
environment variable the operator sets; `jwks_url` fetches it instead:

```ron
routing: (
    handlers: [
        ( route: "/orders", methods: ["POST"], component: "dist/orders.wasm",
          imports: ["sql"],
          verify_caller: ( issuer: "https://id.example.com", jwks_env: "APP_JWKS" ) ),
    ],
),
```

The host then handles every request to that route like this:

| Request | Result |
| --- | --- |
| No `Authorization: Bearer …` header | `401`; the guest does not run |
| A token that fails verification (signature, `iss`, `exp`/`nbf`, optional `aud`) | `401`; the guest does not run |
| A valid token | The guest runs with the token's claims in `x-boatramp-verified-claims` (compact JSON, for example `{"sub":"u42","tid":"acme","role":"staff",…}`) |

Only the host writes the `x-boatramp-verified-claims` header. A copy a client sends
is removed before any handler runs, on every route whether or not it declares
`verify_caller`. So is a copy a guest passes to another function through `invoke`.
A handler can therefore trust the header whenever it is present: read it and parse
it as JSON.

Without `verify_caller` nothing changes: the guest receives the raw
`Authorization` header and can verify it itself. Verification needs a server built
with the `oidc` feature, which the default build includes. Without it, a route that
declares `verify_caller` is refused `503` rather than served unverified.

"One issuer" means one issuer, not one application. An IdP that serves several of
your apps mints tokens for all of them, so set `audience` to refuse a token minted
for another app.

### The caller on the other lanes

The other lanes carry the caller differently:

- A consumer on the async lane reads the host-sealed principal
  (`tenancy.current-principal()`).
- A stream authorizer receives `x-boatramp-stream-principal`.

The host is also the sole writer of `x-boatramp-stream-principal`, like every
reserved `x-boatramp-*` header.

On the async lane, `token_claims.token_persona_claim` seals a persona: the role
claim from the producer's bearer. That persona is **issuer-bound**. Under
multi-issuer `issuer_trust`, `boatramp apply` refuses `token_persona_claim` unless
`persona_issuer` names the one `issuer_trust.allow` issuer that personas come from.
A token from any other trusted issuer still seals its tenant, but no persona:

```json
"token_claims": {
  "issuer_trust": { "allow": ["https://idp.example.com", "https://partner.example.org"] },
  "jwks": { "discover": "oidc" },
  "token_persona_claim": "role",
  "persona_issuer": "https://idp.example.com"
}
```

Under single-issuer trust, `persona_issuer` is optional and must equal that issuer.

A seal minted by an older host carries no issuer. Durable contexts live up to 48
hours, so such seals can still arrive after an upgrade. For those, the host keeps
the persona only while every component of the project that seals personas trusts a
single issuer, and drops it otherwise. The tenant always resolves.
