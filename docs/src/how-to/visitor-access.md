# Restrict visitor access

**For: operators**

Control who can reach a site's public content: password-protect a staging site,
allow or deny by IP, and cap request rate. These controls are per-site and apply
before any content is read, so a blocked request never stalls a response in
flight.

Requests pass the controls in order — **WAF → IP rules → rate limit → basic
auth** — and the first to reject wins. A handler route can additionally require a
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

Use this when a handler needs to know **who is calling** — the signed-in user of
your app — and you want boatramp, not your guest code, to check the token. The host
verifies the bearer before your handler runs and hands it the result. Your handler
never parses or verifies a JWT, and never sees a request from an unverified caller.

Declare it on the handler's route in `project.cfg`, naming your identity
provider's issuer and its public keys (JWKS). Here the JWKS comes from a host
environment variable the operator sets (`jwks_url` fetches it instead):

```ron
routing: (
    handlers: [
        ( route: "/orders", methods: ["POST"], component: "dist/orders.wasm",
          imports: ["sql"],
          verify_caller: ( issuer: "https://id.example.com", jwks_env: "APP_JWKS" ) ),
    ],
),
```

What the host then does for every request to that route:

| Request | Result |
| --- | --- |
| No `Authorization: Bearer …` header | `401`, the guest does not run |
| A token that fails verification (signature, `iss`, `exp`/`nbf`, optional `aud`) | `401`, the guest does not run |
| A valid token | the guest runs with the token's claims in `x-boatramp-verified-claims` (compact JSON, e.g. `{"sub":"u42","tid":"acme","role":"staff",…}`) |

The `x-boatramp-verified-claims` header, and the
`x-boatramp-verified-issuer-trust` header described below, are **written only by
the host**. A copy a client sends is removed before any handler runs, for every
route whether or not it declares `verify_caller`. The same goes for a copy a guest
passes to another function through `invoke`. A handler can therefore trust both
headers whenever they are present. The host strips every reserved `x-boatramp-*`
host-authority header the same way: verified-claims, verified-issuer-trust,
stream-principal, trigger and egress-depth.

Without `verify_caller` nothing changes: the guest receives the raw
`Authorization` header and verifies it itself, if it wants to. Verification needs a
server built with the `oidc` feature (on in the default build); without it a route
that declares `verify_caller` is refused `503` rather than served unverified.

### Reading the caller in the handler

With the [SDK](./author-with-the-sdk.md), the verified caller is
`ctx.caller()`, and a route can require one or an authorization rule before the
handler body runs:

```rust
#[handler(route = "POST /orders/:id/pay", caller = required, authorize = "role(staff)")]
fn pay(ctx: Ctx, req: Request) -> Result<Response> {
    let who = ctx.require_caller()?.sub();
    // …
}
```

`caller = required` answers `401` when there is no verified caller;
`authorize = "role(staff)"` answers `401` (no caller) or `403` (not allowed) —
both before the handler runs. Any criterion the policy does not understand is
denied. Without the SDK, read the header yourself and parse it as JSON.

A role is only as trustworthy as the issuer that minted it. Beside the claims the
host sets `x-boatramp-verified-issuer-trust`: `single` when the route's
`verify_caller` trusts exactly one issuer, `multi` when its `issuer_trust` admits
several (an allow-list of more than one, or a suffix family) — any of which could
mint `"role": "staff"`. The SDKs' default policy honours `role(x)` only under
`single`. Under multi-issuer trust, name the issuers your roles come from, and
`role(x)` then matches only a token whose verified `iss` is one of them. Once set,
`role_issuers` applies under `single` trust too, and a principal with no `iss`
never matches:

```rust
static POLICY: DefaultPolicy = DefaultPolicy::new().role_issuers(&["https://idp.example.com"]);
boatramp_sdk::register_policy!(POLICY);
```

```ts
setPolicy(new DefaultPolicy({ roleIssuers: ["https://idp.example.com"] }));
```

"Single" means one issuer, not one application: an IdP that serves several of
your apps mints tokens for all of them. Set `audience` on `verify_caller` so a
token minted for another app is refused before its roles are read.

The other lanes carry the caller differently: a consumer on the async lane reads
the host-sealed principal (`tenancy.current-principal()`, SDK
`caller::async_principal()` / `asyncPrincipal()`), and a stream authorizer receives
`x-boatramp-stream-principal`.

On the async lane the persona (the role sealed from the producer's bearer by
`token_claims.token_persona_claim`) is issuer-bound the same way. Under
multi-issuer `issuer_trust`, `boatramp apply` refuses `token_persona_claim` unless
`persona_issuer` names the one `issuer_trust.allow` issuer personas come from;
a token from any other trusted issuer still seals its tenant, but no persona:

```json
"token_claims": {
  "issuer_trust": { "allow": ["https://idp.example.com", "https://partner.example.org"] },
  "jwks": { "discover": "oidc" },
  "token_persona_claim": "role",
  "persona_issuer": "https://idp.example.com"
}
```

Under single-issuer trust, `persona_issuer` is optional and must equal that issuer.

The seal also carries the verified issuer and the host's verdict on it
(`tenancy.current-principal-issuer()`: `single` under single-issuer trust or for
the bound `persona_issuer`, else `multi`). The SDKs read it, so the async caller
follows the same `role(x)` rule as the HTTP caller. A seal that names no issuer —
one from a host predating this, or a producer stamp with no presented bearer —
is treated as `multi`. For a persona in a seal from an older host (durable
contexts live up to 48 hours), the host also decides: it keeps the persona only
while every component of the project that seals personas trusts a single issuer,
and drops it otherwise — for every reader, SDK or not.

A client- or guest-supplied `x-boatramp-stream-principal` is stripped like every
other host-authority header. The host sets the header only when it invokes a
function as a stream authorizer, so outside that role it is never present.
