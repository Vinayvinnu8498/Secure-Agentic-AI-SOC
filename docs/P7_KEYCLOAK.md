# P7 step 3 — Keycloak sign-in

Status: **3a done (API side, verified with local test keys only).** 3b (Keycloak in Docker) and 3c (dashboard Sign in) not started.

## What 3a adds

- `SOC_AUTH_MODE` = `local` (default) | `oidc` | `both`.
  - `local`: unchanged behaviour. Tests and GitHub CI use this.
  - `oidc`: only Keycloak tokens are accepted for the review API.
  - `both`: either kind; each is checked only by its own method.
- Keycloak tokens are checked like this (any failure = 401):
  - algorithm must be RS256, checked twice (header check and pinned decode list); never taken from the token
  - key comes from Keycloak's published key list (JWKS), matched by `kid`
  - issuer, audience `soc-review-api`, expiry and `azp` (= our dashboard client) must match
  - exactly one SOC role in `realm_access.roles`: `security_analyst` or `incident_manager`. Holding both is refused, so one person can't investigate and approve.
  - `sub` must pass the same safe-ID rule as local tokens
- Settings are all-or-nothing. Missing issuer or client, a non-http(s) URL, plain http to a remote host, or a different audience stops the check (fail closed).
- Gateway service tokens (`soc-mcp-api`) always stay local. A Keycloak token is never accepted there.

## How it was checked

- 23 new tests in `tests/test_oidc_auth.py`, using RSA keys generated during the test and a local fake key server.
- Covered: wrong key, unknown key, wrong issuer, wrong audience, wrong client, expired, no role, both roles, unsafe user id, HS256 signed with the public key (algorithm confusion), unsigned token, key server down, every mode, bad settings.
- Deliberate weakening: removing the header check alone or the pinned list alone is still caught by the other layer. Removing both makes a test fail. This is intended defence in depth.

## Honest limits

- **Not yet tested against a real Keycloak.** Keycloak images can't be downloaded in the build workspace. The real check happens in 3b on the user's laptop.
- A bad `SOC_AUTH_MODE` value shows up as a server error on the first request, not at startup.
