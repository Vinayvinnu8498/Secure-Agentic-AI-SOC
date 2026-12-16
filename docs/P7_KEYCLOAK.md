# P7 step 3 — Keycloak sign-in

Status: **3a done and pushed (`05c366b`). 3b built and verified against a real Keycloak 26.8.2 in the build workspace; laptop Docker run pending.** 3c (dashboard Sign in) not started.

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

## What 3b adds

- `keycloak/soc-realm.json`: realm `soc`, imported at start.
  - Roles `security_analyst` and `incident_manager`.
  - One client, `soc-dashboard`: public (no secret in a web page), browser flow only, PKCE S256 required, password grant off, implicit flow off.
  - One exact return address, `http://127.0.0.1:8765/dashboard` (no wildcards).
  - Audience mapper puts `soc-review-api` in access tokens. Tokens last 5 minutes.
  - Self-registration off, brute-force protection on, passwords 12+ characters.
  - Test users `analyst1`, `manager1`, `both1` (both roles, must be refused), `norole1` (no role, must be refused). **No passwords in the file.**
- `docker-compose.yml`: a `keycloak` service, pinned to `quay.io/keycloak/keycloak:26.8.2`.
  - Starts only with `--profile keycloak`, so the normal `docker compose up` is unchanged.
  - Published on `127.0.0.1:8180` only (8080 is often used by Jenkins).
  - Admin login from `.env.keycloak` (git-ignored), never from `.env.docker`, so the SOC containers never get it.
  - Not read-only: Keycloak dev mode writes its own small database. Data is lost when the container is removed; the realm is re-imported at the next start.
- `scripts/keycloak_lab.py`:
  - `init-env`: creates `.env.keycloak` with a random admin password, never shown.
  - `check`: does the real browser sign-in flow (login form, PKCE, code exchange) for each test user and runs the API's own token check on the result. Also checks: password grant refused, sign-in without PKCE refused, foreign return address refused, wrong PKCE verifier refused. Passwords are random, used once, never shown or saved.
  - `set-password <user>`: choose a password (typed hidden) for dashboard sign-in in 3c.

## Real Keycloak run (build workspace, 2026-12-15)

- Keycloak 26.8.2 from the official GitHub release; SHA-1 matched the published value; Java 21; same start options as the Docker service.
- Realm imported with no errors.
- `check`: **9 of 9 passed**.
- Control: one expectation deliberately set wrong → the check reported NOT CLEAN, exit 2. So the check can fail.
- Real token: RS256 with a key id, `aud` = `soc-review-api`, `azp` = `soc-dashboard`, one role, 300 s lifetime. A tampered token was refused.
- Real tokens through the API (`/lab/workspace/investigations`): no token 401, analyst 200, manager 200, both-roles user 401.

## Laptop run 1 (2026-12-15): failed, cause found and fixed

- Docker pulled 26.8.2 and started; `check` stopped with `user lookup failed (HTTP 401)`, twice.
- Cause: Keycloak admin tokens last 60 seconds. On Windows, `localhost` is tried as IPv6 (`::1`) first; Docker listens on IPv4 only, so every request waited about 2 seconds. The run passed 60 seconds and the admin token expired.
- Reproduced in the workspace by adding 2 seconds per request: same error, token 63 seconds old.
- Fix: the admin token is renewed every 30 seconds, and `localhost` is reached over IPv4 directly (Host header unchanged). The same slow run then passed 9 of 9 in 87 seconds.
- A first diagnostic version (retry with the `kc-admin-api` scope) did not help; the scope was already present.

## Honest limits

- The Docker container itself has not been run yet; the workspace ran the same Keycloak version from the release download. The laptop run closes this.
- `start-dev` is Keycloak's development mode (plain http, built-in database). Fine for a local lab, **not production**.
- A bad `SOC_AUTH_MODE` value shows up as a server error on the first request, not at startup.
