# P7 step 3 — Keycloak sign-in

Status: **Complete 2026-12-16.** 3a `05c366b`, 3b `fece2e8`, 3c `8813187`. Verified on the owner's laptop (Docker, Windows 11, own browser). Lab scope only; see Honest limits.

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

## Laptop run 2 (2026-12-15, after the fix)

- `check`: **9 of 9 passed in 5.2 seconds** (Docker, Keycloak 26.8.2, Windows 11).
- Full suite on Windows: 1,921 passed, 30 skipped, 0 failed.
- Committed as `fece2e8`; pre-push scan CLEAN (100 commits).

## What 3c adds (dashboard sign-in)

- `GET /auth/config` (no sign-in needed): tells the dashboard whether Keycloak sign-in is on, plus the Keycloak address and client name. No secrets, no user data. Bad settings are reported as "incomplete or unsafe" with no details.
- Dashboard **Sign in with Keycloak** button:
  - Authorization Code + PKCE (S256); random values from the browser's secure generator.
  - The return is accepted only if its `state` matches and is under 10 minutes old.
  - The code is removed from the address bar before anything else.
  - Access, refresh and ID tokens are kept in memory only. The one-time PKCE verifier and state sit in sessionStorage during the trip to Keycloak and are deleted on return.
  - The role comes from the API's answer, never from the browser reading the token.
  - Renews the token 30 seconds before it expires; a failed renewal signs out.
  - Sign out ends the Keycloak session too.
  - In `oidc` mode the token-paste boxes are hidden; in `both` mode they stay.
- Sidebar link to the AI transparency panel.

## Real browser run (build workspace, 2026-12-15)

Chromium (Playwright) + Keycloak 26.8.2 + the API in `both` mode: **17 of 17 passed**.

- analyst1 and manager1 signed in with the right role; saved history loaded with the Keycloak token.
- Address bar clean after return; sessionStorage, localStorage and SOC-site cookies all empty.
- Sign out returned to the dashboard; Keycloak then asked for the password again.
- both1 (two roles) was refused by the API and got no workspace role.
- A forged return (`?code=forged&state=forged`) was rejected and removed from the address bar.
- No page errors.

Extra runs: renewal gave a new token and kept the session; a broken refresh token signed out cleanly. In `oidc` mode the paste boxes were hidden and a local HS256 token got 401.

## Laptop run 3 (2026-12-16): sign-in in the owner's own browser

- API started on Windows in `both` mode; dashboard opened at `http://127.0.0.1:8765/dashboard`.
- Sign in with Keycloak as `analyst1` (password chosen with `set-password`, typed hidden, never shared):
  status line **"Signed in as analyst1 · role security_analyst"**.
- Sign out: back on the dashboard; the next Sign in showed Keycloak's empty login form, so the Keycloak session had
  really ended.
- 3c committed as `8813187`; pre-push scan CLEAN (101 commits).
- The Windows test count for 3c was not shared before its push. The P7 closing run covers the same code: **1,931
  passed, 30 skipped** on Windows (commit `2c1777a`).
- Seen and fixed in the closing record: the old caption under the sign-in panel still said "not SSO". Reworded.
- Correction (2026-12-16): this section was meant to be in commit `2c1777a` but was left out by an editing error;
  that commit's status line already said complete while a limits line still listed the own-browser sign-in as not yet done.

## Honest limits

- `start-dev` is Keycloak's development mode (plain http, built-in database). Fine for a local lab, **not production**.
- Tokens in page memory can be read by any script running in the page. The page builds content with `textContent`, not `innerHTML`, but there is no Content-Security-Policy yet. That is a real gap, kept open for P8.
- Refresh tokens are held in memory for renewal; refreshing the page ends the session by design.
- A bad `SOC_AUTH_MODE` value shows up as a server error on the first request, not at startup.
